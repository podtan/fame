use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Missing authentication token")]
    MissingToken,
    /// Claims enrichment against the IdP userinfo endpoint failed — the
    /// presented token cannot be resolved to a principal with authorization
    /// attributes. This is an AUTHENTICATION failure and must answer 401
    /// with an explicit retry signal, never 403-with-defaults.
    ///
    /// b82a1925 guard-1: the previous behavior logged the enrichment error
    /// as "non-fatal" and let a role-less principal fall through to a
    /// `role="viewer"` default — a silent downgrade that default-denied as a
    /// lying 403 and hid recurring token age-out windows for days.
    ///
    /// Wire contract (spec-fixed, not left to taste):
    /// - status 401
    /// - `WWW-Authenticate: Bearer error="invalid_token"` (RFC 6750)
    /// - JSON body: `{"error":"token_expired","retryable":<classification>,"detail":…}`
    ///   so a client can mechanically distinguish retryable authn failure
    ///   from a real authz denial (403 is NEVER retryable).
    /// - `retryable` MIRRORS the upstream (pep) enrichment classification —
    ///   one source of truth, never a hardcoded constant. `true` = transient
    ///   upstream failure (5xx/429/transport): a plain retry may succeed.
    ///   `false` = the userinfo endpoint REJECTED this token (400/401
    ///   invalid_token): retrying with the same bearer is futile; the
    ///   credential layer must re-mint before a retry can succeed (the
    ///   trustee client-leg cure consumes exactly this signal). The
    ///   pre-0.3.22 hardcoded `retryable:true` produced a self-contradictory
    ///   envelope whenever pep classified the failure terminal (`detail`
    ///   carried "(retryable=false)" while the structured field said true) —
    ///   wrong retry policy whichever signal a client honored (window-4..7
    ///   specimen class, f7348414/17286174).
    /// - occurrence journaled at WARN with the underlying reason.
    #[error("Token enrichment failed: {reason}")]
    EnrichmentFailed { reason: String, retryable: bool },
    #[error("PEP error: {0}")]
    PepError(#[from] pep::error::PepError),
}

impl AuthError {
    /// The `WWW-Authenticate` challenge value carried by every 401 this
    /// service emits. `error="invalid_token"` is constant per the wire
    /// contract; `error_description` carries the specific reason.
    fn www_authenticate(reason: &str) -> String {
        format!(
            "Bearer error=\"invalid_token\", error_description=\"{}\"",
            reason.replace('"', "'")
        )
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        match self {
            AuthError::EnrichmentFailed { reason, retryable } => {
                let body = serde_json::json!({
                    // Uniform machine-readable contract: the 401 body's
                    // `retryable` mirrors the upstream enrichment
                    // classification (see the variant doc) — the structured
                    // field and the `detail` narrative can never disagree.
                    "error": "token_expired",
                    "retryable": retryable,
                    "detail": reason,
                });
                let mut resp = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
                resp.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    Self::www_authenticate("token enrichment failed")
                        .parse()
                        .expect("static header value"),
                );
                resp
            }
            AuthError::MissingToken => {
                let mut resp = (StatusCode::UNAUTHORIZED, self.to_string()).into_response();
                resp.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    Self::www_authenticate("missing or invalid bearer token")
                        .parse()
                        .expect("static header value"),
                );
                resp
            }
            AuthError::PepError(ref e) => (e.status_code(), self.to_string()).into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b82a1925 guard-1 wire contract: enrichment failure answers
    /// 401 + WWW-Authenticate + machine-readable retryable body —
    /// mechanically distinguishable from a real 403 authz denial.
    #[test]
    fn enrichment_failure_is_401_with_retry_signal() {
        let resp = AuthError::EnrichmentFailed {
            reason: "Userinfo endpoint returned error: {\"error\":\"invalid_token\"} status=400"
                .to_string(),
            retryable: true,
        }
        .into_response();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let www = resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .expect("WWW-Authenticate header required")
            .to_str()
            .unwrap();
        assert!(www.starts_with("Bearer error=\"invalid_token\""), "{www}");

        let body = resp.into_body();
        // Body must be the machine-readable JSON (not the Display string).
        let bytes =
            futures::executor::block_on(axum::body::to_bytes(axum::body::Body::new(body), 4096))
                .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON body");
        assert_eq!(v["error"], "token_expired");
        assert_eq!(v["retryable"], true);
        assert!(v["detail"].as_str().unwrap().contains("invalid_token"));
    }

    /// 403 must NEVER appear on the enrichment-failure path — that is the
    /// lying status that masked this bug class (b82a1925). Authz denials
    /// 403 through the Cedar enforcement path (StatusCode::FORBIDDEN),
    /// never through AuthError.
    #[test]
    fn enrichment_failure_is_never_403() {
        let enrich_resp = AuthError::EnrichmentFailed {
            reason: "x".to_string(),
            retryable: true,
        }
        .into_response();
        assert_ne!(enrich_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(enrich_resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// f7348414/17286174 guard: the 401 envelope must never be
    /// self-contradictory — the structured `retryable` field mirrors the
    /// upstream classification in BOTH directions. A terminal token
    /// rejection (pep retryable=false, the window-4..7 specimen class)
    /// must answer retryable:false so a client honoring either signal
    /// alone gets the SAME (correct) retry policy.
    #[test]
    fn envelope_retryable_mirrors_classification_both_ways() {
        for retryable in [true, false] {
            let resp = AuthError::EnrichmentFailed {
                reason: format!(
                    "auth degraded (retryable={retryable}): userinfo returned HTTP 400 … invalid_token"
                ),
                retryable,
            }
            .into_response();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let body = resp.into_body();
            let bytes = futures::executor::block_on(axum::body::to_bytes(
                axum::body::Body::new(body),
                4096,
            ))
            .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON body");
            assert_eq!(
                v["retryable"], retryable,
                "structured retryable must mirror the classification (retryable={retryable})"
            );
        }
    }

    #[test]
    fn missing_token_carries_challenge_header() {
        let resp = AuthError::MissingToken.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_some());
    }
}
