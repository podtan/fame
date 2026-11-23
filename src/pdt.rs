//! PDT API Client

use anyhow::Result;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct PdtClient {
    client: Client,
    base_url: String,
}

/// Deserialize `null` as `Default::default()`.
///
/// `#[serde(default)]` alone covers a MISSING field but still rejects an
/// EXPLICIT `null`. PDT is the authority on asset shape, but storage tiers
/// (sqlite vs mongo migration paths) and older writers can emit nulls for
/// fields that are structurally optional (timestamps on untouched rows,
/// metadata on bare creates, tag ids from bulk imports). Fame must be able
/// to read ANY asset PDT can serve — the strict-decode tier once 404'd a
/// live, correctly-banded asset because its payload carried a null
/// (issue 0473c444: GET 404 + status-update 500 with "error decoding
/// response body" while the sqlite row was verifiably intact).
///
/// Pair with `#[serde(default)]`: default covers absence, this covers null.
fn null_as_default<'de, T, D>(d: D) -> Result<T, D::Error>
where
    T: serde::Deserialize<'de> + Default,
    D: serde::Deserializer<'de>,
{
    let v: Option<T> = Option::deserialize(d)?;
    Ok(v.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdtTag {
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub category: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub value: String,
    /// Added by user ID (returned by PDT, not used by NGHR)
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub added_by: String,
    /// Timestamp when tag was added (returned by PDT, not used by NGHR)
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub added_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthContext {
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub owner_groups: Vec<String>,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub confidentiality: String,
}

/// Resolved PDT-native group names for a principal (Phase 1b read-time
/// membership surface — the server-resolved authz data source, 3ad59ed3).
/// Names, not ids: charter admin_group anchors reference the canonical
/// group name.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemberGroupsResponse {
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub member_id: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PdtAsset {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub title: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub content: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub tags: Vec<PdtTag>,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub metadata: HashMap<String, serde_json::Value>,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub created_at: String,
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub updated_at: String,
    /// Creator user ID (returned by PDT, not used by NGHR)
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub created_by: String,
    /// Last updater user ID (returned by PDT, not used by NGHR)
    #[serde(default)]
    #[serde(deserialize_with = "null_as_default")]
    pub updated_by: String,
    /// Soft-delete timestamp (returned by PDT, not used by NGHR)
    #[serde(default)]
    pub deleted_at: Option<String>,
    /// Cedar authorization context (visibility, owner_groups, confidentiality)
    #[serde(default)]
    pub auth_context: Option<AuthContext>,
}

/// Outcome of an asset fetch, distinguishing TRUE absence (PDT answered
/// 404) from transport/decode failures. Callers must never report a decode
/// failure as "not found" — that masks live data behind a bug (issue
/// 0473c444: a live, correctly-banded procedural memory read as 404 for
/// days because its payload tripped the strict decode, and the get handler
/// mapped every fetch error to NOT_FOUND).
#[derive(Debug)]
pub enum AssetFetch {
    Found(Box<PdtAsset>),
    /// PDT answered 404 for this id — genuinely absent (or wrong instance).
    NotFound,
    /// PDT answered 403 for this id — the asset EXISTS (the denial names it)
    /// but the caller lacks View. Terminal: never re-labeled as absence
    /// (a fall-through would render 404 — the lying-absence shape) and never
    /// as 500-broken (the server is fine; the caller is denied). Carries the
    /// substrate's denial message (request_id included) for the envelope.
    /// (issue 2bd0993d — drain-gap specimens b17f484b/628a249a/4959fea7
    /// rendered as 500 for two sessions; CPO-ruled honest-mapping revisit
    /// post-restoration.)
    Denied(String),
    /// Transport or decode failure — fame-side or PDT-side fault, NOT absence.
    Failed(anyhow::Error),
}

/// Classification of a failed PDT by-id read (envelope honesty). The
/// substrate's status is the caller's truth: 404 is absence, 403 is denial
/// (existence proven by the denial naming the asset), anything else is a
/// genuine failure. Pure so the semantics are unit-testable without a
/// substrate (the drain-gap 403 form is not reproducible against the
/// permissive fixture).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdtReadError {
    NotFound,
    AccessDenied,
    Failed,
}

/// Classify a `get_asset_instance` error by its message prefix — the same
/// discrimination `fetch_asset` performs (the "PDT asset not found" prefix
/// convention, issue 0473c444).
pub fn classify_pdt_read_error(msg: &str) -> PdtReadError {
    if msg.starts_with("PDT asset not found") {
        PdtReadError::NotFound
    } else if msg.starts_with("PDT access denied") {
        PdtReadError::AccessDenied
    } else {
        PdtReadError::Failed
    }
}

/// Compact tag summary from search results (no id, added_by, added_at)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdtTagSummary {
    pub category: String,
    pub value: String,
}

/// Compact search result from PDT's /api/search (default, full_content=false)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdtSearchResult {
    #[serde(rename = "_id")]
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub snippet: Option<String>,
    pub tags: Vec<PdtTagSummary>,
    pub updated_at: String,
    /// Birth-stamp (pdt v0.3.10): present when the backend serves it; None
    /// against older PDTs — list projections then omit the field, never
    /// fabricate updated_at into it (issue bbb4882c).
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CompactSearchResponse {
    data: Vec<PdtSearchResult>,
    #[serde(default)]
    next_cursor: Option<String>,
}

/// Page size for tag searches feeding list endpoints (raised from 100,
/// issue b3209637 interim).
const SEARCH_PAGE_SIZE: i64 = 1000;
/// Safety cap on pagination pages (1000 × 100 = 100k records) — a
/// misbehaving backend must not loop the cursor forever; hitting it logs
/// loudly instead of closing the window silently.
const MAX_SEARCH_PAGES: usize = 100;

#[derive(Debug, Serialize)]
pub struct CreateAssetRequest {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<CreateTagRequest>>,
    /// Auth context to inherit from parent (visibility, owner_groups, confidentiality)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_context: Option<AuthContext>,
}

#[derive(Debug, Serialize)]
pub struct CreateTagRequest {
    pub category: String,
    pub value: String,
}

// --- Relation support ---

#[derive(Debug, Serialize)]
pub struct CreateRelationRequest {
    pub from_asset_id: String,
    pub to_asset_id: String,
    pub relation_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdtRelation {
    #[serde(rename = "_id")]
    pub id: String,
    pub from_asset_id: String,
    pub to_asset_id: String,
    pub relation_type: String,
    #[serde(default)]
    pub metadata: Option<HashMap<String, serde_json::Value>>,
    pub created_at: String,
}

impl PdtClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            client: Client::new(),
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    /// Get the base URL (for external use when needed)
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Get a reference to the HTTP client (for external use when needed)
    pub fn http_client(&self) -> &Client {
        &self.client
    }

    /// Build a request builder with the user's Bearer token and optional instance routing.
    fn req(
        &self,
        method: reqwest::Method,
        url: String,
        token: Option<&str>,
    ) -> reqwest::RequestBuilder {
        self.req_with_instance(method, url, token, None)
    }

    /// Build a request builder with token and instance ID for multi-tenant routing.
    fn req_with_instance(
        &self,
        method: reqwest::Method,
        url: String,
        token: Option<&str>,
        instance_id: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let b = self.client.request(method, url);
        let b = if let Some(t) = token {
            b.bearer_auth(t)
        } else {
            b
        };

        if let Some(id) = instance_id {
            b.header("X-Instance-Id", id)
        } else {
            b
        }
    }

    /// Create an instance-scoped view of this client.
    /// Returns a wrapper that injects X-Instance-Id on every call.
    pub fn for_instance(&self, instance_id: Option<&str>) -> InstancePdtClient<'_> {
        InstancePdtClient {
            client: self,
            instance_id: instance_id.map(|s| s.to_string()),
        }
    }

    /// Search by tag — returns compact results (id, title, snippet, tags, updated_at).
    /// Use for list views where full content is not needed.
    pub async fn search_by_tag(
        &self,
        category: &str,
        value: &str,
        token: Option<&str>,
    ) -> Result<Vec<PdtSearchResult>> {
        self.search_by_tag_instance(category, value, token, None)
            .await
    }

    /// Search by tag with instance routing.
    ///
    /// Cursor-paginated (issue b3209637): pages follow PDT's keyset cursor
    /// until the store is exhausted — the bounded window is gone, `total`
    /// downstream is the complete matching set, and the oldest records can
    /// no longer be silently evicted while staying GET-able by id.
    pub async fn search_by_tag_instance(
        &self,
        category: &str,
        value: &str,
        token: Option<&str>,
        instance_id: Option<&str>,
    ) -> Result<Vec<PdtSearchResult>> {
        self.search_by_tag_paged(category, value, token, instance_id, SEARCH_PAGE_SIZE)
            .await
    }

    /// Search by tag with explicit page size — the pagination loop.
    ///
    /// Safety cap MAX_SEARCH_PAGES guards against a misbehaving backend
    /// looping the cursor; hitting it logs loudly — the window must never
    /// close silently again.
    pub async fn search_by_tag_paged(
        &self,
        category: &str,
        value: &str,
        token: Option<&str>,
        instance_id: Option<&str>,
        page_size: i64,
    ) -> Result<Vec<PdtSearchResult>> {
        let mut all: Vec<PdtSearchResult> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_SEARCH_PAGES {
            let mut params = vec![
                ("tag", format!("{}:{}", category, value)),
                ("limit", page_size.to_string()),
            ];
            if let Some(c) = &cursor {
                params.push(("cursor", c.clone()));
            }
            let resp = self
                .req_with_instance(
                    reqwest::Method::GET,
                    format!("{}/api/search", self.base_url),
                    token,
                    instance_id,
                )
                .query(&params)
                .send()
                .await?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                anyhow::bail!("PDT search failed ({}): {}", status, body);
            }
            let result = resp.json::<CompactSearchResponse>().await?;
            let exhausted = result.next_cursor.is_none();
            all.extend(result.data);
            if exhausted {
                return Ok(all);
            }
            cursor = result.next_cursor;
        }
        tracing::warn!(
            category = %category,
            value = %value,
            pages = MAX_SEARCH_PAGES,
            records = all.len(),
            "PDT tag search hit the pagination safety cap — result set may be incomplete"
        );
        Ok(all)
    }

    /// Full-text search for skill assets — wraps PDT's /api/search with type:skill tag filter.
    /// Returns compact results suitable for skill discovery and trigger matching.
    pub async fn search_skills(
        &self,
        query: &str,
        limit: i64,
        token: Option<&str>,
    ) -> Result<Vec<PdtSearchResult>> {
        let encoded_query: String = query
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c.to_string()
                } else {
                    format!("%{:02X}", c as u8)
                }
            })
            .collect();
        let url = format!(
            "{}/api/search?q={}&tag=type:skill&limit={}",
            self.base_url, encoded_query, limit
        );
        let resp = self.req(reqwest::Method::GET, url, token).send().await?;
        let result = resp.json::<CompactSearchResponse>().await?;
        Ok(result.data)
    }

    /// Resolve a principal's PDT-native group NAMES (Phase 1b read-time
    /// membership surface, live in PDT — the server-resolved authz data
    /// source, 3ad59ed3).
    ///
    /// Names, not ids — charter admin_group anchors and bands reference the
    /// canonical group name. Instance-scoped: PDT-native groups live per
    /// workspace store; the caller passes the instance whose groups answer
    /// the question. A sub with zero memberships answers 200 with an empty
    /// set (valid, not an error); only transport/5xx is an error — callers
    /// degrade to the token's groups claim (union semantics, never zero
    /// while either source has material).
    pub async fn resolve_member_groups(
        &self,
        sub: &str,
        token: Option<&str>,
        instance_id: Option<&str>,
    ) -> Result<Vec<String>> {
        let url = format!("{}/api/groups/member/{}", self.base_url, sub);
        let resp = self
            .req_with_instance(reqwest::Method::GET, url, token, instance_id)
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("PDT resolve_member_groups failed ({}): {}", status, body);
        }
        Ok(resp.json::<MemberGroupsResponse>().await?.groups)
    }

    pub async fn get_asset(&self, id: &str, token: Option<&str>) -> Result<PdtAsset> {
        self.get_asset_instance(id, token, None).await
    }

    /// Fetch an asset with absence/failure discrimination and loud failure
    /// logging. `get_asset` keeps the anyhow signature for existing callers;
    /// new handler paths that must distinguish "absent" from "broken" use
    /// this (issue 0473c444).
    pub async fn fetch_asset(
        &self,
        id: &str,
        token: Option<&str>,
        instance_id: Option<&str>,
    ) -> AssetFetch {
        match self.get_asset_instance(id, token, instance_id).await {
            Ok(asset) => AssetFetch::Found(Box::new(asset)),
            Err(e) => {
                let msg = e.to_string();
                match classify_pdt_read_error(&msg) {
                    PdtReadError::NotFound => AssetFetch::NotFound,
                    PdtReadError::AccessDenied => {
                        // Fail LOUD at the choke point: a denial is a journal
                        // event (the drain-gap window rendered these as
                        // silent 500s for two sessions).
                        tracing::error!(asset_id = %id, "PDT asset fetch DENIED: {msg}");
                        AssetFetch::Denied(msg)
                    }
                    // A transport/decode failure is NOT absence — never mask
                    // it as 404 (issue 0473c444: a live asset read as 404 for
                    // days because its payload tripped the decode; the
                    // failure is already logged loudly at the fetch choke
                    // point).
                    PdtReadError::Failed => {
                        tracing::error!(asset_id = %id, "PDT asset fetch failed: {msg}");
                        AssetFetch::Failed(e)
                    }
                }
            }
        }
    }

    /// Get asset with instance routing.
    pub async fn get_asset_instance(
        &self,
        id: &str,
        token: Option<&str>,
        instance_id: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets/{}", self.base_url, id);
        let resp = self
            .req_with_instance(reqwest::Method::GET, url, token, instance_id)
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::NOT_FOUND {
                anyhow::bail!("PDT asset not found (404): {id}");
            }
            if status == reqwest::StatusCode::FORBIDDEN {
                // Denial is NOT a server fault: the asset resolved (the 403
                // names it) but the caller lacks View. Distinct prefix so
                // fetch_asset can classify it (issue 2bd0993d — the drain-gap
                // 403s surfaced as spurious 500s through the generic arm).
                anyhow::bail!("PDT access denied (403): {id}: {body}");
            }
            anyhow::bail!("PDT get_asset failed ({}): {}", status, body);
        }
        Ok(resp.json::<PdtAsset>().await?)
    }

    pub async fn create_asset(
        &self,
        req: CreateAssetRequest,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        self.create_asset_instance(req, token, None).await
    }

    /// Create asset with instance routing.
    pub async fn create_asset_instance(
        &self,
        req: CreateAssetRequest,
        token: Option<&str>,
        instance_id: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets", self.base_url);
        let resp = self
            .req_with_instance(reqwest::Method::POST, url, token, instance_id)
            .json(&req)
            .send()
            .await?;
        parse_pdt_response(resp).await
    }

    pub async fn update_asset_content(
        &self,
        id: &str,
        content: &str,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets/{}", self.base_url, id);
        let resp = self
            .req(reqwest::Method::PUT, url, token)
            .json(&serde_json::json!({ "content": content }))
            .send()
            .await?;
        parse_pdt_response(resp).await
    }

    /// Create a relation between two assets
    pub async fn create_relation(
        &self,
        req: CreateRelationRequest,
        token: Option<&str>,
    ) -> Result<PdtRelation> {
        let url = format!("{}/api/relations", self.base_url);
        let resp = self
            .req(reqwest::Method::POST, url, token)
            .json(&req)
            .send()
            .await?;
        Ok(resp.json::<PdtRelation>().await?)
    }

    /// Get all relations for an asset.
    /// Note: PDT returns ALL relations regardless of direction param, so callers
    /// must filter client-side by checking from_asset_id / to_asset_id.
    pub async fn get_relations(
        &self,
        asset_id: &str,
        _direction: Option<&str>,
        token: Option<&str>,
    ) -> Result<Vec<PdtRelation>> {
        let url = format!("{}/api/assets/{}/relations", self.base_url, asset_id);
        let resp = self.req(reqwest::Method::GET, url, token).send().await?;
        Ok(resp.json().await?)
    }

    /// Delete a relation by its ID
    pub async fn delete_relation(&self, relation_id: &str, token: Option<&str>) -> Result<()> {
        let url = format!("{}/api/relations/{}", self.base_url, relation_id);
        self.req(reqwest::Method::DELETE, url, token).send().await?;
        Ok(())
    }

    /// Update asset title
    pub async fn update_asset_title(
        &self,
        id: &str,
        title: &str,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets/{}", self.base_url, id);
        let resp = self
            .req(reqwest::Method::PUT, url, token)
            .json(&serde_json::json!({ "title": title }))
            .send()
            .await?;
        parse_pdt_response(resp).await
    }

    pub async fn update_asset_tag(
        &self,
        id: &str,
        category: &str,
        value: &str,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        let asset = self.get_asset(id, token).await?;

        let existing_tag_id = asset
            .tags
            .iter()
            .find(|t| t.category == category)
            .map(|t| t.id.as_str());

        if let Some(tag_id) = existing_tag_id {
            let url = format!("{}/api/assets/{}/tags/{}", self.base_url, id, tag_id);
            // Loud delete — send() alone never raises on 4xx/5xx; a silently
            // discarded failure here leaves the old tag in place and the
            // update becomes a duplicate-tag no-op (see the instance-scoped
            // update_asset_tag for the full class note).
            let resp = self.req(reqwest::Method::DELETE, url, token).send().await?;
            let status = resp.status();
            let bytes = resp.bytes().await?;
            if !status.is_success() {
                anyhow::bail!(
                    "PDT tag delete failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&bytes)
                );
            }
        }

        let url = format!("{}/api/assets/{}/tags", self.base_url, id);
        // Loud POST — mirrors the scoped variant (and the DELETE leg above):
        // send() alone never raises on 4xx/5xx, so an unchecked tag-create
        // would silently no-op the status flip behind a lying 200 carrying
        // the stale status (3efb7982 rider; the scoped variant has had this
        // check since the delete-then-post rewrite).
        let resp = self
            .req(reqwest::Method::POST, url, token)
            .json(&CreateTagRequest {
                category: category.to_string(),
                value: value.to_string(),
            })
            .send()
            .await?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            anyhow::bail!(
                "PDT tag create failed ({}): {}",
                status,
                String::from_utf8_lossy(&bytes)
            );
        }

        self.get_asset(id, token).await
    }

    /// Get the auth_context of an asset (for inheritance at creation).
    pub async fn get_auth_context(
        &self,
        id: &str,
        token: Option<&str>,
    ) -> Result<Option<AuthContext>> {
        let asset = self.get_asset(id, token).await?;
        Ok(asset.auth_context)
    }

    /// Update the auth_context of an asset, optionally cascading to descendants.
    pub async fn update_auth_context(
        &self,
        id: &str,
        visibility: Option<&str>,
        owner_groups: Option<&[String]>,
        confidentiality: Option<&str>,
        cascade: bool,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets/{}/auth-context", self.base_url, id);
        let mut body = serde_json::Map::new();
        if let Some(v) = visibility {
            body.insert(
                "visibility".to_string(),
                serde_json::Value::String(v.to_string()),
            );
        }
        if let Some(g) = owner_groups {
            body.insert("owner_groups".to_string(), serde_json::to_value(g)?);
        }
        if let Some(c) = confidentiality {
            body.insert(
                "confidentiality".to_string(),
                serde_json::Value::String(c.to_string()),
            );
        }
        body.insert("cascade".to_string(), serde_json::Value::Bool(cascade));

        let resp = self
            .req(reqwest::Method::PUT, url, token)
            .json(&serde_json::Value::Object(body))
            .send()
            .await?;
        parse_pdt_response(resp).await
    }
}

/// Wrapper for PDT API responses that may be nested under a "data" key
#[derive(Debug, Deserialize, Default)]
struct PdtResponse<T: Default> {
    #[serde(default)]
    data: Option<T>,
}

/// PDT error envelope — `{"code": "...", "message": "...", "request_id": "..."}`.
///
/// Recognized BEFORE the parse-error fallback so the REAL error (code +
/// request_id — exactly what an operator needs) is never masked behind a
/// serde "missing field `_id`" message. Both fields are required for the
/// envelope interpretation: a valid success entity (PdtAsset requires `_id`,
/// carries no `code`/`message`) can never match, so the success path is
/// untouched. (563e18fa — during the 15:18Z incident this mask sent the
/// diagnosis toward "PDT response shape changed" instead of the DB error.)
#[derive(Debug, Deserialize)]
struct PdtErrorEnvelope {
    code: String,
    message: String,
    #[serde(default)]
    request_id: Option<String>,
}

async fn parse_pdt_response<T: serde::de::DeserializeOwned + Default>(
    resp: reqwest::Response,
) -> Result<T> {
    let status = resp.status();
    let bytes = resp.bytes().await?;

    // Success path first — byte-for-byte the pre-563e18fa behavior: direct
    // deserialization (PDT may return the object directly), then { "data": ... }.
    if let Ok(val) = serde_json::from_slice::<T>(&bytes) {
        return Ok(val);
    }
    if let Ok(wrapped) = serde_json::from_slice::<PdtResponse<T>>(&bytes) {
        if let Some(data) = wrapped.data {
            return Ok(data);
        }
    }

    // Entity parse failed — discriminate the failure honestly, in order:
    // 1. A PDT error envelope surfaces code + status + message + request_id.
    if let Ok(env) = serde_json::from_slice::<PdtErrorEnvelope>(&bytes) {
        anyhow::bail!(
            "PDT error {} ({}): {}{}",
            env.code,
            status,
            env.message,
            env.request_id
                .as_deref()
                .map(|rid| format!(" (request_id {rid})"))
                .unwrap_or_default()
        );
    }
    // 2. A non-success status without a recognized envelope fails loud with
    //    the status + body — never a parse-error mask.
    if !status.is_success() {
        anyhow::bail!(
            "PDT request failed ({}): {}",
            status,
            String::from_utf8_lossy(&bytes)
        );
    }
    // 3. A 2xx body that is neither a valid entity nor an error envelope:
    //    the parse error, with the body attached for diagnosis.
    serde_json::from_slice::<T>(&bytes).map_err(|e| {
        anyhow::anyhow!(
            "Failed to parse PDT response: {} | body: {}",
            e,
            String::from_utf8_lossy(&bytes)
        )
    })
}

impl PdtSearchResult {
    pub fn get_tag(&self, category: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.category == category)
            .map(|t| t.value.as_str())
    }
}

impl PdtAsset {
    pub fn get_tag(&self, category: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.category == category)
            .map(|t| t.value.as_str())
    }
}

/// Instance-scoped PDT client wrapper.
///
/// Carries an optional instance_id and injects X-Instance-Id header on every call.
/// Created via `pdt_client.for_instance(Some(instance_id))`.
pub struct InstancePdtClient<'a> {
    client: &'a PdtClient,
    instance_id: Option<String>,
}

impl<'a> InstancePdtClient<'a> {
    pub async fn search_by_tag(
        &self,
        category: &str,
        value: &str,
        token: Option<&str>,
    ) -> Result<Vec<PdtSearchResult>> {
        self.client
            .search_by_tag_instance(category, value, token, self.instance_id.as_deref())
            .await
    }

    pub async fn search_skills(
        &self,
        query: &str,
        limit: i64,
        token: Option<&str>,
    ) -> Result<Vec<PdtSearchResult>> {
        let url = format!(
            "{}/api/search?q={}&tag=type:skill&limit={}",
            self.client.base_url,
            query.replace(' ', "+"),
            limit
        );
        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::GET,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .send()
            .await?;
        let result = resp.json::<CompactSearchResponse>().await?;
        Ok(result.data)
    }

    pub async fn get_asset(&self, id: &str, token: Option<&str>) -> Result<PdtAsset> {
        self.client
            .get_asset_instance(id, token, self.instance_id.as_deref())
            .await
    }

    /// Absence/failure-discriminating fetch (see [`PdtClient::fetch_asset`]).
    pub async fn fetch_asset(&self, id: &str, token: Option<&str>) -> AssetFetch {
        self.client
            .fetch_asset(id, token, self.instance_id.as_deref())
            .await
    }

    /// Resolve a principal's PDT-native group names in THIS instance
    /// (see [`PdtClient::resolve_member_groups`]).
    pub async fn resolve_member_groups(
        &self,
        sub: &str,
        token: Option<&str>,
    ) -> Result<Vec<String>> {
        self.client
            .resolve_member_groups(sub, token, self.instance_id.as_deref())
            .await
    }

    pub async fn create_asset(
        &self,
        req: CreateAssetRequest,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        self.client
            .create_asset_instance(req, token, self.instance_id.as_deref())
            .await
    }

    pub async fn update_asset_content(
        &self,
        id: &str,
        content: &str,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets/{}", self.client.base_url, id);
        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::PUT,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .json(&serde_json::json!({ "content": content }))
            .send()
            .await?;
        parse_pdt_response(resp).await
    }

    pub async fn update_asset_title(
        &self,
        id: &str,
        title: &str,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets/{}", self.client.base_url, id);
        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::PUT,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .json(&serde_json::json!({ "title": title }))
            .send()
            .await?;
        parse_pdt_response(resp).await
    }

    pub async fn update_asset_tag(
        &self,
        id: &str,
        category: &str,
        value: &str,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        // Delete-then-post: a same-category tag left in place makes the
        // update a SILENT NO-OP at the projection layer — get_tag returns
        // the FIRST match, so the original value wins forever while the
        // new tag accumulates (wire-proven 2026-10-20: a status update
        // left BOTH tags and read-back kept showing the old value — the
        // lying-success behind issues 80c2544e + 6abfa0b5). The old tag
        // must be gone before the new one lands, and every step fails
        // LOUD — send() alone never raises on 4xx/5xx.
        let existing_tag_id = match self.fetch_asset(id, token).await {
            AssetFetch::Found(a) => a
                .tags
                .iter()
                .find(|t| t.category == category)
                .map(|t| t.id.clone()),
            AssetFetch::NotFound => anyhow::bail!("PDT asset not found (404): {id}"),
            AssetFetch::Denied(msg) => anyhow::bail!("{msg}"),
            AssetFetch::Failed(e) => return Err(e),
        };

        if let Some(tag_id) = existing_tag_id {
            let url = format!("{}/api/assets/{}/tags/{}", self.client.base_url, id, tag_id);
            let resp = self
                .client
                .req_with_instance(
                    reqwest::Method::DELETE,
                    url,
                    token,
                    self.instance_id.as_deref(),
                )
                .send()
                .await?;
            let status = resp.status();
            let bytes = resp.bytes().await?;
            if !status.is_success() {
                anyhow::bail!(
                    "PDT tag delete failed ({}): {}",
                    status,
                    String::from_utf8_lossy(&bytes)
                );
            }
        }

        let url = format!("{}/api/assets/{}/tags", self.client.base_url, id);
        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::POST,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .json(&CreateTagRequest {
                category: category.to_string(),
                value: value.to_string(),
            })
            .send()
            .await?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            anyhow::bail!(
                "PDT tag create failed ({}): {}",
                status,
                String::from_utf8_lossy(&bytes)
            );
        }

        // Return updated asset — with status discrimination: the final GET
        // must NEVER be decoded unchecked. A PDT 404 here (absent-or-deleted
        // in the routed store) decoded as PdtAsset surfaces as reqwest's
        // opaque "error decoding response body", which misdirected the
        // 0473c444 investigation for a full round. (0.3.12)
        match self.fetch_asset(id, token).await {
            AssetFetch::Found(asset) => Ok(*asset),
            AssetFetch::NotFound => anyhow::bail!("PDT asset not found (404): {id}"),
            AssetFetch::Denied(msg) => anyhow::bail!("{msg}"),
            AssetFetch::Failed(e) => Err(e),
        }
    }

    pub async fn create_relation(
        &self,
        req: CreateRelationRequest,
        token: Option<&str>,
    ) -> Result<PdtRelation> {
        let url = format!("{}/api/relations", self.client.base_url);
        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::POST,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .json(&req)
            .send()
            .await?;
        Ok(resp.json::<PdtRelation>().await?)
    }

    pub async fn get_relations(
        &self,
        asset_id: &str,
        _direction: Option<&str>,
        token: Option<&str>,
    ) -> Result<Vec<PdtRelation>> {
        let url = format!("{}/api/assets/{}/relations", self.client.base_url, asset_id);
        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::GET,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("PDT get_relations failed ({}): {}", status, body);
        }
        Ok(resp.json().await?)
    }

    pub async fn delete_relation(&self, relation_id: &str, token: Option<&str>) -> Result<()> {
        let url = format!("{}/api/relations/{}", self.client.base_url, relation_id);
        self.client
            .req_with_instance(
                reqwest::Method::DELETE,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .send()
            .await?;
        Ok(())
    }

    pub async fn get_auth_context(
        &self,
        id: &str,
        token: Option<&str>,
    ) -> Result<Option<AuthContext>> {
        let url = format!("{}/api/assets/{}", self.client.base_url, id);
        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::GET,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("PDT get_asset failed ({}): {}", status, body);
        }
        let asset: PdtAsset = resp.json().await?;
        Ok(asset.auth_context)
    }

    pub async fn update_auth_context(
        &self,
        id: &str,
        visibility: Option<&str>,
        owner_groups: Option<&[String]>,
        confidentiality: Option<&str>,
        cascade: bool,
        token: Option<&str>,
    ) -> Result<PdtAsset> {
        let url = format!("{}/api/assets/{}/auth-context", self.client.base_url, id);
        let mut body = serde_json::Map::new();
        if let Some(v) = visibility {
            body.insert(
                "visibility".to_string(),
                serde_json::Value::String(v.to_string()),
            );
        }
        if let Some(g) = owner_groups {
            body.insert("owner_groups".to_string(), serde_json::to_value(g)?);
        }
        if let Some(c) = confidentiality {
            body.insert(
                "confidentiality".to_string(),
                serde_json::Value::String(c.to_string()),
            );
        }
        body.insert("cascade".to_string(), serde_json::Value::Bool(cascade));

        let resp = self
            .client
            .req_with_instance(
                reqwest::Method::PUT,
                url,
                token,
                self.instance_id.as_deref(),
            )
            .json(&serde_json::Value::Object(body))
            .send()
            .await?;
        parse_pdt_response(resp).await
    }

    pub fn base_url(&self) -> &str {
        &self.client.base_url
    }

    pub fn http_client(&self) -> &Client {
        &self.client.client
    }
}

#[cfg(test)]
mod pdt_asset_decode_tolerance {
    //! Issue 0473c444: fame must decode ANY asset payload PDT can serve.
    //! Storage tiers (sqlite vs mongo) and older writers can emit nulls for
    /// structurally-optional fields; the strict decode once turned a live,
    /// correctly-banded asset into a 404. These pin the tolerant contract:
    /// null/missing optional fields decode to defaults; a payload without
    /// _id still fails (that is a genuinely malformed asset).
    use super::PdtAsset;

    fn base() -> String {
        r#"{"_id":"x","title":"t","content":"c","tags":[],"metadata":{},"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","created_by":"u","updated_by":"u","auth_context":{"visibility":"team","owner_groups":["g"],"confidentiality":""}}"#.to_string()
    }

    #[test]
    fn tolerant_shapes_decode() {
        let cases: Vec<(&str, String)> = vec![
            ("baseline", base()),
            ("created_at missing", base().replace(r#","created_at":"2026-01-01T00:00:00Z""#, "")),
            ("created_at null", base().replace(r#""created_at":"2026-01-01T00:00:00Z""#, r#""created_at":null"#)),
            ("updated_at missing", base().replace(r#","updated_at":"2026-01-01T00:00:00Z""#, "")),
            ("updated_at null", base().replace(r#""updated_at":"2026-01-01T00:00:00Z""#, r#""updated_at":null"#)),
            ("metadata null", base().replace(r#""metadata":{}"#, r#""metadata":null"#)),
            ("metadata missing", base().replace(r#","metadata":{}"#, "")),
            ("tags null", base().replace(r#""tags":[]"#, r#""tags":null"#)),
            ("tag value null", base().replace(r#""tags":[]"#, r#""tags":[{"id":"t1","category":"status","value":null}]"#)),
            ("tag id missing", base().replace(r#""tags":[]"#, r#""tags":[{"category":"status","value":"draft"}]"#)),
            ("auth_context missing", base().replace(r#","auth_context":{"visibility":"team","owner_groups":["g"],"confidentiality":""}"#, "")),
            ("auth_context null", base().replace(r#","auth_context":{"visibility":"team","owner_groups":["g"],"confidentiality":""}"#, r#","auth_context":null"#)),
            ("auth owner_groups null", base().replace(r#""owner_groups":["g"]"#, r#""owner_groups":null"#)),
            ("auth visibility null", base().replace(r#""visibility":"team""#, r#""visibility":null"#)),
            ("title null", base().replace(r#""title":"t""#, r#""title":null"#)),
            ("unicode star emdash", base().replace("\"c\"", "\"\u{2605} \u{2014} dash\"")),
            ("auth_context extra field", base().replace(r#""confidentiality":""}"#, r#""confidentiality":"","unknown":123}"#)),
        ];
        for (name, payload) in &cases {
            let r: Result<PdtAsset, _> = serde_json::from_str(payload);
            assert!(r.is_ok(), "shape `{}` must decode: {:?}", name, r.err());
        }
    }

    #[test]
    fn genuinely_malformed_still_fails() {
        // Missing _id: a genuinely malformed asset — decode must refuse,
        // and the handler path surfaces it as a LOUD 500, never a 404.
        let payload = base().replace(r#""_id":"x","#, "");
        let r: Result<PdtAsset, _> = serde_json::from_str(&payload);
        assert!(r.is_err(), "missing _id must not decode");

        // auth_context of the WRONG TYPE (string where object belongs):
        // deliberately NOT tolerated. Swallowing it into None would silently
        // strip the asset's banding — the born-invisible class. A malformed
        // band fails loud (500 + journal line) instead.
        let payload = base().replace(
            r#"{"visibility":"team","owner_groups":["g"],"confidentiality":""}"#,
            "\"weird\"",
        );
        let r: Result<PdtAsset, _> = serde_json::from_str(&payload);
        assert!(r.is_err(), "wrong-typed auth_context must not decode");
    }
}

#[cfg(test)]
mod pdt_error_envelope_guard {
    //! Issue 563e18fa: a PDT error envelope ({"code","message","request_id"})
    //! must surface as the REAL error — code + status + message + request_id —
    //! never masked behind a serde "missing field `_id`" parse error. During
    //! the 2026-10-26 15:18Z incident (baktan WAL-ownership write-fail window)
    //! the mask sent diagnosis toward "PDT response shape changed" instead of
    //! the DB failure. These pin the honest-failure contract for every
    //! parse_pdt_response call site (8 sites, write paths included).
    use super::{classify_pdt_read_error, parse_pdt_response, PdtAsset, PdtReadError};

    fn response(status: u16, body: &str) -> reqwest::Response {
        reqwest::Response::from(
            http::Response::builder()
                .status(status)
                .body(body.as_bytes().to_vec())
                .unwrap(),
        )
    }

    const DATABASE_ERROR_ENVELOPE: &str = r#"{"code":"DATABASE_ERROR","message":"A database error occurred","request_id":"970bc743-f24c-4ad8-b7f9-2ae154b8585c"}"#;

    #[tokio::test]
    async fn error_envelope_surfaces_code_status_message_request_id() {
        let err = parse_pdt_response::<PdtAsset>(response(500, DATABASE_ERROR_ENVELOPE))
            .await
            .expect_err("error envelope must not decode as an entity");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("DATABASE_ERROR"),
            "real code surfaced, got: {msg}"
        );
        assert!(
            msg.contains("A database error occurred"),
            "real message surfaced, got: {msg}"
        );
        assert!(
            msg.contains("970bc743-f24c-4ad8-b7f9-2ae154b8585c"),
            "request_id surfaced, got: {msg}"
        );
        assert!(msg.contains("500"), "status surfaced, got: {msg}");
        assert!(
            !msg.contains("missing field"),
            "parse mask gone, got: {msg}"
        );
    }

    #[tokio::test]
    async fn error_envelope_on_2xx_still_surfaces_the_real_error() {
        // Defensive rider (563e18fa #2): envelope recognition never depends
        // on success-entity fields OR the status — a 2xx body that IS an
        // error envelope is still an error, honestly surfaced.
        let err = parse_pdt_response::<PdtAsset>(response(200, DATABASE_ERROR_ENVELOPE))
            .await
            .expect_err("envelope on 2xx must not decode as an entity");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("DATABASE_ERROR"),
            "real code surfaced, got: {msg}"
        );
        assert!(
            !msg.contains("missing field"),
            "parse mask gone, got: {msg}"
        );
    }

    #[tokio::test]
    async fn valid_asset_still_decodes() {
        // Success path unchanged: only _id is required on PdtAsset.
        let asset = parse_pdt_response::<PdtAsset>(response(200, r#"{"_id":"x"}"#))
            .await
            .expect("valid asset decodes");
        assert_eq!(asset.id, "x");
    }

    #[tokio::test]
    async fn wrapped_data_still_decodes() {
        let asset = parse_pdt_response::<PdtAsset>(response(200, r#"{"data":{"_id":"y"}}"#))
            .await
            .expect("wrapped asset decodes");
        assert_eq!(asset.id, "y");
    }

    #[tokio::test]
    async fn non_success_without_envelope_fails_loud_with_status() {
        let err = parse_pdt_response::<PdtAsset>(response(502, "<html>bad gateway</html>"))
            .await
            .expect_err("non-success must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("502"), "status surfaced, got: {msg}");
        assert!(
            !msg.contains("missing field"),
            "parse mask gone, got: {msg}"
        );
    }

    /// Envelope-honesty classifier (issue 2bd0993d): 404-prefix is absence,
    /// 403-prefix is denial (existence proven by the denial naming the
    /// asset), everything else is a genuine failure. The drain-gap 403s
    /// (b17f484b/628a249a/4959fea7) rode the generic arm into spurious 500s
    /// for two sessions — the classifier is the discrimination the handlers
    /// map to honest envelopes. Pure-function guards: the 403 form is not
    /// reproducible against the permissive fixture, so the semantics are
    /// pinned here.
    #[test]
    fn classifier_404_prefix_is_not_found() {
        assert_eq!(
            classify_pdt_read_error("PDT asset not found (404): 5775da9e"),
            PdtReadError::NotFound
        );
    }

    #[test]
    fn classifier_403_prefix_is_access_denied() {
        assert_eq!(
            classify_pdt_read_error(
                "PDT access denied (403): 5775da9e: {\"error\":\"no 'View' permission on asset 5775da9e\",\"request_id\":\"4959fea7\"}"
            ),
            PdtReadError::AccessDenied
        );
    }

    #[test]
    fn classifier_generic_failure_is_failed() {
        assert_eq!(
            classify_pdt_read_error("PDT get_asset failed (500): {\"error\":\"DATABASE_ERROR\"}"),
            PdtReadError::Failed
        );
        assert_eq!(
            classify_pdt_read_error("PDT get_asset failed (422): MALFORMED_ID"),
            PdtReadError::Failed
        );
        assert_eq!(classify_pdt_read_error(""), PdtReadError::Failed);
    }

    #[test]
    fn classifier_denial_message_shape_roundtrips() {
        // The get_asset_instance 403 arm's message MUST keep the
        // "PDT access denied" prefix the classifier keys on — a rewording
        // here without the classifier silently regresses to Failed → 500.
        let id = "5775da9e-a60d-4fb0-aaf2-3edc3c5b2c77";
        let body = "{\"error\":\"no 'View' permission on asset\"}";
        let msg = format!("PDT access denied (403): {id}: {body}");
        assert_eq!(classify_pdt_read_error(&msg), PdtReadError::AccessDenied);
        assert!(msg.contains(id), "denial names the asset (existence proof)");
    }
}
