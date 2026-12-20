//! Generic entity CRUD handler
//!
//! A single set of handlers that serves all config-driven entities (documents,
//! etc.) by reading their [`EntityConfig`] definitions and mapping between PDT
//! assets and entity JSON.
//!
//! Routes are registered dynamically in `main.rs` via [`register_entity_routes`].

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::info;

use crate::auth::{AuthenticatedUser, ForwardedToken, InstanceContext, WorkspaceAdmins};
use crate::entity_config::{slug_to_cedar_type, EntityConfig};
use crate::pdt::{
    AssetFetch, AuthContext, CreateAssetRequest, CreateRelationRequest, CreateTagRequest, PdtAsset,
    PdtSearchResult,
};
use crate::AppState;

// ---------------------------------------------------------------------------
// Field mapping layer
// ---------------------------------------------------------------------------

/// Extract a field value from a PDT asset based on the field's `map` hint.
///
/// Supported mappings:
/// - `"title_suffix"` — strips the entity's `title_prefix` from the asset title
/// - `"content"`      — the asset's `content` string
/// - `"tag:X"`        — tag with category `X`
/// - `"metadata:X"`   — value from `metadata[X]`
/// - `"created_at"`   — asset `created_at` timestamp
/// - `"updated_at"`   — asset `updated_at` timestamp
fn extract_field_value(
    asset: &PdtAsset,
    field_name: &str,
    field_map: &Option<String>,
    config: &EntityConfig,
) -> Option<Value> {
    match field_map.as_deref() {
        Some("title_suffix") => {
            let title = asset
                .title
                .strip_prefix(&config.title_prefix)
                .unwrap_or(&asset.title);
            if title.is_empty() {
                None
            } else {
                Some(Value::String(title.to_string()))
            }
        }
        Some("content") => {
            if asset.content.is_empty() {
                None
            } else {
                Some(Value::String(asset.content.clone()))
            }
        }
        Some(m) if m.starts_with("tag:") => {
            let tag_name = &m[4..];
            asset
                .get_tag(tag_name)
                .map(|s| Value::String(s.to_string()))
        }
        Some(m) if m.starts_with("metadata:") => {
            let key = &m[9..];
            asset.metadata.get(key).cloned()
        }
        Some("created_at") => Some(Value::String(asset.created_at.clone())),
        Some("updated_at") => Some(Value::String(asset.updated_at.clone())),
        _ => {
            // No mapping hint — try tag with the field name as category
            asset
                .get_tag(field_name)
                .map(|s| Value::String(s.to_string()))
        }
    }
}

/// Extract a field value from a compact PDT search result.
///
/// Same semantics as [`extract_field_value`] but for `PdtSearchResult` which
/// lacks `content` and `metadata`.
fn extract_field_value_compact(
    result: &PdtSearchResult,
    field_name: &str,
    field_map: &Option<String>,
    config: &EntityConfig,
) -> Option<Value> {
    match field_map.as_deref() {
        Some("title_suffix") => {
            let title = result
                .title
                .strip_prefix(&config.title_prefix)
                .unwrap_or(&result.title);
            if title.is_empty() {
                None
            } else {
                Some(Value::String(title.to_string()))
            }
        }
        Some("content") => None, // Not available in compact results
        Some(m) if m.starts_with("tag:") => {
            let tag_name = &m[4..];
            result
                .get_tag(tag_name)
                .map(|s| Value::String(s.to_string()))
        }
        Some(m) if m.starts_with("metadata:") => None, // Not available in compact results
        Some("created_at") => {
            // Birth-stamp: project the TRUE value when the search payload
            // carries it (pdt v0.3.10); omit when absent (older PDT) —
            // never fabricate updated_at into created_at (issue bbb4882c:
            // list views showed updated_at as the birth-stamp).
            result.created_at.clone().map(Value::String)
        }
        Some("updated_at") => Some(Value::String(result.updated_at.clone())),
        _ => result
            .get_tag(field_name)
            .map(|s| Value::String(s.to_string())),
    }
}

/// Resolve relation fields for an asset by querying PDT for its relations.
///
/// For each relation field in the config, finds the related asset ID and adds
/// it to the entity JSON under the field name.
async fn resolve_relations(
    state: &AppState,
    instance_id: Option<&str>,
    asset_id: &str,
    config: &EntityConfig,
    entity: &mut serde_json::Map<String, Value>,
    token: Option<&str>,
) {
    let pdt = state.pdt.for_instance(instance_id);
    for (field_name, field_config) in config.relation_fields() {
        let rel_type = field_config
            .relation_type
            .as_deref()
            .unwrap_or("related_to");

        if let Ok(relations) = pdt.get_relations(asset_id, None, token).await {
            // Find the first relation matching the configured type where this
            // asset is the source (outgoing relation).
            let related_id = relations.iter().find_map(|r| {
                if r.from_asset_id == asset_id && r.relation_type == rel_type {
                    Some(r.to_asset_id.clone())
                } else {
                    None
                }
            });

            if let Some(id) = related_id {
                entity.insert(field_name.clone(), Value::String(id));
            }
        }
    }
}

/// Map a full PDT asset to an entity JSON object.
pub fn map_asset_to_entity(asset: &PdtAsset, config: &EntityConfig) -> Value {
    let mut entity = serde_json::Map::new();

    // Always include id
    entity.insert("id".to_string(), Value::String(asset.id.clone()));

    for (field_name, field_config) in &config.fields {
        // Declared field defaults fill absent mapped values — a memory with
        // no status tag projects its default status ("active"), so the
        // lifecycle is observable for the FULL set: GET/list show a status
        // for never-statused records and the ?status= filter matches them
        // (issues 80c2544e + 6abfa0b5: status was write-only — the update
        // endpoint stored a tag nothing ever projected).
        let v = extract_field_value(asset, field_name, &field_config.map, config).or_else(|| {
            field_config
                .default
                .as_ref()
                .map(|d| Value::String(d.clone()))
        });
        if let Some(v) = v {
            entity.insert(field_name.clone(), v);
        }
    }

    Value::Object(entity)
}

/// Map a compact search result to an entity JSON object.
/// Compact list mode (issue aed50913): one fame_list_episodic-memorys call
/// measured 117,277 bytes / ~29K tokens on unbounded ledger titles —
/// big-memory agents flood ~100K tokens per list call without reading a
/// single memory. List views carry a TRUNCATED title (~200 chars, "…"
/// marks the cut); the full title + content live only on GET by id. The
/// cut is honest, never silent: the suffix tells the consumer it is a
/// prefix, and the read surface is untouched.
const LIST_TITLE_MAX_CHARS: usize = 200;

fn compact_list_title(v: Value) -> Value {
    match v {
        Value::String(s) if s.chars().count() > LIST_TITLE_MAX_CHARS => {
            let cut: String = s.chars().take(LIST_TITLE_MAX_CHARS).collect();
            Value::String(format!("{cut}…"))
        }
        other => other,
    }
}

pub fn map_compact_to_entity(result: &PdtSearchResult, config: &EntityConfig) -> Value {
    let mut entity = serde_json::Map::new();

    entity.insert("id".to_string(), Value::String(result.id.clone()));

    for (field_name, field_config) in &config.fields {
        // Same default-fill as map_asset_to_entity (see note there).
        let v = extract_field_value_compact(result, field_name, &field_config.map, config).or_else(
            || {
                field_config
                    .default
                    .as_ref()
                    .map(|d| Value::String(d.clone()))
            },
        );
        if let Some(v) = v {
            // Compact list mode (issue aed50913): the title is the only
            // unbounded field list views project — truncate it here, in
            // the LIST mapper only. GET by id (map_asset_to_entity) keeps
            // the full title.
            let v = if field_name == "title" {
                compact_list_title(v)
            } else {
                v
            };
            entity.insert(field_name.clone(), v);
        }
    }

    Value::Object(entity)
}

/// Map a full asset to entity JSON including resolved relations.
pub async fn map_asset_to_entity_with_relations(
    state: &AppState,
    instance_id: Option<&str>,
    asset: &PdtAsset,
    config: &EntityConfig,
    token: Option<&str>,
) -> Value {
    let mut entity_json = match map_asset_to_entity(asset, config) {
        Value::Object(m) => m,
        _ => return Value::Null,
    };

    resolve_relations(
        state,
        instance_id,
        &asset.id,
        config,
        &mut entity_json,
        token,
    )
    .await;

    Value::Object(entity_json)
}

// ---------------------------------------------------------------------------
// Query parameters
// ---------------------------------------------------------------------------

/// Generic query parameters — any key=value pair is accepted as a filter.
/// Known keys are extracted; the rest are passed through as tag filters.
#[derive(Debug, Deserialize, Clone)]
pub struct ListEntitiesQuery {
    /// Filter by status tag
    pub status: Option<String>,
    /// Filter by relation target (e.g. project_id for "related_to")
    pub attached_to: Option<String>,
    /// Max rows returned. DEFAULT-BOUNDED (DEFAULT_LIST_LIMIT): a naive
    /// "list everything" call can never flood a context — the owner-measured
    /// pain (2026-10-24): a 380-row store added ~66K tokens on an 8.9K
    /// baseline, and a natural-language "ask for less" never reaches the
    /// wire. The response always carries the TRUE total + returned, so a
    /// bounded page is honest paging, never the lying class (b3209637).
    /// Pass a larger limit for a deliberate full inventory.
    pub limit: Option<usize>,
    /// Full list rows: 200-char title, created_at, family metadata
    /// (consolidated/outcome/source), full-precision updated_at. Default
    /// false = slim rows (id, title ≤80, status, updated_at minute-precision)
    /// — the fields a list view is FOR; everything else is GET-by-id
    /// territory.
    pub verbose: Option<bool>,
}

// ---------------------------------------------------------------------------
// Handler context
// ---------------------------------------------------------------------------

/// Resolve entity config from the request path.
fn get_entity_config(state: &AppState, slug: &str) -> Option<Arc<EntityConfig>> {
    state
        .entity_configs
        .iter()
        .find(|c| c.slug == slug || c.slug == format!("{}s", slug))
        .cloned()
}

// ---------------------------------------------------------------------------
// Handlers (inner logic — slug is passed in, not extracted from Path)
// ---------------------------------------------------------------------------

/// GET /api/v1/{slug} — list entities
async fn list_entities_inner(
    state: &AppState,
    token: Option<&str>,
    instance_id: Option<&str>,
    slug: &str,
    query: &ListEntitiesQuery,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let pdt = state.pdt.for_instance(instance_id);
    let config = get_entity_config(state, slug).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Unknown entity type: {}", slug)})),
        )
    })?;

    let type_tag = config.type_tag().unwrap_or(&config.slug);

    // Entities sharing a type tag (the three memory types all use
    // `type=agent-memory`) are discriminated by their full default_tags —
    // apply the discriminator on every result, not just the type search.
    let matches_entity = |r: &PdtSearchResult| config.tags_match(&r.tags);

    // Fail loud (9ca7811f): attached_to is a RELATION filter — it matches
    // assets linked to the target by a DECLARED relation field. An entity
    // type with no relation fields can never match anything, and a silent
    // 200-empty is the lying-empty class (fail loud beats fail silent):
    // restore flows wrongly conclude "no memories for this profile". The
    // three memory families + agent-identity declare none, so the filter
    // returned EMPTY for every key on every fame list endpoint while the
    // spec advertised it (reproduced 2026-11-07: attached_to=<id> →
    // 200/total=0 against a 212-record store). Reject with a 400 naming
    // the gap; the workaround is the unfiltered list + client-side
    // filtering.
    if query.attached_to.is_some() && config.relation_fields().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "attached_to filter not supported for entity type '{}': \
                     no relation fields declared — the filter can never match; \
                     list unfiltered and filter client-side",
                    slug
                )
            })),
        ));
    }

    // If attached_to filter is set, we need to find assets related to that ID
    let mut entities: Vec<Value> = if let Some(ref attached_to_id) = query.attached_to {
        // 1. Find all assets of this type
        let results = pdt
            .search_by_tag("type", type_tag, token)
            .await
            .unwrap_or_default();

        // Filter by agent_id (X-Instance-Id) for per-agent memory isolation
        let results: Vec<PdtSearchResult> = if let Some(agent_id) = instance_id {
            results
                .into_iter()
                .filter(|r| r.get_tag("agent") == Some(agent_id))
                .collect()
        } else {
            results
        };

        // 2. For each result, check if it has a relation to attached_to_id
        let mut filtered = Vec::new();
        for r in &results {
            if !matches_entity(r) {
                continue;
            }
            if let Ok(relations) = pdt.get_relations(&r.id, None, token).await {
                let has_relation = relations.iter().any(|rel| {
                    rel.from_asset_id == r.id
                        && rel.to_asset_id == *attached_to_id
                        && config.relation_fields().iter().any(|(_, fc)| {
                            fc.relation_type.as_deref() == Some(rel.relation_type.as_str())
                        })
                });
                if has_relation {
                    let entity = map_compact_to_entity(r, &config);
                    filtered.push(entity);
                }
            }
        }
        filtered
    } else {
        let results = pdt
            .search_by_tag("type", type_tag, token)
            .await
            .unwrap_or_default();

        // Filter by agent_id (X-Instance-Id) for per-agent memory isolation
        let results: Vec<PdtSearchResult> = if let Some(agent_id) = instance_id {
            results
                .into_iter()
                .filter(|r| r.get_tag("agent") == Some(agent_id))
                .collect()
        } else {
            results
        };

        // If this entity type has relation fields, skip orphaned entities
        // (those with no outgoing relations). A document that isn't linked
        // to any project/workstream/task/issue should not appear in NGHR.
        let has_relation_fields = !config.relation_fields().is_empty();

        let mut filtered: Vec<Value> = Vec::new();
        for r in &results {
            if !matches_entity(r) {
                continue;
            }
            if has_relation_fields {
                let has_outgoing = match pdt.get_relations(&r.id, None, token).await {
                    Ok(relations) => relations.iter().any(|rel| rel.from_asset_id == r.id),
                    Err(_) => false,
                };
                if !has_outgoing {
                    continue;
                }
            }

            let entity = map_compact_to_entity(r, &config);

            // Apply status filter
            if let Some(ref status_filter) = query.status {
                let entity_status = entity.get("status").and_then(|s| s.as_str());
                if entity_status != Some(status_filter.as_str()) {
                    continue;
                }
            }

            filtered.push(entity);
        }
        filtered
    };

    // Sort by updated_at descending if that field exists
    entities.sort_by(|a, b| {
        let a_time = a.get("updated_at").and_then(|t| t.as_str()).unwrap_or("");
        let b_time = b.get("updated_at").and_then(|t| t.as_str()).unwrap_or("");
        b_time.cmp(a_time)
    });

    // Slim rows by default — AFTER the sort (full-precision timestamps sort
    // exactly; the slim minute-precision form would tie within a minute).
    // verbose=true restores the full compact row.
    if !query.verbose.unwrap_or(false) {
        entities = entities.into_iter().map(slim_list_row).collect();
    }

    let (entities, total, returned) = apply_limit(entities, query.limit);
    Ok(Json(json!({
        "entities": entities,
        "total": total,
        "returned": returned,
    })))
}

/// List responses are bounded BY DEFAULT: the newest DEFAULT_LIST_LIMIT rows
/// (updated_at DESC — the sort happens before the cut, so a bounded page
/// keeps what restore rituals actually read). A naive list call can never
/// flood a context: the owner-measured pain (2026-10-24) was a 380-row
/// store adding ~66K tokens on an 8.9K baseline. 20 matches PDT's own
/// search default (limit unwrap_or(20)) — substrate-consistent.
const DEFAULT_LIST_LIMIT: usize = 20;

/// Apply the list bound. Returns `(page, total, returned)`: `total` is the
/// TRUE store count (never the page count — b3209637 class), `returned` is
/// what this response carries. A bounded page is honest paging: the caller
/// always sees "N of total", never a lying listing.
fn apply_limit(entities: Vec<Value>, limit: Option<usize>) -> (Vec<Value>, usize, usize) {
    let total = entities.len();
    let mut page = entities;
    // limit=0 is treated as UNSET (issue 6dc65262, CPO ruling 2026-11-01 —
    // treat-as-unset, not 422): the zero arrives by the caller's accidental
    // null→0 coercion, not a deliberate unbounded ask, and 422 would punish
    // the coerced caller for another layer's bug. Some(0) behaves exactly
    // like None: the default bound + the honest total. limit=1..N unchanged.
    let n = match limit {
        None | Some(0) => DEFAULT_LIST_LIMIT,
        Some(n) => n,
    };
    page.truncate(n);
    let returned = page.len();
    (page, total, returned)
}

/// The default list row title cap — tighter than the compact-map cap (200):
/// a list view needs enough title to pick which ids to GET, not the whole
/// title. GET-by-id (and verbose=true) carry the full title.
const SLIM_LIST_TITLE_MAX_CHARS: usize = 80;

/// Shorten an RFC3339 timestamp to minute precision in UTC
/// ("2026-10-24T13:43:50.507462938+00:00" → "2026-10-24T13:43Z"). The value
/// is converted to UTC before formatting — a non-UTC offset is never
/// mislabeled as Z. Non-parseable stamps pass through unchanged — never lie
/// about time.
fn short_timestamp(ts: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(ts)
        .map(|dt| {
            dt.with_timezone(&chrono::Utc)
                .format("%Y-%m-%dT%H:%MZ")
                .to_string()
        })
        .unwrap_or_else(|_| ts.to_string())
}

/// Project a mapped compact entity to the DEFAULT slim list row:
/// `{id, title(≤80 with "…"), status, updated_at(minute-precision UTC)}`.
/// Everything else — created_at, family metadata (consolidated/outcome/
/// source), the long title — is GET-by-id territory or verbose=true.
/// Omission with a documented shape is compact-by-design, not the lying
/// class: no field is ever WRONG, and verbose=true restores the full row.
fn slim_list_row(entity: Value) -> Value {
    let mut slim = serde_json::Map::new();
    if let Some(id) = entity.get("id") {
        slim.insert("id".to_string(), id.clone());
    }
    if let Some(title) = entity.get("title").and_then(|t| t.as_str()) {
        let count = title.chars().count();
        let marked = if count > SLIM_LIST_TITLE_MAX_CHARS {
            let cut: String = title.chars().take(SLIM_LIST_TITLE_MAX_CHARS).collect();
            format!("{cut}…")
        } else {
            title.to_string()
        };
        slim.insert("title".to_string(), Value::String(marked));
    }
    if let Some(status) = entity.get("status") {
        slim.insert("status".to_string(), status.clone());
    }
    if let Some(updated) = entity.get("updated_at").and_then(|t| t.as_str()) {
        slim.insert(
            "updated_at".to_string(),
            Value::String(short_timestamp(updated)),
        );
    }
    Value::Object(slim)
}

/// GET /api/v1/{slug}/{id} — get a single entity by ID
async fn get_entity_inner(
    state: &AppState,
    token: Option<&str>,
    instance_id: Option<&str>,
    slug: &str,
    id: &str,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let pdt = state.pdt.for_instance(instance_id);
    let config = get_entity_config(state, slug).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Unknown entity type: {}", slug)})),
        )
    })?;

    // Malformed ids are a CALLER transcription error, not absence — 422
    // validation error, never 404 (issue 91ef0f8b: an 8-char prefix read as
    // 404-absent while the full-UUID asset existed; the 404 masked the
    // transcription error as "genuinely missing").
    if uuid::Uuid::parse_str(id).is_err() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "Malformed id: entity ids are UUIDs",
                "got": id,
            })),
        ));
    }

    let asset = match pdt.fetch_asset(id, token).await {
        AssetFetch::Found(asset) => *asset,
        AssetFetch::NotFound => {
            // Journal trail for absence: when a listed-but-unGETable record
            // appears (issue 0473c444), the next investigator starts from a
            // log line, not a mystery.
            tracing::info!(
                slug = %slug,
                asset_id = %id,
                instance = ?instance_id,
                "entity GET: PDT reports asset absent in routed store"
            );
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({"error": format!("Asset {} not found", id)})),
            ));
        }
        // A transport/decode failure is NOT absence — never mask it as 404
        // (issue 0473c444: a live asset read as 404 for days because its
        // payload tripped the decode; the failure is already logged loudly
        // at the fetch choke point).
        AssetFetch::Failed(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            ))
        }
        // A View-denial is NOT a server fault — the asset EXISTS (the denial
        // names it); honest 403, never 500 (issue 2bd0993d: the drain-gap
        // 403s rendered as 500 for two sessions).
        AssetFetch::Denied(msg) => {
            return Err((StatusCode::FORBIDDEN, Json(json!({"error": msg}))))
        }
    };

    // Type guard: an asset requested via /semantic-memory/{id} must actually
    // BE a semantic memory. Without this, any asset ID from the same
    // instance resolves and gets mapped as the wrong entity type.
    if !config.tags_match(&asset.tags) {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("Asset {} is not a {}", id, config.name)
            })),
        ));
    }

    let entity =
        map_asset_to_entity_with_relations(state, instance_id, &asset, &config, token).await;

    Ok(Json(entity))
}

/// POST /api/v1/{slug} — create a new entity
/// Extract the groups claim (string array) from the authenticated user's
/// enriched claims.
fn user_groups(user: &AuthenticatedUser) -> Vec<String> {
    user.claims_extra
        .as_ref()
        .and_then(|c| c.get("groups"))
        .and_then(|g| g.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Pick the group that should OWN a memory created by `groups`:
/// the creator agent's per-agent memory group (`mem-*`) wins; otherwise the
/// workspace admin group (`ws-*-admins`, SPN `@domain` suffix tolerated).
/// None → caller stamps empty auth_context and logs loudly (admin-curable),
/// never rejects the write.
fn pick_owner_group(groups: &[String]) -> Option<String> {
    fn bare(g: &str) -> &str {
        g.split('@').next().unwrap_or(g)
    }
    groups
        .iter()
        .find(|g| bare(g).starts_with("mem-"))
        .cloned()
        .or_else(|| {
            groups
                .iter()
                .find(|g| {
                    let b = bare(g);
                    b.starts_with("ws-") && b.ends_with("-admins")
                })
                .cloned()
        })
}

async fn create_entity_inner(
    state: &AppState,
    user: &AuthenticatedUser,
    token: Option<&str>,
    instance_id: Option<&str>,
    slug: &str,
    body: Value,
    workspace_admins: WorkspaceAdmins,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let pdt = state.pdt.for_instance(instance_id);
    let config = get_entity_config(state, slug).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Unknown entity type: {}", slug)})),
        )
    })?;

    // Cedar authorization check
    // NOTE: resource type must be the slug-derived Cedar identifier ("SemanticMemory"),
    // not config.name ("Semantic Memory") — spaces are illegal in Cedar type names
    // and would fail UID construction with a 500.
    //
    // Workspace scoping (0.2.0): when TOCPI creates an agent identity it
    // declares the workspace's admin group via X-Workspace-Admins; the scoped
    // check requires the caller's groups claim to contain it. Without the
    // header, only admin/conductor's unscoped permits can match. The value is
    // persisted into the asset metadata for later (trusted) edit-time checks.
    let mut workspace_admin_group: Option<String> = None;
    if let Some(ref authorizer) = state.authorizer {
        if let Some(ref action) = config.cedar.action_create {
            let claims = user.to_cedar_claims();
            let resource_attrs: Vec<(String, String)> = if slug == "agent-identity" {
                workspace_admin_group = workspace_admins.0.clone();
                workspace_admin_group
                    .clone()
                    .map(|g| {
                        vec![(
                            crate::cedar::enforcement::ADMIN_GROUP_METADATA_KEY.to_string(),
                            g,
                        )]
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            // Server-resolved authz (3ad59ed3, the resolve_instance_authz
            // equivalent): charter-shaped checks (the resource carries the
            // admin_group anchor) resolve the caller's PDT-native groups
            // and union them with the token's groups claim — the drain
            // (bf70097a) stops the claim and the resolved set carries
            // principal.groups. Resolve failure degrades to the token
            // groups (never zero while either source has material — union
            // semantics, 147a17fc); with both sources empty the policies
            // deny fail-closed.
            let pdt_groups = if resource_attrs.is_empty() {
                Vec::new()
            } else {
                match pdt.resolve_member_groups(&claims.sub, token).await {
                    Ok(groups) => groups,
                    Err(e) => {
                        tracing::warn!(
                            "PDT-native group resolution failed for sub {} (degrading to token groups — union semantics, 3ad59ed3): {}",
                            claims.sub,
                            e
                        );
                        Vec::new()
                    }
                }
            };
            crate::cedar::enforcement::check_permission_scoped(
                authorizer,
                &claims,
                action,
                &slug_to_cedar_type(&config.slug),
                "<_>",
                &resource_attrs,
                &pdt_groups,
            )
            .map_err(|status| (status, Json(json!({"error": "Access denied"}))))?;
        }
    }

    let body_obj = body.as_object().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Request body must be a JSON object"})),
        )
    })?;

    // Validate required fields
    for (field_name, field_config) in &config.fields {
        if field_config.required && !body_obj.contains_key(field_name) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "Validation failed",
                    "details": format!("Missing required field: {}", field_name)
                })),
            ));
        }
    }

    // --- Build title ---
    let title_value = config
        .fields
        .iter()
        .find(|(_, fc)| fc.map.as_deref() == Some("title_suffix"))
        .and_then(|(name, _)| body_obj.get(name))
        .and_then(|v| v.as_str())
        .unwrap_or("Untitled");

    let title = format!("{}{}", config.title_prefix, title_value);

    // --- Build content ---
    let content = config
        .fields
        .iter()
        .find(|(_, fc)| fc.map.as_deref() == Some("content"))
        .and_then(|(name, _)| body_obj.get(name))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // --- Build tags ---
    let mut tags: Vec<CreateTagRequest> = Vec::new();

    // Default tags from config
    for (category, value) in &config.default_tags {
        tags.push(CreateTagRequest {
            category: category.clone(),
            value: value.clone(),
        });
    }

    // Inject agent_id from X-Instance-Id as a tag for per-agent memory isolation.
    // The X-Instance-Id header carries the agent's identity (injected by Aether).
    // Fame uses it for dual purpose: PDT multi-tenant routing AND per-agent memory scoping.
    if let Some(ref agent_id) = instance_id {
        tags.push(CreateTagRequest {
            category: "agent".to_string(),
            value: agent_id.to_string(),
        });
    }

    // Fields mapped to tags
    for (field_name, field_config) in &config.fields {
        if let Some(ref m) = field_config.map {
            if let Some(tag_name) = m.strip_prefix("tag:") {
                // Use provided value, or fall back to default
                let value = body_obj
                    .get(field_name)
                    .and_then(|v| v.as_str())
                    .or(field_config.default.as_deref());

                if let Some(v) = value {
                    tags.push(CreateTagRequest {
                        category: tag_name.to_string(),
                        value: v.to_string(),
                    });
                }
            }
        }
    }

    // --- Build metadata ---
    let mut metadata: HashMap<String, Value> = HashMap::new();
    for (field_name, field_config) in &config.fields {
        if let Some(ref m) = field_config.map {
            if let Some(key) = m.strip_prefix("metadata:") {
                if let Some(v) = body_obj.get(field_name) {
                    metadata.insert(key.to_string(), v.clone());
                }
            }
        }
    }

    // Persist the workspace admin group on agent identities — the trusted
    // anchor for edit-time workspace scoping (header is create-time only).
    if let Some(group) = workspace_admin_group.as_ref() {
        metadata.insert(
            crate::cedar::enforcement::ADMIN_GROUP_METADATA_KEY.to_string(),
            Value::String(group.clone()),
        );
    }

    // --- Inherit auth_context from relation target (e.g. attached_to) ---
    let mut parent_auth_ctx = None;
    for (field_name, _field_config) in config.relation_fields() {
        if let Some(target_id) = body_obj.get(field_name).and_then(|v| v.as_str()) {
            parent_auth_ctx = pdt.get_auth_context(target_id, token).await.ok().flatten();
            if parent_auth_ctx.is_some() {
                break;
            }
        }
    }

    // --- auth_context stamp (fallback when nothing is inherited) ---
    // Every memory must be born readable by its owner group: agent creators
    // stamp their per-agent `mem-<prefix>` group, human creators stamp their
    // workspace admin group. Empty auth_context = admin-only-invisible —
    // exactly the bug that made fresh agents blind to their own writes
    // (every memory needed a hand-patch until 2026-08-29). Groups are
    // stamped in the exact claim form so PDT's owner_groups matching sees
    // identical strings on both sides.
    //
    // v0.3.6 (task 3ff56a20, Phase-2 candidate GO): AGENT IDENTITIES stamp
    // with the IDENTITY'S admin_group forms — not the creator's group. The
    // creator's band made charters readable by the creator + admins only;
    // the owning agent stayed blind to its own charter (live: saman 403
    // View on b8496c07, 2026-09-02). tocpi v0.6.3+ sends admin_group in
    // claim form (mem-<agent>@<domain>); it is stamped verbatim. No retro
    // re-banding — owner-scope identities keep their bands (creator
    // boundary, owner ruling).
    let identity_admin_group = if slug == "agent-identity" {
        workspace_admins.0.clone()
    } else {
        None
    };
    let auth_context = parent_auth_ctx.or_else(|| {
        if slug == "agent-identity" {
            return Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups: identity_admin_group.map(|g| vec![g]).unwrap_or_default(),
                confidentiality: String::new(),
            });
        }
        pick_owner_group(&user_groups(user)).map(|group| AuthContext {
            visibility: "team".to_string(),
            owner_groups: vec![group],
            confidentiality: String::new(),
        })
    });
    if auth_context.is_none() {
        tracing::warn!(
            "memory created with EMPTY auth_context: creator '{}' has no mem-* or ws-*-admins group — admin re-stamp required",
            user.user_id
        );
    }

    // --- Create the PDT asset ---
    let asset = pdt
        .create_asset(
            CreateAssetRequest {
                title,
                content,
                tags: Some(tags),
                auth_context,
            },
            token,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
        })?;

    // If metadata was provided, update the asset to include it
    if !metadata.is_empty() {
        let mut metadata_req = pdt
            .http_client()
            .put(format!("{}/api/assets/{}", pdt.base_url(), asset.id))
            .bearer_auth(token.unwrap_or(""));
        if let Some(id) = instance_id {
            metadata_req = metadata_req.header("X-Instance-Id", id);
        }
        let _ = metadata_req
            .json(&json!({"metadata": metadata}))
            .send()
            .await;
    }

    info!(
        "Created {} entity: {} ({})",
        config.name, title_value, asset.id
    );

    // --- Create relations ---
    for (field_name, field_config) in config.relation_fields() {
        if let Some(target_id) = body_obj.get(field_name).and_then(|v| v.as_str()) {
            let rel_type = field_config
                .relation_type
                .as_deref()
                .unwrap_or("related_to");

            let _ = pdt
                .create_relation(
                    CreateRelationRequest {
                        from_asset_id: asset.id.clone(),
                        to_asset_id: target_id.to_string(),
                        relation_type: rel_type.to_string(),
                        metadata: None,
                    },
                    token,
                )
                .await;

            info!("Linked {} → {} ({})", asset.id, target_id, rel_type);
        }
    }

    // --- Build response ---
    let mut entity = map_asset_to_entity(&asset, &config);

    // Include relation fields in response
    if let Value::Object(ref mut map) = entity {
        for (field_name, _) in config.relation_fields() {
            if let Some(target_id) = body_obj.get(field_name).and_then(|v| v.as_str()) {
                map.insert(field_name.clone(), Value::String(target_id.to_string()));
            }
        }
    }

    Ok((StatusCode::CREATED, Json(entity)))
}

#[cfg(test)]
mod auth_context_stamp_tests {
    use super::pick_owner_group;

    #[test]
    fn agent_mem_group_wins() {
        let groups = vec![
            "pdt-api-agents".to_string(),
            "mem-e69605b1@idp.example.com".to_string(),
        ];
        assert_eq!(
            pick_owner_group(&groups).as_deref(),
            Some("mem-e69605b1@idp.example.com")
        );
    }

    #[test]
    fn human_ws_admins_group_when_no_mem_group() {
        let groups = vec![
            "pdt-api-users@idp.example.com".to_string(),
            "ws-9f2e7d01-4c5b-6a7d-8e9f-001122334455-admins".to_string(),
        ];
        assert_eq!(
            pick_owner_group(&groups).as_deref(),
            Some("ws-9f2e7d01-4c5b-6a7d-8e9f-001122334455-admins")
        );
    }

    #[test]
    fn spn_form_ws_admins_still_matches() {
        let groups = vec!["ws-abc123-admins@idp.example.com".to_string()];
        assert_eq!(
            pick_owner_group(&groups).as_deref(),
            Some("ws-abc123-admins@idp.example.com")
        );
    }

    #[test]
    fn plain_roles_never_own_memories() {
        let groups = vec![
            "pdt-api-users@idp.example.com".to_string(),
            "pdt-api-agents".to_string(),
        ];
        assert_eq!(pick_owner_group(&groups), None);
    }

    #[test]
    fn mem_group_preferred_over_ws_admins() {
        let groups = vec!["ws-abc-admins".to_string(), "mem-ff766ee2".to_string()];
        assert_eq!(pick_owner_group(&groups).as_deref(), Some("mem-ff766ee2"));
    }
}

// ---------------------------------------------------------------------------
// Tests — memory status lifecycle projection (issues 80c2544e + 6abfa0b5)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod status_lifecycle_tests {
    use super::*;
    use crate::pdt::{PdtAsset, PdtTag, PdtTagSummary};

    pub(crate) fn memory_config() -> EntityConfig {
        let toml_str = r#"
[entity]
name = "Episodic Memory"
slug = "episodic-memory"
title_prefix = "Episode: "
handler = "generic"

[entity.default_tags]
type = "agent-memory"
memory-type = "episodic"

[entity.fields.title]
type = "text"
map = "title_suffix"

[entity.fields.status]
type = "enum"
values = ["active", "archived"]
default = "active"
map = "tag:status"
badge = true
in_views = ["list", "detail"]

[entity.fields.created_at]
type = "text"
map = "created_at"
in_views = ["list", "detail"]
"#;
        toml::from_str::<crate::entity_config::EntityFile>(toml_str)
            .expect("parse memory config")
            .entity
    }

    pub(crate) fn compact_result(tags: Vec<PdtTagSummary>) -> PdtSearchResult {
        PdtSearchResult {
            id: "mem-1".to_string(),
            title: "Episode: test".to_string(),
            snippet: None,
            tags,
            updated_at: "2026-10-20T00:00:00Z".to_string(),
            created_at: None,
        }
    }

    #[test]
    fn absent_status_tag_projects_declared_default() {
        let config = memory_config();
        let result = compact_result(vec![PdtTagSummary {
            category: "type".to_string(),
            value: "agent-memory".to_string(),
        }]);
        let entity = map_compact_to_entity(&result, &config);
        assert_eq!(
            entity.get("status").and_then(|s| s.as_str()),
            Some("active"),
            "never-statused memories project the declared default — the lifecycle is observable for the full set"
        );
    }

    #[test]
    fn stored_status_tag_projects_verbatim() {
        let config = memory_config();
        let result = compact_result(vec![
            PdtTagSummary {
                category: "type".to_string(),
                value: "agent-memory".to_string(),
            },
            PdtTagSummary {
                category: "status".to_string(),
                value: "archived".to_string(),
            },
        ]);
        let entity = map_compact_to_entity(&result, &config);
        assert_eq!(
            entity.get("status").and_then(|s| s.as_str()),
            Some("archived")
        );
    }

    #[test]
    fn full_asset_projection_fills_default_too() {
        let config = memory_config();
        let asset = PdtAsset {
            id: "mem-2".to_string(),
            title: "Episode: test".to_string(),
            content: String::new(),
            tags: vec![],
            metadata: HashMap::new(),
            created_at: "2026-10-20T00:00:00Z".to_string(),
            updated_at: "2026-10-20T00:00:00Z".to_string(),
            created_by: String::new(),
            updated_by: String::new(),
            deleted_at: None,
            auth_context: None,
        };
        let entity = map_asset_to_entity(&asset, &config);
        assert_eq!(
            entity.get("status").and_then(|s| s.as_str()),
            Some("active")
        );
    }

    #[test]
    fn created_at_projects_true_value_and_never_fabricates() {
        let config = memory_config();
        // True birth-stamp flows through (pdt v0.3.10 search results carry
        // created_at) — issue bbb4882c.
        let stamped = PdtSearchResult {
            id: "mem-3".to_string(),
            title: "Episode: test".to_string(),
            snippet: None,
            tags: vec![],
            updated_at: "2026-10-20T12:00:00Z".to_string(),
            created_at: Some("2026-10-01T00:00:00Z".to_string()),
        };
        let entity = map_compact_to_entity(&stamped, &config);
        assert_eq!(
            entity.get("created_at").and_then(|t| t.as_str()),
            Some("2026-10-01T00:00:00Z"),
            "list views project the TRUE birth-stamp when the backend serves it"
        );

        // Older PDT payloads lack created_at — the field is OMITTED, never
        // fabricated from updated_at (the bbb4882c lie).
        let unstamped = compact_result(vec![]);
        let entity = map_compact_to_entity(&unstamped, &config);
        assert!(
            entity.get("created_at").is_none(),
            "absent birth-stamp is omitted — updated_at must never masquerade as created_at"
        );
    }

    #[test]
    fn status_filter_semantics_positive_and_negative_controls() {
        // The list filter reads the projected entity — with default-fill it
        // matches never-statused records under the default value and excludes
        // them from any other value (the issue's negative control).
        let config = memory_config();
        let untagged = map_compact_to_entity(
            &compact_result(vec![PdtTagSummary {
                category: "type".to_string(),
                value: "agent-memory".to_string(),
            }]),
            &config,
        );
        let archived = map_compact_to_entity(
            &compact_result(vec![PdtTagSummary {
                category: "status".to_string(),
                value: "archived".to_string(),
            }]),
            &config,
        );

        let matches = |entity: &Value, filter: &str| {
            entity.get("status").and_then(|s| s.as_str()) == Some(filter)
        };
        assert!(matches(&untagged, "active"));
        assert!(
            !matches(&untagged, "archived"),
            "negative control: untouched entity absent from the archived filter"
        );
        assert!(matches(&archived, "archived"));
        assert!(!matches(&archived, "active"));
    }

    /// ADD514 guard (0.3.23): the status-update response is the metadata
    /// echo — EXACTLY {id, type, status, updated_at}. The pre-0.3.23 shape
    /// returned the full entity (content + relations) — ≈10–25 KB per call.
    /// This test pins BOTH directions: every heavy key absent, every echo
    /// key present with the server-truth value.
    #[test]
    fn status_update_response_is_metadata_echo_never_full_entity() {
        let asset = PdtAsset {
            id: "mem-echo-1".to_string(),
            title: "Episode: a very long body that must never echo".to_string(),
            content: "FULL BODY — must never appear in a status response".to_string(),
            tags: vec![
                PdtTag {
                    id: String::new(),
                    category: "type".to_string(),
                    value: "agent-memory".to_string(),
                    added_by: String::new(),
                    added_at: String::new(),
                },
                PdtTag {
                    id: String::new(),
                    category: "status".to_string(),
                    value: "archived".to_string(),
                    added_by: String::new(),
                    added_at: String::new(),
                },
            ],
            metadata: HashMap::new(),
            created_at: "2026-12-14T10:00:00Z".to_string(),
            updated_at: "2026-12-14T19:30:00Z".to_string(),
            created_by: String::new(),
            updated_by: String::new(),
            deleted_at: None,
            auth_context: None,
        };
        let echo = status_update_echo(&asset, "episodic-memory", "archived");
        let obj = echo.as_object().expect("echo is an object");
        // EXACT key set — no content, no title, no relations, no field
        // projections. A future field added here must be a deliberate
        // contract change, not drift.
        let mut keys: Vec<&String> = obj.keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            vec!["id", "status", "type", "updated_at"],
            "echo carries EXACTLY id/type/status/updated_at — nothing heavy"
        );
        assert_eq!(obj["id"], "mem-echo-1");
        assert_eq!(obj["type"], "episodic-memory");
        assert_eq!(
            obj["status"], "archived",
            "status reads the asset's post-write tag — the server's truth"
        );
        assert_eq!(
            obj["updated_at"], "2026-12-14T19:30:00Z",
            "updated_at is the server post-write stamp"
        );
        // Byte-size sanity: the echo is ~120 B, not ~10–25 KB.
        assert!(
            echo.to_string().len() < 200,
            "echo stays small ({} B) — a full-entity regression would blow this",
            echo.to_string().len()
        );
    }

    /// ADD514 guard, fallback leg: an asset whose returned tag set omits
    /// `status` echoes the REQUESTED status — never an empty/absent status
    /// (a lying echo would be worse than the old heavy body).
    #[test]
    fn status_echo_falls_back_to_requested_status_when_tag_absent() {
        let asset = PdtAsset {
            id: "mem-echo-2".to_string(),
            title: String::new(),
            content: String::new(),
            tags: vec![],
            metadata: HashMap::new(),
            created_at: String::new(),
            updated_at: "2026-12-14T19:31:00Z".to_string(),
            created_by: String::new(),
            updated_by: String::new(),
            deleted_at: None,
            auth_context: None,
        };
        let echo = status_update_echo(&asset, "semantic-memory", "archived");
        assert_eq!(
            echo.get("status").and_then(|s| s.as_str()),
            Some("archived"),
            "absent tag falls back to the requested status — the echo never lies empty"
        );
    }
}

/// Compact list mode (issue aed50913): list views truncate the title at
/// LIST_TITLE_MAX_CHARS with an honest "…" suffix; GET by id keeps the
/// full title. Guards: the cut happens, short titles pass through
/// untouched, the read surface is untouched, and multi-byte titles cut at
/// char boundaries (never panic).
#[cfg(test)]
mod compact_list_tests {
    use super::*;
    use crate::pdt::PdtTagSummary;

    #[test]
    fn list_title_truncates_at_200_chars() {
        let config = super::status_lifecycle_tests::memory_config();
        let long_title = format!("Episode: {}", "x".repeat(2000));
        let mut result = super::status_lifecycle_tests::compact_result(vec![PdtTagSummary {
            category: "type".to_string(),
            value: "agent-memory".to_string(),
        }]);
        result.title = long_title.clone();
        let entity = map_compact_to_entity(&result, &config);
        let title = entity.get("title").and_then(|t| t.as_str()).unwrap();
        assert_eq!(
            title.chars().count(),
            LIST_TITLE_MAX_CHARS + 1,
            "200 chars + the … marker — the list call stays bounded"
        );
        assert!(title.ends_with('…'), "the cut is marked, never silent");
        assert_ne!(title, long_title, "the full title must NOT ride the list");
    }

    #[test]
    fn list_title_short_titles_pass_through_untouched() {
        let config = super::status_lifecycle_tests::memory_config();
        let result = super::status_lifecycle_tests::compact_result(vec![PdtTagSummary {
            category: "type".to_string(),
            value: "agent-memory".to_string(),
        }]);
        let entity = map_compact_to_entity(&result, &config);
        let title = entity.get("title").and_then(|t| t.as_str()).unwrap();
        assert_eq!(title, "test", "title_suffix mapping intact");
        assert!(!title.ends_with('…'), "no marker on an untruncated title");
    }

    #[test]
    fn detail_view_keeps_full_title() {
        let config = super::status_lifecycle_tests::memory_config();
        let long_title = format!("Episode: {}", "x".repeat(2000));
        let asset = PdtAsset {
            id: "mem-9".to_string(),
            title: long_title.clone(),
            content: String::new(),
            tags: vec![],
            metadata: HashMap::new(),
            created_at: "2026-10-20T00:00:00Z".to_string(),
            updated_at: "2026-10-20T00:00:00Z".to_string(),
            created_by: String::new(),
            updated_by: String::new(),
            deleted_at: None,
            auth_context: None,
        };
        let entity = map_asset_to_entity(&asset, &config);
        // title_suffix strips the "Episode: " prefix on BOTH mappers — the
        // detail assertion is on the prefix-stripped FULL title (no cut).
        assert_eq!(
            entity.get("title").and_then(|t| t.as_str()),
            Some("x".repeat(2000).as_str()),
            "the read surface is untouched — full title only on GET by id"
        );
    }

    #[test]
    fn multibyte_titles_cut_at_char_boundary_never_panic() {
        let config = super::status_lifecycle_tests::memory_config();
        // Persian + emoji: byte length ≫ char count — a byte-slice cut
        // would panic or corrupt; the char-boundary cut must not.
        let long_title = format!("Episode: {}", "حافظ".repeat(400));
        assert!(long_title.len() > LIST_TITLE_MAX_CHARS * 4);
        let mut result = super::status_lifecycle_tests::compact_result(vec![PdtTagSummary {
            category: "type".to_string(),
            value: "agent-memory".to_string(),
        }]);
        result.title = long_title;
        let entity = map_compact_to_entity(&result, &config);
        let title = entity.get("title").and_then(|t| t.as_str()).unwrap();
        assert_eq!(title.chars().count(), LIST_TITLE_MAX_CHARS + 1);
        assert!(title.ends_with('…'));
    }
}
/// PATCH /api/v1/{slug}/{id}/status — update entity status
async fn update_entity_status_inner(
    state: &AppState,
    user: &AuthenticatedUser,
    token: Option<&str>,
    instance_id: Option<&str>,
    slug: &str,
    id: &str,
    body: Value,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let pdt = state.pdt.for_instance(instance_id);
    let config = get_entity_config(state, slug).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Unknown entity type: {}", slug)})),
        )
    })?;

    // Cedar authorization check
    // Same slug-derived resource type as create (see note above).
    //
    // Workspace scoping (0.2.0): for agent identities the anchor comes from
    // the STORED asset metadata (admin_group), never from a caller header —
    // callers cannot edit identities they don't administer by declaring a
    // group of their own.
    if let Some(ref authorizer) = state.authorizer {
        if let Some(ref action) = config.cedar.action_edit {
            let claims = user.to_cedar_claims();
            let resource_attrs: Vec<(String, String)> = if slug == "agent-identity" {
                pdt.get_asset(id, token)
                    .await
                    .ok()
                    .and_then(|asset| {
                        asset
                            .metadata
                            .get(crate::cedar::enforcement::ADMIN_GROUP_METADATA_KEY)
                            .and_then(|v| v.as_str())
                            .map(|g| {
                                vec![(
                                    crate::cedar::enforcement::ADMIN_GROUP_METADATA_KEY.to_string(),
                                    g.to_string(),
                                )]
                            })
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            // Server-resolved authz (3ad59ed3): charter-shaped checks
            // resolve the caller's PDT-native groups and union them with
            // the token's groups claim — see the create-site note.
            let pdt_groups = if resource_attrs.is_empty() {
                Vec::new()
            } else {
                match pdt.resolve_member_groups(&claims.sub, token).await {
                    Ok(groups) => groups,
                    Err(e) => {
                        tracing::warn!(
                            "PDT-native group resolution failed for sub {} (degrading to token groups — union semantics, 3ad59ed3): {}",
                            claims.sub,
                            e
                        );
                        Vec::new()
                    }
                }
            };
            crate::cedar::enforcement::check_permission_scoped(
                authorizer,
                &claims,
                action,
                &slug_to_cedar_type(&config.slug),
                id,
                &resource_attrs,
                &pdt_groups,
            )
            .map_err(|status| (status, Json(json!({"error": "Access denied"}))))?;
        }
    }

    let new_status = body.get("status").and_then(|s| s.as_str()).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Missing 'status' field"})),
        )
    })?;

    // Validate status is in allowed values
    if let Some(allowed) = config.status_values() {
        if !allowed.iter().any(|v| v == new_status) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "Invalid status",
                    "allowed_values": allowed,
                    "got": new_status
                })),
            ));
        }
    }

    let asset = match pdt.update_asset_tag(id, "status", new_status, token).await {
        Ok(asset) => asset,
        Err(e) => {
            let msg = e.to_string();
            // Absence stays a 404 (honest semantics); everything else is a
            // loud 500 — never a silent envelope (issue 0473c444).
            let status = if msg.starts_with("PDT asset not found") {
                StatusCode::NOT_FOUND
            } else {
                tracing::error!(
                    slug = %slug,
                    asset_id = %id,
                    "status update failed: {msg}"
                );
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return Err((status, Json(json!({"error": msg}))));
        }
    };

    // ADD514 (0.3.23): the response is a metadata echo, not the full
    // entity. The old tail (map_asset_to_entity_with_relations) returned
    // content + a relations walk — ≈10–25 KB per call — so archiving a
    // superseded record paid the full body for a status flip (≈440-record
    // backlog ≈ 15 archives/session at that cost). The echo carries what
    // landed: {id, type, status, updated_at} (~120 B), read from the asset
    // the update already returned server-side. Body needs stay on GET
    // (GET-WINS); nothing else about the contract changes.
    Ok(Json(status_update_echo(&asset, &config.slug, new_status)))
}

/// Metadata echo for the status-update response (ADD514, 0.3.23).
///
/// Built from the post-write asset PDT already returned — the server's own
/// truth, not a client echo: `status` reads the asset's status tag (the
/// value `update_asset_tag` just wrote; falls back to the requested status
/// only if the returned asset somehow omits the tag), `updated_at` is the
/// server stamp. `type` is the entity slug the caller addressed.
fn status_update_echo(asset: &PdtAsset, slug: &str, new_status: &str) -> Value {
    let status = asset.get_tag("status").unwrap_or(new_status);
    json!({
        "id": asset.id,
        "type": slug,
        "status": status,
        "updated_at": asset.updated_at,
    })
}

/// Update an agent identity's content (charter). PATCH /api/v1/{slug}s/{id}/content
///
/// Agent-identity only (v0.3.0) — the identity content update surface that
/// Cedar `EditAgentIdentity` was designed for but that never shipped. The
/// tocpi control plane (PATCH /api/agents/{id}) calls this so content lands
/// in place as the agent's live identity — update, never duplicate.
///
/// Semantics mirror tocpi v0.6.0 for consistency:
/// - `content` required; empty string = explicit wipe (logged loudly)
/// - response echoes old→new sha256 so callers verify what landed
/// - unknown id → loud 404, NEVER create-on-miss (provisioning is tocpi's
///   job via the create route)
/// - content only — title/status stay on their existing surfaces
///
/// Authorization reuses the wired workspace-scoped `EditAgentIdentity` path:
/// the anchor comes from the STORED asset metadata (admin_group), never from
/// a caller header.
///
/// Instance resolution mirrors the GET route (7e8a57db; CPO word cb8f70e8,
/// option a, 2026-11-02): the read path tolerates header absence —
/// `for_instance(None)` reads the global store — so the write path must not
/// 400/404 on a header the read never needed. Resolution order:
/// 1. instance-scoped fetch (when the header is present);
/// 2. on a scoped miss, HOME-instance fetch (b8aa906b — see below);
/// 3. on a home miss, unscoped fallback fetch;
/// 4. write in place via the instance where the asset was FOUND.
///
/// HOME-INSTANCE LANE (b8aa906b, 2026-11-02): an agent identity is homed at
/// the nested DB keyed by its OWN id — the fame URL contract
/// (https://fame.aether.tanbal.ir/{agent_id}/sse: the bridge injects
/// agent_id as X-Instance-Id, and the identity id IS the agent asset id), so
/// the agent's own GET resolves from that store. A caller-named instance that
/// isn't the home (Roshan's wire: his sub passed where the spec once demanded
/// a value) must not 404 while GET resolves — the word's acceptance case 3
/// pins "update succeeds without a caller-named instance or with the wrong
/// one". The home lane is tried BEFORE the unscoped fallback so the write
/// lands where the agent's own reads resolve (a stale global copy must not
/// win the write). Cedar still gates the write on the STORED admin_group
/// metadata — the lane change cannot widen the isolation boundary (word
/// invariant 1). An unprovisioned home DB is absence on the wire (PDT
/// 44b13a5f: NotProvisioned → 404), so the lane degrades to NotFound — never
/// a spurious 500.
///
/// True absence (all lanes miss) stays a loud 404 — never create-on-miss.
/// The Cedar gate anchors on the FOUND asset's STORED admin_group metadata,
/// never a caller header — the fallback cannot widen the isolation boundary.
async fn update_identity_content_inner(
    state: &AppState,
    user: &AuthenticatedUser,
    token: Option<&str>,
    instance_id: Option<&str>,
    slug: &str,
    id: &str,
    body: Value,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let config = get_entity_config(state, slug).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Unknown entity type: {}", slug)})),
        )
    })?;

    // Malformed ids are a CALLER transcription error, not absence — 422
    // validation error before any fetch, never 404 (issue 91ef0f8b
    // convention, mirrored from the GET boundary). PDT v0.3.33 now answers
    // by-id reads of non-UUID ids with 422 MALFORMED_ID (short-id prefix
    // resolution release, 1a512f4); without this boundary that envelope
    // surfaced as a spurious Failed → 500 on the fallback-resolve path
    // (gate leg 3, 133rd session) — the boundary keeps the resolve path
    // UUID-only.
    if uuid::Uuid::parse_str(id).is_err() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "Malformed id: entity ids are UUIDs",
                "got": id,
            })),
        ));
    }

    // Asset resolution — scoped first, home-instance second, unscoped
    // fallback (word cb8f70e8 + acceptance case 3; b8aa906b). With the header
    // absent the first fetch IS the unscoped read, so a miss there is true
    // absence — no second call. Transport/decode failures are NOT absence
    // (0473c444) and surface as loud 500s on every lane.
    let scoped_pdt = state.pdt.for_instance(instance_id);
    let (asset, resolved_instance) = match scoped_pdt.fetch_asset(id, token).await {
        AssetFetch::Found(asset) => (*asset, instance_id.map(str::to_string)),
        AssetFetch::NotFound if instance_id.is_some() => {
            tracing::info!(
                slug = %slug,
                asset_id = %id,
                instance = %instance_id.unwrap_or_default(),
                "identity update: scoped fetch missed — fallback resolve"
            );
            // HOME-INSTANCE LANE (b8aa906b): try the id-keyed nested DB (the
            // bridge-URL contract) — UUID ids ONLY: a non-UUID id cannot key
            // a store. Non-UUID ids 422 at the update boundary before any
            // fetch (91ef0f8b convention), so this parse is belt-and-
            // suspenders defense on the resolve path.
            let home_fetch = match uuid::Uuid::parse_str(id) {
                Ok(_) => Some(
                    state
                        .pdt
                        .for_instance(Some(id))
                        .fetch_asset(id, token)
                        .await,
                ),
                Err(_) => None,
            };
            match home_fetch {
                Some(AssetFetch::Found(asset)) => (*asset, Some(id.to_string())),
                Some(AssetFetch::Failed(e)) => {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": e.to_string()})),
                    ))
                }
                // Denial is TERMINAL on the resolve chain: the asset exists
                // (the denial names it) — falling through would render a
                // lying 404 if a later lane misses (issue 2bd0993d).
                Some(AssetFetch::Denied(msg)) => {
                    return Err((StatusCode::FORBIDDEN, Json(json!({"error": msg}))))
                }
                _ => {
                    if matches!(home_fetch, Some(AssetFetch::NotFound)) {
                        tracing::info!(
                            slug = %slug,
                            asset_id = %id,
                            "identity update: home-instance fetch missed — unscoped fallback resolve"
                        );
                    }
                    match state.pdt.for_instance(None).fetch_asset(id, token).await {
                        AssetFetch::Found(asset) => (*asset, None),
                        AssetFetch::NotFound => {
                            return Err((
                                StatusCode::NOT_FOUND,
                                Json(json!({"error": format!("Agent identity not found: {id}")})),
                            ))
                        }
                        AssetFetch::Failed(e) => {
                            return Err((
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"error": e.to_string()})),
                            ))
                        }
                        // Terminal here too — same lying-404 hazard.
                        AssetFetch::Denied(msg) => {
                            return Err((StatusCode::FORBIDDEN, Json(json!({"error": msg}))))
                        }
                    }
                }
            }
        }
        AssetFetch::NotFound => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({"error": format!("Agent identity not found: {id}")})),
            ))
        }
        AssetFetch::Failed(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            ))
        }
        // Denial on the FIRST (scoped) lane is equally terminal — the asset
        // resolved in the routed store; no fallback lane may re-label it.
        AssetFetch::Denied(msg) => {
            return Err((StatusCode::FORBIDDEN, Json(json!({"error": msg}))))
        }
    };
    let pdt = state.pdt.for_instance(resolved_instance.as_deref());

    // Cedar authorization check — same slug-derived resource type and
    // workspace scoping as the status update: the anchor comes from the
    // STORED asset metadata (admin_group), never from a caller header.
    if let Some(ref authorizer) = state.authorizer {
        if let Some(ref action) = config.cedar.action_edit {
            let claims = user.to_cedar_claims();
            let resource_attrs: Vec<(String, String)> = asset
                .metadata
                .get(crate::cedar::enforcement::ADMIN_GROUP_METADATA_KEY)
                .and_then(|v| v.as_str())
                .map(|g| {
                    vec![(
                        crate::cedar::enforcement::ADMIN_GROUP_METADATA_KEY.to_string(),
                        g.to_string(),
                    )]
                })
                .unwrap_or_default();
            // Server-resolved authz (3ad59ed3): charter-shaped checks
            // resolve the caller's PDT-native groups and union them with
            // the token's groups claim — see the create-site note.
            let pdt_groups = if resource_attrs.is_empty() {
                Vec::new()
            } else {
                match pdt.resolve_member_groups(&claims.sub, token).await {
                    Ok(groups) => groups,
                    Err(e) => {
                        tracing::warn!(
                            "PDT-native group resolution failed for sub {} (degrading to token groups — union semantics, 3ad59ed3): {}",
                            claims.sub,
                            e
                        );
                        Vec::new()
                    }
                }
            };
            crate::cedar::enforcement::check_permission_scoped(
                authorizer,
                &claims,
                action,
                &slug_to_cedar_type(&config.slug),
                id,
                &resource_attrs,
                &pdt_groups,
            )
            .map_err(|status| (status, Json(json!({"error": "Access denied"}))))?;
        }
    }

    // Content extraction: required, must be a string. Empty = explicit wipe.
    let new_content = body
        .get("content")
        .and_then(|c| c.as_str())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "Missing or non-string 'content' field"})),
            )
        })?
        .to_string();
    if new_content.trim().is_empty() {
        tracing::warn!(
            "EXPLICIT CONTENT WIPE: user {} wiped content of agent identity {}",
            user.user_id,
            id
        );
    }

    // old→new sha256 echo (parity with tocpi v0.6.0)
    use sha2::Digest;
    let hash = |s: &str| format!("sha256:{:x}", sha2::Sha256::digest(s.as_bytes()));
    let old_hash = if asset.content.is_empty() {
        None
    } else {
        Some(hash(&asset.content))
    };

    let asset = pdt
        .update_asset_content(id, &new_content, token)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("Failed to update identity content: {}", e)})),
            )
        })?;

    tracing::info!(
        "Agent identity {} content updated by user {} ({} chars)",
        id,
        user.user_id,
        new_content.len()
    );

    let mut entity = map_asset_to_entity_with_relations(
        state,
        resolved_instance.as_deref(),
        &asset,
        &config,
        token,
    )
    .await;
    if let Some(obj) = entity.as_object_mut() {
        obj.insert(
            "content_hash".to_string(),
            json!({
                "old": old_hash,
                "new": hash(&new_content),
            }),
        );
    }

    Ok(Json(entity))
}

// ---------------------------------------------------------------------------
// Router builder
// ---------------------------------------------------------------------------

/// Register entity routes dynamically based on loaded configs.
///
/// For each entity config with `handler = "generic"`, registers routes:
///
/// ```text
/// GET    /api/v1/{slug}s            → list_entities
/// GET    /api/v1/{slug}s/{id}       → get_entity
/// POST   /api/v1/{slug}s            → create_entity
/// PATCH  /api/v1/{slug}s/{id}/status → update_entity_status
/// ```
///
/// Called from `main.rs` after configs are loaded.
pub fn register_entity_routes(
    router: axum::Router<AppState>,
    configs: &[Arc<EntityConfig>],
) -> axum::Router<AppState> {
    use axum::routing::{get, patch};

    let mut router = router;

    for config in configs {
        if config.handler != "generic" {
            continue;
        }

        // Pluralise slug for the path (e.g. "document" → "documents")
        let base = format!("/api/v1/{}s", config.slug);
        let slug = config.slug.clone();

        tracing::info!("Registering entity routes for {} at {}", config.name, base);

        // GET + POST /api/v1/{slug}s
        let slug_for_list = slug.clone();
        router = router.route(
            &base,
            get(
                move |State(state): State<AppState>,
                      ForwardedToken(token): ForwardedToken,
                      instance: InstanceContext,
                      Query(query): Query<ListEntitiesQuery>| {
                    let slug = slug_for_list.clone();
                    async move {
                        list_entities_inner(
                            &state,
                            token.as_deref(),
                            instance.as_deref(),
                            &slug,
                            &query,
                        )
                        .await
                    }
                },
            )
            .post(
                move |State(state): State<AppState>,
                      user: AuthenticatedUser,
                      ForwardedToken(token): ForwardedToken,
                      instance: InstanceContext,
                      workspace_admins: WorkspaceAdmins,
                      Json(body): Json<Value>| {
                    let slug = slug.clone();
                    async move {
                        create_entity_inner(
                            &state,
                            &user,
                            token.as_deref(),
                            instance.as_deref(),
                            &slug,
                            body,
                            workspace_admins,
                        )
                        .await
                    }
                },
            ),
        );

        // GET /api/v1/{slug}s/{id}
        let slug_for_get = config.slug.clone();
        router = router.route(
            &format!("{}/{{id}}", base),
            get(
                move |State(state): State<AppState>,
                      ForwardedToken(token): ForwardedToken,
                      instance: InstanceContext,
                      Path(id): Path<String>| {
                    let slug = slug_for_get.clone();
                    async move {
                        get_entity_inner(&state, token.as_deref(), instance.as_deref(), &slug, &id)
                            .await
                    }
                },
            ),
        );

        // PATCH /api/v1/{slug}s/{id}/content — agent identity charters only
        // (v0.3.0): the governed identity-content write path. Scoped to
        // agent-identity on purpose; other entities keep their surfaces.
        if config.slug == "agent-identity" {
            let slug_for_content = config.slug.clone();
            router = router.route(
                &format!("{}/{{id}}/content", base),
                patch(
                    move |State(state): State<AppState>,
                          user: AuthenticatedUser,
                          ForwardedToken(token): ForwardedToken,
                          instance: InstanceContext,
                          Path(id): Path<String>,
                          Json(body): Json<Value>| {
                        let slug = slug_for_content.clone();
                        async move {
                            update_identity_content_inner(
                                &state,
                                &user,
                                token.as_deref(),
                                instance.as_deref(),
                                &slug,
                                &id,
                                body,
                            )
                            .await
                        }
                    },
                ),
            );
        }

        // PATCH /api/v1/{slug}s/{id}/status
        let slug_for_patch = config.slug.clone();
        router = router.route(
            &format!("{}/{{id}}/status", base),
            patch(
                move |State(state): State<AppState>,
                      user: AuthenticatedUser,
                      ForwardedToken(token): ForwardedToken,
                      instance: InstanceContext,
                      Path(id): Path<String>,
                      Json(body): Json<Value>| {
                    let slug = slug_for_patch.clone();
                    async move {
                        update_entity_status_inner(
                            &state,
                            &user,
                            token.as_deref(),
                            instance.as_deref(),
                            &slug,
                            &id,
                            body,
                        )
                        .await
                    }
                },
            ),
        );
    }

    router
}

/// Serve available entity configs (for Torpi to discover).
pub async fn list_entity_configs(State(state): State<AppState>) -> Json<Value> {
    let configs: Vec<Value> = state
        .entity_configs
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "slug": c.slug,
                "title_prefix": c.title_prefix,
                "fields": c.fields.iter().map(|(name, fc)| {
                    json!({
                        "name": name,
                        "type": format!("{:?}", fc.field_type).to_lowercase(),
                        "required": fc.required,
                        "label": fc.label,
                        "values": fc.values,
                        "badge": fc.badge,
                        "in_views": fc.in_views,
                    })
                }).collect::<Vec<_>>(),
                "views": c.views.values().map(|vc| {
                    json!({
                        "layout": vc.layout,
                        "fields": vc.fields,
                    })
                }).collect::<Vec<_>>(),
            })
        })
        .collect();

    Json(json!({
        "entities": configs,
        "total": configs.len(),
    }))
}

// ---------------------------------------------------------------------------
// Tests — update_identity_content_inner: mock PDT + real Cedar policies
// ---------------------------------------------------------------------------

#[cfg(test)]
mod identity_content_tests {
    //! Integration tests for update_identity_content_inner.
    //!
    //! TWO BACKEND TIERS, selected automatically:
    //! - **real-pdt**: a real PDT server (dev auth, sqlite backend) booted
    //!   from a PREBUILT sibling binary (`../pdt/target/debug/pdt`, or
    //!   `FAME_IT_PDT_BIN`). Full tenant routing — nested-DB provisioning,
    //!   X-Instance-Id isolation, real wire.
    //!   The binary must be built with `--features sqlite-backend`: a
    //!   default-features build ignores `PDT_DB_BACKEND=sqlite` (the arm is
    //!   cfg-gated), falls back to mongodb, and never becomes healthy.
    //! - **mock-pdt** (always available, CI default): an in-process axum
    //!   server speaking PDT's wire format (tag objects carry ids, assets
    //!   use `_id`) — keeps the gate green without a sibling checkout.
    //!
    //! The tier is announced on stdout; tests are identical for both.
    //! NOTE: never build pdt on demand inside tests — a missing binary
    //! silently downgrades to the mock tier (loud eprintln).

    use super::*;
    use crate::pdt::{CreateAssetRequest, CreateTagRequest, PdtClient};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Mutex;

    const ADMIN_GROUP: &str = "ws-1-admins";
    const OLD: &str = "old charter";
    const NEW: &str = "new charter";

    // Fixture ids are UUID-form (issue 91ef0f8b): fame's entity GET validates
    // id shape at the boundary — non-UUID ids 422 before any fetch, so the
    // decode/absence fixtures must speak realistic (UUID) wire.
    pub(super) const DEGENERATE_ID: &str = "00000000-0000-4000-8000-00000000d000";
    pub(super) const GARBAGE_ID: &str = "00000000-0000-4000-8000-00000000d001";
    pub(super) const ABSENT_ID: &str = "00000000-0000-4000-8000-00000000d002";
    /// UUID-form absent id for the identity-UPDATE unknown case (91ef0f8b
    /// fixture convention: realistic wire — a valid UUID that exists nowhere,
    /// so the loud-404-for-unknown semantics are pinned against the REAL
    /// envelope, not a non-UUID shortcut).
    const IDENTITY_ABSENT_ID: &str = "00000000-0000-4000-8000-00000000d003";

    fn user_with(role: &str, groups: &[&str]) -> AuthenticatedUser {
        AuthenticatedUser {
            user_id: "user-test".to_string(),
            username: Some("tester".to_string()),
            email: None,
            claims_extra: Some(std::collections::HashMap::from([
                (
                    "role".to_string(),
                    serde_json::Value::String(role.to_string()),
                ),
                (
                    "groups".to_string(),
                    serde_json::Value::Array(
                        groups
                            .iter()
                            .map(|g| serde_json::Value::String(g.to_string()))
                            .collect(),
                    ),
                ),
            ])),
        }
    }

    fn sha_hex(s: &str) -> String {
        use sha2::Digest;
        format!("sha256:{:x}", sha2::Sha256::digest(s.as_bytes()))
    }

    // ------------------------------------------------------------------
    // Tier selection
    // ------------------------------------------------------------------

    pub(super) fn prebuilt_pdt_bin() -> Option<std::path::PathBuf> {
        if let Ok(p) = std::env::var("FAME_IT_PDT_BIN") {
            let b = std::path::PathBuf::from(p);
            if b.exists() {
                return Some(b);
            }
        }
        let b = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()?
            .join("pdt/target/debug/pdt");
        b.exists().then_some(b)
    }

    pub(super) struct PdtProc(Child);
    impl Drop for PdtProc {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    async fn free_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    }

    async fn wait_healthy(base: &str) {
        let http = reqwest::Client::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if tokio::time::Instant::now() > deadline {
                panic!("pdt did not become healthy at {base}");
            }
            if let Ok(resp) = http.get(format!("{base}/health")).send().await {
                if resp.status().is_success() {
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    pub(super) async fn spawn_real_pdt(bin: std::path::PathBuf) -> (String, PdtProc) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let tmp = std::env::temp_dir().join(format!("fame-pdt-it-{}-{n}", std::process::id()));
        std::fs::create_dir_all(tmp.join("instances")).expect("tmp instances dir");
        let port = free_port().await;
        let child = Command::new(&bin)
            .env("PDT_HOST", "127.0.0.1")
            .env("PDT_PORT", port.to_string())
            .env("PDT_DB_BACKEND", "sqlite")
            .env("SQLITE_PATH", tmp.join("global.db"))
            .env("PDT_INSTANCES_DIR", tmp.join("instances"))
            .env("AUTH_ENABLED", "false")
            .env("AUTH_DEV_MODE", "true")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn prebuilt pdt binary");
        let base = format!("http://127.0.0.1:{port}");
        wait_healthy(&base).await;
        (base, PdtProc(child))
    }

    // ------------------------------------------------------------------
    // Mock tier — in-process, wire-accurate PDT stand-in
    // ------------------------------------------------------------------
    // Wire lessons baked in (learned against the real server):
    // - asset objects carry "_id" (fame PdtAsset renames id)
    // - TAG objects carry "id" + "category" + "value" (fame PdtTag requires id)
    // - /api/search returns { "data": [ ... ] }
    // - PUT merges partial JSON (content/title/metadata)
    // - POST persists auth_context verbatim, else AuthContext::default() —
    //   real repos: request.auth_context.or_else(|| Some(default)) (v0.3.7)

    #[derive(Default)]
    struct MockDb {
        assets: Vec<serde_json::Value>,
        next_id: u32,
    }

    struct MockState {
        db: Mutex<MockDb>,
    }

    fn mock_tag(db: &mut MockDb, category: &str, value: &str) -> serde_json::Value {
        db.next_id += 1;
        serde_json::json!({
            "id": format!("tag-{}", db.next_id),
            "category": category,
            "value": value,
            "added_by": "mock",
            "added_at": "2026-08-29T00:00:00Z"
        })
    }

    pub(super) async fn spawn_mock_pdt() -> String {
        let state = std::sync::Arc::new(MockState {
            db: Mutex::new(MockDb::default()),
        });

        // POST /api/assets — create
        let st = state.clone();
        let create_route = post(
            move |headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| {
                let st = st.clone();
                async move {
                    let mut db = st.db.lock().unwrap();
                    // Real PDT mints UUID entity ids — the mock must too: the
                    // identity update boundary 422s malformed ids (91ef0f8b)
                    // BEFORE the Cedar gate, so non-UUID mock ids false-RED
                    // every authz test on the mock tier (runner run 671: 12 RED
                    // — the fixtures were the defect, not the guard).
                    let id = uuid::Uuid::new_v4().to_string();
                    let mut tags: Vec<serde_json::Value> = Vec::new();
                    if let Some(list) = body.get("tags").and_then(|t| t.as_array()) {
                        for t in list {
                            tags.push(mock_tag(
                                &mut db,
                                t["category"].as_str().unwrap_or_default(),
                                t["value"].as_str().unwrap_or_default(),
                            ));
                        }
                    }
                    let _ = headers; // instance routing is process-global in the mock
                                     // Wire parity (v0.3.7 CI lesson): real PDT persists
                                     // auth_context at creation — request value verbatim, else
                                     // AuthContext::default() (sqlite_asset_repository.rs:112,
                                     // mongo_asset_repository.rs:53). Generic PUT below still
                                     // drops it: real UpdateAssetRequest has no such field.
                    let auth_context = body
                        .get("auth_context")
                        .cloned()
                        .filter(|v| v.is_object())
                        .unwrap_or_else(|| {
                            serde_json::json!({
                                "visibility": "",
                                "owner_groups": [],
                                "confidentiality": ""
                            })
                        });
                    let asset = serde_json::json!({
                        "_id": id,
                        "title": body.get("title").cloned().unwrap_or(serde_json::Value::Null),
                        "content": body.get("content").cloned().unwrap_or(serde_json::Value::String(String::new())),
                        "tags": tags,
                        "metadata": {},
                        "auth_context": auth_context,
                        "created_at": "2026-08-29T00:00:00Z",
                        "updated_at": "2026-08-29T00:00:00Z"
                    });
                    db.assets.push(asset.clone());
                    axum::Json(asset).into_response()
                }
            },
        );

        // GET/PUT /api/assets/{id}
        let st_get = state.clone();
        let st_put = state.clone();
        let asset_route = get(move |Path(id): Path<String>| {
            let st = st_get.clone();
            async move {
                use axum::response::IntoResponse;
                // Fixtures for the issue-0473c444 decode-tolerance contract:
                // "degenerate-asset" serves a structurally valid asset whose
                // optional fields are null (the class that once 404'd a live
                // memory); "garbage-asset" serves unparseable JSON (transport
                // noise class — must surface as LOUD failure, never 404).
                if id == DEGENERATE_ID {
                    let body = serde_json::json!({
                        "_id": id,
                        "title": "Degenerate",
                        "content": "payload with nulls",
                        "tags": [
                            {"id": null, "category": "type", "value": "agent-memory", "added_by": null, "added_at": null},
                            {"id": "tag-2", "category": "memory-type", "value": "procedural"}
                        ],
                        "metadata": null,
                        "created_at": null,
                        "updated_at": null,
                        "auth_context": {"visibility": "team", "owner_groups": null, "confidentiality": null}
                    });
                    return (axum::http::StatusCode::OK, axum::Json(body)).into_response();
                }
                if id == GARBAGE_ID {
                    return (
                        axum::http::StatusCode::OK,
                        [("content-type", "application/json")],
                        "{{{not json",
                    )
                        .into_response();
                }
                let db = st.db.lock().unwrap();
                match db.assets.iter().find(|a| a["_id"] == id) {
                    Some(a) => axum::Json(a.clone()).into_response(),
                    None => (
                        axum::http::StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({"error": "not found"})),
                    )
                        .into_response(),
                }
            }
        })
        .put(
            move |Path(id): Path<String>, Json(body): Json<serde_json::Value>| {
                let st = st_put.clone();
                async move {
                    use axum::response::IntoResponse;
                    let mut db = st.db.lock().unwrap();
                    match db.assets.iter_mut().find(|a| a["_id"] == id) {
                        Some(a) => {
                            if let Some(c) = body.get("content") {
                                a["content"] = c.clone();
                            }
                            if let Some(t) = body.get("title") {
                                a["title"] = t.clone();
                            }
                            if let Some(m) = body.get("metadata").and_then(|m| m.as_object()) {
                                let md = a["metadata"].as_object_mut().unwrap();
                                for (k, v) in m {
                                    md.insert(k.clone(), v.clone());
                                }
                            }
                            a["updated_at"] =
                                serde_json::Value::String("2026-08-31T12:00:00Z".into());
                            axum::Json(a.clone()).into_response()
                        }
                        None => (
                            axum::http::StatusCode::NOT_FOUND,
                            axum::Json(serde_json::json!({"error": "not found"})),
                        )
                            .into_response(),
                    }
                }
            },
        );

        // GET /api/assets/{id}/relations
        let relations_route =
            get(move |Path(_id): Path<String>| async move { axum::Json(serde_json::json!([])) });

        // GET /api/search — compact results, { data: [...], next_cursor? }
        // Mirrors the real PDT wire (v0.3.10): keyset cursor on
        // (updated_at, id) descending, limit+1 page detection, created_at
        // in results (fame b3209637 + bbb4882c).
        let st = state.clone();
        let search_route = get(
            move |Query(q): Query<std::collections::HashMap<String, String>>| {
                let st = st.clone();
                async move {
                    use axum::response::IntoResponse;
                    let tag = q.get("tag").cloned().unwrap_or_default();
                    let (cat, val) = match tag.split_once(':') {
                        Some((c, v)) => (c.to_string(), v.to_string()),
                        None => (tag.clone(), String::new()),
                    };
                    let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(20);
                    let cursor = q.get("cursor").cloned();
                    let db = st.db.lock().unwrap();
                    let mut matches: Vec<&serde_json::Value> = db
                        .assets
                        .iter()
                        .filter(|a| {
                            a["tags"].as_array().is_some_and(|tags| {
                                tags.iter().any(|t| {
                                    t["category"] == serde_json::Value::String(cat.clone())
                                        && t["value"] == serde_json::Value::String(val.clone())
                                })
                            })
                        })
                        .collect();
                    // Keyset cursor: (updated_at, id) descending — mirrors
                    // sqlite_asset_repository's search cursor.
                    matches.sort_by(|a, b| {
                        let ka = (
                            a["updated_at"].as_str().unwrap_or_default().to_string(),
                            a["_id"].as_str().unwrap_or_default().to_string(),
                        );
                        let kb = (
                            b["updated_at"].as_str().unwrap_or_default().to_string(),
                            b["_id"].as_str().unwrap_or_default().to_string(),
                        );
                        kb.cmp(&ka)
                    });
                    if let Some(c) = &cursor {
                        let (c_ts, c_id) = c.split_once('|').unwrap_or((c.as_str(), ""));
                        matches.retain(|a| {
                            let ts = a["updated_at"].as_str().unwrap_or_default();
                            let id = a["_id"].as_str().unwrap_or_default();
                            ts < c_ts || (ts == c_ts && id < c_id)
                        });
                    }
                    let has_more = matches.len() > limit;
                    let page: Vec<serde_json::Value> = matches
                        .into_iter()
                        .take(limit)
                        .map(|a| {
                            serde_json::json!({
                                "_id": a["_id"],
                                "title": a["title"],
                                "tags": a["tags"],
                                "updated_at": a["updated_at"],
                                "created_at": a["created_at"]
                            })
                        })
                        .collect();
                    let next_cursor = if has_more {
                        page.last().map(|a| {
                            format!(
                                "{}|{}",
                                a["updated_at"].as_str().unwrap_or_default(),
                                a["_id"].as_str().unwrap_or_default()
                            )
                        })
                    } else {
                        None
                    };
                    axum::Json(serde_json::json!({ "data": page, "next_cursor": next_cursor }))
                        .into_response()
                }
            },
        );

        let app = axum::Router::new()
            .route("/api/assets", create_route)
            .route("/api/assets/{id}", asset_route)
            .route("/api/assets/{id}/relations", relations_route)
            .route("/api/search", search_route);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    use axum::extract::Query;

    static SEQ: AtomicU32 = AtomicU32::new(0);

    // ------------------------------------------------------------------
    // Shared environment
    // ------------------------------------------------------------------

    struct TestEnv {
        state: AppState,
        base: String,
        agent: String,
        identity_id: String,
        /// True when the real-pdt tier is up (true nested-DB routing).
        /// The mock tier is process-global: X-Instance-Id is ignored, so
        /// nested-only absence is unrepresentable there — tier-conditional
        /// assertions key off this.
        real_tier: bool,
        _proc: Option<PdtProc>,
    }

    async fn test_env() -> TestEnv {
        let (tier, base, proc) = match prebuilt_pdt_bin() {
            Some(bin) => {
                let (base, proc) = spawn_real_pdt(bin).await;
                ("real-pdt", base, Some(proc))
            }
            None => {
                eprintln!(
                    "identity_content_tests: backend = mock-pdt (prebuilt pdt binary not found; \
                     build ../pdt with `cargo build --no-default-features --features \
                     sqlite-backend` to run the real tier)"
                );
                ("mock-pdt", spawn_mock_pdt().await, None)
            }
        };
        let _ = tier;
        let real_tier = proc.is_some();

        let http = reqwest::Client::new();

        // Provisioning (real tier only — the mock has no tenant routing;
        // per-test processes keep mock-tier tests isolated).
        let ws = uuid::Uuid::new_v4().to_string();
        let agent = uuid::Uuid::new_v4().to_string();
        if proc.is_some() {
            for (id, parent) in [(&ws, None), (&agent, Some(&ws))] {
                let resp = http
                    .post(format!("{base}/api/instances/{id}/provision"))
                    .query(&[("parent", parent.map(|p| p.to_string()))])
                    .send()
                    .await
                    .expect("provision request");
                assert!(
                    resp.status().is_success(),
                    "provision {id} failed: {}",
                    resp.status()
                );
            }
        }

        // Real Cedar authorizer over the same embedded policies prod uses.
        let cedar_config: pep::cedar::CedarConfig = crate::config::CedarConfig {
            enabled: true,
            policy_path: "./policies".to_string(),
            schema_path: "./policies/schema.cedarschema".to_string(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
        }
        .into();
        let authorizer = pep::cedar::CedarAuthorizer::new_with_policy_store(cedar_config)
            .await
            .expect("authorizer loads from embedded policies");

        // Real entity configs from the repo's entities/ directory.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("entities");
        let entity_configs: Vec<_> =
            crate::entity_config::load_entity_configs(dir.to_str().unwrap())
                .into_iter()
                .map(Arc::new)
                .collect();
        assert!(entity_configs.iter().any(|c| c.slug == "agent-identity"));

        let config: crate::config::Config =
            toml::from_str(&format!("host = '127.0.0.1'\nport = 0\npdt_url = '{base}'"))
                .expect("minimal test config parses");
        let state = AppState {
            config: Arc::new(config),
            pdt: Arc::new(PdtClient::new(&base)),
            authorizer: Some(Arc::new(authorizer)),
            entity_configs,
        };

        // Seed the identity asset THROUGH fame's own client (same wire as
        // prod), then persist the workspace admin_group anchor the way the
        // create flow does (raw PUT with X-Instance-Id).
        let identity = state
            .pdt
            .for_instance(Some(&agent))
            .create_asset(
                CreateAssetRequest {
                    title: "Identity: Test Agent".to_string(),
                    content: Some(OLD.to_string()),
                    tags: Some(vec![
                        CreateTagRequest {
                            category: "type".to_string(),
                            value: "agent-identity".to_string(),
                        },
                        CreateTagRequest {
                            category: "agent".to_string(),
                            value: agent.clone(),
                        },
                    ]),
                    auth_context: None,
                },
                None,
            )
            .await
            .expect("seed identity via pdt client");
        let resp = http
            .put(format!("{base}/api/assets/{}", identity.id))
            .header("X-Instance-Id", &agent)
            .json(&serde_json::json!({ "metadata": { "admin_group": ADMIN_GROUP } }))
            .send()
            .await
            .expect("metadata patch");
        assert!(resp.status().is_success(), "metadata patch failed");

        TestEnv {
            state,
            base,
            agent,
            identity_id: identity.id,
            real_tier,
            _proc: proc,
        }
    }

    fn body(content: &str) -> Value {
        serde_json::json!({ "content": content })
    }

    async fn call(
        env: &TestEnv,
        user: &AuthenticatedUser,
        instance: Option<&str>,
        id: &str,
        body: Value,
    ) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
        update_identity_content_inner(&env.state, user, None, instance, "agent-identity", id, body)
            .await
    }

    /// Roundtrip: content lands in place, hashes echo, exactly ONE identity
    /// record exists (no duplicates).
    #[tokio::test]
    async fn roundtrip_updates_in_place_with_hash_echo() {
        let env = test_env().await;
        let resp = call(
            &env,
            &user_with("user", &[ADMIN_GROUP]),
            Some(&env.agent),
            &env.identity_id,
            body(NEW),
        )
        .await
        .expect("scoped user may edit identity content");

        let resp = resp.0;
        assert_eq!(resp["content"], NEW, "content lands");
        assert_eq!(resp["content_hash"]["old"], sha_hex(OLD), "old hash echoes");
        assert_eq!(resp["content_hash"]["new"], sha_hex(NEW), "new hash echoes");

        let inst = env.state.pdt.for_instance(Some(&env.agent));
        let read = inst
            .get_asset(&env.identity_id, None)
            .await
            .expect("identity readable");
        assert_eq!(read.content, NEW);
        let idents = inst
            .search_by_tag("type", "agent-identity", None)
            .await
            .expect("identity search");
        assert_eq!(idents.len(), 1, "zero duplicate identity records");
    }

    /// Unknown identity (valid UUID, absent everywhere) → loud 404, never
    /// create-on-miss. The id is UUID-form per the 91ef0f8b fixture
    /// convention — a non-UUID id is a transcription error (422 at the
    /// boundary, malformed_identity_id_is_422), not an unknown identity.
    #[tokio::test]
    async fn unknown_identity_is_loud_404() {
        let env = test_env().await;
        let err = call(
            &env,
            &user_with("admin", &[]),
            Some(&env.agent),
            IDENTITY_ABSENT_ID,
            body(NEW),
        )
        .await
        .expect_err("unknown id must 404");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        assert!(
            err.1 .0["error"]
                .as_str()
                .unwrap()
                .contains("Agent identity not found"),
            "loud message: {}",
            err.1 .0
        );
        // Never create-on-miss: still exactly ONE identity record.
        let idents = env
            .state
            .pdt
            .for_instance(Some(&env.agent))
            .search_by_tag("type", "agent-identity", None)
            .await
            .expect("identity search");
        assert_eq!(idents.len(), 1, "no identity record was created on miss");
    }

    /// Malformed (non-UUID) id on the identity-UPDATE path → 422 at the
    /// boundary, never 500, never 404 (91ef0f8b convention; the 133rd-session
    /// regression: PDT v0.3.33's 422 MALFORMED_ID envelope surfaced as a
    /// spurious Failed → 500 on the fallback-resolve path).
    #[tokio::test]
    async fn malformed_identity_id_is_422() {
        let env = test_env().await;
        let err = call(
            &env,
            &user_with("admin", &[]),
            Some(&env.agent),
            "ident-missing",
            body(NEW),
        )
        .await
        .expect_err("malformed id must 422");
        assert_eq!(err.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            err.1 .0["error"].as_str().unwrap().contains("Malformed id"),
            "loud message: {}",
            err.1 .0
        );
    }

    /// Cedar deny: principal outside the workspace admin_group cannot edit.
    #[tokio::test]
    async fn cedar_denies_principal_outside_admin_group() {
        let env = test_env().await;
        let err = call(
            &env,
            &user_with("user", &["some-other-group"]),
            Some(&env.agent),
            &env.identity_id,
            body(NEW),
        )
        .await
        .expect_err("out-of-group user must be denied");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1 .0["error"], "Access denied");
        let asset = env
            .state
            .pdt
            .for_instance(Some(&env.agent))
            .get_asset(&env.identity_id, None)
            .await
            .unwrap();
        assert_eq!(asset.content, OLD, "denied write must not land");
    }

    /// Admin role bypasses group scoping (policy: admin permits all).
    #[tokio::test]
    async fn admin_role_edits_without_group() {
        let env = test_env().await;
        let resp = call(
            &env,
            &user_with("admin", &[]),
            Some(&env.agent),
            &env.identity_id,
            body(NEW),
        )
        .await
        .expect("admin may edit");
        assert_eq!(resp.0["content"], NEW);
    }

    /// GUARD 3 (Phase 1): agent PATCH on its own identity → ALLOW. Prod
    /// shape: tocpi v0.6.3 stamps the identity admin_group = the agent's
    /// mem-* group, so the caller's own group matches by construction.
    #[tokio::test]
    async fn agent_role_edits_own_identity() {
        let env = test_env().await;
        let resp = call(
            &env,
            &user_with("agent", &[ADMIN_GROUP]),
            Some(&env.agent),
            &env.identity_id,
            body("self-written charter"),
        )
        .await
        .expect("agent may edit own identity — admin_group matches its group");
        assert_eq!(resp.0["content"], "self-written charter");
    }

    /// GUARD (v0.3.6, task 3ff56a20): identity create birth-stamps
    /// auth_context from the workspace_admins header — exact claim forms,
    /// team visibility. Regression for the View-deny class (saman 403 on
    /// own charter, 2026-09-02).
    #[tokio::test]
    async fn identity_create_birth_stamps_auth_context() {
        let env = test_env().await;
        let resp = create_entity_inner(
            &env.state,
            &user_with("service", &[]),
            None,
            Some(&env.agent),
            "agent-identity",
            serde_json::json!({"title": "Fresh Charter", "content": NEW}),
            WorkspaceAdmins(Some("mem-fresh@idp.example.com".to_string())),
        )
        .await
        .expect("bootstrap create");
        assert_eq!(resp.0, StatusCode::CREATED);

        // The stamp is ON THE ASSET at birth — zero hand-stamps.
        let id = resp.1 .0["id"].as_str().expect("entity id");
        let asset = env
            .state
            .pdt
            .for_instance(Some(&env.agent))
            .get_asset(id, None)
            .await
            .expect("created identity readable");
        let ac = asset.auth_context.expect("auth_context present at birth");
        assert_eq!(ac.visibility, "team");
        assert_eq!(
            ac.owner_groups,
            vec!["mem-fresh@idp.example.com".to_string()]
        );
        assert_eq!(ac.confidentiality, "");
    }

    /// GUARD (v0.3.6 behavioral): new-agent self-PATCH with ZERO
    /// hand-stamps — create (birth-stamped) → agent edits its own charter
    /// through the scoped permit. The create→edit chain closes.
    #[tokio::test]
    async fn new_agent_self_patch_after_birth_zero_hand_stamps() {
        let env = test_env().await;
        let resp = create_entity_inner(
            &env.state,
            &user_with("service", &[]),
            None,
            Some(&env.agent),
            "agent-identity",
            serde_json::json!({"title": "Fresh Charter", "content": OLD}),
            WorkspaceAdmins(Some("mem-fresh@idp.example.com".to_string())),
        )
        .await
        .expect("bootstrap create");
        let id = resp.1 .0["id"].as_str().expect("entity id").to_string();

        // The owning agent (its mem-* group matches the birth stamp) edits
        // its own charter — no hand-stamps anywhere in between.
        let patched = update_identity_content_inner(
            &env.state,
            &user_with("agent", &["mem-fresh@idp.example.com"]),
            None,
            Some(&env.agent),
            "agent-identity",
            &id,
            serde_json::json!({ "content": NEW }),
        )
        .await
        .expect("self-PATCH allowed on birth-stamped identity");
        assert_eq!(patched.0["content"], NEW);
        assert_eq!(patched.0["content_hash"]["new"], {
            use sha2::Digest;
            format!("sha256:{:x}", sha2::Sha256::digest(NEW.as_bytes()))
        });
    }

    /// GUARD 1 (Phase 1): cross-agent PATCH → DENY VIA CEDAR — the policy
    /// decision itself ("Access denied" from the scoped EditAgentIdentity
    /// permit), NOT a downstream registry-resolution accident. The asset is
    /// fully resolvable here; only the policy says no.
    #[tokio::test]
    async fn agent_edit_cross_identity_denied_via_cedar() {
        let env = test_env().await;
        // Another agent (mem-<other> ≠ the identity's admin_group).
        let err = call(
            &env,
            &user_with("agent", &["mem-someoneelse"]),
            Some(&env.agent),
            &env.identity_id,
            body("hijack attempt"),
        )
        .await
        .expect_err("cross-agent edit must be denied by policy");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(
            err.1 .0["error"], "Access denied",
            "Cedar decision, not resolution error"
        );
        let asset = env
            .state
            .pdt
            .for_instance(Some(&env.agent))
            .get_asset(&env.identity_id, None)
            .await
            .unwrap();
        assert_eq!(asset.content, OLD, "denied write must not land");
    }

    /// HARD CONSTRAINT (owner ruling): owner-scope identities stay outside
    /// agent write scope — excluded BY CONSTRUCTION. An agent's groups
    /// contain only its own mem-*; owner identities either carry no
    /// admin_group (unmatchable) or a foreign owner group.
    #[tokio::test]
    async fn owner_stamped_identities_outside_agent_write_scope() {
        let env = test_env().await;

        // Case A: identity with NO admin_group (e.g. pre-Phase-1 charter) —
        // `resource has admin_group` is false, scoped permit can't match.
        let err = call(
            &env,
            &user_with("agent", &["mem-agentown"]),
            Some(&env.agent),
            &env.identity_id,
            body("still denied"),
        )
        .await
        .expect_err("unstamped identity must deny agents");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1 .0["error"], "Access denied");

        // Case B: identity stamped with a FOREIGN owner group.
        let owner_asset = env
            .state
            .pdt
            .for_instance(Some(&env.agent))
            .create_asset(
                crate::pdt::CreateAssetRequest {
                    title: "Identity: Owner-scope".to_string(),
                    content: Some(OLD.to_string()),
                    tags: Some(vec![crate::pdt::CreateTagRequest {
                        category: "type".to_string(),
                        value: "agent-identity".to_string(),
                    }]),
                    auth_context: None,
                },
                None,
            )
            .await
            .expect("owner identity seeded");
        let http = reqwest::Client::new();
        let resp = http
            .put(format!("{}/api/assets/{}", env.base, owner_asset.id))
            .header("X-Instance-Id", &env.agent)
            .json(&serde_json::json!({ "metadata": { "admin_group": "farzan-owner-scope" } }))
            .send()
            .await
            .expect("owner stamp");
        assert!(resp.status().is_success());

        let err = call(
            &env,
            &user_with("agent", &["mem-agentown"]),
            Some(&env.agent),
            &owner_asset.id,
            body("hijack"),
        )
        .await
        .expect_err("foreign admin_group must deny agents");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1 .0["error"], "Access denied");
    }

    /// Empty content = explicit wipe: allowed, stored empty. The entity
    /// mapper omits empty fields, so verify via hash echo + stored asset.
    #[tokio::test]
    async fn empty_content_is_explicit_wipe() {
        let env = test_env().await;
        let resp = call(
            &env,
            &user_with("user", &[ADMIN_GROUP]),
            Some(&env.agent),
            &env.identity_id,
            body(""),
        )
        .await
        .expect("explicit wipe allowed");
        assert_eq!(resp.0["content_hash"]["new"], sha_hex(""));
        let asset = env
            .state
            .pdt
            .for_instance(Some(&env.agent))
            .get_asset(&env.identity_id, None)
            .await
            .unwrap();
        assert_eq!(asset.content, "", "wipe stored as empty string");
    }

    /// Missing instance header → the unscoped fallback resolves (7e8a57db;
    /// CPO word cb8f70e8, option a): the GET route tolerates header absence,
    /// so the write path no longer 400s on it. Real tier: the seeded identity
    /// lives ONLY in the nested instance DB, so the unscoped lane genuinely
    /// misses → loud 404, never create-on-miss (fail-loud invariant, pinned
    /// condition 2). Mock tier: the process-global store holds the asset, so
    /// the unscoped resolve FINDS it and the write lands — the header-absent
    /// arm of the word itself.
    #[tokio::test]
    async fn missing_instance_header_unscoped_resolve() {
        let env = test_env().await;
        let result = call(
            &env,
            &user_with("admin", &[]),
            None,
            &env.identity_id,
            body(NEW),
        )
        .await;
        if env.real_tier {
            let err = result
                .expect_err("nested-only identity + absent header → unscoped miss → loud 404");
            assert_eq!(err.0, StatusCode::NOT_FOUND);
            assert!(
                err.1 .0["error"]
                    .as_str()
                    .unwrap()
                    .contains("Agent identity not found"),
                "loud message: {}",
                err.1 .0
            );
            // Never create-on-miss: still exactly ONE identity record.
            let idents = env
                .state
                .pdt
                .for_instance(Some(&env.agent))
                .search_by_tag("type", "agent-identity", None)
                .await
                .unwrap();
            assert_eq!(idents.len(), 1, "no identity record was created on miss");
        } else {
            let resp =
                result.expect("mock tier: process-global store resolves the absent-header update");
            assert_eq!(resp.0["content"], NEW, "unscoped resolve wrote in place");
        }
    }

    /// FALLBACK-RESOLVE ACCEPTANCE (7e8a57db; word cb8f70e8, pinned
    /// condition 3): an update whose instance header names a leaf that does
    /// NOT hold the identity must not 404 while GET resolves it — the
    /// scoped miss retries unscoped, the found asset authorizes via its
    /// STORED admin_group, and the write lands in place via the instance
    /// where the asset was found. The GET-200/UPDATE-404 divergence is gone.
    #[tokio::test]
    async fn wrong_instance_header_falls_back_and_writes() {
        let env = test_env().await;
        // Seed the identity in the GLOBAL store (metadata patch without the
        // instance header): the shape where the header-tolerant GET resolves
        // and the old header-required update could not.
        let identity = env
            .state
            .pdt
            .for_instance(None)
            .create_asset(
                CreateAssetRequest {
                    title: "Identity: Global Charter".to_string(),
                    content: Some(OLD.to_string()),
                    tags: Some(vec![CreateTagRequest {
                        category: "type".to_string(),
                        value: "agent-identity".to_string(),
                    }]),
                    auth_context: None,
                },
                None,
            )
            .await
            .expect("global seed");
        let http = reqwest::Client::new();
        let resp = http
            .put(format!("{}/api/assets/{}", env.base, identity.id))
            .json(&serde_json::json!({ "metadata": { "admin_group": ADMIN_GROUP } }))
            .send()
            .await
            .expect("metadata patch");
        assert!(resp.status().is_success(), "global metadata patch");

        // WRONG instance header — a valid-but-different leaf. Real tier:
        // provision it so the scoped fetch deterministically hits an
        // existing-but-empty nested DB (the Roshan shape: wrong leaf, not
        // an unprovisioned one). Mock tier: no tenant routing to provision.
        let wrong_instance = uuid::Uuid::new_v4().to_string();
        if env.real_tier {
            let r = http
                .post(format!(
                    "{}/api/instances/{}/provision",
                    env.base, wrong_instance
                ))
                .send()
                .await
                .expect("provision wrong-instance leaf");
            assert!(r.status().is_success(), "wrong-instance provision");
        }

        let resp = call(
            &env,
            &user_with("user", &[ADMIN_GROUP]),
            Some(&wrong_instance),
            &identity.id,
            body(NEW),
        )
        .await
        .expect("wrong-header update must resolve via the unscoped fallback");
        assert_eq!(resp.0["content"], NEW, "content landed via fallback");
        assert_eq!(
            resp.0["content_hash"]["old"],
            sha_hex(OLD),
            "old hash echoes"
        );

        // The write landed IN PLACE (global store) — no duplicate record.
        let read = env
            .state
            .pdt
            .for_instance(None)
            .get_asset(&identity.id, None)
            .await
            .unwrap();
        assert_eq!(read.content, NEW);
    }

    /// ISOLATION INVARIANT (word cb8f70e8, pinned condition 1): the fallback
    /// path CANNOT widen the boundary — a caller outside the identity's
    /// admin_group is denied by Cedar even when the fallback RESOLVES the
    /// asset. The anchor is the STORED admin_group metadata, never a header.
    #[tokio::test]
    async fn fallback_path_cedar_gate_holds_cross_agent() {
        let env = test_env().await;
        let identity = env
            .state
            .pdt
            .for_instance(None)
            .create_asset(
                CreateAssetRequest {
                    title: "Identity: Global Charter".to_string(),
                    content: Some(OLD.to_string()),
                    tags: Some(vec![CreateTagRequest {
                        category: "type".to_string(),
                        value: "agent-identity".to_string(),
                    }]),
                    auth_context: None,
                },
                None,
            )
            .await
            .expect("global seed");
        let http = reqwest::Client::new();
        let resp = http
            .put(format!("{}/api/assets/{}", env.base, identity.id))
            .json(&serde_json::json!({ "metadata": { "admin_group": ADMIN_GROUP } }))
            .send()
            .await
            .expect("metadata patch");
        assert!(resp.status().is_success(), "global metadata patch");

        // Cross-agent caller + wrong instance header: the fallback RESOLVES
        // the asset (both tiers), and Cedar must still deny the edit.
        let wrong_instance = uuid::Uuid::new_v4().to_string();
        let err = call(
            &env,
            &user_with("agent", &["mem-someoneelse"]),
            Some(&wrong_instance),
            &identity.id,
            body("hijack via fallback"),
        )
        .await
        .expect_err("fallback-found asset must still be Cedar-gated");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1 .0["error"], "Access denied", "Cedar decision");
        let read = env
            .state
            .pdt
            .for_instance(None)
            .get_asset(&identity.id, None)
            .await
            .unwrap();
        assert_eq!(read.content, OLD, "denied write must not land");
    }

    /// Absent header + global-store identity: the unscoped resolve FINDS it
    /// and the write lands — the header-absent arm of the word, exercised
    /// deterministically on BOTH tiers (the old path 400'd here).
    #[tokio::test]
    async fn absent_header_global_identity_writes_unscoped() {
        let env = test_env().await;
        let identity = env
            .state
            .pdt
            .for_instance(None)
            .create_asset(
                CreateAssetRequest {
                    title: "Identity: Global Charter".to_string(),
                    content: Some(OLD.to_string()),
                    tags: Some(vec![CreateTagRequest {
                        category: "type".to_string(),
                        value: "agent-identity".to_string(),
                    }]),
                    auth_context: None,
                },
                None,
            )
            .await
            .expect("global seed");
        let http = reqwest::Client::new();
        let resp = http
            .put(format!("{}/api/assets/{}", env.base, identity.id))
            .json(&serde_json::json!({ "metadata": { "admin_group": ADMIN_GROUP } }))
            .send()
            .await
            .expect("metadata patch");
        assert!(resp.status().is_success(), "global metadata patch");

        let resp = call(
            &env,
            &user_with("user", &[ADMIN_GROUP]),
            None,
            &identity.id,
            body(NEW),
        )
        .await
        .expect("absent header resolves unscoped and writes");
        assert_eq!(resp.0["content"], NEW);
        let read = env
            .state
            .pdt
            .for_instance(None)
            .get_asset(&identity.id, None)
            .await
            .unwrap();
        assert_eq!(read.content, NEW, "write landed in the global store");
    }

    /// Manager-agent bootstrap: role=agent may CREATE a missing identity in
    /// a report agent's home instance (charter provisioning, fame 0.3.2).
    /// This is the exact Farzan→Saman/Ravand/Bonyan charter flow.
    /// Instance is the fixture's provisioned agent home: PDT 52ff15a
    /// (44b13a5f CPO ruling) removed lazy workspace provisioning — the
    /// request path never creates a database; only the explicit
    /// provisioning path does. The IDENTITY is still missing (fresh asset),
    /// which is what the role check exercises.
    #[tokio::test]
    async fn agent_role_creates_missing_identity_allowed() {
        let env = test_env().await;
        let report_instance = env.agent.clone();
        let resp = create_entity_inner(
            &env.state,
            &user_with("agent", &[]),
            None,
            Some(&report_instance),
            "agent-identity",
            serde_json::json!({"title": "Provisioned identity (bootstrap)", "content": NEW}),
            WorkspaceAdmins(None),
        )
        .await
        .expect("manager agent may bootstrap a report identity");
        assert_eq!(resp.0, StatusCode::CREATED);
        assert_eq!(resp.1 .0["content"], NEW);
    }

    /// Tocpi's service principal may bootstrap identity content too
    /// (control-plane provisioning on behalf of the platform).
    /// Instance is the fixture's provisioned agent home (see the agent-role
    /// sibling: PDT 52ff15a removed lazy provisioning; identity stays fresh).
    #[tokio::test]
    async fn service_role_creates_missing_identity_allowed() {
        let env = test_env().await;
        let report_instance = env.agent.clone();
        let resp = create_entity_inner(
            &env.state,
            &user_with("service", &[]),
            None,
            Some(&report_instance),
            "agent-identity",
            serde_json::json!({"title": "Provisioned identity (bootstrap)", "content": NEW}),
            WorkspaceAdmins(None),
        )
        .await
        .expect("service principal may bootstrap identity");
        assert_eq!(resp.0, StatusCode::CREATED);
        assert_eq!(resp.1 .0["content"], NEW);
    }

    /// HOME-INSTANCE RESOLVE (b8aa906b; word cb8f70e8 acceptance case 3,
    /// "with the wrong one" leg): an identity homed at the nested DB keyed by
    /// its OWN id (the real topology — the bridge URL /{agent_id}/sse injects
    /// agent_id as X-Instance-Id, and the identity id IS the agent asset id)
    /// must resolve on a WRONG caller-named instance. The old two-lane
    /// fallback (scoped → unscoped) 404'd here on prod: Roshan's sub-keyed
    /// scoped fetch missed and the global store holds no copy of an
    /// instance-homed identity — the green suite missed it because the
    /// existing fallback test seeds the GLOBAL store. The home lane resolves
    /// it and the write lands IN THE HOME INSTANCE — where the agent's own
    /// GET reads. Real tier only: the home lane needs true nested-DB routing
    /// (the mock tier is process-global; the scoped fetch already resolves
    /// every id there — the wrong_instance sibling covers that shape).
    #[tokio::test]
    async fn wrong_instance_header_resolves_home_instance() {
        let env = test_env().await;
        if !env.real_tier {
            // Mock tier: process-global store — the scoped fetch resolves
            // every id; the home lane never fires (unrepresentable).
            return;
        }

        // Real-topology seed: provision a nested DB keyed by X, then ADOPT an
        // identity asset with id X INTO it — identity id == home DB key, the
        // bridge-URL contract. Adopt custody is platform-admin; the fixture
        // runs AUTH_ENABLED=false + DEV_MODE=true (mock claims role=admin).
        let http = reqwest::Client::new();
        let home = uuid::Uuid::new_v4().to_string();
        let r = http
            .post(format!("{}/api/instances/{}/provision", env.base, home))
            .send()
            .await
            .expect("provision home instance");
        assert!(r.status().is_success(), "home provision");
        let r = http
            .post(format!("{}/api/assets/{}/adopt", env.base, home))
            .header("X-Instance-Id", &home)
            .json(&serde_json::json!({
                "title": "Identity: Home Charter",
                "content": OLD,
                "tags": [
                    {"category": "type", "value": "agent-identity"},
                    {"category": "agent", "value": home}
                ],
                "metadata": {"admin_group": ADMIN_GROUP},
                "provenance": "fame-home-instance-test-20261102T000000Z.db"
            }))
            .send()
            .await
            .expect("adopt home-homed identity");
        assert!(r.status().is_success(), "home adopt: {}", r.status());

        // WRONG instance header — a valid-but-different provisioned leaf
        // (the Roshan shape: his sub passed where the home id was meant).
        let wrong_instance = uuid::Uuid::new_v4().to_string();
        let r = http
            .post(format!(
                "{}/api/instances/{}/provision",
                env.base, wrong_instance
            ))
            .send()
            .await
            .expect("provision wrong-instance leaf");
        assert!(r.status().is_success(), "wrong-instance provision");

        let resp = call(
            &env,
            &user_with("user", &[ADMIN_GROUP]),
            Some(&wrong_instance),
            &home,
            body(NEW),
        )
        .await
        .expect("wrong-header update must resolve via the home-instance lane");
        assert_eq!(resp.0["content"], NEW, "content landed via the home lane");
        assert_eq!(
            resp.0["content_hash"]["old"],
            sha_hex(OLD),
            "old hash echoes"
        );
        assert_eq!(
            resp.0["content_hash"]["new"],
            sha_hex(NEW),
            "new hash echoes"
        );

        // The write landed IN THE HOME INSTANCE — where the agent's own GET
        // resolves — and created no global copy.
        let home_read = env
            .state
            .pdt
            .for_instance(Some(&home))
            .get_asset(&home, None)
            .await
            .expect("home-instance read after write");
        assert_eq!(home_read.content, NEW, "write landed in the home instance");
        assert!(
            env.state
                .pdt
                .for_instance(None)
                .get_asset(&home, None)
                .await
                .is_err(),
            "no global copy: an instance-homed identity stays instance-homed"
        );
    }

    /// WORD INVARIANT 1 on the home lane (b8aa906b): the home-instance
    /// fallback must not widen the isolation boundary — a cross-agent caller
    /// (wrong header, foreign identity homed at its own id) resolves through
    /// the home lane and Cedar must still DENY the edit, anchored on the
    /// STORED admin_group metadata. Real tier only (the home lane needs true
    /// nested-DB routing; the cross-agent sibling covers the global lane on
    /// both tiers).
    #[tokio::test]
    async fn home_instance_fallback_cedar_gate_holds_cross_agent() {
        let env = test_env().await;
        if !env.real_tier {
            return; // home lane unrepresentable on the process-global mock
        }

        let http = reqwest::Client::new();
        let home = uuid::Uuid::new_v4().to_string();
        let r = http
            .post(format!("{}/api/instances/{}/provision", env.base, home))
            .send()
            .await
            .expect("provision home instance");
        assert!(r.status().is_success(), "home provision");
        let r = http
            .post(format!("{}/api/assets/{}/adopt", env.base, home))
            .header("X-Instance-Id", &home)
            .json(&serde_json::json!({
                "title": "Identity: Foreign Home Charter",
                "content": OLD,
                "tags": [
                    {"category": "type", "value": "agent-identity"},
                    {"category": "agent", "value": home}
                ],
                "metadata": {"admin_group": ADMIN_GROUP},
                "provenance": "fame-home-instance-test-20261102T000000Z.db"
            }))
            .send()
            .await
            .expect("adopt home-homed identity");
        assert!(r.status().is_success(), "home adopt: {}", r.status());

        // Cross-agent caller + wrong instance header: the home lane RESOLVES
        // the asset, and Cedar must deny the edit (the word's invariant 1 —
        // the fallback must not widen the isolation boundary).
        let wrong_instance = uuid::Uuid::new_v4().to_string();
        let err = call(
            &env,
            &user_with("agent", &["mem-someoneelse"]),
            Some(&wrong_instance),
            &home,
            body("hijack via home lane"),
        )
        .await
        .expect_err("home-lane-found asset must still be Cedar-gated");
        assert_eq!(err.0, StatusCode::FORBIDDEN, "Cedar decision");
        assert_eq!(err.1 .0["error"], "Access denied", "Cedar decision body");
        let read = env
            .state
            .pdt
            .for_instance(Some(&home))
            .get_asset(&home, None)
            .await
            .unwrap();
        assert_eq!(read.content, OLD, "denied write must not land");
    }
}

// ---------------------------------------------------------------------------
// Tests — search cursor pagination (issue b3209637)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod list_limit_tests {
    use super::*;
    use serde_json::json;

    fn entity_with_updated_at(id: &str, updated_at: &str) -> Value {
        json!({"id": id, "title": format!("t-{id}"), "updated_at": updated_at})
    }

    #[test]
    fn default_bound_applies_when_limit_unset() {
        // The owner-measured pain: a naive list call must NEVER return an
        // unbounded store. 25 entities, no limit param → 20 rows.
        let entities: Vec<Value> = (0..25)
            .map(|i| entity_with_updated_at(&format!("e{i}"), "2026-10-24T13:00:00Z"))
            .collect();
        let (page, total, returned) = apply_limit(entities, None);
        assert_eq!(
            total, 25,
            "total is the TRUE store count, never the page count"
        );
        assert_eq!(
            returned, DEFAULT_LIST_LIMIT,
            "the default bound applies when limit is unset"
        );
        assert_eq!(page.len(), DEFAULT_LIST_LIMIT);
    }

    #[test]
    fn limit_override_extends_the_bound() {
        let entities: Vec<Value> = (0..25)
            .map(|i| entity_with_updated_at(&format!("e{i}"), "2026-10-24T13:00:00Z"))
            .collect();
        let (page, total, returned) = apply_limit(entities, Some(25));
        assert_eq!(total, 25);
        assert_eq!(
            returned, 25,
            "a deliberate full inventory passes a larger limit"
        );
        assert_eq!(page.len(), 25);
    }

    #[test]
    fn bounded_page_keeps_the_newest_rows() {
        // Pre-sorted newest-first (the handler sorts before the cut).
        let entities = vec![
            entity_with_updated_at("newest", "2026-10-24T13:00:00Z"),
            entity_with_updated_at("mid", "2026-10-24T12:00:00Z"),
            entity_with_updated_at("oldest", "2026-10-24T11:00:00Z"),
        ];
        let (page, total, returned) = apply_limit(entities, Some(2));
        assert_eq!(total, 3);
        assert_eq!(returned, 2);
        assert_eq!(
            page[0]["id"], "newest",
            "the bounded page keeps the NEWEST rows — the sort happens before the cut"
        );
    }

    #[test]
    fn limit_above_store_size_returns_everything() {
        let entities = vec![entity_with_updated_at("a", "2026-10-24T13:00:00Z")];
        let (page, total, returned) = apply_limit(entities, Some(50));
        assert_eq!(total, 1);
        assert_eq!(returned, 1);
        assert_eq!(page.len(), 1, "limit above the store returns all rows");
    }

    #[test]
    fn zero_limit_treated_as_unset_default_bound_applies() {
        // Issue 6dc65262, CPO ruling 2026-11-01 (treat-as-unset, not 422):
        // limit=0 arrives by the caller's accidental null→0 coercion —
        // Some(0) behaves exactly like None: the default bound + the honest
        // total. The old empty-page-with-total shape was the lying-absence
        // tell (entities=[] with total>0); the branch pins it shut.
        let entities: Vec<Value> = (0..25)
            .map(|i| entity_with_updated_at(&format!("e{i}"), "2026-10-24T13:00:00Z"))
            .collect();
        let (page, total, returned) = apply_limit(entities, Some(0));
        assert_eq!(total, 25, "the total never lies");
        assert_eq!(
            returned, DEFAULT_LIST_LIMIT,
            "limit=0 ≡ unset: the default bound applies"
        );
        assert_eq!(page.len(), DEFAULT_LIST_LIMIT);
    }
}

#[cfg(test)]
mod slim_row_tests {
    use super::*;
    use serde_json::json;

    fn full_row() -> Value {
        json!({
            "id": "mem-1",
            "title": "a session title",
            "status": "active",
            "created_at": "2026-10-24T10:00:00.123456789+00:00",
            "updated_at": "2026-10-24T13:43:50.507462938+00:00",
            "consolidated": "false",
            "outcome": "success",
            "source": "agent-derived"
        })
    }

    #[test]
    fn slim_row_keeps_id_title_status_and_short_updated_at() {
        let slim = slim_list_row(full_row());
        assert_eq!(slim.get("id").and_then(|v| v.as_str()), Some("mem-1"));
        assert_eq!(
            slim.get("title").and_then(|v| v.as_str()),
            Some("a session title")
        );
        assert_eq!(slim.get("status").and_then(|v| v.as_str()), Some("active"));
        assert_eq!(
            slim.get("updated_at").and_then(|v| v.as_str()),
            Some("2026-10-24T13:43Z"),
            "updated_at is minute-precision UTC — the freshness signal stays"
        );
    }

    #[test]
    fn slim_row_drops_created_at_and_family_metadata() {
        let slim = slim_list_row(full_row());
        assert!(
            slim.get("created_at").is_none(),
            "birth-stamps are GET territory"
        );
        assert!(slim.get("consolidated").is_none());
        assert!(slim.get("outcome").is_none());
        assert!(slim.get("source").is_none());
    }

    #[test]
    fn slim_row_never_carries_content() {
        let mut row = full_row();
        row["content"] = json!("a full memory body");
        let slim = slim_list_row(row);
        assert!(
            slim.get("content").is_none(),
            "content is GET-by-id only, both shapes"
        );
    }

    #[test]
    fn slim_title_truncates_at_80_with_marker() {
        let mut row = full_row();
        row["title"] = json!("x".repeat(300));
        let slim = slim_list_row(row);
        let title = slim.get("title").and_then(|t| t.as_str()).unwrap();
        assert_eq!(
            title.chars().count(),
            SLIM_LIST_TITLE_MAX_CHARS + 1,
            "80 chars + the … marker — the cut is marked, never silent"
        );
        assert!(title.ends_with('…'));
    }

    #[test]
    fn short_timestamp_converts_non_utc_to_utc() {
        // +03:00 offset: 16:43 local == 13:43 UTC — the Z label must be true.
        assert_eq!(
            short_timestamp("2026-10-24T16:43:50.507462938+03:00"),
            "2026-10-24T13:43Z",
            "a non-UTC offset is converted, never mislabeled"
        );
    }

    #[test]
    fn short_timestamp_passes_malformed_through_unchanged() {
        assert_eq!(
            short_timestamp("not-a-timestamp"),
            "not-a-timestamp",
            "never lie about time — unparseable stays verbatim"
        );
    }
}

#[cfg(test)]
mod search_pagination_tests {
    //! Cursor pagination: search_by_tag_paged walks PDT's keyset cursor
    //! until the store is exhausted — no bounded window, no silent eviction
    //! of the oldest records. TWO BACKEND TIERS, same harness as
    //! identity_content_tests (real-pdt sibling binary / in-process mock
    //! speaking the same wire).

    use crate::pdt::{CreateAssetRequest, CreateTagRequest, PdtClient};

    async fn pagination_env() -> (String, Option<super::identity_content_tests::PdtProc>) {
        match super::identity_content_tests::prebuilt_pdt_bin() {
            Some(bin) => {
                let (base, proc) = super::identity_content_tests::spawn_real_pdt(bin).await;
                (base, Some(proc))
            }
            None => {
                eprintln!(
                    "search_pagination_tests: backend = mock-pdt (prebuilt pdt binary not found; \
                     build ../pdt with `cargo build --no-default-features --features \
                     sqlite-backend` to run the real tier)"
                );
                (super::identity_content_tests::spawn_mock_pdt().await, None)
            }
        }
    }

    /// Page size 2 over 3 matching docs: the paged walk accumulates ALL of
    /// them across 2 pages — the single-page window would have silently
    /// evicted the third (the b3209637 defect).
    #[tokio::test]
    async fn paged_search_walks_the_cursor_to_exhaustion() {
        let (base, _proc) = pagination_env().await;
        let pdt = PdtClient::new(&base);

        for i in 0..3 {
            pdt.create_asset(
                CreateAssetRequest {
                    title: format!("Cursor Page Doc {i}"),
                    content: Some("pagination body".to_string()),
                    tags: Some(vec![CreateTagRequest {
                        category: "type".to_string(),
                        value: "cursor-doc".to_string(),
                    }]),
                    auth_context: None,
                },
                None,
            )
            .await
            .expect("seed asset");
        }

        let all = pdt
            .search_by_tag_paged("type", "cursor-doc", None, None, 2)
            .await
            .expect("paged search succeeds");
        assert_eq!(
            all.len(),
            3,
            "pagination accumulates the full store — no silent eviction"
        );

        // The default page-size path (1000) stays a single page here.
        let single = pdt
            .search_by_tag("type", "cursor-doc", None)
            .await
            .expect("default search succeeds");
        assert_eq!(single.len(), 3);

        // Birth-stamps flow (pdt v0.3.10): search results carry created_at.
        assert!(
            all.iter().any(|r| r.created_at.is_some()),
            "search results carry created_at (pdt v0.3.10)"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests — get_entity_inner absence/failure discrimination (issue 0473c444)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod get_discrimination_tests {
    use super::*;
    use crate::pdt::PdtClient;
    use std::sync::Arc;

    /// Minimal AppState over the mock PDT (same tier as identity tests).
    /// No authorizer: get_entity_inner does its type-guard without Cedar,
    /// and the fixtures carry valid memory tags.
    async fn state_against(mock_base: &str) -> AppState {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("entities");
        let entity_configs: Vec<_> =
            crate::entity_config::load_entity_configs(dir.to_str().unwrap())
                .into_iter()
                .map(Arc::new)
                .collect();
        let config: crate::config::Config = toml::from_str(&format!(
            "host = '127.0.0.1'\nport = 0\npdt_url = '{mock_base}'"
        ))
        .expect("minimal test config parses");
        AppState {
            config: Arc::new(config),
            pdt: Arc::new(PdtClient::new(mock_base)),
            authorizer: None,
            entity_configs,
        }
    }

    /// A structurally valid asset whose optional fields are null (the
    /// 1db97da3 class) must READ BACK as the entity — never 404.
    #[tokio::test]
    async fn degenerate_payload_reads_as_entity_not_404() {
        let base = super::identity_content_tests::spawn_mock_pdt().await;
        let state = state_against(&base).await;
        let result = get_entity_inner(
            &state,
            None,
            None,
            "procedural-memory",
            super::identity_content_tests::DEGENERATE_ID,
        )
        .await;
        match result {
            Ok(Json(entity)) => {
                assert_eq!(entity["id"], super::identity_content_tests::DEGENERATE_ID);
                assert_eq!(entity["title"], "Degenerate");
            }
            Err((status, body)) => {
                panic!("degenerate payload must decode, got {}: {}", status, body.0)
            }
        }
    }

    /// A true PDT 404 stays a 404 — absence must remain distinguishable.
    #[tokio::test]
    async fn true_absence_is_404() {
        let base = super::identity_content_tests::spawn_mock_pdt().await;
        let state = state_against(&base).await;
        let result = get_entity_inner(
            &state,
            None,
            None,
            "procedural-memory",
            super::identity_content_tests::ABSENT_ID,
        )
        .await;
        match result {
            Err((status, _)) => assert_eq!(status, StatusCode::NOT_FOUND),
            Ok(_) => panic!("absent asset must not resolve"),
        }
    }

    /// A malformed (non-UUID) id is a CALLER transcription error — 422
    /// validation, never 404-absent (issue 91ef0f8b: an 8-char prefix read
    /// as 404 while the full-UUID asset existed).
    #[tokio::test]
    async fn malformed_id_is_422_not_404() {
        let base = super::identity_content_tests::spawn_mock_pdt().await;
        let state = state_against(&base).await;
        let result = get_entity_inner(&state, None, None, "procedural-memory", "0371cf81").await;
        match result {
            Err((status, body)) => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
                let msg = body.0["error"].as_str().unwrap_or_default();
                assert!(
                    msg.contains("Malformed"),
                    "422 body names the malformation, got: {msg}"
                );
                assert_eq!(body.0["got"], "0371cf81", "body echoes the bad id");
            }
            Ok(_) => panic!("malformed id must not resolve as an entity"),
        }
    }

    /// Transport/decode garbage is a LOUD 500, never a masked 404.
    #[tokio::test]
    async fn garbage_payload_is_500_not_404() {
        let base = super::identity_content_tests::spawn_mock_pdt().await;
        let state = state_against(&base).await;
        let result = get_entity_inner(
            &state,
            None,
            None,
            "procedural-memory",
            super::identity_content_tests::GARBAGE_ID,
        )
        .await;
        match result {
            Err((status, body)) => {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                let msg = body.0["error"].as_str().unwrap_or_default();
                assert!(!msg.is_empty(), "500 body must carry the failure reason");
            }
            Ok(_) => panic!("garbage payload must not resolve as an entity"),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests — attached_to filter fail-loud guard (issue 9ca7811f)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod attached_to_filter_tests {
    //! The attached_to list filter is a RELATION filter: it matches assets
    //! linked to the target by a DECLARED relation field. Fame's served set
    //! (three memory families + agent-identity) declares NO relation fields,
    //! so the old filter returned a silent 200-empty for EVERY key on EVERY
    //! list endpoint while the spec advertised the param (9ca7811f,
    //! reproduced 2026-11-07: attached_to=<id> → 200/total=0 against a
    //! 212-record store). The guard rejects loudly; these tests pin it shut.

    use super::*;
    use crate::pdt::PdtClient;
    use serde_json::json;
    use std::sync::Arc;

    /// Minimal AppState over the mock PDT — same tier pattern as
    /// get_discrimination_tests. The 400 fires BEFORE any PDT call, so the
    /// guard is tier-independent.
    async fn state_against(mock_base: &str) -> AppState {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("entities");
        let entity_configs: Vec<_> =
            crate::entity_config::load_entity_configs(dir.to_str().unwrap())
                .into_iter()
                .map(Arc::new)
                .collect();
        let config: crate::config::Config = toml::from_str(&format!(
            "host = '127.0.0.1'\nport = 0\npdt_url = '{mock_base}'"
        ))
        .expect("minimal test config parses");
        AppState {
            config: Arc::new(config),
            pdt: Arc::new(PdtClient::new(mock_base)),
            authorizer: None,
            entity_configs,
        }
    }

    /// attached_to on a relation-less type → loud 400 naming the gap, never
    /// a silent 200-empty. ALL FOUR served types are relation-less — the
    /// guard covers every fame list endpoint.
    #[tokio::test]
    async fn attached_to_on_relationless_type_is_loud_400() {
        let base = super::identity_content_tests::spawn_mock_pdt().await;
        let state = state_against(&base).await;

        for slug in [
            "episodic-memory",
            "semantic-memory",
            "procedural-memory",
            "agent-identity",
        ] {
            let query = ListEntitiesQuery {
                status: None,
                attached_to: Some("5775da9e-a60d-4fb0-aaf2-3edc3c5b2c77".to_string()),
                limit: None,
                verbose: None,
            };
            let err = list_entities_inner(&state, None, None, slug, &query)
                .await
                .expect_err(&format!(
                    "{slug}: attached_to on a relation-less type must 400, not lie empty"
                ));
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "{slug}: loud 400");
            let msg = err.1 .0["error"].as_str().unwrap_or_default();
            assert!(
                msg.contains("attached_to filter not supported"),
                "{slug}: message names the unsupported filter, got: {msg}"
            );
            assert!(
                msg.contains("no relation fields"),
                "{slug}: message names the root cause, got: {msg}"
            );
        }
    }

    /// Control: the same list WITHOUT attached_to still serves — the 400 is
    /// attached_to-specific, not a blanket list regression.
    #[tokio::test]
    async fn list_without_attached_to_still_serves() {
        let base = super::identity_content_tests::spawn_mock_pdt().await;
        let state = state_against(&base).await;

        let query = ListEntitiesQuery {
            status: None,
            attached_to: None,
            limit: None,
            verbose: None,
        };
        let resp = list_entities_inner(&state, None, None, "episodic-memory", &query)
            .await
            .expect("unfiltered list must serve");
        assert_eq!(resp.0["total"], json!(0), "empty mock store, honest total");
        assert_eq!(resp.0["returned"], json!(0));
    }
}
