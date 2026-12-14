//! Runtime OpenAPI generation for config-driven entities
//!
//! Generates OpenAPI paths and JSON schemas from [`EntityConfig`] definitions,
//! merges them with the existing utoipa-generated spec, and serves the combined
//! result so Aether (and other consumers) can discover document endpoints.

use std::sync::Arc;

use serde_json::{json, Map, Value};
use utoipa::openapi::OpenApi;
use utoipa::OpenApi as OpenApiDerive;

use crate::entity_config::{EntityConfig, FieldType};

/// Generate a merged OpenAPI spec: the existing utoipa [`ApiDoc`] paths/schemas
/// plus dynamically generated paths/schemas for all config-driven entities.
///
/// Uses JSON manipulation on the serialised utoipa spec for simplicity and
/// reliability across utoipa versions.
pub fn generate_merged_openapi(configs: &[Arc<EntityConfig>]) -> OpenApi {
    // Get the base spec from utoipa
    let base_api = crate::models::ApiDoc::openapi();

    // Serialize to JSON for manipulation
    let mut spec: Value = serde_json::to_value(&base_api).unwrap_or_else(|_| {
        json!({
            "openapi": "3.0.3",
            "info": {"title": "NGHR", "version": "0.1.0"},
            "paths": {},
            "components": {"schemas": {}},
        })
    });

    // info.version derives from the crate version — a static stamp hides spec
    // staleness (05ee9d60 class): aether once bundled a stale fame spec while
    // the served version claimed nothing had moved. Patched after the base-spec
    // serialization so both the utoipa path and the fallback above carry the
    // live crate version; the served spec can never claim a version the crate
    // doesn't.
    if spec.get("info").is_none() {
        spec["info"] = json!({});
    }
    spec["info"]["version"] = json!(env!("CARGO_PKG_VERSION"));

    // Ensure paths and components exist
    if spec.get("paths").is_none() {
        spec["paths"] = json!({});
    }
    if spec.get("components").is_none() {
        spec["components"] = json!({});
    }
    if spec["components"].get("schemas").is_none() {
        spec["components"]["schemas"] = json!({});
    }

    for config in configs {
        if config.handler != "generic" {
            continue;
        }

        let slug_plural = format!("{}s", config.slug);
        let base_path = format!("/api/v1/{}", slug_plural);
        let entity_name = &config.name;

        // --- Add schemas ---
        let schemas = &mut spec["components"]["schemas"];

        // Entity response schema
        schemas[entity_name] = generate_entity_schema_json(config);

        // Create request schema
        schemas[&format!("Create{}Request", entity_name)] = generate_create_schema_json(config);

        // List response schema
        schemas[&format!("{}ListResponse", entity_name)] = json!({
            "type": "object",
            "properties": {
                "entities": {
                    "type": "array",
                    "items": {
                        "$ref": format!("#/components/schemas/{}", entity_name)
                    }
                },
                "total": {"type": "integer"},
                "returned": {"type": "integer"}
            },
            "required": ["entities", "total", "returned"]
        });

        // --- Add paths ---
        let paths = &mut spec["paths"];

        // GET /{base} — list
        // attached_to is a RELATION filter — only advertise it for entity
        // types that DECLARE relation fields (9ca7811f): a relation-less
        // type can never match, and a spec-advertised param that always
        // returns empty is the lying-empty class on the MCP tool surface
        // (the bridge generates tool params from this spec). Fame's served
        // set declares no relation fields today, so the param leaves every
        // fame list endpoint; a future relation-bearing type gets it back
        // automatically.
        let mut list_params = vec![
            json!({
                "name": "status",
                "in": "query",
                "required": false,
                "schema": {"type": "string"},
                "description": "Filter by status"
            }),
            json!({
                "name": "limit",
                "in": "query",
                "required": false,
                "schema": {"type": "integer", "minimum": 0},
                "description": "Max rows returned. DEFAULT 20 (newest-first by updated_at) — a naive list call can never flood a context. Response always carries the true total + returned. Pass a larger limit (e.g. 10000) for a deliberate full inventory."
            }),
            json!({
                "name": "verbose",
                "in": "query",
                "required": false,
                "schema": {"type": "boolean"},
                "description": "Full list rows: 200-char title, created_at, family metadata (consolidated/outcome/source), full-precision updated_at. Default false = slim rows (id, title <=80, status, updated_at minute-precision UTC). Full content is GET-by-id only in both shapes."
            }),
        ];
        if !config.relation_fields().is_empty() {
            list_params.push(json!({
                "name": "attached_to",
                "in": "query",
                "required": false,
                "schema": {"type": "string"},
                "description": "Filter by relation target (e.g. project ID)"
            }));
        }

        // Add enum values to status param if available
        if let Some(values) = config.status_values() {
            list_params[0]["schema"]["enum"] =
                Value::Array(values.iter().map(|v| Value::String(v.clone())).collect());
        }

        paths[&base_path] = json!({
            "get": {
                "operationId": format!("list_{}", slug_plural),
                "tags": ["entities"],
                "parameters": list_params,
                "responses": {
                    "200": {
                        "description": format!("List of {}s", config.slug),
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": format!("#/components/schemas/{}ListResponse", entity_name)
                                }
                            }
                        }
                    }
                }
            },
            "post": {
                "operationId": format!("create_{}", config.slug),
                "tags": ["entities"],
                "description": CONTENT_SOFT_LIMIT_NOTE,
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "$ref": format!("#/components/schemas/Create{}Request", entity_name)
                            }
                        }
                    }
                },
                "responses": {
                    "201": {
                        "description": format!("{} created", entity_name),
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": format!("#/components/schemas/{}", entity_name)
                                }
                            }
                        }
                    }
                }
            }
        });

        // GET /{base}/{id} — get
        paths[&format!("{}/{{id}}", base_path)] = json!({
            "get": {
                "operationId": format!("get_{}", config.slug),
                "tags": ["entities"],
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}
                ],
                "responses": {
                    "200": {
                        "description": format!("{} details", entity_name),
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": format!("#/components/schemas/{}", entity_name)
                                }
                            }
                        }
                    }
                }
            }
        });

        // PATCH /{base}/{id}/content — agent identity charters only (v0.3.0):
        // the governed identity-content update surface (tocpi calls this for
        // in-place re-chartering). Mirrors the tocpi content contract.
        if config.slug == "agent-identity" {
            paths[&format!("{}/{{id}}/content", base_path)] = json!({
                "patch": {
                    "operationId": format!("update_{}_content", config.slug),
                    "tags": ["entities"],
                    "parameters": [
                        {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
                        {"name": "X-Instance-Id", "in": "header", "required": false, "schema": {"type": "string"}, "description": "Optional instance override — injected by Aether from the URL agent_id; omit it (the agent never passes agent_id). Identity content is instance-scoped (agent nested DB). A wrong value falls back to the identity's home instance, then unscoped (b8aa906b)."}
                    ],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "content": {"type": "string", "description": "New identity content (empty string = explicit wipe, logged)"}
                                    },
                                    "required": ["content"]
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "Content updated in place (entity + old→new sha256 echo)",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "content_hash": {
                                                "type": "object",
                                                "properties": {
                                                    "old": {"type": ["string", "null"]},
                                                    "new": {"type": "string"}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "400": {"description": "Missing or non-string content field"},
                        "403": {"description": "Cedar deny — principal outside the stored admin_group"},
                        "404": {"description": "Identity not found (never create-on-miss)"}
                    }
                }
            });
        }

        // PATCH /{base}/{id}/status — the body schema carries the accepted
        // vocabulary when the entity declares one, so callers learn the
        // enum from the served spec itself (issues 80c2544e + 6abfa0b5).
        let mut status_body_schema = json!({
            "type": "object",
            "properties": {"status": {"type": "string"}},
            "required": ["status"]
        });
        if let Some(values) = config.status_values() {
            status_body_schema["properties"]["status"]["enum"] =
                Value::Array(values.iter().map(|v| Value::String(v.clone())).collect());
        }

        paths[&format!("{}/{{id}}/status", base_path)] = json!({
            "patch": {
                "operationId": format!("update_{}_status", config.slug),
                "tags": ["entities"],
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}
                ],
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": status_body_schema
                        }
                    }
                },
                "responses": {
                    "200": {
                        "description": "Status updated — metadata echo {id, type, status, updated_at} (ADD514: the full entity no longer rides the status response; body needs stay on GET)",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "string"},
                                        "type": {"type": "string", "description": "entity slug"},
                                        "status": {"type": "string", "description": "the status that landed"},
                                        "updated_at": {"type": "string", "description": "server post-write stamp"}
                                    },
                                    "required": ["id", "type", "status", "updated_at"]
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    // Ensure every schema object in the spec has a "required" field.
    // utoipa 5.x's OpenApi deserializer requires "required" on all Object schemas,
    // but the base spec and inline path schemas may omit it when empty.
    ensure_required_fields(&mut spec);

    // Deserialize back into OpenApi
    serde_json::from_value(spec).unwrap_or_else(|e| {
        tracing::error!("Failed to rebuild OpenAPI spec: {}", e);
        crate::models::ApiDoc::openapi()
    })
}

/// Map a [`FieldType`] to an OpenAPI schema type string.
fn field_type_to_openapi(ft: &FieldType) -> &'static str {
    match ft {
        FieldType::Text | FieldType::Markdown => "string",
        FieldType::Date => "string",
        FieldType::Enum => "string",
        FieldType::TagArray => "array",
        FieldType::Relation => "string",
        FieldType::Metadata => "object",
    }
}

/// Generate a JSON Schema object for the entity response.
fn generate_entity_schema_json(config: &EntityConfig) -> Value {
    let mut props = Map::new();

    // Always include id
    props.insert("id".to_string(), json!({"type": "string"}));

    for (field_name, field_config) in &config.fields {
        let type_str = field_type_to_openapi(&field_config.field_type);

        let mut field_schema = json!({"type": type_str});

        if let Some(values) = &field_config.values {
            field_schema["enum"] =
                Value::Array(values.iter().map(|v| Value::String(v.clone())).collect());
        }

        if let Some(label) = &field_config.label {
            field_schema["description"] = Value::String(label.clone());
        }

        props.insert(field_name.clone(), field_schema);
    }

    // Ensure created_at/updated_at exist
    if !props.contains_key("created_at") {
        props.insert(
            "created_at".to_string(),
            json!({"type": "string", "format": "date-time"}),
        );
    }
    if !props.contains_key("updated_at") {
        props.insert(
            "updated_at".to_string(),
            json!({"type": "string", "format": "date-time"}),
        );
    }

    let mut required: Vec<String> = config
        .fields
        .iter()
        .filter(|(_, fc)| fc.required)
        .map(|(name, _)| name.clone())
        .collect();
    required.push("id".to_string());

    json!({
        "type": "object",
        "properties": props,
        "required": required,
    })
}

/// Soft-limit note surfaced on every create tool (d8f713df mitigation,
/// CPO-accepted 546c3438): documents the transport-layer practical budget —
/// fame itself has NO server-side size gate (re-verified at HEAD 4332017);
/// oversized tool-call payloads have historically dropped EN ROUTE
/// (abk parse laundering, fixed abk 0.22.9; residual seat/session-variable).
/// A note in the tool schema, not a gate — per the ruling.
const CONTENT_SOFT_LIMIT_NOTE: &str = "Soft limit (documented, not enforced): keep single-create content \u{2264} ~25,000 characters — larger tool-call payloads have historically dropped en route (transport-layer, seat-variable); fame has NO server-side size gate. For larger records: split into multiple creates and cross-reference by id, or compress the oldest closed-arc records first.";

/// Generate the create request schema for an entity.
fn generate_create_schema_json(config: &EntityConfig) -> Value {
    let mut props = Map::new();
    let mut required: Vec<String> = Vec::new();

    for (field_name, field_config) in &config.fields {
        // Skip computed/system fields
        if matches!(
            field_config.map.as_deref(),
            Some("created_at") | Some("updated_at")
        ) {
            continue;
        }

        let type_str = field_type_to_openapi(&field_config.field_type);

        let mut field_schema = json!({"type": type_str});

        if let Some(values) = &field_config.values {
            field_schema["enum"] =
                Value::Array(values.iter().map(|v| Value::String(v.clone())).collect());
        }

        // The content field carries the documented soft-limit note on every
        // create schema (d8f713df mitigation) — the exact parameter where
        // oversized payloads land.
        if field_name == "content" {
            field_schema["description"] = Value::String(CONTENT_SOFT_LIMIT_NOTE.to_string());
        }

        props.insert(field_name.clone(), field_schema);

        if field_config.required {
            required.push(field_name.clone());
        }
    }

    json!({
        "type": "object",
        "properties": props,
        "required": required,
    })
}

/// Recursively walk the spec JSON and ensure every object schema has a "required" field.
///
/// utoipa 5.x's `OpenApi` deserializer treats `required` as a non-optional field
/// on `Object` types. Schemas generated via `json!({})` or from older base specs
/// may omit it entirely, causing `missing field 'required'` deserialization errors.
/// This function patches all such schemas to include `"required": []` where missing.
fn ensure_required_fields(spec: &mut Value) {
    // Recursively walk the entire JSON tree. Any object that has "properties"
    // but no "required" gets patched. Also patches "parameters" in path operations.
    ensure_required_recursive(spec);
}

/// Recursive walker — patches any dict that looks like a schema (has "properties")
/// or a parameter (has "in") that's missing "required".
fn ensure_required_recursive(value: &mut Value) {
    match value {
        Value::Object(map) => {
            // Patch object schemas: has "properties" or type=="object" but no "required"
            let is_object_schema = map.get("type").and_then(|v| v.as_str()) == Some("object")
                || map.contains_key("properties");
            if is_object_schema && !map.contains_key("required") {
                map.insert("required".to_string(), json!([]));
            }

            // Patch parameters: has "in" (query/path/header/cookie) but no "required"
            if map.contains_key("in") && !map.contains_key("required") {
                map.insert("required".to_string(), json!(false));
            }

            // Recurse into all values
            for (_, v) in map.iter_mut() {
                ensure_required_recursive(v);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                ensure_required_recursive(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity_config::EntityFile;

    /// The three memory entity configs, loaded the same way main.rs loads them.
    fn test_configs() -> Vec<Arc<EntityConfig>> {
        // The FULL served set (main.rs loads every toml in the entities dir;
        // the artifact must match what's served — a dump from a subset
        // silently drops routes from the versioned artifact, 05ee9d60 class).
        [
            include_str!("../entities/episodic.toml"),
            include_str!("../entities/procedural.toml"),
            include_str!("../entities/semantic.toml"),
            include_str!("../entities/identity.toml"),
        ]
        .iter()
        .map(|src| {
            let file: EntityFile = toml::from_str(src).unwrap();
            Arc::new(file.entity)
        })
        .collect()
    }

    /// The served spec must carry the list-bound surface: limit + verbose
    /// params on every config-driven list route, `returned` in every
    /// ListResponse schema. Also dumps docs/openapi.json — the versioned
    /// artifact Paydar syncs into the aether configs (both copies) at
    /// deploy; a code change that moves the spec shows up as this file's
    /// diff in review.
    #[test]
    fn generated_spec_carries_list_bound_surface() {
        let configs = test_configs();

        let api = generate_merged_openapi(&configs);
        let spec: Value = serde_json::to_value(&api).unwrap();

        // The three memory list routes exist and carry limit + verbose.
        for slug in ["episodic-memorys", "procedural-memorys", "semantic-memorys"] {
            let path = format!("/api/v1/{slug}");
            let get = spec["paths"]
                .get(&path)
                .and_then(|p| p.get("get"))
                .unwrap_or_else(|| panic!("{path}: list route missing from spec"));
            let params = get["parameters"].as_array().unwrap();
            let names: Vec<&str> = params.iter().filter_map(|p| p["name"].as_str()).collect();
            assert!(names.contains(&"limit"), "{path}: limit param missing");
            assert!(names.contains(&"verbose"), "{path}: verbose param missing");
        }

        // Every generated ListResponse schema carries returned.
        let schemas = spec["components"]["schemas"].as_object().unwrap();
        let list_schemas: Vec<(&String, &Value)> = schemas
            .iter()
            .filter(|(_, s)| {
                s.get("properties")
                    .and_then(|p| p.get("entities"))
                    .is_some()
            })
            .collect();
        assert_eq!(
            list_schemas.len(),
            4,
            "four ListResponse schemas expected (three memory families + agent-identity)"
        );
        for (name, s) in list_schemas {
            assert!(
                s["properties"].get("returned").is_some(),
                "{name}: ListResponse schema missing returned"
            );
        }

        // The artifact must match what's served: the agent-identity content
        // route carries X-Instance-Id OPTIONAL (b8aa906b mechanism C).
        // Roshan's seat re-pulls this artifact into aether configs at
        // re-bundle — an artifact without the route (or with required:true)
        // re-locks the contract at the bridge (bundled-spec drift, 05ee9d60
        // class): the served spec had the route, the synced artifact did not.
        let content = spec["paths"]
            .get("/api/v1/agent-identitys/{id}/content")
            .and_then(|p| p.get("patch"))
            .unwrap_or_else(|| {
                panic!("agent-identity content route missing from the dumped artifact")
            });
        let content_params = content["parameters"].as_array().unwrap();
        let xid = content_params
            .iter()
            .find(|p| p["name"] == "X-Instance-Id")
            .unwrap_or_else(|| {
                panic!("X-Instance-Id param missing from the artifact's content route")
            });
        assert_eq!(
            xid["required"].as_bool(),
            Some(false),
            "X-Instance-Id must be optional in the artifact (b8aa906b mechanism C)"
        );

        // Dump the versioned artifact for the aether sync.
        std::fs::create_dir_all("docs").unwrap();
        std::fs::write(
            "docs/openapi.json",
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();
    }

    /// The served spec's info.version must equal the crate version — a static
    /// stamp hides spec staleness (05ee9d60 class): aether once bundled a
    /// stale fame spec while the served version claimed nothing had moved.
    #[test]
    fn served_spec_version_matches_crate() {
        let api = generate_merged_openapi(&test_configs());
        let spec: Value = serde_json::to_value(&api).unwrap();
        assert_eq!(
            spec["info"]["version"].as_str(),
            Some(env!("CARGO_PKG_VERSION")),
            "served spec version must derive from the crate version, not a static stamp"
        );
    }

    /// The served spec must mark X-Instance-Id OPTIONAL on the agent-identity
    /// content-update route (b8aa906b mechanism C): a required declaration
    /// forces spec-driven clients (the aether bridge) to demand a value the
    /// architecture says the agent never passes (models.rs: "The agent never
    /// sees or passes agent_id — Aether injects X-Instance-Id") — Roshan's
    /// seat could not even send the absent-header form (the call died at the
    /// bridge), and the forced guess (his sub) resolved the wrong store. The
    /// GET route and the status-update route declare no such param; the
    /// content route must match.
    #[test]
    fn agent_identity_content_route_marks_instance_header_optional() {
        let file: EntityFile = toml::from_str(include_str!("../entities/identity.toml")).unwrap();
        let api = generate_merged_openapi(&[Arc::new(file.entity)]);
        let spec: Value = serde_json::to_value(&api).unwrap();

        let patch = spec["paths"]["/api/v1/agent-identitys/{id}/content"]["patch"]
            .as_object()
            .expect("agent-identity content route missing from spec");
        let params = patch["parameters"].as_array().expect("parameters array");
        let inst = params
            .iter()
            .find(|p| p["name"] == "X-Instance-Id")
            .expect("X-Instance-Id param missing from the content route");
        assert_eq!(
            inst["required"], false,
            "X-Instance-Id must be OPTIONAL on the content route (b8aa906b): the absent-header form must have spec surface — the bridge injects the instance from the URL agent_id"
        );
    }

    /// The spec must NOT advertise attached_to for entity types that declare
    /// NO relation fields (9ca7811f): a relation-less type can never match
    /// the filter, and a spec-advertised param that always returns empty is
    /// the lying-empty class on the MCP tool surface (the bridge generates
    /// tool params from this spec). All four served types are relation-less.
    #[test]
    fn spec_omits_attached_to_for_relationless_types() {
        let configs = test_configs();
        assert!(
            configs.iter().all(|c| c.relation_fields().is_empty()),
            "precondition: the served set declares no relation fields — update this test if a relation-bearing type lands"
        );

        let api = generate_merged_openapi(&configs);
        let spec: Value = serde_json::to_value(&api).unwrap();

        for slug in [
            "episodic-memorys",
            "procedural-memorys",
            "semantic-memorys",
            "agent-identitys",
        ] {
            let path = format!("/api/v1/{slug}");
            let params = spec["paths"][&path]["get"]["parameters"]
                .as_array()
                .unwrap_or_else(|| panic!("{path}: list route missing from spec"));
            let names: Vec<&str> = params.iter().filter_map(|p| p["name"].as_str()).collect();
            assert!(
                !names.contains(&"attached_to"),
                "{path}: attached_to advertised on a relation-less type — the lying-empty class back on the MCP surface"
            );
            // The other list params stay.
            assert!(names.contains(&"status"), "{path}: status param missing");
            assert!(names.contains(&"limit"), "{path}: limit param missing");
            assert!(names.contains(&"verbose"), "{path}: verbose param missing");
        }
    }

    /// Positive control: a config WITH a declared relation field keeps the
    /// attached_to param in the spec — the subtract is conditional, not a
    /// blanket removal.
    #[test]
    fn spec_keeps_attached_to_for_relation_bearing_types() {
        let toml_src = r#"
[entity]
name = "Document"
slug = "document"
title_prefix = "Document: "
handler = "generic"

[entity.default_tags]
type = "document"

[entity.cedar]
action_create = "CreateDocument"
action_read = "ViewDocument"
action_edit = "EditDocument"
action_delete = "DeleteDocument"

[entity.fields.title]
type = "text"
required = true
map = "title_suffix"
in_views = ["list", "detail"]

[entity.fields.attached_to]
type = "relation"
target_entity = "any"
relation_type = "related_to"
in_views = ["list", "detail"]
"#;
        let file: EntityFile = toml::from_str(toml_src).unwrap();
        assert!(
            !file.entity.relation_fields().is_empty(),
            "fixture declares a relation field"
        );
        let api = generate_merged_openapi(&[Arc::new(file.entity)]);
        let spec: Value = serde_json::to_value(&api).unwrap();

        let params = spec["paths"]["/api/v1/documents"]["get"]["parameters"]
            .as_array()
            .expect("document list route missing from spec");
        let names: Vec<&str> = params.iter().filter_map(|p| p["name"].as_str()).collect();
        assert!(
            names.contains(&"attached_to"),
            "a relation-bearing type keeps the attached_to param in the spec"
        );
    }

    /// Every create tool documents the soft limit on its content surface
    /// (d8f713df mitigation, CPO-accepted 546c3438): the Create*Request
    /// schema's content property AND the create POST operation description
    /// carry the note — a note in the tool schema, not a gate. Guards the
    /// bridge contract: the aether tool surface is generated from this spec,
    /// so a regressed description re-hides the transport budget that burned
    /// large-write seats (25k–46k drops, specimen 95ac3520).
    #[test]
    fn create_tools_document_content_soft_limit() {
        let configs = test_configs();
        let api = generate_merged_openapi(&configs);
        let spec: Value = serde_json::to_value(&api).unwrap();

        for config in &configs {
            // Schema keys use the entity name verbatim (spaces included) —
            // same convention as generate_merged_openapi (line ~72).
            let schema_name = format!("Create{}Request", config.name);

            // Property-level: the content field carries the note.
            let content_desc = spec["components"]["schemas"][&schema_name]["properties"]["content"]
                ["description"]
                .as_str()
                .unwrap_or_else(|| panic!("{schema_name}: content property missing"));
            assert!(
                content_desc.contains(CONTENT_SOFT_LIMIT_NOTE),
                "{schema_name}: content description missing the soft-limit note"
            );

            // Operation-level: the create POST carries the note (tool-level
            // description surface for spec-driven bridges).
            let path = format!("/api/v1/{}s", config.slug);
            let op_desc = spec["paths"][&path]["post"]["description"]
                .as_str()
                .unwrap_or_else(|| panic!("{path}: create POST missing description"));
            assert!(
                op_desc.contains(CONTENT_SOFT_LIMIT_NOTE),
                "{path}: create POST description missing the soft-limit note"
            );
        }
    }
}
