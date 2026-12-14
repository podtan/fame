# Changelog

All notable changes to Fame are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.23] - 2026-12-14

Hold-local (the ADD514 line, sized on receipt 57cfbe26; rides the train on
the NEXT release word — NOT folded into the 0.3.22 wire).

### Changed

- **Status-update response is a metadata echo** (ADD514, Farzan's product
  ask): `PATCH /api/v1/{slug}/{id}/status` returned the FULL entity
  (content + a per-call relations walk, ≈10–25 KB) — archiving a superseded
  record paid the full body for a status flip, stranding ≈440 records at
  ≈15 archives/session. The response is now `{id, type, status, updated_at}`
  (~120 B) built from the post-write asset PDT already returned; the
  OpenAPI 200 declares the metadata object. Body needs stay on GET
  (GET-WINS). Removes a per-call relations walk server-side. Guard tests
  pin the exact key set (no content/title/relations) and the
  absent-tag fallback (the echo never lies empty).

## [0.3.22] - 2026-12-05

Released on the CPO release word ADD462 (2026-12-05, "THE FAME RELEASE
WORD — GO"): the 7-commit hold-local queue accepted for release as built;
wire execution (push/deploy/publish) rides paydar's storm-gated train.
Evidence base at the word: gate 5/5 green 92/92 ×44+, fame-side canary
GREEN ×7 session-bars, version skew ≡ 0 ×70.

### Fixed
- 401 envelope `retryable` mirrors the pep enrichment classification —
  kills the retryable:true-vs-detail-(retryable=false) self-contradiction
  on terminal 4xx (c5f42fd, f7348414/17286174). Contract per the CPO
  ruling: fame mirrors pep; pep keeps terminal retryable:false for
  userinfo invalid_token (pep CHANGELOG 0.5.14 leg 4). Ships exactly as
  built — no re-review (ADD462).
- PDT 403 View-denial maps to an honest 403 on read paths —
  AssetFetch::Denied, terminal on resolve chains; no more 500-masking of
  authorization denials (ff98cdc, 2bd0993d).
- attached_to filter fails loud on relation-less types instead of serving
  a lying empty list (b7f1e3a, 9ca7811f).
- Identity update boundary: malformed (non-UUID) ids → 422 carrying the
  PDT v0.3.33 MALFORMED_ID envelope; never create-on-miss (21d05f8,
  91ef0f8b convention).
- Plain update_asset_tag POST leg fails loud — mirrors the scoped
  variant's status check (13e621b, latent).

### Changed
- pep lockfile 0.5.16 → 0.5.22 (4332017, PRE-APPROVED d8951550):
  inherits the bounded ResourceServerClient (unbounded-client class
  hardening, 28291868 family). fame imports JwtClaims/cedar/
  ResourceServerClient only — hardening inheritance, not an exposure
  fix. Pin lineage note: the fleet's pep SERVICE pin is FROZEN at source
  b6594f7 (= crates.io 0.5.25); the terminal-4xx classification this
  release mirrors was ruled in pep 0.5.14 and is present in 0.5.22 —
  the lockfile rides as accepted.

### Docs
- Document the ~25k single-write soft limit on create-tool content
  (0f7dd3f, d8f713df mitigation, CPO-accepted 546c3438).

## [0.3.21] - 2026-11-02

### Fixed
- Identity resolve order + optional X-Instance-Id spec (b8aa906b, CPO
  release word 2026-11-02 — word cb8f70e8 acceptance case 3): the word's
  acceptance case 3 pins "update succeeds without a caller-named instance
  or with the wrong one" — the unscoped-only fallback could not satisfy
  the wrong-instance leg for instance-homed identities (the green suite
  missed it: the existing fallback test seeds the GLOBAL store; real
  identities are homed at the nested DB keyed by their own id — the
  bridge-URL contract). Resolve now tries: scoped fetch → HOME-instance
  fetch (id-keyed nested DB, UUID ids only — a non-UUID id cannot key a
  store and would surface as a spurious 500) → unscoped fallback → loud
  404; the home lane runs BEFORE the unscoped fallback so the write lands
  where the agent's own GET resolves. X-Instance-Id is OPTIONAL on the
  content route (required:true contradicted models.rs "the agent never
  passes agent_id — Aether injects"; the absent-header form had no spec
  surface — the call died at the bridge). Guards:
  wrong_instance_header_resolves_home_instance (real-topology shape via
  adopt-by-id), home_instance_fallback_cedar_gate_holds_cross_agent,
  agent_identity_content_route_marks_instance_header_optional. The suite
  pins BOTH identity topologies (instance-homed + global-homed).
- OpenAPI artifact dumps from the full served config set (b8aa906b rider;
  05ee9d60 bundled-spec drift class): docs/openapi.json now generates from
  every entity config loaded at boot (test_configs gained identity.toml —
  main.rs loads every toml in the entities dir): 13 paths (was 9), all
  four agent-identity routes IN the artifact, content route carries
  X-Instance-Id required:false; guard added to
  generated_spec_carries_list_bound_surface (asserts the artifact's
  content route + optional param). The artifact matches what is served;
  re-pulls cannot re-lock the contract at the bridge.

## [0.3.20] - 2026-11-02

### Added
- Server-resolved authz for charter management (3ad59ed3, CPO work order
  2026-11-02 — the resolve_instance_authz equivalent, PDT Phase 1b
  pattern): charter-shaped checks (the resource carries the admin_group
  anchor) resolve the caller's PDT-native group names via
  `GET /api/groups/member/{sub}` and UNION them with the token's groups
  claim into the principal entity's `groups` attribute (deduped + sorted).
  The drain (bf70097a) stops the token's groups claim — the resolved set
  carries `principal.groups`; with the claim present the union is a
  superset of the claims-only behavior (no regression). Resolve failure
  degrades to the token groups (never zero while either source has
  material — union semantics); with both sources empty the policies deny
  fail-closed. Policies and schema UNCHANGED (no schema-change risk to
  the validate_on_load boot path); memory paths pass no resolved set (no
  wire call, identical behavior). Acceptance: charter tests pass with an
  EMPTY groups claim (cedar_charter_server_resolved_groups); no
  regression with the claim present.

### Fixed
- Identity-update instance resolution (7e8a57db, CPO governance word
  cb8f70e8 option a): `update_identity_content_inner` no longer
  hard-requires `X-Instance-Id` — scoped fetch first, on a scoped miss
  unscoped fallback, write in place via the instance where the asset was
  FOUND; true absence (both lanes miss) stays a loud 404, never
  create-on-miss; the 400-on-absent-header is gone (the write path
  mirrors the GET route's tolerance). The Cedar gate anchors on the found
  asset's stored admin_group metadata — unchanged, runs on both paths.
  Three pinned invariants regression-tested on BOTH tiers: isolation
  (cross-agent caller denied 403 even when the fallback resolves; write
  does not land), fail-loud (nested-only identity + absent header → loud
  404, zero duplicates), acceptance (wrong-instance-header update of a
  global-store identity resolves via fallback and lands in place).

## [0.3.19] - 2026-11-01

### Fixed
- Identity status lifecycle born-broken (6315cbf6, CPO governance word
  2026-11-01): `entities/identity.toml` declared NO status field while the
  three memory tomls did — the `?status=` filter matched nothing for every
  value (200-empty while a live identity GET-200s and shows in unfiltered
  lists; 27 own-seat re-probes, reproduces on prod v0.3.17 AND v0.3.18).
  The identity toml now declares the same status lifecycle as the memory
  tomls (enum active/archived, default active, map tag:status); the
  declared default fills absent status tags, so never-statused identities
  project "active" — no backfill needed. Config-test guard extended to pin
  all four entity configs (renamed test_entity_configs_declare_status_
  lifecycle). Acceptance: ?status=active returns the live identities on
  the raw store AND the MCP surface.
- List limit=0 treated as unset (6dc65262, CPO governance word 2026-11-01,
  branch RULED treat-as-unset — not 422): the zero arrives by the caller's
  accidental null→0 coercion (paydar's 0740adf9 origin finding), not a
  deliberate unbounded ask — 422 would punish the coerced caller for
  another layer's bug. Some(0) now behaves exactly like None: the default
  bound + the honest total. Guard updated: zero_limit_treated_as_unset_
  default_bound_applies pins the branch (limit=0 ≡ unset; limit=1..N
  unchanged; the total never lies). The origin fix (the coercion itself)
  rides paydar's 0740adf9 track.

## [0.3.18] - 2026-11-01

### Dependencies
- pep 0.5.15 → 0.5.16 (lock-only, CPO assignment-of-record 2026-11-01
  on 895cbcea): range pin `pep = "0.5"` unchanged; the lock adopts pep
  0.5.16 — per-token issuer fallback bounded by the operator allowlist
  (empty allowlist = byte-identical behavior). Unblocks the issuer
  cut-over's estate arm: podai-issued tokens validate at fame once the
  bumped build deploys. Gate 5/5 green on the bumped tree (73/73).

### Fixed
- Identity-bootstrap tests target the fixture's provisioned agent home
  instance (fc10e25, hold-local 2026-10-31, rides this release): the PDT
  ruling 52ff15a (lazy workspace provisioning removed) invalidated the
  tests' prior assumption; the identity ASSET stays fresh/missing by
  design. Test-only; production birth flow provisions explicitly
  (64481e7b).

## [0.3.17] - 2026-10-28

### Fixed
- PDT error envelopes are surfaced as REAL errors, never masked as
  success entities (563e18fa): a PDT failure body
  (`{"code", "message", "request_id"}`) previously tripped the serde
  decode and surfaced as "missing field `_id`" — the real code, status,
  message, and request_id were lost at the parse layer. The parse layer
  now discriminates the error envelope (both fields required for the
  interpretation; a valid success entity still decodes) and fails loud
  with code + status + message + request_id. Guard:
  `pdt_error_envelope_guard` (5 tests on real `reqwest::Response`s,
  request_ids pinned from the 2026-10-26 baktan WAL window).

### Dependencies
- pep 0.5.13 → 0.5.15 (lock-only, owner-ordered 2026-10-28): range pin
  `pep = "0.5"` unchanged; the lock adopts the two new patch releases.
  Gate 5/5 green on the bumped tree (73/73).

## [0.3.16] - 2026-10-24

### Fixed
- List rows are **slim by default** (owner-directed): a list row is now
  `{id, title(≤80 with "…"), status, updated_at(minute-precision UTC)}` —
  ~195 bytes vs ~422. `created_at`, family metadata
  (consolidated/outcome/source), and the long title are GET-by-id
  territory; `verbose=true` restores the full compact row (200-char
  title, created_at, family metadata, full-precision timestamps).
  Non-UTC timestamps are converted to UTC before the short form — never
  mislabeled; unparseable stamps pass through verbatim.
- List endpoints are **bounded by default** (owner-measured, 2026-10-24):
  a naive list call returned a 380-row store (~66K tokens added on an
  8.9K baseline — a natural-language "ask for less" never reached the
  wire, and opt-in paging can't stop what callers don't opt into). Every
  list response now carries the newest 20 rows by default
  (`DEFAULT_LIST_LIMIT`, matching PDT's own search default), with the
  TRUE `total` + `returned` always present — honest paging, never the
  lying class (b3209637). `limit` is an override for deliberate full
  inventories. The cut happens after the updated_at-DESC sort, so a
  bounded page keeps the newest rows restore rituals actually read.
  Applies to all four generic list surfaces; the OpenAPI spec (and the
  aether-derived MCP tool) carries the `limit` + `verbose` params and
  the `returned` field.

## [0.3.15] - 2026-10-24

### Fixed
- List endpoints are **compact by default** (aed50913, owner-reported):
  one `fame_list_episodic-memorys` call measured 117,277 bytes / ~29K
  tokens on unbounded ledger titles — big-memory agents flooded ~100K
  tokens per list call without reading a single memory. List views now
  carry a **truncated title (200 chars, `…` marks the cut)**; the full
  title + content live only on GET by id. The cut is honest, never
  silent, and the read surface is untouched.
  Guards: `list_title_truncates_at_200_chars`,
  `list_title_short_titles_pass_through_untouched`,
  `detail_view_keeps_full_title`,
  `multibyte_titles_cut_at_char_boundary_never_panic`.

## [0.3.14] - 2026-10-20

### Fixed
- List projections stopped **fabricating `updated_at` into `created_at`**
  (bbb4882c): the true birth-stamp now flows from pdt v0.3.10 search
  results; on older PDT tiers the field is omitted — absent, never a lie.
  Guard: `created_at_projects_true_value_and_never_fabricates`.
- Entity list endpoints are **cursor-paginated** (b3209637): `search_by_tag`
  walks PDT's keyset cursor until exhaustion — the bounded window is gone,
  `total` is the complete matching set, and the oldest records can no longer
  be silently evicted while staying GET-able by id. A 100-page safety cap
  logs loudly if ever hit (a misbehaving backend must not loop the cursor).
  This closes the interim mitigation left open in 0.3.10.
  Guard: `paged_search_walks_the_cursor_to_exhaustion` (two-tier).
- Entity GET **validates id shape at the boundary** (91ef0f8b): malformed
  (non-UUID) ids answer 422 validation error — never 404-absent, which
  masked caller transcription errors as "genuinely missing".
  Guard: `malformed_id_is_422_not_404`.

Gates at ship: build clean; 50/50 tests; fmt clean; warning delta zero.
Rollback pin: v0.3.13 @ 72289e8.

## [0.3.13] - 2026-10-20

### Fixed
- The memory status lifecycle was **write-only** (NGHR issues 80c2544e +
  6abfa0b5): `update_episodic-memory_status` / `update_procedural-memory_status`
  / `update_semantic-memory_status` validated nothing, wrote a `status` tag to
  PDT, returned 200 with `updated_at` bumped — and no surface ever projected
  the tag back. GET/list bodies carried no `status` field and the
  `?status=` filter matched nothing under any value (0 results for
  `archived`, `active`, `Archived` against a 147-entity list). Root cause:
  the three memory entity configs declared no `status` field, so the
  config-driven projection never emitted one while the update endpoint
  wrote it anyway — a write the API accepted and stored unobservably.
- The three memory configs now declare the lifecycle: `status` enum
  (`active` | `archived`, default `active`, mapped to the `status` tag),
  surfaced in list + detail views. Declared field defaults now fill absent
  mapped values in both projection paths, so never-statused memories
  project `active` and the `?status=` filter matches the full set —
  positive AND negative controls hold (an untouched entity is absent from
  the `archived` filter).
- Status validation is now live for memories (invalid values → 400 with
  `allowed_values`), the update response echoes the stored status, and the
  served spec documents the accepted vocabulary on both the list `?status=`
  param and the PATCH body schema.
- The instance-scoped `update_asset_tag` was **post-only** — it never
  removed the existing tag of the same category, so every status update
  ACCUMULATED a duplicate tag while `get_tag` returned the first match:
  the original value won forever and the update was a silent no-op at the
  projection layer (wire-proven 2026-10-20: an update left BOTH `active`
  and `archived` tags and read-back kept showing the old value). The
  update is now delete-then-post on both PDT clients, and every delete/
  post step checks the HTTP status — `send()` alone never raises on
  4xx/5xx, so a discarded failure re-created the duplicate silently.

## [0.3.12] - 2026-10-05

### Fixed
- Status updates on an absent asset reported the opaque reqwest message
  ("error decoding response body") instead of the truth: the instance-tier
  tag-update decoded PDT's final GET response WITHOUT a status check, so a
  PDT 404 (asset absent in the routed store) was parsed as an asset and
  failed as a decode error — misdirecting the 0473c444 investigation for a
  full round. The update path now uses the discriminating fetch: absence is
  a clean 404, everything else stays a loud 500.
- Entity GET absence (PDT 404) now journals slug/id/instance — listed-but-
  unGETable records start from a log line, not a mystery.

## [0.3.11] - 2026-10-04

### Fixed
- A live, correctly-banded memory could read as **404** (GET) and **500
  "error decoding response body"** (status update) while its storage row
  was verifiably intact (NGHR issue 0473c444). Root cause: fame's strict
  `PdtAsset` decode rejected payloads whose optional fields arrived null
  (timestamps, metadata, tag ids, auth sub-fields — the sqlite vs mongo
  storage tiers and older writers differ here), and the GET handler mapped
  EVERY fetch error — including decode failures — to NOT_FOUND, masking
  live data behind a bug.
- `PdtAsset`/`PdtTag`/`AuthContext` decoding is now null-tolerant: null or
  missing optional fields decode to defaults, matching the list tier's
  tolerance (envelope fidelity — the same asset reads the same through
  every surface). Genuinely malformed payloads (missing `_id`, wrong-typed
  `auth_context`) still fail — loudly.
- GET and identity-content paths now distinguish true absence (PDT 404 →
  fame 404) from transport/decode failure (fame 500), and every fetch or
  status-update failure logs loudly at the choke point. The fail-silent
  500 (no journal line) is dead.

## [0.3.10] - 2026-09-25

### Fixed
- Entity list endpoints no longer cap at 100 records (NGHR issue b3209637):
  the tag-search page size is raised to 1000. v0.3.9's fixed window silently
  evicted the oldest records from every list while they stayed GET-able by
  id, and `total` (the returned page count) under-counted — list-based
  consumers could miscount and re-create evicted records.
- This is an interim mitigation, not a complete fix: the window still exists
  in principle (stores past 1000 matching records would truncate again).
  Proper remedy — true-total semantics + cursor pagination — tracked as a
  follow-up.
- Test-code formatting drift fixed (`cargo fmt` clean on the release tree;
  no behavior change).

## [0.3.9] - 2026-09-09

### Added
- `/health` self-reports `{status, service, version}`.
- Crate publish metadata, license files, rewritten README, changelog.

### Security
- Removed internal hostnames from test fixtures and OpenAPI docs (genericized to
  example.com).

## [0.3.8] - 2026-09-07

### Fixed
- Token enrichment failure answers `401` with `WWW-Authenticate` + retryable JSON body
  instead of silently continuing with a role-less principal (which surfaced as lying
  authorization `403`s). Viewer defaults removed from the request path.

## [0.3.7] - 2026-09-02

### Fixed
- Mock-PDT test server persists `auth_context` at create, matching real PDT's wire
  contract — test-green now implies wire-green.

## [0.3.6] - 2026-09-02

### Fixed
- Agent identities are birth-stamped with `auth_context` (team + own `admin_group`) at
  create — the owning agent can read its own charter with zero hand-stamps.

## [0.3.5] - 2026-09-02

### Fixed
- Agent-role `EditAgentIdentity` is resource-scoped: the identity's `admin_group` must be
  in the caller's groups — cross-agent edit deny is now Cedar policy, not an accident.

## [0.3.4] / [0.3.3] / [0.3.2] - 2026-09-01

### Added
- Identity bootstrap-create permitted for agent + service roles (manager agents provision
  reports' charters; tocpi provisions on behalf of the platform).
- Gate guards exercising the real create surface.

## [0.3.1] - 2026-08-31

### Added
- Two-tier test harness: in-process mock PDT (CI default) + real-PDT tier via
  `FAME_IT_PDT_BIN`; self-contained identity suite.

## [0.3.0] - 2026-08-31

### Added
- `PATCH /api/v1/agent-identitys/{id}/content` — governed charter updates with
  fetch-first loud 404, required content (empty = logged wipe), old→new sha256 echo.

## [0.2.0] - 2026-08-23

### Changed
- Workspace-scoped agent identity authorization via stored `admin_group` metadata.

## [0.1.3] - 2026-08-23

### Fixed
- User-role permits for agent-identity CRUD and memory view.

## [0.1.2] - 2026-08-22

### Fixed
- Cedar actually initializes and enforces: empty namespace + attribute-based roles;
  boot fails loudly when `cedar.enabled=true` and init fails (the 0.1.0/0.1.1 fail-open
  bug class — schema never parsed, service booted with zero authorization).
- List/get filter by the entity's full default-tag set, not `type` alone.

## [0.1.1] - 2026-08-12

### Added
- Agent-identity entity — agent charter and self-model as a config-driven entity.

## [0.1.0] - 2026-08-12

### Added
- Initial release: generic TOML-config-driven entity engine over PDT — semantic, episodic,
  and procedural memory per agent, scoped via `X-Instance-Id`, with OIDC auth (pep).

[Unreleased]: https://github.com/Podtan/fame/compare/v0.3.14...HEAD
[0.3.14]: https://github.com/Podtan/fame/compare/v0.3.13...v0.3.14
[0.3.13]: https://github.com/Podtan/fame/compare/v0.3.12...v0.3.13
[0.3.12]: https://github.com/Podtan/fame/compare/v0.3.11...v0.3.12
[0.3.11]: https://github.com/Podtan/fame/compare/v0.3.10...v0.3.11
[0.3.10]: https://github.com/Podtan/fame/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Podtan/fame/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Podtan/fame/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Podtan/fame/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Podtan/fame/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Podtan/fame/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Podtan/fame/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Podtan/fame/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Podtan/fame/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Podtan/fame/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Podtan/fame/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Podtan/fame/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/Podtan/fame/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Podtan/fame/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Podtan/fame/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Podtan/fame/releases/tag/v0.1.0
