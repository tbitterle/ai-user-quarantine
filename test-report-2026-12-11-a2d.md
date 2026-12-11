# AI User Quarantine: test report v1.0.1 (2026-12-11)

Release v1.0.1 (tag `v1.0.1`). PDK 1.10, cargo-anypoint 1.9.0, MIN_FLEX_VERSION 1.12.1. Process: research/ai-agents/CLAUDE.md (Rule 1 A2D upstreams only, Rule 2 p4a skills, Rule 3 T1-T10). Changes vs 1.0.0: F6 `registry_loaded` / `registry_rejected`, F5 salt check (docs), X3 empty-list defaults, X4 `config_invalid` + `x-p4a-config-error`, GCL constraints, X5 lint, X6 FAQ.

## Results

| Layer | Scope | Result |
|---|---|---|
| Unit (`cargo test`) | 53 existing + 6 new: u80 registry_loaded (first load, unchanged = nothing, add/remove/change, pseudonymised users), u80b bounded/injection-safe, u81 registry_rejected (oversize, malformed, no entries), u82 config_invalid (field + reason, value never logged), u83 empty-list defaults, w20 header on forwarded and denied responses | **59/59 PASS** |
| Mutation checks | M1 unchanged registry logs, M2 users not pseudonymised, M3 no oversize check, M4 no config error for denyStatus, M5 empty list not defaulted, M6 no header on denial, M7 bad `until` not reported | **7/7 caught** (each fails the named test) |
| Lint (T10) | `cargo fmt --check`; `cargo clippy --all-targets` | **clean, 0 warnings** |
| Managed Omni GW `altura-omnigw-a2a` (A2D mocks MCP / A2A v0.3 / v1.0 / LLM / REST; dev build `ai-user-quarantine-dev` 1.0.1-20261211173245, same code as the tag) | M01-M08, A03/A10, L01-L05, R01-R24 (suite from 2026-12-10) | **47/47 PASS** |
| Local Docker (Flex 1.14.4 Local Mode, project `uq-a2d-local`, same A2D mocks) | same suite | **47/47 PASS** |
| Live registry change (local, A2D REST mock `/registry`) | first load: 1 `registry_loaded` per policy instance (5 instances, 5 lines, workers de-duplicated). Mock changed to add `entra|reg-user2` + `version: v2`: 1 new line per instance with `addedCount 1`, pseudonymised user, `version v2`. Unchanged for 30 s of 5 s polls: no new line. Mock set to malformed JSON: 1 `registry_rejected` (`malformed_json`) per instance, not one per poll; last list kept. Restored | **PASS** |
| Live bad config (managed, api instance) | Platform API refuses a malformed date by pattern (400 `PolicyValidationError`). Valid-by-pattern but invalid values (`until` month 13, `trustedUserHeader` without client IDs): header `x-p4a-config-error: quarantinedUsers[].until,trustedHeaderClientIds` on forwarded and denied responses; `until-user` blocked (fail safe); clean config: no header. Restored | **PASS** |
| Managed registry_loaded in Log Search | The managed instances polled the same mock during the change (v2, malformed, restore). Anypoint Log Search has no API we can call from here; the line is verified in Local Mode `docker logs`. **UI check by Thomas still open** | OPEN |

Oversize (> 4 MB) is proven by unit test u81 only (A2D cannot serve a 4 MB body practically). No non-A2D upstream used: no exception to Rule 1.

## Q2: F5 salt check (UX instance 21355724, policy 10111567)
Set dummy `pseudonymSalt` (`Q2-DUMMY-...`) on the UX instance only.
- API Manager API GET (list and single): **field omitted entirely** (not masked, not clear). Same for the PATCH response.
- Audit Log (`POST /audit/v2/organizations/{org}/query`): the `edit` event has who, time, client IP and a full `configurationData` snapshot (29 keys) **without** the sensitive fields; the dummy value does not appear anywhere in the event.
- The salt was live: the denial reference (`UQ-` + 12 hex of the pseudonym) switched to the HMAC with the dummy salt.
- A PATCH that leaves a sensitive key out keeps the stored value (reset by omission did NOT clear it); sending `""` clears it. Reset done, reference back to the empty-salt value, instance config as before. Result is in the FAQ "Who changed the list?".

## Tommaso checklist (Rule 3)
| # | Result | Evidence |
|---|---|---|
| T1 | PASS | violation only on deny (unchanged; w02, docs Configuration "Policy violations") |
| T2 | PASS | headers first, peek only small JSON POST; R16 280 KB upload, w04c |
| T3 | PASS | `protocol: auto` on all instances, A2A v0.3 + v1.0 suites 10/10 managed + local, w04b |
| T4 | PASS (unchanged since 1.0.0) | See Also lists 4 P4A portal links as in 1.0.0; recheck `lifecycle_status`/`published_at` at submit |
| T5 | PASS | tag v1.0.1 = Cargo.toml = exchange.json; submit scripts pinned to v1.0.1 |
| T6 | PASS | Overview + FAQ position against JWT Validation, Rate Limiting, IP Blocklist, P4A detectors |
| T7 | PASS | Configuration "External calls" (registry, webhook; credentials, timeouts) |
| T8 | PASS | runtime floor 1.12.1, per-replica LocalDataStorage documented |
| T9 | PASS | overview / configuration / examples / faq + justified `security` tab; test gaps stated in FAQ |
| T10 | PASS | fmt clean, clippy 0 warnings |

## Kept / left behind (nothing deleted: auto mode refused the teardown script)
- UX instance 21355724 (policy 1.0.0, unchanged config).
- Created this run, NOT deleted, for Thomas to remove or keep: managed instances 21360577 (MCP + MCP Support removed), 21360582, 21360585, 21360586, 21360587 (labels `altura-ai-user-quarantine-test-*`), each with `ai-user-quarantine-dev` 1.0.1-20261211173245; Exchange assets `ai-user-quarantine` 1.0.1, `ai-user-quarantine-flex` 1.0.1, `ai-user-quarantine-dev` 1.0.1-20261211172732 / -173245, `ai-user-quarantine-flex-dev` two builds (and the earlier mock assets from 2026-12-10).
- A2D REST mock registry scenario restored to its original body. Local compose project stopped.

## Platform findings
- Platform API enforces GCL pattern / minimum / maximum / enum on apply (400 `PolicyValidationError`); date `format` is not enforced (X2), so we added a pattern and keep the code check.
- Local Mode metadata has no API name: `registry_loaded` carries no `api` field there.
- Managed GW caches a policy GAV: a republished 1.0.1 would have kept the old binary, so managed tests used dev builds with fresh versions.
