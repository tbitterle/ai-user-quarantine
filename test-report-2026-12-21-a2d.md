# AI User Quarantine 1.0.2: release test gate X8 (2026-12-21)

**Policy:** `ai-user-quarantine` / `ai-user-quarantine-flex` **1.0.2** (Exchange, already published; not republished). Branch `hardening-2026-12-14`, HEAD `17875bd` (code unchanged during this run; no push, no tag).
**Gateways:** managed Omni GW `altura-omnigw-a2a` (runtime 1.14.4) and Local Mode Flex 1.14.4 (Docker). All upstreams are A2D mocks (MCP, A2A v0.3, A2A v1.0, LLM, REST, plus the A2D REST mock as registry and notify service). No stand-ins.
**Pre-write snapshot:** `snapshots/pre-deploy-20261221/` (research folder, outside the repo).

## Results

| Layer | Result |
|---|---|
| Unit (`cargo test`) | 60/60 (earlier today; re-run after mutation restore: 60 passed) |
| Mutation: redaction broken in `config_parse_error` (Display text of the serde error appended) | **caught**: `config_parse_error_never_echoes_config_values` fails ("secret leaked into error text ... invalid type: string "CANARY-SECRET-7f3a""); restored, 60/60 |
| Mutation: remove the sed step (and both build guards) from `make build-asset-files` | **caught**: regenerated `src/generated/config.rs` again contains `String::from_utf8_lossy(abi.get_configuration())` in the parse-error path. Restored Makefile: regenerated file has the redacted message ("value withheld", `err.column()`), the raw dump is gone, both guards pass, file is byte-identical to the committed one |
| Managed A2D matrix (MCP M01-M08, A2A v0.3 A03, v1.0 A10, LLM L01-L05, REST/cross R01-R24) | **47/47** (blocked p50 119 ms, allowed incl. A2D p50 587 ms) |
| Local Docker (Local Mode) A2D suite, same 47 cases | **47/47** |
| Live negative: invalid config with canary | see below; canary never reached any policy log or Log Search-bound line |
| Log Search (managed) `registry_loaded` | **NOT CHECKED by me: no API** (see Gaps) |
| p4a-document-policy docs check | pass with 1 stale count (see below) |
| p4a-verify-requirements / T1-T10 | 9 PASS, 1 pending (T5 tag for 1.0.2) |

Suite output: `test-output/managed-2026-12-21.json`, `test-output/local-2026-12-21.json` (research folder). Harness: `test-harness/a2d/setup_managed_1221.py` (policy pinned to 1.0.2; assets agent 1.0.2, http-api 3.0.0 because earlier 1.0.0/2.0.0 coordinates are held or soft-deleted), `teardown_1221.py`, `badcfg_1221.py`.

## Live negative (invalid config with canary)

- Managed: API Manager validates the configuration against the policy schema at apply time. `strikeThreshold: "CANARY-..."` (string where integer expected) next to `pseudonymSalt: "CANARY-...-salt"` returned **HTTP 400 PolicyValidationError** with only the instance path and "must be integer"; the value is not echoed. The invalid config never reached the gateway, so there is nothing to appear in Log Search. The throwaway instance was deleted.
- Local Mode (no schema check by API Manager): same config in `api.yaml`. Result: the Flex agent itself rejected the binding and logged `property 'strikeThreshold': strconv.Atoi: parsing "CANARY-UQ-1221-BAD": invalid syntax`. That is **platform agent output, not the policy**: it echoes the offending value of a mistyped field (2 hits). `pseudonymSalt` canary (the sensitive field) and the unknown-property canary: **0 hits**. The policy was never instantiated, so `configure()` and the generated `init` were not reached.
- Consequence: the 1.0.2 redaction in `configure()` and the generated `init` is only reachable by a config that passes the schema but fails serde. We have no such input, so its effect is proven by the unit canary test + both mutation checks, not by a live run. Platform finding for the field: a mistyped sensitive field can be echoed by the Flex agent log in Local Mode (outside the policy's control).

## Gaps / not proven

1. **Managed Log Search for `registry_loaded`**: Anypoint Log Search for the managed Omni GW has no API reachable from here (probed gatewaymanager, monitoring, logging, amc endpoints: 404/503/HTML; the 12-11 report says the same). A human must check it: search `ai-user-quarantine` + `registry_loaded` after 2026-12-21 ~10:35 UTC on instances `altura-ai-user-quarantine-test-*` (now deleted; the UX instance polls its own registry), and search the string `CANARY-UQ-1221` (expected 0). Instead, `registry_loaded` was verified in Local Mode `docker logs`: present on all instances, `first:true`, `entries:2`, `version:"2026-12-14.2"`, `etag:"uq-registry-2026-12-14.2"`, users pseudonymised, `event:registry_loaded v:uq.v1`; `registry_rejected` and `config_invalid`: 0 lines. A2D answered 429 to registry polls for part of the local run (5 instances polling every 5 s while other forks share A2D); the policy kept the last known list as designed.
2. Multi-replica behaviour: unchanged (per-replica `LocalDataStorage`, documented).
3. Keycloak live IdP tests: out of scope.
4. A2D limitations: MCP answers SSE, all mocks chunked (body rewrites not applicable to this policy; headers-only decisions). No non-A2D stub was used.

## Docs check (p4a-document-policy)

`docs/tabs.json`: overview(0), configuration(1), examples(2), security(3, justified custom tab), faq(4, "FAQ & See Also"); sortOrders unique and contiguous; See Also holds spec, MuleSoft built-ins, four P4A portal links (same-tab anchors), PDK. Finding: **stale test count** "59 unit tests" in `docs/3-faq.md` (line 48) and `README.md` (line 61); now 60. Docs-only, not changed in this run. Not re-verified today: that the four See Also P4A policies are still approved and published (p4a tools not loaded in this session).

## T1-T10

| # | Result | Evidence |
|---|---|---|
| T1 | PASS | Policy Violation raised only when the policy denies (lib.rs 408/433/508 are deny branches); docs/1-configuration.md line 36 documents it |
| T2 | PASS | unit `w04c_non_json_upload_not_buffered_still_decided`; live R16 (280 KB non-JSON upload: blocked on headers) |
| T3 | PASS | unit `u50b`, `w04b_auto_a2a_v03_and_v10_get_jsonrpc_denials`; live A03/A10 with `protocol: auto` on both A2D agents, managed and local |
| T4 | PASS (with the caveat above) | See Also lists only P4A portal pages and official docs; companions worded generically |
| T5 | **PENDING** | Tags on origin: v1.0.0, v1.0.1. No `v1.0.2` tag (not allowed in this run). Cargo.toml and exchange.json say 1.0.2. Tag before any submission/deploy `source_ref` |
| T6 | PASS | overview positions against Kill Switch (line 25) and related P4A policies |
| T7 | PASS | external-calls table in docs/1-configuration.md (registry, notify: credential, timeout) |
| T8 | PASS | min runtime 1.12.1, PDK 1.10, tested 1.14.4, per-replica store documented |
| T9 | PASS | all four standard tabs plus security; open live-IdP gap stated in FAQ |
| T10 | PASS | `cargo fmt --check` clean, `cargo clippy --all-targets` 0 warnings |

p4a-verify-requirements: repo public, split layout (definition + flex), `pdk = "=1.10.0"` (>= 1.8), definition `exchange.json` 1.0.2. Submission-side fields (name/description/category/deliversIdeaId) not evaluated here; `source_ref` tag is the open item (T5).

## Teardown (kept vs removed)

Removed: managed instances `altura-ai-user-quarantine-test-server|-agent-v03|-agent-v10|-llm|-api` and `-test-badcfg` (all 204); Exchange assets `altura-ai-user-quarantine-test-agent-v03` 1.0.2, `-agent-v10` 1.0.2, `-test-llm` 3.0.0, `-test-api` 3.0.0 (hard-deleted, verified 404); Docker projects `uq-a2d-local` and the throwaway bad-config project (containers and networks removed); temp files in /tmp.
Kept: instance `altura-ai-user-quarantine-ux` (21355724, untouched); Exchange asset `altura-ai-user-quarantine-test-server` 1.0.0 (used by the UX instance; not re-published, its home page not touched); the published policy 1.0.2 assets; A2D mocks (MCP `31bd797e`, A2A `230469a6`/`3064a1a6`, LLM `8432a7f3`, REST `8466a141`, unchanged); local harness files and `config/custom-policies/.../ai-user-quarantine*/1.0.2` in the harness folder.
No git push, tag, p4a write, Slack, A2D feedback or GitHub action.
