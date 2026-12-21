# AI User Quarantine: block one user, not the whole agent

An Omni Gateway policy that quarantines an **individual end user** on agents, MCP servers, A2A agents, LLM routes and APIs. Everyone else keeps working.

If one person misuses an agent, switching the agent off punishes every other user. This policy blocks only that person, either on one agent, on one tool, or everywhere the policy is applied. The block takes effect immediately, without waiting for IdP tokens to expire.

> **Community policy.** Licensed under Apache-2.0. **Not a MuleSoft product and not supported by MuleSoft.** Built on the GA PDK 1.10 and GA Omni Gateway features. Test in a sandbox before production.

## What it does
- **Identity from any OIDC IdP:** Entra ID, Okta, Salesforce, Auth0, Keycloak, Ping and others.
  - Users are keyed per issuer (`alias|user`), so the same id at two IdPs never collides.
  - The user id is read from the claims of a preceding JWT Validation policy (recommended), from a bearer token the policy verifies itself, or from a trusted header that only allow-listed clients may set.
- **Three list sources, combined:**
  - a static list in the policy config;
  - a remote **registry** (JSON) polled in the background, for SOAR or ITSM automation; it fails static when the registry is down;
  - opt-in **strikes**: N upstream guardrail errors (configurable status codes or a header) in a window lead to an automatic quarantine with a TTL.
- **Scopes:**
  - all agents, a list of agents, all agents *except* some (`exceptAgents`, e.g. keep production work going), or individual MCP tools (graduated quarantine: e.g. block `send_email`, keep `read_inbox`);
  - `protectedAgents`: automatic quarantines never block production agents;
  - an optional expiry (`until`).
- **Denials in the caller's own protocol**, with an incident reference and a contact URL, without internals:
  - MCP and A2A: a JSON-RPC error that echoes the request id;
  - OpenAI-style and Anthropic-style LLM errors;
  - RFC 9457 problem+json for REST.
- **Hardened identity:**
  - forged, unsigned (`alg:none`), expired and unknown-issuer tokens are denied by default (`untrustedTokenAction: deny`), so a quarantined user can't escape with a bad token;
  - ids are normalised (NFKC, zero-width and bidi characters stripped, optional case folding), so look-alike ids can't evade the list.
- **Single per-user view:**
  - one structured `[ai-user-quarantine] {...}` log line (schema `uq.v1`) per decision, with a pseudonymised user (HMAC), agent, instance, protocol, MCP method/tool, decision and correlation id;
  - one log query on the pseudonym returns that user's timeline across every API instance.
- **Notifications:**
  - one deduplicated webhook per event (`blocked`, `monitor`, `strike`, `autoQuarantine`, `registryStale`), sent in the background in `generic`, `slack` or `teams` format;
  - Jira, ServiceNow, email and SIEM are reached via your SOAR/notifier or via the gateway's log export. The policy stays light on purpose.
- **Monitor mode:** logs and notifies what *would* have been blocked. Use it for the first rollout.

## Quick facts
| | |
|---|---|
| Asset types | `http`, `rest`, `mcp`, `a2a`, `a2a_v1`, `llm` |
| Gateway | Omni/Flex Gateway 1.12.1 or later (PDK 1.10, `--min-runtime-version 1.12.1`); tested on 1.14.4, Local Mode + managed |
| PDK | 1.10.0, Rust 1.89, `wasm32-wasip1` |
| Placement | **After** JWT Validation / OpenID Connect / Client ID Enforcement |
| Default stance | Unknown or forged token → deny; no token at all → `unidentifiedAction` (default allow, for m2m) |
| Request body | Peeked only for small JSON `POST`s (MCP/A2A JSON-RPC, ≤256 KB) to echo ids, detect the protocol and scope by tool; uploads, non-JSON and LLM bodies are never buffered |
| State | Strike counters and auto-quarantines are **per gateway replica** (see FAQ) |

## Layout
```
ai-user-quarantine-definition/   gcl.yaml (schema), exchange.json, Makefile
ai-user-quarantine-flex/         Cargo.toml, src/{lib,settings,identity,rules,strikes,deny,audit,notify,util,tests}.rs
                                 tests/fixtures (generate.sh for throwaway test keys), playground/
docs/                            the 4 catalog tabs: overview, configuration, examples, faq
```

## Build and test
```sh
cd ai-user-quarantine-definition && make build && anypoint-cli-v4 pdk policy-definition publish-local
cd ../ai-user-quarantine-flex
# rust-toolchain.toml pins Rust 1.89 + wasm32-wasip1
sh tests/fixtures/generate.sh   # throwaway test keys (never committed)
cargo test --lib                # 59 unit + pdk-unit tests  (or: make test)
make build                  # wasm
make run                    # local gateway in Docker (needs playground/config/registration.yaml)
```

Exchange caps the implementation description at 256 characters, so keep `gcl.yaml` `description` short.

## Sunset path
Retire this policy as soon as the platform offers per-user quarantine natively. Because users are keyed `issuer + subject` and every decision logs the gateway correlation id, lists and audit history map 1:1 to a native feature. To migrate: run both in `monitor` mode, compare the decisions, then remove this policy.

## License
Apache-2.0. See `LICENSE`.

## Changes
- **1.0.2** (2026-12-21): security hardening, no behaviour change. Configuration parse errors no longer quote configuration values (sensitive values included): the message carries the error category, line and column only (canary unit test). The PDK-generated `init` gets the same redaction at build time (`redact-generated-init.sed`, run by `make build-asset-files`; the build fails if the raw dump survives).
- **1.0.1**: see the GitHub release / tag `v1.0.1`.
