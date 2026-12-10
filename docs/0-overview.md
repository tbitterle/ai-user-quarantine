# Overview

**AI User Quarantine** blocks an individual end user on agents, MCP servers, A2A agents, LLM routes and APIs. Every other user of the same agent keeps working.

## Why
Kill switches act on whole agents. When one person misuses an agent, you want to stop *that person*, at once, everywhere, without punishing the rest. Identity providers can't do this on their own:
- an access token that has already been issued stays valid until it expires;
- session revocation doesn't recall it;
- a JWT claim can't be "revoked".

The gateway sees every call, so it's the one place that can enforce a block immediately.

## How it works
1. **Identify.** Read the end user from a preceding JWT Validation policy, from a self-verified bearer token, or from a trusted header set by an allow-listed agent. Key it per issuer: `entra|<oid>`, `okta|<sub>`, `sfdc|<user_id>`.
2. **Decide.** Check the static list, the polled registry and the auto-quarantine store. An entry can be scoped to all agents, to specific agents or to specific MCP tools, and can carry an expiry.
3. **Deny in-protocol.** Answer with a JSON-RPC error (MCP/A2A), an OpenAI- or Anthropic-style error (LLM) or problem+json (REST). The answer carries an incident reference and a contact URL. The upstream is never called.
4. **Detect (opt-in).** Count upstream guardrail errors per user. After N in a window, quarantine the user with a TTL.
5. **Tell and trace.**
   - One deduplicated webhook per event (Slack, Teams or generic JSON).
   - One pseudonymised `uq.v1` log line per decision. A single log query reconstructs the user's activity across every instance.

## Where it sits next to the catalog
| Policy | Stops | Relation |
|---|---|---|
| MuleSoft **Kill Switch** (Agent Fabric) | a whole agent, MCP server or LLM route; its per-user selector works on LLM routes only, with exact-match ids, and lets requests without the claim pass | Complementary. Kill switch for a broken agent; this policy for one person on every protocol (MCP tools, A2A, LLM, REST), issuer-qualified and normalised ids, scopes and expiry, and fail-closed on untrusted tokens. |
| MuleSoft **JWT Validation** | requests without a valid token | Reused. Put it first and let this policy read its claims (`identitySources: [authentication]`), or let this policy verify the token itself (`jwtTrust: verifySignature`). |
| MuleSoft **IP Blocklist** / **Rate Limiting** | a network address / a call volume | Different key. This policy keys on the end-user identity behind an agent, which an IP or a client id can't express. |
| P4A detectors (honeytoken / decoy / aggregate-risk policies) | detect a suspicious session | Feed it. Their findings (or your SOAR) write the user to the registry, and this policy enforces the block on every protocol. |

## Tested protocols
MCP (Streamable HTTP, `tools/list` + `tools/call`), A2A v0.3 (`message/send`) and v1.0 (`SendMessage`), LLM (OpenAI chat completions, streaming and JSON) and REST. With `protocol: auto`, A2A and MCP are also recognised by their JSON-RPC method, so a v0.3 agent without an `a2a-version` header still gets a JSON-RPC denial.

## Recommended layering
| Layer | Action | Speed |
|---|---|---|
| IdP | Remove the app role/group, revoke sessions and refresh tokens | Eventual (token lifetime) |
| **Gateway (this policy)** | Quarantine the user per agent/tool, immediately, on every protocol | Seconds |
| Network | Backends only accept traffic from the gateway | Prevents bypass |

## Limits
- Inbound only. It acts on calls that go through the gateway.
- Strike counters and auto-quarantines live in the gateway-local store (`LocalDataStorage`), not in remote DataStorage: shared by the API instances on one replica, not across replicas. For cluster-wide blocks, write to the registry.
- Runtime: Flex / Omni Gateway **1.12.1 or later** (built with PDK 1.10, `--min-runtime-version 1.12.1`); tested on 1.14.4 (managed Omni Gateway and Local Mode).
- Not a detection engine: it consumes signals from guardrails and SOAR.
