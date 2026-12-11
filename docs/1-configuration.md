# Configuration

| Property | Default | Purpose |
|---|---|---|
| `mode` | `enforce` | `monitor` logs and notifies what would be blocked |
| `identitySources` | `[authentication, jwt]` | Ordered: `authentication` (claims from a preceding auth policy), `jwt` (bearer token), `header` (trusted user header) |
| `jwtHeader` | `authorization` | Header carrying the end-user token |
| `jwtTrust` | `requireAuthenticatedRequest` | Use the token only if a preceding policy authenticated the request; `verifySignature` = verify with the issuer profile key (stand-alone) |
| `issuerProfiles[]` | – | `{issuer, alias, userClaims[], agentClaims[], algorithm, publicKeyPem}` per IdP; `algorithm` RS256/384/512, ES256/384 |
| `allowUnknownIssuers` | `false` | Accept issuers without a profile (key prefix `iss`) |
| `defaultUserClaims` / `defaultAgentClaims` | `[oid, sub]` / `[act.sub, azp, appid, client_id, cid]` | Used when a profile doesn't list its own |
| `trustedUserHeader`, `trustedHeaderClientIds[]` | – | Header-asserted user, accepted only from these client ids |
| `caseInsensitiveIds` | `true` | Case-fold ids (keep on for emails/UPNs) |
| `unidentifiedAction` | `allow` | No identity at all (m2m): `allow` or `deny` |
| `untrustedTokenAction` | `deny` | Token present but forged/expired/unsigned/unknown issuer |
| `quarantinedUsers[]` | `[]` | `{user, agents[], exceptAgents[], tools[], until, reason, incident}`; `user` = `alias|id` or `*|id` (any IdP). `agents`/`exceptAgents` match the agent claim, client id, or API instance id/name; an exception always wins |
| `neverAutoQuarantine[]` | `[]` | User keys exempt from strike-based auto-quarantine |
| `protectedAgents[]` | `[]` | Agents / client ids / API instances (e.g. production operations) where **automatic** quarantines never block; strikes there are still counted and notified, static/registry entries still apply |
| `registryService`, `registryPath`, `registryAuthorization` | –, `/quarantine`, – | JSON registry `{entries:[...], releases:[...]}`, max 4 MB / 50k entries |
| `registryPollSeconds`, `registryMaxStaleSeconds` | `15`, `300` | Poll interval; after maxStale a `registryStale` event fires (last-known list stays enforced) |
| `strikeStatusCodes[]`, `strikeHeader` | `[]`, – | Upstream signals that count as a strike (empty = strikes off). Read from the response **headers** only (status code, header presence); the response body is never buffered, so chunked/streamed responses are handled the same way. A JSON-RPC error inside an HTTP 200 is not a strike |
| `strikeThreshold`, `strikeWindowSeconds` | `5`, `600` | N strikes in a fixed window |
| `autoQuarantineSeconds` | `0` | `0` = notify only; >0 = auto-quarantine TTL |
| `autoQuarantineScope` | `agent` | `agent` (only where strikes happened) or `all` |
| `protocol` | `auto` | `auto` / `mcp` / `a2a` / `llm` / `http`; drives the denial shape |
| `rpcAware` | `true` | Peek at small JSON-RPC bodies to echo the id, recognise MCP/A2A by method and scope by tool. Decided from the headers first: only a `POST` with a JSON `Content-Type`, no declared `Content-Length` over 256 KB, on `protocol` `auto`/`mcp`/`a2a` and never on an LLM path. Uploads, non-JSON and LLM traffic are never buffered |
| `denyStatus`, `message`, `contactUrl`, `showReason` | `403`, …, –, `false` | Denial details (the internal reason is hidden by default) |
| `auditMode` | `decisions` | `decisions`, `all` (also allowed calls) or `off` |
| `pseudonymizeUsers`, `pseudonymSalt` | `true`, – | HMAC-SHA256 pseudonym `p:<32 hex>`; salt ≥16 chars, sensitive |
| `notifyService`, `notifyPath`, `notifyFormat`, `notifyAuthorization` | –, –, `generic`, – | Webhook target; `slack`, `teams` or `generic` |
| `notifyOn[]` | `[blocked, autoQuarantine, registryStale]` | Event kinds |
| `notifyIncludeUserId` | `false` | Put the clear user key in notifications |
| `notifyDedupSeconds` | `300` | One event per kind/user/agent per window |

## Policy violations (volume)
A Policy Violation is raised **only when the policy denies a request** (quarantined user, untrusted token, or unidentified user with `unidentifiedAction: deny`), at most once per request. Forwarded calls never raise one, and `mode: monitor` raises none. Allowed traffic therefore adds no Policy Violation alerts; expect one per blocked call from a quarantined user.

## Empty configuration
Empty config (only `mode: enforce`) blocks no one by list, but it is **fail closed on tokens**: with no `issuerProfiles` and no authentication policy in front, any request that carries a bearer token is denied as `user_identity_invalid`; requests without a token pass. Configure `issuerProfiles` (and JWT Validation in front) first, and start with `mode: monitor`.

## Fail-closed rules
- A token that is present but forged, unsigned, expired or from an unknown issuer is denied (`untrustedTokenAction: deny`).
- A tool-scoped entry (`tools: [...]`) also blocks an MCP `POST` whose body can't be inspected (over 256 KB or unparseable), so padding a call can't skip a tool quarantine.

## External calls
| Call | When | Credential | Timeout | Notes |
|---|---|---|---|---|
| Registry `GET registryService + registryPath` | background, every `registryPollSeconds` | optional `registryAuthorization` header value (sensitive field, stored in the policy config, sent as-is) | 5 s | Never on the request path. Last-known list stays enforced; `registryStale` fires after `registryMaxStaleSeconds`. Needs read access only. |
| Webhook `POST notifyService + notifyPath` | background, deduplicated | optional `notifyAuthorization` (sensitive) | 3 s | Slack/Teams incoming webhook or any JSON endpoint; needs nothing beyond the right to post. |

No tokens are minted or cached by the policy; no IdP is called (signatures are verified with the configured public keys).

## Runtime and state
- Minimum Flex / Omni Gateway runtime **1.12.1** (PDK 1.10). Tested on 1.14.4.
- Strike counters and auto-quarantines use `LocalDataStorage`: per replica, shared by the API instances on that replica. Remote DataStorage is not used. With N replicas, a user may need up to N × `strikeThreshold` strikes; write cluster-wide blocks to the registry.

Invalid configuration never crashes the gateway. The policy falls back to safe defaults, logs a warning and one `config_invalid` line (field + reason code, never the value), and adds `x-p4a-config-error: <field names>` to responses. The form enforces the schema constraints (patterns, minimum/maximum, enums, list minimums); the code checks the same values again, plus dates (the form does not validate `date-time`): an unreadable `quarantinedUsers[].until` keeps the user quarantined indefinitely.

The Platform API enforces the same schema constraints: an out-of-range number, a wrong enum value or a date that does not match the RFC 3339 pattern is rejected with a 400 `PolicyValidationError` when the policy is applied. The code checks stay as a backstop (for example a date that matches the pattern but does not exist, such as month 13).

## Empty lists
Where an empty list has no useful meaning it is treated as the documented default: `identitySources` (`[authentication, jwt]`), `defaultUserClaims` (`[oid, sub]`), `defaultAgentClaims`, `notifyOn` (`[blocked, autoQuarantine, registryStale]`; to send no webhook, leave `notifyService` empty). Where empty is meaningful it stays empty: `quarantinedUsers`, `issuerProfiles`, `neverAutoQuarantine`, `protectedAgents`, `trustedHeaderClientIds`, `strikeStatusCodes` (strike counting off).

## Registry document and audit lines
Registry JSON: `{"version": "<optional>", "entries": [...], "releases": [...]}`. `version` is only shown in the `registry_loaded` audit line. `registry_loaded` / `registry_rejected` are described in the FAQ.

## Notes for managed gateways
- JWT Validation 0.12.x in front: `signingKeyLength` must be an integer, `textKey` must be without the `BEGIN/END` lines, and unused fields keep their default expressions.
- Policy order: JWT Validation first, then this policy.
