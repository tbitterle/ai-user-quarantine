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
| `strikeStatusCodes[]`, `strikeHeader` | `[]`, – | Upstream signals that count as a strike (empty = strikes off) |
| `strikeThreshold`, `strikeWindowSeconds` | `5`, `600` | N strikes in a fixed window |
| `autoQuarantineSeconds` | `0` | `0` = notify only; >0 = auto-quarantine TTL |
| `autoQuarantineScope` | `agent` | `agent` (only where strikes happened) or `all` |
| `protocol` | `auto` | `auto` / `mcp` / `a2a` / `llm` / `http`; drives the denial shape |
| `rpcAware` | `true` | Read MCP/A2A bodies (≤256 KB) to echo ids and scope by tool |
| `denyStatus`, `message`, `contactUrl`, `showReason` | `403`, …, –, `false` | Denial details (the internal reason is hidden by default) |
| `auditMode` | `decisions` | `decisions`, `all` (also allowed calls) or `off` |
| `pseudonymizeUsers`, `pseudonymSalt` | `true`, – | HMAC-SHA256 pseudonym `p:<32 hex>`; salt ≥16 chars, sensitive |
| `notifyService`, `notifyPath`, `notifyFormat`, `notifyAuthorization` | –, –, `generic`, – | Webhook target; `slack`, `teams` or `generic` |
| `notifyOn[]` | `[blocked, autoQuarantine, registryStale]` | Event kinds |
| `notifyIncludeUserId` | `false` | Put the clear user key in notifications |
| `notifyDedupSeconds` | `300` | One event per kind/user/agent per window |

Invalid configuration never crashes the gateway. The policy falls back to safe defaults and logs a warning.

## Notes for managed gateways
- JWT Validation 0.12.x in front: `signingKeyLength` must be an integer, `textKey` must be without the `BEGIN/END` lines, and unused fields keep their default expressions.
- Policy order: JWT Validation first, then this policy.
