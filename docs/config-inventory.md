# Config inventory: AI User Quarantine

Source: `ai-user-quarantine-definition/gcl.yaml` (`spec.properties`). Generated 2026-12-11, read-only inventory. No source file changed.

| Field | Type | Default (as written) | Empty value meaningful? | Schema constraints | Sensitive? | Note |
|---|---|---|---|---|---|---|
| mode | string (enum) | enforce | no | enum [enforce, monitor]; required | no | monitor for first rollout |
| identitySources | array of string | [authentication, jwt] | no | items enum [authentication, jwt, header] | no | Empty = no identity read, so quarantine silently never applies |
| identitySources[] | string (enum) | none (item) | no | enum [authentication, jwt, header] | no | First hit wins |
| jwtHeader | string | authorization | no | none | no | Bearer prefix optional |
| jwtTrust | string (enum) | requireAuthenticatedRequest | no | enum [requireAuthenticatedRequest, verifySignature] | no | verifySignature needs publicKeyPem per issuer |
| issuerProfiles | array of object | [] | yes | none | no | Empty + allowUnknownIssuers false = all tokens unidentified |
| issuerProfiles[].issuer | string | none | no | required (item) | no | Exact iss match; typo = unidentified |
| issuerProfiles[].alias | string | none | no | required (item) | no | Key prefix; changing it breaks existing quarantine keys |
| issuerProfiles[].userClaims | array of string | none | no | none | no | Empty falls back to defaultUserClaims (per description) |
| issuerProfiles[].userClaims[] | string | none (item) | no | none | no | Claim path, dot notation |
| issuerProfiles[].agentClaims | array of string | none | no | none | no | Empty falls back to defaultAgentClaims (per description) |
| issuerProfiles[].agentClaims[] | string | none (item) | no | none | no | Claim path |
| issuerProfiles[].algorithm | string (enum) | none | no | enum [RS256, RS384, RS512, ES256, ES384] | no | Needed when verifySignature; empty = untrusted tokens |
| issuerProfiles[].publicKeyPem | string | none | no | none | no | Public key (not secret); needed when verifySignature |
| allowUnknownIssuers | boolean | false | yes | none | no | true = subject-collision risk between IdPs |
| defaultUserClaims | array of string | [oid, sub] | unclear | none | no | Empty fallback not documented |
| defaultUserClaims[] | string | none (item) | no | none | no | Claim path |
| defaultAgentClaims | array of string | [act.sub, azp, appid, client_id, cid] | unclear | none | no | Empty = agent not identified? not documented |
| defaultAgentClaims[] | string | none (item) | no | none | no | Claim path |
| trustedUserHeader | string | "" | yes | none | no | Empty = header trust off |
| trustedHeaderClientIds | array of string | [] | yes | none | no | Empty = no client may assert the header |
| trustedHeaderClientIds[] | string | none (item) | no | none | no | Client ID |
| caseInsensitiveIds | boolean | true | yes | none | no | false = exact compare |
| unidentifiedAction | string (enum) | allow | no | enum [allow, deny] | no | deny = serve only identified users |
| untrustedTokenAction | string (enum) | deny | no | enum [deny, allow] | no | allow treats broken tokens as unidentified |
| quarantinedUsers | array of object | [] | yes | none | no | Empty = no static quarantine |
| quarantinedUsers[].user | string | none | no | required (item); format alias\|id, *\|id or hdr\|id | no | Wrong key silently never blocks |
| quarantinedUsers[].agents | array of string | none | yes | none | no | Empty = every protected agent |
| quarantinedUsers[].agents[] | string | none (item) | no | none | no | Agent claim, client ID, API instance id or name |
| quarantinedUsers[].exceptAgents | array of string | none | yes | none | no | Empty = no exceptions; an exception always wins |
| quarantinedUsers[].exceptAgents[] | string | none (item) | no | none | no | Same matching as agents |
| quarantinedUsers[].tools | array of string | none | yes | none | no | Empty = block everything; needs protocol mcp and rpcAware |
| quarantinedUsers[].tools[] | string | none (item) | no | none | no | MCP tool names for tools/call |
| quarantinedUsers[].until | string | none | unclear | none; RFC 3339 (description only) | no | Empty = indefinite (no auto-release); bad date behaviour unclear |
| quarantinedUsers[].reason | string | none | no | none | no | Internal; shown only if showReason |
| quarantinedUsers[].incident | string | none | no | none | no | Shown to the user |
| neverAutoQuarantine | array of string | [] | yes | none | no | Empty = any user can be auto-quarantined |
| neverAutoQuarantine[] | string | none (item) | no | none | no | User key |
| protectedAgents | array of string | [] | yes | none | no | Empty = automatic strikes can block everywhere |
| protectedAgents[] | string | none (item) | no | none | no | Agent, client ID or API instance id or name |
| registryService | string | none | yes | format service | no | Empty = no registry (optional) |
| registryPath | string | /quarantine | no | none | no | Wrong path = polling errors, fail static |
| registryAuthorization | string | "" | unclear | none | yes | Sensitive credential; empty = no auth header sent |
| registryPollSeconds | integer | 15 | no | min 5 | no | Below 5 rejected by schema |
| registryMaxStaleSeconds | integer | 300 | no | none | no | Error event each poll after this age |
| strikeStatusCodes | array of integer | [] | yes | none | no | Empty = strike counting off |
| strikeStatusCodes[] | integer | none (item) | no | none | no | Response code that counts as a strike |
| strikeHeader | string | "" | yes | none | no | Empty = header strike off |
| strikeThreshold | integer | 5 | no | min 1 | no | Strikes before auto action |
| strikeWindowSeconds | integer | 600 | no | min 10 | no | Rolling window |
| autoQuarantineSeconds | integer | 0 | yes | min 0 | no | 0 = notify only (recommended) |
| autoQuarantineScope | string (enum) | agent | no | enum [agent, all] | no | all = every agent on gateway |
| protocol | string (enum) | auto | no | enum [auto, mcp, a2a, llm, http] | no | Denial shape |
| rpcAware | boolean | true | yes | none | no | false = denials do not echo JSON-RPC id; graduated tools needs true |
| denyStatus | integer | 403 | no | none | no | No range check stated |
| message | string | "Your access to this AI service is suspended. Please contact the service desk and quote the reference." | no | none | no | Empty = blank denial |
| contactUrl | string | "" | yes | none | no | Empty = no link in denial |
| showReason | boolean | false | yes | none | no | true exposes internal reason |
| auditMode | string (enum) | decisions | no | enum [decisions, all, off] | no | off = no audit lines |
| pseudonymizeUsers | boolean | true | yes | none | no | false logs clear user id (GDPR) |
| pseudonymSalt | string | "" | unclear | none | yes | Secret; empty salt behaviour not documented |
| notifyService | string | none | yes | format service | no | Empty = no webhook |
| notifyPath | string | / | no | none | no | Path on notifyService |
| notifyFormat | string (enum) | generic | no | enum [generic, slack, teams] | no | Payload shape |
| notifyAuthorization | string | "" | yes | none | yes | Sensitive; empty = no Authorization header (fine for Slack/Teams URLs) |
| notifyOn | array of string | [blocked, autoQuarantine, registryStale] | yes | items enum [blocked, monitor, strike, autoQuarantine, registryStale] | no | Empty = no notifications |
| notifyOn[] | string (enum) | none (item) | no | enum as above | no | Event name |
| notifyIncludeUserId | boolean | false | yes | none | no | true sends clear user key to webhook |
| notifyDedupSeconds | integer | 300 | yes | min 0 | no | 0 = no dedup per user and event |

## Required fields

From `required:` : `mode`.

## Silent-failure risks

- `identitySources` empty, or no authentication policy upstream: every request is unidentified and the quarantine silently never applies.
- `quarantinedUsers[].user` in the wrong format (missing alias, wrong prefix): the entry silently never matches.
- `issuerProfiles[].issuer` typo: tokens become unidentified; with `unidentifiedAction: allow` the user is silently not quarantined.
- `issuerProfiles[].algorithm` or `publicKeyPem` missing with `jwtTrust: verifySignature`: tokens are untrusted and handled by `untrustedTokenAction`.
- `trustedUserHeader` set without `trustedHeaderClientIds`: header identity is silently never honoured.
- `quarantinedUsers[].tools` set with `protocol` not mcp or `rpcAware: false`: graduated quarantine silently degrades to block-everything or does not apply.
- `quarantinedUsers[].until` unparseable: release date may be silently ignored.
- `registryAuthorization` wrong or empty: registry polls fail and the last known good list is enforced (fail static), so the registry state silently goes stale.
- `pseudonymSalt` empty with `pseudonymizeUsers: true`: pseudonym stability and strength not documented.
- `autoQuarantineSeconds: 0` (default): strikes only notify; no block happens unless someone acts.
- `notifyService` set with a bad `notifyFormat`: webhook messages may be silently malformed.
