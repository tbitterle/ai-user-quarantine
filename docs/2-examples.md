# Examples

## 1. Behind JWT Validation (recommended), Entra + Okta
Policy order: JWT Validation → AI User Quarantine.
```json
{
  "mode": "enforce",
  "identitySources": ["authentication"],
  "issuerProfiles": [
    {"issuer": "https://login.microsoftonline.com/<tenant>/v2.0", "alias": "entra", "userClaims": ["oid"], "agentClaims": ["act.sub", "azp"]},
    {"issuer": "https://<org>.okta.com/oauth2/default", "alias": "okta", "userClaims": ["uid", "sub"], "agentClaims": ["cid"]}
  ],
  "quarantinedUsers": [
    {"user": "entra|7f1c...-oid", "incident": "INC-1001", "reason": "prompt-injection attempts"},
    {"user": "okta|00u9abc", "agents": ["hr-helpdesk-agent"], "until": "2027-01-15T00:00:00Z"}
  ],
  "contactUrl": "https://servicedesk.example.com",
  "pseudonymSalt": "<secret, >=16 chars>"
}
```
Use Entra `oid`, not the UPN/email: it never changes and isn't reused.

## 2. MCP server: block one tool only (graduated quarantine)
```json
{
  "identitySources": ["authentication"], "protocol": "mcp", "rpcAware": true,
  "quarantinedUsers": [{"user": "entra|<oid>", "tools": ["send_email"], "incident": "INC-2002"}]
}
```
`tools/call send_email` gets a JSON-RPC `-32001` error with the same id. `read_inbox` still works.

## 3. SOAR-driven registry, cluster-wide
```json
{
  "registryService": "https://soar.example.com", "registryPath": "/quarantine.json",
  "registryAuthorization": "Bearer <token>", "registryPollSeconds": 15, "registryMaxStaleSeconds": 300
}
```
Registry document:
```json
{"version": "2026-12-11-1", "entries": [{"user": "entra|<oid>", "incident": "SOAR-77", "until": "2026-12-31T00:00:00Z"}],
 "releases": ["okta|00u9abc"]}
```
Each change of this document writes one audit line (users pseudonymised; an unchanged document writes nothing):
```
[ai-user-quarantine] {"v":"uq.v1","event":"registry_loaded","api":"...","data":{"first":false,"version":"2026-12-11-1","entries":1,"releases":1,"addedCount":1,"removedCount":0,"changedCount":0,"added":["p:3f9c..."],"truncated":false}}
```
`releases` clears strike-based auto-quarantines for those users on every replica that polls. If the registry is down, the last known list stays enforced, and after `registryMaxStaleSeconds` a `registryStale` event is sent.

## 4. Strikes → auto-quarantine with TTL (opt-in)
```json
{
  "strikeStatusCodes": [400], "strikeHeader": "x-guardrail-violation",
  "strikeThreshold": 3, "strikeWindowSeconds": 120,
  "autoQuarantineSeconds": 900, "autoQuarantineScope": "agent",
  "neverAutoQuarantine": ["entra|<test-account-oid>"],
  "notifyOn": ["strike", "autoQuarantine"]
}
```
Start with `autoQuarantineSeconds: 0` (notify only). Agree on thresholds with security, HR and the works council before you turn it on.

## 5. Keep production work going (carve-outs)
A user who misbehaved on an assistant, but who also runs production operations:
```json
{
  "quarantinedUsers": [
    {"user": "entra|<oid>", "exceptAgents": ["prod-ops-agent", "prod-incident-api"], "incident": "INC-3003"}
  ],
  "protectedAgents": ["prod-ops-agent", "prod-incident-api"]
}
```
- `exceptAgents`: blocked on every agent *except* the listed ones. The alternative is `agents: [...]`, which blocks only on the listed ones.
- `protectedAgents`: a strike-based auto-quarantine never blocks these agents/APIs, so a noisy guardrail elsewhere can't stop production work. A deliberate static or registry entry without an exception still applies, because a human made that decision.
- Matching uses the agent claim (`act.sub`/`azp`), the client id, or the API instance id/name.
- Different environments can also carry different policy configs, e.g. `monitor` in production and `enforce` elsewhere.

## 6. Stand-alone (no JWT Validation in front), Salesforce ES256
```json
{
  "identitySources": ["jwt"], "jwtTrust": "verifySignature",
  "issuerProfiles": [{"issuer": "https://<my-domain>.my.salesforce.com", "alias": "sfdc",
    "userClaims": ["user_id", "sub"], "algorithm": "ES256", "publicKeyPem": "-----BEGIN PUBLIC KEY-----..."}],
  "unidentifiedAction": "deny"
}
```

## 7. A2A bridge forwarding the end user in a header
```json
{
  "identitySources": ["authentication", "header"],
  "trustedUserHeader": "x-end-user", "trustedHeaderClientIds": ["bridge-app"]
}
```
Only `bridge-app` may assert `x-end-user`. For any other client, the header is ignored and the caller's own identity is used.

## 8. Notifications
```json
{"notifyService": "https://hooks.slack.com", "notifyPath": "/services/T000/B000/XXXX", "notifyFormat": "slack",
 "notifyOn": ["blocked", "autoQuarantine", "registryStale"], "notifyDedupSeconds": 300}
```
Teams: `notifyFormat: teams` (Adaptive Card, Workflows webhook). Jira, ServiceNow, email and SIEM: point `generic` at your SOAR/notifier (schema `uq.event.v1`).

## 9. Single per-user view
Every decision writes one log line:
```
[ai-user-quarantine] {"v":"uq.v1","event":"blocked","user":"p:3fa1...","idp":"entra","agent":"hr-helpdesk-agent","api":"...","proto":"mcp","method":"POST","rpc":"tools/call","tool":"send_email","status":403,"ref":"INC-2002","corr":"..."}
```
Compute the pseudonym (HMAC-SHA256(salt, user key)), then filter the logs or your SIEM on `"user":"p:<hex>"`. You get one timeline across LLM, MCP, A2A and REST.
