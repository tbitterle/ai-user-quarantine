# Security

## Trust model
- **Who is the user?** Only an identity the policy can trust: claims from a preceding authentication policy (`jwtTrust: requireAuthenticatedRequest`, default), a token whose signature the policy verified itself with the configured issuer key (`verifySignature`), or a header from an allow-listed client id (`trustedUserHeader` + `trustedHeaderClientIds`). A header from any other client is ignored.
- **Ids are issuer-qualified** (`entra|<oid>`, `okta|<sub>`), so the same raw id at a different IdP is a different user. `*|<id>` matches any IdP on purpose.
- **Look-alike ids are normalised** (case, full-width forms, zero-width and bidi characters, surrounding whitespace), so `ＢＡＤ-user` or `bad​-user` can't escape an entry for `bad-user`.

## Fail closed where it matters
| Situation | Result |
|---|---|
| Token present but forged, unsigned (`alg: none`), expired or from an issuer without a profile | `403 user_identity_invalid` (`untrustedTokenAction: deny`, the default). Never downgraded to "unidentified + allow". |
| No token at all | `unidentifiedAction` (default `allow` for m2m; set `deny` on user-only routes) |
| MCP `POST` body that can't be inspected (over 256 KB, unparseable) for a user with a tool-scoped entry | blocked: padding can't skip a tool quarantine |
| Registry unreachable | last-known list stays enforced; `registryStale` event after `registryMaxStaleSeconds` |

## What the user and the logs see
- The denial carries a neutral message, an incident reference and `contactUrl`. The internal `reason` is hidden unless `showReason: true`. No `WWW-Authenticate` header (no OAuth step-up loops), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`.
- Audit lines (`uq.v1`) and notifications carry an HMAC-SHA256 pseudonym (`p:<32 hex>`) by default. Keep `pseudonymSalt` secret (sensitive field, ≥16 characters).
- On managed Omni Gateways the audit lines are in **Anypoint Monitoring → Log Search** (search `ai-user-quarantine` or the pseudonym). They are not in the Runtime Manager log download and can arrive minutes late; export to your SIEM for retention and alerting.

## Not a control boundary on its own
- Inbound only: it acts on traffic that passes the gateway. Make backends accept traffic only from the gateway.
- Strike-based auto-quarantine is per replica (`LocalDataStorage`). For a guaranteed cluster-wide block, write the user to the registry.
- Automated quarantines affect employees; align them with your works council or data protection officer.
