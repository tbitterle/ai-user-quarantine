# FAQ

**Why not just disable the user in the IdP?** Do that too. But tokens that were already issued stay valid until they expire (often 60–90 min, and longer for some token types), and you can't "revoke a claim" inside a signed JWT. The gateway blocks the next call.

**Does it replace the agent kill switch?** No. The kill switch stops an agent for everyone. This policy stops one user, on one agent, one tool or everywhere.

**Which IdPs?** Any OIDC/JWT issuer. Configure one `issuerProfile` per IdP with its user claim (Entra `oid`, Okta `uid`/`sub`, Salesforce `user_id`, Auth0/Keycloak/Ping `sub`).

**What if a quarantined user sends a forged, unsigned or expired token?** It's denied (`user_identity_invalid`) by default (`untrustedTokenAction: deny`). Only a request with *no* token follows `unidentifiedAction`.

**What about agents that call without any user context (m2m)?** They follow `unidentifiedAction` (default `allow`). Set it to `deny` on routes that must always carry a user.

**Is the auto-quarantine cluster-wide?** No. Strike counters and auto-quarantines live in the gateway-local store, per replica. With N replicas, a user may need up to N × threshold strikes before every replica blocks them. For a cluster-wide block, let your SOAR write the user to the registry. The `autoQuarantine` webhook is the trigger for that.

**Performance?** Without `rpcAware` the policy reads headers only. With it, MCP/A2A bodies up to 256 KB are read. Registry polling and webhooks run in a background task, never on the request path. In our managed test, a blocked request was answered by the gateway in ~86 ms p50 measured from the client over the internet (no upstream call).

**Privacy / GDPR?**
- Logs and notifications carry an HMAC pseudonym by default. The clear id appears only if you enable `notifyIncludeUserId`, or `pseudonymizeUsers: false`.
- Denials don't reveal the internal reason unless `showReason` is set.
- Automated quarantines affect employees, so align them with your works council or data protection officer.

**Can a quarantined user keep working on other agents, e.g. in production?** Yes. Without a scope, the entry blocks every agent the policy protects. `agents` limits the block to the listed agents, `exceptAgents` blocks everywhere except the listed ones, and `tools` blocks only single MCP tools. `protectedAgents` makes sure an *automatic* quarantine never blocks production agents. With `autoQuarantineScope: agent`, an automatic block only hits the agent where the strikes happened.

**Does the user see why?** They get a neutral message, an incident reference and your contact URL.

**Where do I find the audit lines?** On managed Omni Gateways, in Anypoint Monitoring → Log Search: search `ai-user-quarantine` or a user's pseudonym (`p:…`). They are not in the Runtime Manager log download, and they can arrive several minutes late. In Local Mode they go to the container output (`docker logs`). For long retention and alerting, export the gateway logs to your SIEM.

**Local Mode?** Works. Policy violations and platform alerts are not available there; use the log lines and webhooks.
