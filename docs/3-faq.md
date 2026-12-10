# FAQ & See Also

**Why not just disable the user in the IdP?** Do that too. But tokens that were already issued stay valid until they expire (often 60–90 min, and longer for some token types), and you can't "revoke a claim" inside a signed JWT. The gateway blocks the next call.

**Does it replace the agent kill switch?** No. The kill switch stops an agent for everyone. This policy stops one user, on one agent, one tool or everywhere.

**Which IdPs?** Any OIDC/JWT issuer. Configure one `issuerProfile` per IdP with its user claim (Entra `oid`, Okta `uid`/`sub`, Salesforce `user_id`, Auth0/Keycloak/Ping `sub`).

**What if a quarantined user sends a forged, unsigned or expired token?** It's denied (`user_identity_invalid`) by default (`untrustedTokenAction: deny`). Only a request with *no* token follows `unidentifiedAction`.

**What about agents that call without any user context (m2m)?** They follow `unidentifiedAction` (default `allow`). Set it to `deny` on routes that must always carry a user.

**Is the auto-quarantine cluster-wide?** No. Strike counters and auto-quarantines live in the gateway-local store, per replica. With N replicas, a user may need up to N × threshold strikes before every replica blocks them. For a cluster-wide block, let your SOAR write the user to the registry. The `autoQuarantine` webhook is the trigger for that.

**Performance?** The policy decides on headers first. It only peeks at a small JSON `POST` body (MCP/A2A JSON-RPC, ≤256 KB); uploads, non-JSON and LLM traffic are never buffered. Registry polling and webhooks run in a background task, never on the request path. In the A2D test run (2026-12-10), a blocked request was answered by the managed gateway in ~120 ms p50 measured from the client over the internet (no upstream call), and in ~5 ms on Local Mode.

**I applied it with the defaults and every call returns 403 `user_identity_invalid`. Why?** The defaults trust a token only if an authentication policy (e.g. JWT Validation) ran first, and only for issuers listed in `issuerProfiles`. Add JWT Validation in front and an `issuerProfile` per IdP, or use `jwtTrust: verifySignature` with the IdP's public key. Requests without any token follow `unidentifiedAction` (default `allow`).

**Will it flood Policy Violation alerts?** No. A violation is raised only for a denied request, never for forwarded calls (see Configuration → Policy violations).

**Where do I see the blocks?** Each block raises one Policy Violation on the API instance. It shows in Anypoint Monitoring under policy violations (verified on managed Omni Gateway: 3 blocks gave +3, allowed calls 0). Every decision is also written as a structured audit log line. Local Mode has no control plane, so use the log lines there.

**Does it work with chunked or streamed (SSE) traffic?** Yes. Requests without `Content-Length` (chunked, HTTP/2) are still peeked up to 256 KB to read the JSON-RPC method and tool name. Responses are judged on headers only (status code for strikes), so chunked and SSE responses are never buffered. Tested with chunked requests and responses on managed Omni Gateway and Local Mode.

**Do I need to set `protocol` explicitly for A2A v0.3 agents?** No. `auto` recognises A2A by method (`message/send`, `tasks/*`, v1.0 `SendMessage`, `GetTask` …) and answers with a JSON-RPC error that echoes the request id. Set `a2a`/`mcp` only if a client sends JSON-RPC without a JSON `Content-Type`.

**Privacy / GDPR?**
- Logs and notifications carry an HMAC pseudonym by default. The clear id appears only if you enable `notifyIncludeUserId`, or `pseudonymizeUsers: false`.
- Denials don't reveal the internal reason unless `showReason` is set.
- Automated quarantines affect employees, so align them with your works council or data protection officer.

**Can a quarantined user keep working on other agents, e.g. in production?** Yes. Without a scope, the entry blocks every agent the policy protects. `agents` limits the block to the listed agents, `exceptAgents` blocks everywhere except the listed ones, and `tools` blocks only single MCP tools. `protectedAgents` makes sure an *automatic* quarantine never blocks production agents. With `autoQuarantineScope: agent`, an automatic block only hits the agent where the strikes happened.

**Does the user see why?** They get a neutral message, an incident reference and your contact URL.

**Where do I find the audit lines?** On managed Omni Gateways, in Anypoint Monitoring → Log Search: search `ai-user-quarantine` or a user's pseudonym (`p:…`). They are not in the Runtime Manager log download, and they can arrive several minutes late. In Local Mode they go to the container output (`docker logs`). For long retention and alerting, export the gateway logs to your SIEM.

**Local Mode?** Works. Policy violations and platform alerts are not available there; use the log lines and webhooks.

**What has been tested, and what hasn't?** Tested end to end against A2D mock MCP, A2A v0.3/v1.0, LLM and REST upstreams on a managed Omni Gateway (1.14.4) and in Local Mode (47/47 each), plus 53 unit tests. Not yet tested: a live tenant of a real IdP (the tests use synthetic Entra/Okta/Salesforce-shaped keys), and multi-replica behaviour beyond the documented per-replica store. See the **Security** tab for the trust model.

## See Also
- Protocols: [MCP specification](https://modelcontextprotocol.io/specification/2025-06-18) · [A2A specification](https://a2a-protocol.org/latest/specification/)
- MuleSoft built-in policies: [JWT Validation](https://docs.mulesoft.com/gateway/latest/policies-included-jwt-validation) (run it first and reuse its claims) · [Rate Limiting](https://docs.mulesoft.com/gateway/latest/policies-included-rate-limiting) (volume, not identity) · [IP Blocklist](https://docs.mulesoft.com/gateway/latest/policies-included-ip-blocklist) (network address, not user) · the Agent Fabric Kill Switch stops a whole agent; this policy stops one user.
- Related P4A policies (feed the registry with their findings):
  - <a href="https://www.p4a.ai/dashboard/policies/665824bc-3365-42b8-b461-52124c2788c0" target="_self">Honeytoken Tripwire</a>: detects a session touching a planted credential
  - <a href="https://www.p4a.ai/dashboard/policies/6190169d-91bb-4614-b12e-13e1fcf4e317" target="_self">Decoy Tool Sentinel</a>: detects calls to decoy MCP tools
  - <a href="https://www.p4a.ai/dashboard/policies/7bc64ece-1ea8-4356-ade1-b11446169089" target="_self">Cross-Session Aggregate-Risk Gate</a>: scores risk across sessions
  - <a href="https://www.p4a.ai/dashboard/policies/30676688-8ba4-486c-92e0-f7a88b67fb58" target="_self">MCP Tool Rate Limit</a>: limits volume per tool; this policy blocks the person
- Framework: [PDK documentation](https://docs.mulesoft.com/pdk/latest/)
