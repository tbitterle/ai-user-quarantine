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

## Recommended layering
| Layer | Action | Speed |
|---|---|---|
| IdP | Remove the app role/group, revoke sessions and refresh tokens | Eventual (token lifetime) |
| **Gateway (this policy)** | Quarantine the user per agent/tool, immediately, on every protocol | Seconds |
| Network | Backends only accept traffic from the gateway | Prevents bypass |

## Limits
- Inbound only. It acts on calls that go through the gateway.
- Strike counters and auto-quarantines are per replica. For cluster-wide blocks, write to the registry.
- Not a detection engine: it consumes signals from guardrails and SOAR.
