# AGENTS.md

Guidance for AI coding agents. It covers two jobs: building an agent that calls
through an AgentCore Gateway with the Reva interceptor, and changing this
repository.

## Building an agent that calls through the gateway

The Lambda interceptor asks Reva Trust Guardian (the RTG) about every request
that reaches the gateway, before the gateway forwards it to a target. An agent
you write has to send the right headers on each call. The reference is
[`README.md`](README.md#what-agents-must-send).

1. **Entry call of a prompt.** Send the user's JWT unchanged, in the header
   `REVA_USER_JWT_HEADER` names (default `Authorization: Bearer <JWT>`). Also send
   a `traceparent` and a thread id (`X-Reva-Session-Id`). A token that names the
   acting agent at `act.sub` (OAuth token exchange) makes the call the agent's,
   with the user as principal. The interceptor reads the agent from the token
   only, so nothing in a message body, tool arguments or `metadata` can name one.
2. **Every nested call.** Send the `Txn-Token` that arrived on the request you are
   handling. Send that same token on every call you make while handling the
   request: a tool call, a call to another agent, in any order and in any number.
3. **The interceptor returns no token on a response.** You have only the token you
   received. Don't look for a new one to send on the next call, and never replace
   your token with one you read from anywhere else. Reva takes the calling agent
   from the token, so a token issued for another service records that service as
   the caller.
4. **Your token reaches you only if the allowlists let it through.** Add
   `Txn-Token` and `X-REVA-TOKEN` to the gateway target's `allowedRequestHeaders`
   and the Runtime's `requestHeaderAllowlist`, or AgentCore drops them before
   your agent sees them.
5. **Never put a token in a message body or create one.** When you call another
   agent, the interceptor injects that agent's own token on the request it
   receives. That agent sends its own token on its own calls.
6. **`traceparent`.** Keep the prompt's trace id on every call.

In code, the token is read once, from the inbound request, and never reassigned:

```python
class Turn:
    def __init__(self, txn_token: str) -> None:
        self.txn_token = txn_token  # from the inbound request's Txn-Token header

    def post(self, url: str, **kwargs):
        headers = {"Txn-Token": self.txn_token, **kwargs.pop("headers", {})}
        return httpx.post(url, headers=headers, **kwargs)
        # Do not assign self.txn_token from the response.
```

## Changing this repository

- **Wording.** Say "interceptor" and "the RTG", as the README does. Use American
  English. Describe current behavior in the README.
- **Layout.** The Lambda entry point is `handler.py`; the logic is in
  `interceptor/`. `cloudformation/` holds the deployment template.
- **Tests.** `python3 -m unittest discover -s tests -t .` runs from the repository
  root.
