import base64
import contextlib
import dataclasses
import io
import json
import unittest
from unittest import mock

from interceptor import decide, rtg
from interceptor.secret import SecretError

from .support import (TOKEN, TRACE, FakeRTG, a2a_payload, bearer, http_event,
                      make_jwt, mcp_event, settings, traceparent)


class Harness:
    """The pipeline against a fake RTG."""

    def __init__(self, **env):
        self.env = env
        self.server = FakeRTG()

    def __enter__(self):
        self.server.__enter__()
        self.cfg = settings(REVA_BASE_URL=self.server.url, **self.env)
        self._sleep = mock.patch.object(rtg, "_sleep", lambda _: None)
        self._sleep.start()
        return self

    def __exit__(self, *exc):
        self._sleep.stop()
        self.server.__exit__(*exc)

    def run(self, event):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            out = decide.handle(event, None, self.cfg)
        return out, buffer.getvalue()

    @property
    def body(self):
        """The `rtg/a2a` envelope (token-evaluation shape)."""
        return self.server.requests[-1]["json"]["rtg/a2a"]

    @property
    def root_body(self):
        return self.server.requests[-1]["json"]

    def log(self, logs, event="decision"):
        lines = [json.loads(line) for line in logs.splitlines() if line.strip()]
        return [line for line in lines if line.get("event") == event][-1]


def headers(authorization=True, trace=TRACE, **extra):
    out = {"traceparent": traceparent(trace), "Mcp-Session-Id": "chat-1"}
    if authorization:
        out["Authorization"] = bearer({"sub": "u1"})
    out.update(extra)
    return out


def tool_event(name="srv___tool", args=None, **header_kwargs):
    return mcp_event(name, args or {"q": 1}, headers=headers(**header_kwargs))


def passed(out):
    return "transformedGatewayRequest" in json.dumps(out)


def denied(out):
    return "transformedGatewayResponse" in json.dumps(out)


def deny_code(out):
    block = out["mcp"]["transformedGatewayResponse"]
    return block["body"]["error"]["data"]["code"]


class Evaluation(unittest.TestCase):
    def test_mcp_call_is_evaluated(self):
        with Harness() as h:
            out, logs = h.run(tool_event())
            self.assertTrue(passed(out))
            body = h.body
            self.assertEqual(body["principal"], {"type": "User", "id": "u1"})
            self.assertEqual(body["subject"], {"type": "User", "id": "u1"})
            self.assertEqual(body["action"], {"name": "invokeTool"})
            self.assertEqual(body["resource"]["id"], "srv/tool")
            self.assertEqual(body["session"], {"id": "chat-1"})
            self.assertEqual(body["context"], {"q": 1})     # the tool's arguments, by name
            self.assertIn("rtg/a2a", h.root_body)
            self.assertEqual(h.server.header("X-Reva-Thread-Id"), "chat-1")
            self.assertEqual(h.server.header("X-Reva-Token-Request"), "transaction")
            self.assertTrue(h.server.header("traceparent").startswith(f"00-{TRACE}-"))
            entry = h.log(logs)
            self.assertEqual((entry["decision"], entry["traceSource"]),
                             ("permit", "traceparent"))

    def test_a_later_hop_needs_the_jwt_and_sends_no_hops(self):
        with Harness() as h:
            h.run(tool_event("srv___first"))
            later = mcp_event("srv___second", {"q": 2},
                              headers={"traceparent": traceparent()})
            self.assertEqual(deny_code(h.run(later)[0]), "missing_authorization")
            h.run(mcp_event("srv___second", {"q": 2}, headers=headers()))
            self.assertEqual(h.body["principal"]["id"], "u1")
            self.assertEqual(h.body["session"], {"id": "chat-1"})
            self.assertEqual(h.body["context"], {"q": 2})   # each hop describes its own call
            self.assertEqual(h.server.header("X-Reva-Thread-Id"), "chat-1")

    def test_groups_are_read_from_the_jwt_on_every_hop(self):
        with Harness(REVA_GROUPS_CLAIM="cognito:groups") as h:
            auth = headers(authorization=False,
                           Authorization=bearer({"sub": "u1", "cognito:groups": ["admins"]}))
            h.run(mcp_event("srv___a", {"q": 1}, headers=auth))
            h.run(mcp_event("srv___b", {"q": 2}, headers=auth))
            self.assertEqual(h.body["entities"][0]["parents"],
                             [{"type": "UserGroup", "id": "admins"}])

    def test_no_thread_id_anywhere_makes_the_prompt_its_own_chat(self):
        with Harness() as h:
            event = mcp_event("srv___t", {"q": 1}, headers={
                "traceparent": traceparent(), "Authorization": bearer()})
            _, logs = h.run(event)
            self.assertEqual(h.server.header("X-Reva-Thread-Id"), TRACE)
            self.assertEqual(h.log(logs, "warn")["code"], "thread_missing")

    def test_call_without_a_token_is_denied_locally_and_the_rtg_is_not_asked(self):
        with Harness() as h:
            out, logs = h.run(tool_event(authorization=False))
            self.assertTrue(denied(out))
            self.assertEqual(deny_code(out), "missing_authorization")
            self.assertEqual(out["mcp"]["transformedGatewayResponse"]["statusCode"], 403)
            self.assertEqual(h.server.requests, [])
            self.assertIn("passRequestHeaders", h.log(logs, "local_deny")["reason"])

    def test_a_token_without_the_user_claim_is_denied(self):
        with Harness() as h:
            event = mcp_event("srv___t", {}, headers=headers(
                authorization=False, Authorization=bearer({"email": "x@y"})))
            self.assertEqual(deny_code(h.run(event)[0]), "principal_unresolved")

    def test_user_jwt_header_and_claim_are_configurable(self):
        with Harness(REVA_USER_JWT_HEADER="X-User-Token",
                     REVA_USER_CLAIM="preferred_username") as h:
            h.server.queue(200, {"decision": True, "token": "minted"})
            event = mcp_event("srv___t", {}, headers=headers(
                authorization=False,
                **{"X-User-Token": "Bearer " + make_jwt(
                    {"preferred_username": "bob", "sub": "ignored"})}))
            out, _ = h.run(event)
            self.assertFalse(denied(out))
            self.assertEqual(h.body["principal"]["id"], "bob")
            self.assertEqual(h.server.header("Authorization")[:7], "Bearer ")

    def test_the_rtg_is_told_which_claim_names_the_user_on_every_hop(self):
        jwt = bearer({"oid": "object-id", "sub": "pairwise"})
        for extra in ({}, {"Txn-Token": "prior"}):
            with Harness(REVA_USER_CLAIM="oid") as h:
                h.server.queue(200, {"decision": True, "token": "minted"})
                out, _ = h.run(mcp_event("srv___t", {}, headers=headers(Authorization=jwt, **extra)))
                self.assertFalse(denied(out))
                self.assertEqual(h.server.header("X-Principal-Claim"), "oid")

    def test_the_rtg_sees_the_interceptor_version_in_the_user_agent(self):
        from interceptor import __version__
        with Harness() as h:
            h.server.queue(200, {"decision": True, "token": "minted"})
            h.run(mcp_event("srv___t", {}, headers=headers()))
            self.assertEqual(h.server.header("User-Agent"), f"reva-agentcore-interceptor/{__version__}")

    def test_the_default_claim_is_sent_too_and_the_callers_own_header_is_not_passed_on(self):
        with Harness() as h:
            h.server.queue(200, {"decision": True, "token": "minted"})
            h.run(mcp_event("srv___t", {}, headers=headers(**{"X-Principal-Claim": "oid"})))
            self.assertEqual(h.server.header("X-Principal-Claim"), "sub")

    def test_no_claim_header_without_a_user_jwt(self):
        with Harness() as h:
            h.server.queue(200, {"decision": True, "token": "minted"})
            h.run(mcp_event("srv___t", {}, headers=headers(authorization=False,
                                                           **{"Txn-Token": "prior"})))
            self.assertNotIn("x-principal-claim", [n.lower() for n in h.server.header_names()])


class Enforcement(unittest.TestCase):
    def test_a_policy_deny_is_enforced(self):
        with Harness() as h:
            h.server.queue(403, {"decision": False, "context": {"reason": "forbid matched"}})
            out, logs = h.run(tool_event("srv___second"))
            self.assertTrue(denied(out))
            self.assertEqual(deny_code(out), "policy_denied")
            message = out["mcp"]["transformedGatewayResponse"]["body"]["error"]["message"]
            self.assertEqual(message, "Blocked by your organization's security policy.")
            self.assertNotIn("forbid matched", json.dumps(out))
            self.assertEqual(h.log(logs)["reason"], "forbid matched")

    def test_monitor_mode_logs_the_denial_and_lets_the_call_through(self):
        with Harness(REVA_MONITOR_MODE="true") as h:
            h.server.queue(403, {"decision": False})
            out, logs = h.run(tool_event())
            self.assertTrue(passed(out))
            self.assertEqual(h.log(logs)["decision"], "monitor_would_deny")

    def test_dependency_failure_fails_closed_by_default(self):
        with Harness() as h:
            h.server.default = {"status": 500, "body": {}}
            out, _ = h.run(tool_event())
            self.assertEqual(deny_code(out), "rtg_unavailable")
            self.assertEqual(len(h.server.requests), 2)

    def test_fail_open_passes_on_a_dependency_failure(self):
        with Harness(REVA_FAIL_OPEN="true") as h:
            h.server.default = {"status": 503, "body": {}}
            out, logs = h.run(tool_event())
            self.assertTrue(passed(out))
            self.assertEqual(h.log(logs)["decision"], "permit_fail_open")

    def test_fail_open_never_covers_a_policy_deny_or_an_invalid_request(self):
        with Harness(REVA_FAIL_OPEN="true") as h:
            h.server.queue(403, {"decision": False})
            self.assertEqual(deny_code(h.run(tool_event())[0]), "policy_denied")
            # The call carries context, so a 400 is retried without it: both are refused.
            h.server.queue(400, {"context": {"reason": "invalid session"}})
            h.server.queue(400, {"context": {"reason": "invalid session"}})
            self.assertEqual(deny_code(h.run(tool_event("srv___other"))[0]), "rtg_rejected")

    def test_a_request_refused_because_of_its_context_is_evaluated_again_without_it(self):
        with Harness() as h:
            h.server.queue(400, {"context": {"reason": "invalid Cedar context"}})
            out, logs = h.run(tool_event(args={"channel": "web"}))
            self.assertTrue(passed(out))
            first, second = (r["json"]["rtg/a2a"] for r in h.server.requests[-2:])
            self.assertEqual(first["context"], {"channel": "web"})
            self.assertNotIn("context", second)
            self.assertEqual(second["resource"], first["resource"])
            self.assertEqual(h.log(logs, "warn")["code"], "context_refused")

    def test_a_400_without_context_is_not_retried(self):
        with Harness() as h:
            h.server.queue(400, {"context": {"reason": "invalid session"}})
            out, _ = h.run(mcp_event("srv___tool", {}, headers=headers()))
            self.assertEqual(deny_code(out), "rtg_rejected")
            self.assertEqual(len(h.server.requests), 1)

    def test_what_context_left_out_is_logged_by_name_in_debug_only(self):
        args = {"password": "hunter2", "q": 1}
        with Harness(REVA_DEBUG="true") as h:
            _, logs = h.run(tool_event(args=args))
            self.assertEqual(h.body["context"], {"q": 1})
            self.assertEqual(h.log(logs, "debug_context_left_out")["pairs"],
                             ["password (name looks like a credential)"])
        with Harness() as h:
            _, logs = h.run(tool_event(args=args))
            self.assertNotIn("debug_context_left_out", logs)
            self.assertNotIn("hunter2", logs)

    def test_a_200_without_an_allow_decision_is_a_deny(self):
        with Harness() as h:
            h.server.default = {"status": 200, "body": {"token": "t"}}
            out, _ = h.run(tool_event())
            self.assertEqual(deny_code(out), "policy_denied")

    def test_a_403_that_is_not_a_verdict_is_a_dependency_failure_not_a_policy_deny(self):
        refusal = {"status": 403, "body": {"message": "Forbidden"}}      # an edge or proxy, no decision
        with Harness() as h:
            h.server.default = refusal
            out, _ = h.run(tool_event())
            self.assertEqual(deny_code(out), "rtg_unavailable")
        with Harness(REVA_MONITOR_MODE="true") as h:                     # monitor mode must not wave it through
            h.server.default = refusal
            self.assertTrue(denied(h.run(tool_event())[0]))
        with Harness(REVA_FAIL_OPEN="true") as h:                        # fail-open covers it
            h.server.default = refusal
            self.assertTrue(passed(h.run(tool_event())[0]))

    def test_conditional_allow_is_denied_unless_configured(self):
        body = {"guardrails": {"outcome": "conditional_allow", "reason": "review"}}
        with Harness() as h:
            h.server.queue(200, body)
            self.assertEqual(deny_code(h.run(tool_event())[0]), "policy_denied")
        with Harness(REVA_CONDITIONAL_ALLOW="allow") as h:
            h.server.queue(200, body)
            self.assertTrue(passed(h.run(tool_event())[0]))

    def test_wait_mode_ask_surfaces_approval_token(self):
        ask = {
            "decision": False,
            "context": {
                "obligations": [{
                    "id": "urn:reva:obligation:approval",
                    "approvable": True,
                    "ask_details": "manager must approve",
                    "hitl": {
                        "approval_token": "compact.approval.token",
                        "token_id": "jti-1",
                        "expires_at": "2026-12-07T00:00:00Z",
                    },
                }]
            },
        }
        with Harness() as h:
            h.server.queue(200, ask)
            out, logs = h.run(tool_event())
            block = out["mcp"]["transformedGatewayResponse"]
            data = block["body"]["error"]["data"]
            self.assertEqual(data["code"], "policy_denied")
            self.assertTrue(data["approval_required"])
            self.assertEqual(data["approval_token"], "compact.approval.token")
            self.assertEqual(data["token_id"], "jti-1")
            self.assertEqual(data["ask_reason"], "manager must approve")
            self.assertEqual(data["action"], "invokeTool")
            self.assertEqual(block["headers"]["X-Reva-Approval-Token"], "compact.approval.token")
            self.assertEqual(block["headers"]["X-Reva-Approval-Message"], "manager must approve")
            self.assertTrue(h.log(logs)["approvalRequired"])

    def test_inbound_approval_token_is_forwarded_to_rtg_and_cleared_upstream(self):
        with Harness() as h:
            out, _ = h.run(tool_event(**{"X-Reva-Approval-Token": "compact.approval.token"}))
            self.assertTrue(passed(out))
            self.assertEqual(h.server.header("X-Reva-Approval-Token"), "compact.approval.token")
            upstream = out["mcp"]["transformedGatewayRequest"]["headers"]
            self.assertEqual(upstream.get("X-Reva-Approval-Token"), "")

    def test_custom_deny_message_and_status(self):
        with Harness(REVA_DENY_MESSAGE="No.", REVA_DENY_STATUS="451") as h:
            h.server.queue(403, {"decision": False})
            block = h.run(tool_event())[0]["mcp"]["transformedGatewayResponse"]
            self.assertEqual(block["statusCode"], 451)
            self.assertEqual(block["body"]["error"]["message"], "No.")
            self.assertEqual(block["body"]["jsonrpc"], "2.0")
            self.assertEqual(block["body"]["id"], 1)


class SubjectAndTxnToken(unittest.TestCase):
    def test_entry_hop_subject_is_always_the_user(self):
        with Harness() as h:
            _, logs = h.run(tool_event(**{"x-reva-agent-id": "ignored-agent"}))
            self.assertEqual(h.body["subject"], {"type": "User", "id": "u1"})
            self.assertEqual(h.log(logs)["subjectSource"], "user")

    def test_the_first_call_of_a_turn_is_role_user_whatever_it_is(self):
        with Harness() as h:
            h.run(tool_event())                                # an MCP tool call as the first call
            self.assertEqual(h.body["transmission"]["role"], "user")

    def test_a_nested_hop_sends_no_thread_even_if_the_call_carries_one(self):
        with Harness() as h:
            _, logs = h.run(tool_event(**{"txn-token": "prior.txn.jwt",
                                          "X-Reva-Thread-Id": "chat-7", "Mcp-Session-Id": "chat-7"}))
            self.assertNotIn("session", h.body)
            self.assertNotIn("threadId", h.body)
            self.assertIsNone(h.server.header("X-Reva-Thread-Id"))
            self.assertEqual(h.log(logs)["threadSource"], "nested_hop")
            self.assertEqual(h.body["transmission"]["role"], "agent")

    def test_a_transaction_token_sent_with_a_bearer_prefix_is_forwarded_bare(self):
        with Harness() as h:
            h.run(tool_event(**{"txn-token": "Bearer prior.txn.jwt"}))
            self.assertEqual(h.server.header("Txn-Token"), "prior.txn.jwt")

    def test_nested_hop_omits_subject_when_txn_token_present(self):
        with Harness() as h:
            h.server.default = {"status": 200, "body": {"decision": True, "token": "minted.txn"}}
            out, logs = h.run(tool_event(**{"txn-token": "prior.txn.jwt"}))
            self.assertTrue(passed(out))
            self.assertNotIn("subject", h.body)
            self.assertNotIn("principal", h.body)
            self.assertEqual(h.server.header("Txn-Token"), "prior.txn.jwt")
            self.assertEqual(h.log(logs)["subjectSource"], "transaction_token")


def agent_headers(claims=None, **extra):
    """Headers whose user JWT is the example token: customer cust-1001, plus `claims`."""
    token = {"iss": "https://login.example.com", "sub": "cust-1001",
             "aud": "https://agent-api.example.com", "scope": "billing.read", **(claims or {})}
    return headers(authorization=False, Authorization=bearer(token), **extra)


FORGED = {"act": {"sub": "forged"}, "act.sub": "forged", "azp": "forged",
          "agent": "forged", "subject": "forged"}


class ActingAgent(unittest.TestCase):
    """The entry call names the agent acting for the user when the user's own JWT does."""

    def assert_agent_for_user(self, h, agent, user="cust-1001"):
        self.assertEqual(h.body["subject"], {"type": "Agent", "id": agent})
        self.assertEqual(h.body["principal"], {"type": "User", "id": user})
        self.assertEqual(h.body["transmission"]["role"], "agent")

    def assert_users_own(self, h, user="cust-1001"):
        self.assertEqual(h.body["subject"], {"type": "User", "id": user})
        self.assertEqual(h.body["principal"], {"type": "User", "id": user})
        self.assertEqual(h.body["transmission"]["role"], "user")

    def tool(self, claims=None, **header_kwargs):
        return mcp_event("srv___get_bill", {"month": "dec"},
                         headers=agent_headers(claims, **header_kwargs))

    def test_a_token_without_act_is_the_users_own_call(self):
        with Harness() as h:
            _, logs = h.run(self.tool())
            self.assert_users_own(h)
            self.assertEqual(h.log(logs)["subjectType"], "User")
            self.assertEqual(h.log(logs)["subjectSource"], "user")

    def test_act_sub_names_the_agent_and_the_user_stays_the_principal(self):
        with Harness() as h:
            out, logs = h.run(self.tool({"act": {"sub": "billing-agent"}}))
            self.assertTrue(passed(out))
            self.assert_agent_for_user(h, "billing-agent")
            entry = h.log(logs)
            self.assertEqual((entry["subjectType"], entry["subjectSource"]),
                             ("Agent", "jwt_actor"))
            note = h.log(logs, "agent_call")
            self.assertEqual(note["agent"], "billing-agent")
            self.assertEqual(note["principalHash"], entry["principalHash"])
            self.assertIn("first call by agent billing-agent acting for", note["reason"])
            self.assertNotIn("cust-1001", logs)           # the user is logged hashed, as ever
            # still the entry call: the user's JWT goes to the RTG, the thread is recorded
            self.assertEqual(h.server.header("Authorization")[:7], "Bearer ")
            self.assertEqual(h.body["session"], {"id": "chat-1"})
            self.assertEqual(h.server.header("X-Reva-Thread-Id"), "chat-1")

    def test_nested_act_names_the_outermost_actor(self):
        with Harness() as h:
            h.run(self.tool({"act": {"sub": "agent-b", "act": {"sub": "agent-a"}}}))
            self.assert_agent_for_user(h, "agent-b")

    def test_an_act_that_names_no_agent_is_the_users_own_call_and_is_still_evaluated(self):
        for act in ("billing-agent", {"iss": "x"}, {"sub": ""}, ["billing-agent"]):
            with self.subTest(act=act), Harness() as h:
                out, _ = h.run(self.tool({"act": act}))
                self.assertTrue(passed(out))
                self.assertEqual(len(h.server.requests), 1)
                self.assert_users_own(h)

    def test_the_client_claim_is_ignored_unless_configured(self):
        with Harness() as h:
            h.run(self.tool({"azp": "billing-app"}))
            self.assert_users_own(h)

    def test_the_actor_client_claim_names_the_agent_when_there_is_no_act(self):
        with Harness(REVA_ACTOR_CLIENT_CLAIM="azp") as h:
            h.run(self.tool({"azp": "billing-app"}))
            self.assert_agent_for_user(h, "billing-app")

    def test_a_client_that_is_the_user_changes_nothing(self):
        with Harness(REVA_ACTOR_CLIENT_CLAIM="azp") as h:
            h.run(self.tool({"azp": "cust-1001"}))
            self.assert_users_own(h)

    def test_act_wins_over_the_client(self):
        with Harness(REVA_ACTOR_CLIENT_CLAIM="azp") as h:
            h.run(self.tool({"azp": "billing-app", "act": {"sub": "billing-agent"}}))
            self.assert_agent_for_user(h, "billing-agent")

    def test_a_token_with_neither_act_nor_a_client_is_the_users_own_call(self):
        with Harness(REVA_ACTOR_CLIENT_CLAIM="azp") as h:
            h.run(self.tool())
            self.assert_users_own(h)

    def test_the_actor_claim_is_configurable(self):
        with Harness(REVA_ACTOR_CLAIM="agent.id") as h:
            h.run(self.tool({"agent": {"id": "custom-agent"}, "act": {"sub": "ignored"}}))
            self.assert_agent_for_user(h, "custom-agent")

    def test_the_agent_is_read_from_the_configured_jwt_header(self):
        with Harness(REVA_USER_JWT_HEADER="X-User-Token") as h:
            token = {"sub": "cust-1001", "act": {"sub": "billing-agent"}}
            h.run(mcp_event("srv___t", {}, headers=headers(
                authorization=False, **{"X-User-Token": bearer(token)})))
            self.assert_agent_for_user(h, "billing-agent")

    def test_groups_stay_the_users_when_an_agent_acts(self):
        with Harness(REVA_GROUPS_CLAIM="groups") as h:
            h.run(self.tool({"groups": ["Finance"], "act": {"sub": "billing-agent"}}))
            self.assert_agent_for_user(h, "billing-agent")
            self.assertEqual(h.body["entities"], [{
                "uid": {"type": "User", "id": "cust-1001"},
                "parents": [{"type": "UserGroup", "id": "Finance"}]}])

    def test_every_kind_of_call_is_the_agents_when_the_token_names_one(self):
        token = {"act": {"sub": "billing-agent"}}
        a2a = a2a_payload("Which projects are at risk?", context_id="ctx-7")
        calls = {
            "an MCP tool call": self.tool(token),
            "an A2A JSON-RPC call": http_event(
                "/agent-a/invocations", a2a, headers=agent_headers(token)),
            "an A2A REST call": http_event(
                "/agent-a/message:send", a2a["params"], headers=agent_headers(token)),
            "a plain runtime call": http_event(
                "/my-agent/invocations", {"prompt": "hi"}, headers=agent_headers(token)),
            "a model call": http_event(
                "/inference/v1/chat/completions",
                {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
                headers=agent_headers(token)),
        }
        for name, event in calls.items():
            with self.subTest(name), Harness() as h:
                out, _ = h.run(event)
                self.assertTrue(passed(out))
                self.assertEqual(len(h.server.requests), 1)
                self.assert_agent_for_user(h, "billing-agent")

    def test_the_agent_is_never_read_from_what_the_caller_writes_in_the_request(self):
        # The token names no agent; the request body names one in every place it can.
        a2a = a2a_payload("hello", context_id="ctx-1")
        a2a["params"]["metadata"] = dict(FORGED)
        a2a["params"]["message"]["metadata"] = dict(FORGED)
        a2a["params"]["message"]["parts"][0]["metadata"] = dict(FORGED)
        a2a["params"]["message"]["parts"].append({"kind": "data", "data": dict(FORGED)})
        mcp = mcp_event("srv___t", {**FORGED, "customer": {**FORGED}},
                        headers=agent_headers())
        mcp["mcp"]["gatewayRequest"]["body"]["params"]["_meta"] = dict(FORGED)
        mcp["mcp"]["gatewayRequest"]["body"]["params"]["metadata"] = dict(FORGED)
        runtime = {"prompt": "hi", "metadata": dict(FORGED), **FORGED}
        calls = {
            "MCP arguments and _meta": mcp,
            "A2A request, message and part metadata, and a data part": http_event(
                "/agent-a/invocations", a2a, headers=agent_headers()),
            "an A2A REST body": http_event(
                "/agent-a/message:send", a2a["params"], headers=agent_headers()),
            "a runtime body": http_event("/my-agent/invocations", runtime,
                                         headers=agent_headers()),
            "a model call's metadata": http_event(
                "/inference/v1/chat/completions",
                {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}],
                 "metadata": dict(FORGED), **FORGED},
                headers=agent_headers()),
        }
        for name, event in calls.items():
            for env in ({}, {"REVA_ACTOR_CLIENT_CLAIM": "azp"}):
                with self.subTest(name, settings=env), Harness(**env) as h:
                    h.run(event)
                    self.assertEqual(len(h.server.requests), 1)
                    self.assert_users_own(h)
                    self.assertNotIn("forged", json.dumps(h.body["subject"]))
                    self.assertNotIn("forged", json.dumps(h.body["principal"]))

    def test_a_forged_header_does_not_name_an_agent_either(self):
        with Harness() as h:
            h.run(self.tool(**{"x-reva-agent-id": "forged", "X-Reva-Actor": "forged",
                               "Act": "forged"}))
            self.assert_users_own(h)

    def test_a_token_naming_an_agent_does_not_let_a_forged_body_change_who_it_is(self):
        with Harness() as h:
            event = mcp_event("srv___t", dict(FORGED),
                              headers=agent_headers({"act": {"sub": "billing-agent"}}))
            h.run(event)
            self.assert_agent_for_user(h, "billing-agent")

    def test_a_nested_hop_is_unchanged_even_when_its_jwt_has_act(self):
        with Harness() as h:
            h.server.default = {"status": 200, "body": {"decision": True, "token": "minted.txn"}}
            _, logs = h.run(self.tool({"act": {"sub": "billing-agent"}},
                                      **{"txn-token": "prior.txn.jwt"}))
            self.assertNotIn("subject", h.body)
            self.assertNotIn("principal", h.body)
            self.assertNotIn("entities", h.body)
            self.assertEqual(h.body["transmission"]["role"], "agent")
            self.assertEqual(h.server.header("Txn-Token"), "prior.txn.jwt")
            entry = h.log(logs)
            self.assertEqual((entry["subjectType"], entry["subjectSource"]),
                             ("derived", "transaction_token"))
            self.assertEqual([l for l in logs.splitlines() if '"agent_call"' in l], [])

    def test_a_nested_hop_with_no_jwt_is_unchanged(self):
        with Harness() as h:
            h.run(mcp_event("srv___t", {}, headers={
                "traceparent": traceparent(), "txn-token": "prior.txn.jwt"}))
            self.assertNotIn("subject", h.body)
            self.assertEqual(h.body["transmission"]["role"], "agent")

    def test_an_agent_that_drops_its_token_and_resends_the_jwt_starts_a_new_turn(self):
        # A call that carries no transaction token is an entry call, whoever makes it.
        with Harness() as h:
            h.run(self.tool({"act": {"sub": "billing-agent"}}))
            self.assert_agent_for_user(h, "billing-agent")
            h.run(self.tool({"act": {"sub": "billing-agent"}}, **{"txn-token": "t1"}))
            self.assertNotIn("subject", h.body)

    def test_the_response_report_is_still_decided_by_the_explicit_session_header(self):
        from interceptor.event import parse_event
        from interceptor.finalize import from_envelope

        def response(request_headers):
            return parse_event({"interceptorInputVersion": "1.0", "mcp": {
                "gatewayRequest": {"path": "/mcp", "httpMethod": "POST",
                                   "headers": request_headers,
                                   "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}},
                "gatewayResponse": {"statusCode": 200, "body": {
                    "result": {"content": [{"type": "text", "text": "done"}]}}}}})

        agent_jwt = agent_headers({"act": {"sub": "billing-agent"}})
        # An agent-named JWT and no txn token does not by itself make this the turn's entry.
        self.assertFalse(from_envelope(response(agent_jwt)).should_summarize)
        # The explicit session header does, with or without a txn token.
        self.assertTrue(from_envelope(
            response({**agent_jwt, "X-Reva-Session-Id": "ui-chat"})).should_summarize)
        self.assertTrue(from_envelope(
            response({**agent_jwt, "X-Reva-Session-Id": "ui-chat",
                      "Txn-Token": "minted.txn"})).should_summarize)
        # A txn token without the header does not.
        self.assertFalse(from_envelope(
            response({**agent_jwt, "Txn-Token": "minted.txn"})).should_summarize)


class A2aAndRuntime(unittest.TestCase):
    def a2a(self, **kwargs):
        return http_event("/agent-a/invocations",
                          a2a_payload(**kwargs), headers=headers())

    def test_an_a2a_call_is_an_invoke_agent_hop_by_the_user(self):
        with Harness() as h:
            event = self.a2a(text="Which projects are at risk?", context_id="ctx-7")
            event["http"]["gatewayRequest"]["headers"].pop("Mcp-Session-Id")
            out, _ = h.run(event)
            self.assertEqual(out["http"]["transformedGatewayRequest"]["body"],
                             event["http"]["gatewayRequest"]["body"])
            body = h.body
            self.assertEqual(h.root_body["content"], "Which projects are at risk?")
            self.assertEqual(body["action"], {"name": "invokeAgent"})
            self.assertEqual(body["resource"]["type"], "Agent")
            self.assertEqual(body["resource"]["id"], "agent-a")
            self.assertEqual(body["subject"], {"type": "User", "id": "u1"})
            self.assertEqual(body["transmission"]["role"], "user")
            self.assertEqual(body["transmission"]["content"], "Which projects are at risk?")
            self.assertEqual(h.server.header("X-Reva-Thread-Id"), "ctx-7")
            self.assertEqual(body["session"], {"id": "ctx-7"})

    def test_a2a_metadata_reaches_the_context_under_its_own_names(self):
        with Harness() as h:
            event = http_event("/agent-a/invocations", a2a_payload(), headers=headers())
            payload = json.loads(base64.b64decode(event["http"]["gatewayRequest"]["body"]))
            payload["params"]["message"]["metadata"] = {
                "countries": ["ES", "PT"], "years": [], "traceNote": "stays here"}
            event = http_event("/agent-a/invocations", payload, headers=headers())
            h.run(event)
            context = h.body["context"]
            self.assertEqual(context["countries"], ["ES", "PT"])
            self.assertEqual(context["traceNote"], "stays here")
            self.assertNotIn("years", context)                             # an empty set

    def test_an_a2a_deny_is_a_jsonrpc_error_with_the_request_id_base64_encoded(self):
        with Harness() as h:
            h.server.queue(403, {"decision": False})
            out, _ = h.run(self.a2a())
            block = out["http"]["transformedGatewayResponse"]
            self.assertEqual((block["statusCode"], block["contentType"]), (403, "application/json"))
            payload = json.loads(base64.b64decode(block["body"]))
            self.assertEqual(payload["id"], "req-1")
            self.assertEqual(payload["error"]["data"]["code"], "policy_denied")

    def test_a_plain_runtime_deny_is_a_plain_error_object(self):
        with Harness() as h:
            h.server.queue(403, {"decision": False})
            event = http_event("/my-agent/invocations", {"prompt": "hi"}, headers=headers())
            payload = json.loads(base64.b64decode(
                h.run(event)[0]["http"]["transformedGatewayResponse"]["body"]))
            self.assertEqual(payload["error"]["type"], "permission_denied")
            self.assertEqual(payload["error"]["code"], "policy_denied")

    def test_agent_to_agent_hop_uses_txn_token_not_agent_header(self):
        with Harness() as h:
            h.server.default = {"status": 200, "body": {"decision": True, "token": "t1"}}
            h.run(http_event("/orchestrator/invocations", a2a_payload("question"),
                             headers=headers()))
            h.run(http_event("/analytics/invocations", a2a_payload("sub question"),
                             headers={**headers(), "txn-token": "t1"}))
            body = h.body
            self.assertNotIn("subject", body)
            self.assertNotIn("principal", body)
            # Nested hop with txn token uses role=agent (speaker is the agent).
            self.assertEqual(body["transmission"]["role"], "agent")
            self.assertNotIn("context", body)
            self.assertEqual(h.server.header("Txn-Token"), "t1")


class PassThroughAndLocalDenies(unittest.TestCase):
    def test_traffic_that_is_not_a_call_passes_without_asking(self):
        with Harness() as h:
            for event in (mcp_event(method="tools/list"), mcp_event(method="initialize"),
                          mcp_event(http_method="GET", body=None),
                          http_event("/health", {"x": 1})):
                self.assertTrue(passed(h.run(event)[0]), event)
            self.assertEqual(h.server.requests, [])

    def test_inference_chat_completions_is_evaluated_as_invoke_model(self):
        with Harness() as h:
            event = http_event(
                "/inference/v1/chat/completions",
                {"model": "gpt-4o",
                 "messages": [{"role": "user", "content": "say hi"}]},
                headers=headers())
            out, _ = h.run(event)
            self.assertTrue(passed(out))
            self.assertEqual(h.body["action"]["name"], "invokeModel")
            self.assertEqual(h.body["resource"],
                             {"type": "Model", "id": "gpt-4o", "name": "gpt-4o"})
            self.assertEqual(h.root_body.get("userQuery") or h.root_body.get("content"),
                             "say hi")

    def test_a_bodiless_passthrough_echoes_an_empty_object_not_null(self):
        with Harness() as h:
            out, _ = h.run(mcp_event(http_method="GET", body=None))
            self.assertEqual(out["mcp"]["transformedGatewayRequest"], {"body": {}})

    def test_unclassified_traffic_can_be_denied(self):
        with Harness(REVA_UNCLASSIFIED="deny") as h:
            out, _ = h.run(http_event("/health", {"x": 1}))
            payload = json.loads(base64.b64decode(out["http"]["transformedGatewayResponse"]["body"]))
            self.assertEqual(payload["error"]["code"], "unclassified_traffic")

    def test_a_batch_hiding_a_tool_call_is_denied(self):
        with Harness() as h:
            batch = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "s___t"}}]
            out, _ = h.run(mcp_event(body=batch, headers=headers()))
            self.assertEqual(deny_code(out), "batch_unsupported")
            self.assertEqual(h.server.requests, [])

    def test_a_response_leg_is_returned_untouched_even_with_a_broken_config(self):
        with Harness() as h:
            h.cfg = settings(REVA_AUTH_MODE="nonsense")
            response = {"statusCode": 200, "body": {"jsonrpc": "2.0", "id": 1,
                                                    "result": {"content": []}}}
            out, _ = h.run(mcp_event(response=response))
            self.assertEqual(out["mcp"]["transformedGatewayResponse"],
                             {"body": response["body"], "statusCode": 200})
            http_response = {"http": {"gatewayRequest": None,
                                      "gatewayResponse": {"statusCode": 200, "body": "e30="}}}
            self.assertEqual(h.run(http_response)[0],
                             {"interceptorOutputVersion": "1.0", "http": {}})

    def test_a_bad_config_denies_every_request(self):
        with Harness() as h:
            h.cfg = settings(REVA_AUTH_MODE="nonsense")
            out, logs = h.run(tool_event())
            self.assertEqual(deny_code(out), "config_error")
            self.assertIn("REVA_AUTH_MODE", h.log(logs, "local_deny")["reason"])

    def test_not_a_gateway_event_is_denied_not_raised(self):
        with Harness() as h:
            for bad in (None, [], "text", {}, {"mcp": "x"}):
                out, _ = h.run(bad)
                self.assertIn("transformedGatewayResponse", json.dumps(out))


class Trace(unittest.TestCase):
    def test_no_traceparent_mints_a_trace(self):
        with Harness() as h:
            event = mcp_event("srv___t", {"q": 1}, headers={"Authorization": bearer(),
                                                            "Mcp-Session-Id": "chat-1"})
            out, logs = h.run(event)
            self.assertTrue(passed(out))
            self.assertEqual(h.log(logs)["traceSource"], "minted")
            self.assertTrue(h.server.header("traceparent"))
            self.assertEqual(h.body["session"], {"id": "chat-1"})

    def test_no_traceparent_can_be_denied(self):
        with Harness(REVA_ON_MISSING_TRACEPARENT="deny") as h:
            out, _ = h.run(mcp_event("srv___t", {}, headers={"Authorization": bearer()}))
            self.assertEqual(deny_code(out), "traceparent_missing")

    def test_trace_header_fallback_for_callers_that_cannot_send_traceparent(self):
        with Harness(REVA_TRACE_HEADER="X-Trace-Id") as h:
            event = mcp_event("srv___t", {}, headers={
                "Authorization": bearer(), "Mcp-Session-Id": "c", "X-Trace-Id": "d" * 32})
            _, logs = h.run(event)
            self.assertEqual((h.log(logs)["trace"], h.log(logs)["traceSource"]),
                             ("d" * 32, "header"))


class Secrecy(unittest.TestCase):
    def test_no_token_ever_reaches_the_logs_even_in_debug(self):
        with Harness(REVA_DEBUG="true") as h:
            jwt = make_jwt({"sub": "u1"})
            event = mcp_event("srv___t", {"q": 1}, headers=headers())
            _, logs = h.run(event)
            h.server.queue(500, {})
            h.server.queue(500, {})
            _, failure_logs = h.run(tool_event("srv___other"))
            for text in (logs, failure_logs):
                self.assertNotIn(TOKEN, text)
                self.assertNotIn(jwt, text)
                self.assertNotIn("Bearer", text)
            shape = h.log(logs, "debug_event")
            self.assertIn("authorization", shape["headers"])


class RtgCredential(unittest.TestCase):
    """The RTG token comes from Secrets Manager, and only when a call is actually evaluated."""

    def test_the_token_comes_from_the_secret(self):
        with Harness() as h:
            h.cfg = dataclasses.replace(h.cfg, token="")
            with mock.patch("interceptor.secret.get_token", return_value="from-the-secret"):
                out, _ = h.run(tool_event())
            self.assertTrue(passed(out))
            self.assertEqual(h.server.header("X-API-Token"), "Bearer from-the-secret")

    def test_an_unreadable_secret_denies_before_the_rtg_is_touched(self):
        for env in ({}, {"REVA_FAIL_OPEN": "true"}):
            with self.subTest(env=env), Harness(**env) as h:
                h.cfg = dataclasses.replace(h.cfg, token="")
                failure = SecretError("cannot read secret 'reva/secrets': AccessDenied")
                with mock.patch("interceptor.secret.get_token", side_effect=failure):
                    out, logs = h.run(tool_event())
                self.assertEqual(deny_code(out), "token_unavailable")
                self.assertEqual(h.server.requests, [])
                self.assertIn("cannot read secret", h.log(logs, "local_deny")["reason"])

    def test_calls_that_are_not_evaluated_never_read_the_secret(self):
        with Harness() as h:
            h.cfg = dataclasses.replace(h.cfg, token="")
            with mock.patch("interceptor.secret.get_token", side_effect=SecretError("down")) as get:
                self.assertTrue(passed(h.run(mcp_event(method="tools/list",
                                                       headers=headers()))[0]))
                h.run(mcp_event(response={"statusCode": 200, "body": {}}))
            get.assert_not_called()


class LambdaHandler(unittest.TestCase):
    def setUp(self):
        import handler
        self.handler = handler
        self.addCleanup(setattr, handler, "_SETTINGS", handler._SETTINGS)

    def test_lambda_handler_never_raises(self):
        self.handler._SETTINGS = settings()
        for bad in (None, [], "x", 5, {}, {"mcp": 5}, {"http": {"gatewayRequest": 5}},
                    {"mcp": {"gatewayRequest": {"body": {"method": ["x"]}}}}):
            with contextlib.redirect_stdout(io.StringIO()):
                out = self.handler.lambda_handler(bad, None)
            self.assertEqual(out["interceptorOutputVersion"], "1.0")

    def test_an_internal_error_is_a_deny_shaped_for_the_transport(self):
        self.handler._SETTINGS = settings()
        with mock.patch.object(decide, "handle", side_effect=RuntimeError("boom")):
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                mcp = self.handler.lambda_handler(mcp_event(), None)
                http = self.handler.lambda_handler(http_event(payload={}), None)
        self.assertEqual(mcp["mcp"]["transformedGatewayResponse"]["statusCode"], 403)
        self.assertEqual(mcp["mcp"]["transformedGatewayResponse"]["body"]["error"]["data"]["code"],
                         "internal_error")
        self.assertEqual(http["http"]["transformedGatewayResponse"]["statusCode"], 403)
        self.assertIn("RuntimeError", buffer.getvalue())

    def test_settings_are_built_once_per_container(self):
        self.handler._SETTINGS = None
        with mock.patch.dict("os.environ", {"REVA_BASE_URL": "https://example.test"}):
            first = self.handler._settings()
            self.assertIs(first, self.handler._settings())


if __name__ == "__main__":
    unittest.main()
