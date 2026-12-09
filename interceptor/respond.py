"""What the Lambda returns to the gateway.

The output is versioned and shaped per transport. These shapes were each verified
against a live gateway; getting one wrong is not a deny, it is
`InterceptorException - Received invalid response from interceptor` for a permit
as well as a refusal.

    pass an MCP request     {"mcp": {"transformedGatewayRequest": {"body": <the request body>}}}
                            (the version alone is accepted and then answers the caller
                            with an empty body: an absent transform means "this is the
                            whole answer")
    pass an HTTP request    {"http": {"transformedGatewayRequest": {"body": <base64 as received>}}}
    pass any response       MCP echoes the body and status; HTTP says nothing: `{"http": {}}`
    deny                    a REQUEST interceptor that returns a transformed RESPONSE
                            short-circuits: the target is never called.

A deny is HTTP 403 whether policy refused it or no decision could be obtained. The
body's `data.code` says which. JSON-RPC either way for MCP and A2A, so a caller
parses one error shape whichever route refused it.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, Optional

from .event import Envelope
from .rtg import APPROVAL_TOKEN_HEADER

OUTPUT_VERSION = "1.0"
JSONRPC_DENY_CODE = -32003


def pass_request(env: Envelope, txn_token: Optional[str] = None,
                 clear_approval_token: bool = False) -> Dict[str, Any]:
    """Pass the request through; on allow inject txn headers when minted.

    Injects Txn-Token / X-REVA-TOKEN (must be on the target's
    allowedRequestHeaders). Does not inject Authorization. When the inbound
    call carried a wait-mode approval token, clears it so it is not forwarded
    upstream.
    """
    inject: Dict[str, str] = {}
    if txn_token:
        inject["Txn-Token"] = txn_token
        inject["X-REVA-TOKEN"] = txn_token
    if clear_approval_token:
        # Empty value drops the header when AgentCore merges interceptor
        # headers over the inbound request.
        inject[APPROVAL_TOKEN_HEADER] = ""

    if env.transport == "http":
        if not env.raw_body and not inject:
            return {"interceptorOutputVersion": OUTPUT_VERSION, "http": {}}
        transform: Dict[str, Any] = {}
        if env.raw_body:
            transform["body"] = env.raw_body
        if inject:
            transform["headers"] = inject
        return {"interceptorOutputVersion": OUTPUT_VERSION,
                "http": {"transformedGatewayRequest": transform}}
    body = env.body if env.body is not None else {}
    transform_mcp: Dict[str, Any] = {"body": body}
    if inject:
        transform_mcp["headers"] = inject
    return {"interceptorOutputVersion": OUTPUT_VERSION,
            "mcp": {"transformedGatewayRequest": transform_mcp}}


def pass_response(env: Envelope) -> Dict[str, Any]:
    # AWS docs: empty http object passes the Runtime response through unchanged.
    if env.transport == "http":
        return {"interceptorOutputVersion": OUTPUT_VERSION, "http": {}}
    response = env.response or {}
    return {"interceptorOutputVersion": OUTPUT_VERSION,
            "mcp": {"transformedGatewayResponse": {
                "body": response.get("body", {}),
                "statusCode": response.get("statusCode", 200)}}}


def _approval_fields(approval: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not approval:
        return {}
    fields: Dict[str, Any] = {"approval_required": True}
    for key in ("approval_token", "token_id", "expires_at", "action", "resource"):
        value = approval.get(key)
        if value is not None and value != "":
            fields[key] = value
    reason = approval.get("reason")
    if isinstance(reason, str) and reason:
        fields["ask_reason"] = reason
    return fields


def _jsonrpc_error(request_id: Any, message: str, code: str,
                   approval: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    data: Dict[str, Any] = {"code": code}
    data.update(_approval_fields(approval))
    return {"jsonrpc": "2.0", "id": request_id if request_id is not None else 0,
            "error": {"code": JSONRPC_DENY_CODE, "message": message, "data": data}}


def _deny(transport: str, body: Any, message: str, code: str, status: int,
          approval: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    request_id = body.get("id") if isinstance(body, dict) else None
    response_headers: Dict[str, str] = {}
    if approval and isinstance(approval.get("approval_token"), str) and approval["approval_token"]:
        # Always set both approval headers on a wait-mode deny.
        response_headers[APPROVAL_TOKEN_HEADER] = approval["approval_token"]
        reason = approval.get("reason")
        response_headers["X-Reva-Approval-Message"] = reason if isinstance(reason, str) else ""
    if transport == "http":
        if isinstance(body, dict) and "jsonrpc" in body:
            payload = _jsonrpc_error(request_id, message, code, approval)
        else:
            payload = {"error": {"type": "permission_denied", "code": code,
                                 "message": message}}
            payload.update(_approval_fields(approval))
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        transform: Dict[str, Any] = {
            "statusCode": status, "contentType": "application/json", "body": encoded}
        if response_headers:
            transform["headers"] = response_headers
        return {"interceptorOutputVersion": OUTPUT_VERSION,
                "http": {"transformedGatewayResponse": transform}}
    mcp_transform: Dict[str, Any] = {
        "statusCode": status, "body": _jsonrpc_error(request_id, message, code, approval)}
    if response_headers:
        mcp_transform["headers"] = response_headers
    return {"interceptorOutputVersion": OUTPUT_VERSION,
            "mcp": {"transformedGatewayResponse": mcp_transform}}


def deny(env: Envelope, message: str, code: str, status: int = 403,
         approval: Optional[Dict[str, Any]] = None,
         action: str = "", resource: str = "") -> Dict[str, Any]:
    enriched = dict(approval) if approval else None
    if enriched is not None:
        if action:
            enriched["action"] = action
        if resource:
            enriched["resource"] = resource
    return _deny(env.transport, env.body, message, code, status, enriched)


def emergency_deny(event: Any, message: str, code: str, status: int = 403,
                   body: Optional[Any] = None) -> Dict[str, Any]:
    """A deny built from the raw event, for when parsing it is what failed."""
    transport = "http" if isinstance(event, dict) and isinstance(event.get("http"), dict) else "mcp"
    return _deny(transport, body, message, code, status)
