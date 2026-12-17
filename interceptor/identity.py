"""Who is calling: the principal and groups from the gateway-validated JWT.

The gateway has already validated the bearer JWT, so its payload is decoded
without re-verifying the signature. Nothing here ever logs a token.

principal  the human (or the client, for a machine token): one claim, default `sub`
           (``REVA_USER_CLAIM``), read from ``REVA_USER_JWT_HEADER`` (default
           ``Authorization``).
agent      on an entry call, the agent acting for that user, when the same JWT names one:
           the value at ``REVA_ACTOR_CLAIM`` (default `act.sub`), else the OAuth client
           at ``REVA_ACTOR_CLIENT_CLAIM`` when that is set. Read from the token only,
           never from the request body.
Agent subject on nested hops is derived by the RTG from Txn-Token,
not from a body field or X-Reva-Agent-Id header.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from .config import Settings

MAX_TOKEN_CHARS = 16 * 1024
MAX_ID_CHARS = 256


def bearer_token(headers: Mapping[str, str],
                 header_or_cfg: Union[str, Settings, None] = None) -> str:
    """The user JWT from the configured header (REVA_USER_JWT_HEADER, default Authorization).

    Only ``Bearer <token>`` is accepted, whatever the header is called; the scheme is matched
    without regard to case, and the header name too. Anything else reads as no token.
    """
    if isinstance(header_or_cfg, Settings):
        name = header_or_cfg.user_jwt_header or "Authorization"
    elif isinstance(header_or_cfg, str) and header_or_cfg.strip():
        name = header_or_cfg
    else:
        name = "Authorization"
    value = (headers.get(name.strip().lower()) or "").strip()
    if value[:7].lower() != "bearer ":
        return ""
    return value[7:].strip()


def jwt_claims(token: str) -> Dict[str, Any]:
    """The payload of a JWT, unverified. {} for anything that is not one."""
    if not token or len(token) > MAX_TOKEN_CHARS:
        return {}
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    segment = parts[1]
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        claims = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _lookup(claims: Mapping[str, Any], path: str) -> Any:
    """The literal key first (`cognito:username`, URL-shaped claims), then a dotted path."""
    if path in claims:
        return claims[path]
    node: Any = claims
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def claim_value(claims: Mapping[str, Any], path: str) -> Optional[str]:
    value = _lookup(claims, path) if path else None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value).strip()
    return text[:MAX_ID_CHARS] if text else None


def claim_list(claims: Mapping[str, Any], path: str) -> List[str]:
    value = _lookup(claims, path) if path else None
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value
            if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()]


def resolve_principal(headers: Mapping[str, str], cfg: Settings
                      ) -> Tuple[Optional[str], List[str], str]:
    """(principal id, groups, error code). The code is "" on success."""
    token = bearer_token(headers, cfg)
    if not token:
        return None, [], "missing_authorization"
    claims = jwt_claims(token)
    if not claims:
        return None, [], "invalid_authorization"
    principal = claim_value(claims, cfg.user_claim)
    if not principal:
        return None, [], "principal_unresolved"
    return principal, claim_list(claims, cfg.groups_claim), ""


def resolve_agent(headers: Mapping[str, str], cfg: Settings, user: str) -> Optional[str]:
    """The agent acting for `user`, as the user's JWT names it, or None when it names none.

    The agent is the value at ``REVA_ACTOR_CLAIM`` (default `act.sub`). RFC 8693 puts the
    current actor outermost and prior actors nested inside it, so the dotted path reads the
    current one; an `act` that is not an object, or has no `sub`, names no agent. With no
    agent there, ``REVA_ACTOR_CLIENT_CLAIM`` (for example `azp`), when set, names it, unless
    the client is the user. Only the token is read: nothing the caller writes in the request
    can name an agent.
    """
    claims = jwt_claims(bearer_token(headers, cfg))
    agent = claim_value(claims, cfg.actor_claim)
    if agent:
        return agent
    client = claim_value(claims, cfg.actor_client_claim)
    if client and client != user:
        return client
    return None
