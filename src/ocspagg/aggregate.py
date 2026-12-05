"""OCSP aggregation: responder binding, freshness, quorum and verdict."""

from __future__ import annotations

import hashlib

ERROR = "invalid ocsp aggregation"
STAGES = ("request", "response", "freshness", "quorum", "verdict")
POLICIES = ("any", "quorum", "unanimous")
DEFAULT_POLICY = "any"
STATUSES = ("good", "revoked", "unknown")
HEX = frozenset("0123456789abcdef")
MAX_SERIAL = 40
MAX_RESPONDER = 64
MAX_RESPONSES = 6
REQUIRED = {"any": 1, "quorum": 2, "unanimous": 3}


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low=1, high=None):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if value < low or (high is not None and value > high):
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _signature(cert_id, status, this_update, next_update, responder, key):
    material = "|".join(
        (
            "ocsp",
            cert_id,
            status,
            str(this_update),
            str(next_update),
            responder,
            key,
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the aggregation budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "statuses": list(STATUSES),
        "required": dict(REQUIRED),
        "max_responses": MAX_RESPONSES,
    }


def parse_request(document):
    """Validate one status request and canonicalize the serial number."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"issuer_hash", "serial"}:
        raise ValueError(ERROR)
    issuer_hash = _hex(document["issuer_hash"], 64)
    serial = _text(document["serial"], MAX_SERIAL)
    if any(char not in HEX for char in serial):
        raise ValueError(ERROR)
    canonical = serial.lstrip("0") or "0"
    return {
        "state": "request",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "issuer_hash": issuer_hash,
        "serial": canonical,
        "cert_id": issuer_hash + ":" + canonical,
        "responses": [],
        "counted": [],
        "status": "",
        "policy": "",
    }


def accept_response(state, response, responders):
    """Check one responder answer and append it to the aggregation."""
    if state.get("state") not in ("request", "response"):
        return state
    if not isinstance(response, dict) or set(response) != {
        "cert_id",
        "status",
        "this_update",
        "next_update",
        "responder",
        "signature",
    }:
        raise ValueError(ERROR)
    if response["cert_id"] != state["cert_id"]:
        raise ValueError(ERROR)
    status = response["status"]
    if status not in STATUSES:
        raise ValueError(ERROR)
    responder = _text(response["responder"], MAX_RESPONDER)
    if responder not in responders:
        raise ValueError(ERROR)
    this_update = _count(response["this_update"])
    next_update = _count(response["next_update"])
    if next_update <= this_update:
        raise ValueError(ERROR)
    signature = _hex(response["signature"], 64)
    expected = _signature(
        state["cert_id"],
        status,
        this_update,
        next_update,
        responder,
        responders[responder],
    )
    if signature != expected:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "response"
    out["stage"] = "response"
    out["stages"] = list(STAGES[:2])
    out["responses"] = state["responses"] + [
        {
            "responder": responder,
            "status": status,
            "this_update": this_update,
            "next_update": next_update,
            "signature": signature,
        }
    ]
    return out


def check_freshness(state, now=0):
    """Check every accepted answer against the aggregation instant."""
    if state.get("state") != "response":
        return state
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise ValueError(ERROR)
    for item in state["responses"]:
        if not item["this_update"] <= now <= item["next_update"]:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "fresh"
    out["stage"] = "freshness"
    out["stages"] = list(STAGES[:3])
    return out


def judge_quorum(state, policy=DEFAULT_POLICY):
    """Apply the counting policy to the fresh answers."""
    if state.get("state") != "fresh":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    required = REQUIRED[policy]
    by_responder = {}
    for item in state["responses"]:
        by_responder.setdefault(item["responder"], item)
    ordered = [by_responder[name] for name in sorted(by_responder)]
    if len(ordered) < required:
        raise ValueError(ERROR)
    statuses = {item["status"] for item in ordered}
    if policy != "any" and len(statuses) != 1:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "quorum"
    out["stage"] = "quorum"
    out["stages"] = list(STAGES[:4])
    out["counted"] = ordered
    out["policy"] = policy
    return out


def decide(state):
    """Collapse the counted answers into one verdict."""
    if state.get("state") != "quorum":
        return state
    statuses = [item["status"] for item in state["counted"]]
    if "revoked" in statuses:
        final = "revoked"
    elif statuses and all(status == "good" for status in statuses):
        final = "good"
    else:
        final = "unknown"
    out = dict(state)
    out["state"] = "verdict"
    out["stage"] = "verdict"
    out["stages"] = list(STAGES)
    out["status"] = final
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "cert_id": "",
        "serial": "",
        "status": "",
        "responders": 0,
        "policy": "",
    }


def run_aggregation(document, responses, responders, policy=DEFAULT_POLICY, now=0):
    """Walk request, response, freshness, quorum and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(responders, dict) or not responders:
        raise ValueError(ERROR)
    try:
        state = parse_request(document)
    except ValueError:
        return _reject("request", "malformed_request")
    if not isinstance(responses, list) or not 1 <= len(responses) <= MAX_RESPONSES:
        return _reject("response", "response_rejected")
    for response in responses:
        try:
            state = accept_response(state, response, responders)
        except ValueError:
            return _reject("response", "response_rejected")
    try:
        state = check_freshness(state, now)
    except ValueError:
        return _reject("freshness", "stale_response")
    try:
        state = judge_quorum(state, policy)
    except ValueError:
        return _reject("quorum", "quorum_not_met")
    verdict = decide(state)
    return {
        "state": "verdict",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "cert_id": verdict["cert_id"],
        "serial": verdict["serial"],
        "status": verdict["status"],
        "responders": len(verdict["counted"]),
        "policy": policy,
    }
