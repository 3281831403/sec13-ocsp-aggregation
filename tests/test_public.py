"""Public smoke tests for OCSP responder aggregation."""

from __future__ import annotations

import hashlib

import pytest

from ocspagg import (
    STAGES,
    accept_response,
    check_freshness,
    decide,
    judge_quorum,
    parse_request,
    profile,
    run_aggregation,
)

NOW = 1_700_000_000
ISSUER = hashlib.sha256(b"issuer-alpha").hexdigest()
SERIAL = "00ff7c"
CANONICAL = "ff7c"
RESPONDERS = {"rsp-1": "k1", "rsp-2": "k2", "rsp-3": "k3"}


def request(issuer_hash=ISSUER, serial=SERIAL):
    return {"issuer_hash": issuer_hash, "serial": serial}


def cert_id(issuer_hash=ISSUER, serial=CANONICAL):
    return issuer_hash + ":" + serial


def signature(status="good", responder="rsp-1", this_update=NOW - 60, next_update=NOW + 600, cert=None):
    material = "|".join(
        (
            "ocsp",
            cert_id() if cert is None else cert,
            status,
            str(this_update),
            str(next_update),
            responder,
            RESPONDERS.get(responder, "rogue"),
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def response(
    status="good",
    responder="rsp-1",
    this_update=NOW - 60,
    next_update=NOW + 600,
    sig=None,
    cert=None,
):
    return {
        "cert_id": cert_id() if cert is None else cert,
        "status": status,
        "this_update": this_update,
        "next_update": next_update,
        "responder": responder,
        "signature": signature(status, responder, this_update, next_update, cert)
        if sig is None
        else sig,
    }


def accepted(*items):
    state = parse_request(request())
    for item in items:
        state = accept_response(state, item, RESPONDERS)
    return state


def test_profile_and_request_canonicalization():
    assert profile()["statuses"] == ["good", "revoked", "unknown"]
    assert profile()["required"] == {"any": 1, "quorum": 2, "unanimous": 3}
    parsed = parse_request(request())
    assert parsed["state"] == "request" and parsed["stages"] == ["request"]
    assert parsed["serial"] == CANONICAL and parsed["cert_id"] == cert_id()
    assert parse_request(request(serial="0000"))["serial"] == "0"
    assert parse_request(request(serial="ff7c"))["cert_id"] == cert_id()
    with pytest.raises(ValueError):
        parse_request(request(issuer_hash=ISSUER.upper()))
    with pytest.raises(ValueError):
        parse_request(request(serial="xy"))
    with pytest.raises(ValueError):
        parse_request(dict(request(), extra=1))
    with pytest.raises(ValueError):
        profile("quorum-plus")


def test_response_binding_and_signature():
    state = parse_request(request())
    checked = accept_response(state, response(), RESPONDERS)
    assert checked["state"] == "response" and checked["stages"] == list(STAGES[:2])
    assert checked["responses"][0]["status"] == "good"
    with pytest.raises(ValueError):
        accept_response(state, response(responder="rsp-9"), RESPONDERS)
    with pytest.raises(ValueError):
        accept_response(state, response(sig=signature()[:32] + "0" * 32), RESPONDERS)
    with pytest.raises(ValueError):
        accept_response(state, response(status="maybe"), RESPONDERS)
    with pytest.raises(ValueError):
        accept_response(state, response(cert=ISSUER + ":" + "ff7d"), RESPONDERS)
    with pytest.raises(ValueError):
        accept_response(state, response(cert=ISSUER + ":ff7c00"), RESPONDERS)


def test_freshness_window():
    state = accepted(response())
    fresh = check_freshness(state, NOW)
    assert fresh["state"] == "fresh" and fresh["stages"] == list(STAGES[:3])
    assert check_freshness(state, NOW + 600)["state"] == "fresh"
    with pytest.raises(ValueError):
        check_freshness(state, NOW + 601)
    with pytest.raises(ValueError):
        check_freshness(state, NOW - 61)
    with pytest.raises(ValueError):
        check_freshness(accepted(response(this_update=NOW, next_update=NOW)), NOW)


def test_quorum_counts_and_policy():
    two = accepted(response(responder="rsp-1"), response(responder="rsp-2"))
    judged = judge_quorum(check_freshness(two, NOW), "quorum")
    assert judged["state"] == "quorum" and judged["stages"] == list(STAGES[:4])
    assert len(judged["counted"]) == 2
    dupes = accepted(response(responder="rsp-1"), response(responder="rsp-1"))
    with pytest.raises(ValueError):
        judge_quorum(check_freshness(dupes, NOW), "quorum")
    with pytest.raises(ValueError):
        judge_quorum(check_freshness(accepted(response()), NOW), "quorum")
    with pytest.raises(ValueError):
        judge_quorum(
            check_freshness(accepted(response(responder="rsp-1"), response(responder="rsp-2", status="revoked")), NOW),
            "quorum",
        )
    assert judge_quorum(check_freshness(accepted(response()), NOW), "any")["state"] == "quorum"


def test_verdict_precedence_and_pipeline():
    mixed = accepted(
        response(responder="rsp-1", status="good"),
        response(responder="rsp-2", status="revoked"),
    )
    verdict = decide(judge_quorum(check_freshness(mixed, NOW), "any"))
    assert verdict["state"] == "verdict" and verdict["stages"] == list(STAGES)
    assert verdict["status"] == "revoked"

    unknown = accepted(response(status="unknown"))
    assert decide(judge_quorum(check_freshness(unknown, NOW), "any"))["status"] == "unknown"

    out = run_aggregation(request(), [response(responder="rsp-1"), response(responder="rsp-2")], RESPONDERS, "quorum", now=NOW)
    assert out["state"] == "verdict" and out["stages"] == list(STAGES)
    assert out["status"] == "good" and out["responders"] == 2
    assert out["cert_id"] == cert_id()

    stale = run_aggregation(request(), [response()], RESPONDERS, "any", now=NOW + 700)
    assert stale["stage"] == "freshness" and stale["stages"] == list(STAGES[:3])
    bad = run_aggregation(request(), [response(sig="0" * 64)], RESPONDERS, "any", now=NOW)
    assert bad["stage"] == "response" and bad["cert_id"] == ""
