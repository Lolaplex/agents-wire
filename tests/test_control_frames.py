"""Tests for the signed workspace control-frame contract."""
from __future__ import annotations

import copy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agents_wire._keys import did_from_ed25519_public
from agents_wire.control import (
    CONTROL_SIG_PROFILE,
    build_control_auth,
    canonical_control_bytes,
    verify_control_auth,
)


def _keypair():
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes_raw()
    return priv, did_from_ed25519_public(pub)


def _signer(priv):
    def sign(data: bytes) -> bytes:
        return priv.sign(data)
    return sign


def _verifier(priv):
    pub = priv.public_key()
    def verify(sig: bytes, data: bytes) -> bool:
        try:
            pub.verify(sig, data)
            return True
        except Exception:
            return False
    return verify


def _announce(priv, did):
    payload = {
        "type": "ws:announce",
        "ws_id": "ws-demo",
        "device_id": "dev-1",
        "ts": 1700000000,
    }
    return {**payload, "auth": build_control_auth(payload, signer_did=did, sign_fn=_signer(priv))}


def test_valid_signed_announce_passes():
    priv, did = _keypair()
    frame = _announce(priv, did)
    ok, reason = verify_control_auth(frame, expected_signer_did=did, verify_fn=_verifier(priv))
    assert (ok, reason) == (True, "ok")
    assert frame["auth"]["profile"] == CONTROL_SIG_PROFILE


def test_missing_auth_fails_closed():
    priv, did = _keypair()
    frame = _announce(priv, did)
    del frame["auth"]
    ok, reason = verify_control_auth(frame, expected_signer_did=did, verify_fn=_verifier(priv))
    assert not ok
    assert reason == "auth object missing"


def test_tampered_payload_fails_closed():
    priv, did = _keypair()
    frame = _announce(priv, did)
    tampered = copy.deepcopy(frame)
    tampered["ws_id"] = "ws-other"
    ok, reason = verify_control_auth(tampered, expected_signer_did=did, verify_fn=_verifier(priv))
    assert not ok
    assert reason == "signature invalid"


def test_hub_forged_signer_mismatch_fails_closed():
    priv, did = _keypair()
    hub_priv, hub_did = _keypair()
    # Hub forges a frame signed with its own key but claims victim payload.
    payload = {"type": "ws:revoke", "ws_id": "ws-demo", "device_id": "dev-1", "ts": 1700000001}
    forged = {**payload, "auth": build_control_auth(payload, signer_did=hub_did, sign_fn=_signer(hub_priv))}
    ok, reason = verify_control_auth(forged, expected_signer_did=did, verify_fn=_verifier(hub_priv))
    assert not ok
    assert reason == "auth signer mismatch"


def test_canonical_bytes_strip_auth():
    priv, did = _keypair()
    frame = _announce(priv, did)
    unsigned = {k: v for k, v in frame.items() if k != "auth"}
    assert canonical_control_bytes(frame) == canonical_control_bytes(unsigned)
