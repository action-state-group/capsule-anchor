"""``POST /entries`` under ``CAPSULE_ANCHOR_ENTRIES_CONTINUITY`` (capsule-anchor#211): the
Receipt is one that checkpointed-local-log's own ``count_receipts`` counts.

The checkpoints are copied from that repository's ``receipt-continuity-vectors``."""

from __future__ import annotations

import base64
import hashlib
import time
from datetime import UTC, datetime, timedelta

import cbor2
import pytest
from capsule_anchor.anchoring import scrapi as scrapi_module
from capsule_anchor.anchoring.checkpoint_cose import parse_and_verify_checkpoint_cose
from capsule_anchor.anchoring.router import get_service
from capsule_anchor.anchoring.service import (
    AnchorerService,
    CheckpointSignatureError,
    ReceiptKeyUnavailableError,
    RollbackError,
)
from capsule_anchor.app import create_app
from cll.cbor import strip_unprotected
from cll.checkpoint.continuity import ContinuityPolicy, ContinuityService, count_receipts
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi.testclient import TestClient
from scitt_cose.receipt import verify_receipt

from .test_checkpoint_draft04_wire import _CLL_CONTENT_TYPE, _concat, _first, _stmt

PRODUCER_KEY = bytes.fromhex("ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c")
CP = {name: bytes.fromhex(value) for name, value in {
    "cp1": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a058b2a7646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a6504"
        "696973737565645f617474323032362d31302d31335430303a30303a30305a69707265765f73697a65006a636f6d6d69746d"
        "656e745840643e9cb5b896b008a16c1333fecce044e510a94de8124c3798d3488277263324857277deb54352114b86f34f5e"
        "de1c50a8ab7de359acc5e362efc3c0a46ded4b6f707265765f636f6d6d69746d656e74405840fceb896a72089e7040625fb3"
        "8e4212e288fce9b4a2887404bf6b716164bc61ca484152e6b3f31313902e3a8f7d3c0925352a3ed4c2b9ca3105d76fbb185f"
        "110e"
    ),
    "cp2": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a05901e4a9646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a65"
        "0b696973737565645f617474323032362d31302d31335430313a30303a30305a69707265765f73697a65046a636f6d6d6974"
        "6d656e745860046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bda0b64392f61d15267e0355dc"
        "c1907d30d55ebb895c425d944e9a0ae26170aea3bd0ce39b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca"
        "6c616a6c6561665f636f756e74076f707265765f636f6d6d69746d656e745840643e9cb5b896b008a16c1333fecce044e510"
        "a94de8124c3798d3488277263324857277deb54352114b86f34f5ede1c50a8ab7de359acc5e362efc3c0a46ded4b71636f6e"
        "73697374656e63795f70726f6f6658b184040b82815820fa93abf7e2abc3635a3420f20d11a2de3e3842131027381ca5caa3"
        "af2afea186825820933078ff1902509516626cbf09758d71f4aba44c1af416d57182a25d0b17decd5820643e9cb5b896b008"
        "a16c1333fecce044e510a94de8124c3798d3488277263324825820a0b64392f61d15267e0355dcc1907d30d55ebb895c425d"
        "944e9a0ae26170aea35820bd0ce39b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca6c615840dff51663a2"
        "1c2444382465445b68590958d38dfba64b6df2571202f60a46051cea55800ca28b0388a65335b65f99ac1bfc7394bdcf6a73"
        "76429025c8c0e7240c"
    ),
    "cp2-signed-again": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a05901e4a9646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a65"
        "0b696973737565645f617474323032362d31302d31335430313a30303a30305a69707265765f73697a65046a636f6d6d6974"
        "6d656e745860046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bda0b64392f61d15267e0355dc"
        "c1907d30d55ebb895c425d944e9a0ae26170aea3bd0ce39b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca"
        "6c616a6c6561665f636f756e74076f707265765f636f6d6d69746d656e745840643e9cb5b896b008a16c1333fecce044e510"
        "a94de8124c3798d3488277263324857277deb54352114b86f34f5ede1c50a8ab7de359acc5e362efc3c0a46ded4b71636f6e"
        "73697374656e63795f70726f6f6658b184040b82815820fa93abf7e2abc3635a3420f20d11a2de3e3842131027381ca5caa3"
        "af2afea186825820933078ff1902509516626cbf09758d71f4aba44c1af416d57182a25d0b17decd5820643e9cb5b896b008"
        "a16c1333fecce044e510a94de8124c3798d3488277263324825820a0b64392f61d15267e0355dcc1907d30d55ebb895c425d"
        "944e9a0ae26170aea35820bd0ce39b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca6c6158403770a7d332"
        "771443ce270cd9458f0855db7c44a2e1cbd292451837c14d900ddd7cb6f2af571fdecdeb3c9f1958851ef63048e027b536cf"
        "8684101a823d223807"
    ),
    "cp3-signed-again": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a0590133a7646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a65"
        "0b696973737565645f617474323032362d31302d31335430323a30303a30305a69707265765f73697a650b6a636f6d6d6974"
        "6d656e745860046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bda0b64392f61d15267e0355dc"
        "c1907d30d55ebb895c425d944e9a0ae26170aea3bd0ce39b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca"
        "6c616f707265765f636f6d6d69746d656e745860046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106b"
        "a1bda0b64392f61d15267e0355dcc1907d30d55ebb895c425d944e9a0ae26170aea3bd0ce39b0f88ee1ff3b35c8ecf7a7eaf"
        "6041459d49c22b459c5a69d6d2ca6c615840b456fd3f8a58eb084b69936a2cc4b31a2a6d7516d1879cf8e5cdc9dcda553afb"
        "be92be37b0569856c0a5841a9426a36d6042920f247494809118c22ca5c56908"
    ),
    "cp3": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a0590133a7646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a65"
        "0b696973737565645f617474323032362d31302d31335430323a30303a30305a69707265765f73697a650b6a636f6d6d6974"
        "6d656e745860046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bda0b64392f61d15267e0355dc"
        "c1907d30d55ebb895c425d944e9a0ae26170aea3bd0ce39b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca"
        "6c616f707265765f636f6d6d69746d656e745860046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106b"
        "a1bda0b64392f61d15267e0355dcc1907d30d55ebb895c425d944e9a0ae26170aea3bd0ce39b0f88ee1ff3b35c8ecf7a7eaf"
        "6041459d49c22b459c5a69d6d2ca6c61584027478bf1caf4b96259fd62f54b2e3b0138500d98d401eba65044df7c45bea1d1"
        "7936c53d70cbbb05c8745a78668b5b0153d4264020a6f05591161d8a8365dc0c"
    ),
    "cp4": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a05902d4a9646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a65"
        "1827696973737565645f617474323032362d31302d31335430333a30303a30305a69707265765f73697a650b6a636f6d6d69"
        "746d656e7458608b98ce521d2a00cfd43e89a53592b51038a29de124d777b673af92eb15fc41d4200fb4971134871c02ae84"
        "c90946aab14163d44375665864ff06617210dc155b768cbebfc0387181e02f9c945ceb880af9c9fdafad59bcad4681da2940"
        "4a26686a6c6561665f636f756e74156f707265765f636f6d6d69746d656e745860046b6c15dfa5998f23e49ba135f22ba0fe"
        "3ebc25078f5d087b78ed18106ba1bda0b64392f61d15267e0355dcc1907d30d55ebb895c425d944e9a0ae26170aea3bd0ce3"
        "9b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca6c6171636f6e73697374656e63795f70726f6f6659017f"
        "840b1827838258204de2a1dca927f0ca115132985b15ae71ffc17300bf13c5e4f9ddf888b7e11bdb582007bdc12612f701fe"
        "9642b6e78325200526125277770b4cbd76eff09c61e885d8835820819a0f02024b593028634b894d480e7fe6c3b4b25eb023"
        "89afee226d8e408fca5820046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bd582007bdc12612"
        "f701fe9642b6e78325200526125277770b4cbd76eff09c61e885d8845820f66628651cd8e53073ca96ba8572dc2425b02c20"
        "cab074e2347fd23395765fd15820a0b64392f61d15267e0355dcc1907d30d55ebb895c425d944e9a0ae26170aea35820046b"
        "6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bd582007bdc12612f701fe9642b6e7832520052612"
        "5277770b4cbd76eff09c61e885d8825820200fb4971134871c02ae84c90946aab14163d44375665864ff06617210dc155b58"
        "20768cbebfc0387181e02f9c945ceb880af9c9fdafad59bcad4681da29404a26685840f35c9f4814eecc4d6d766953922f2c"
        "7570440122369ee01821504de07392d8ed77e55563a729ad8dc9df615fdd6ba16972bbc0c5e201d31a825a2aff9670420d"
    ),
    "cp4-fork": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a05902d4a9646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a65"
        "1827696973737565645f617474323032362d31302d31335430323a35393a30305a69707265765f73697a650b6a636f6d6d69"
        "746d656e745860d46a602cdedafcdb005d1b540aee1849eb2497381a82b02ca22b3d023db37a14a3df63e3f1ca8de361f3f5"
        "e0f536f5b4c3557af4205fdac231be3f8914499fbed9fb2e1212959c8cdbbe8b56c022630fd0f87422fc7892b8159e4c7296"
        "1c3aaf6a6c6561665f636f756e74156f707265765f636f6d6d69746d656e7458602ecebfd49ccb930a2d9ba323d681d1ac37"
        "ca26161033794010044e13643ed3e144e0d6e9e0ac14d57f578291db3ad9fe45c79c59a6a4fd3efe1669d362add467491492"
        "63d1b41393559f9e12cd5d090dd4cf14f55c91e76a77b964a645b7be0271636f6e73697374656e63795f70726f6f6659017f"
        "840b1827838258201a7ce9b3628a5f03609d24181fc194d7f78730b997512e2341b4a090f486b23658202a37828dbddf8aa2"
        "e2a61b4595115b9f6b8d1d0ac2752cf01b25c13621af53df835820ebeeba152c6e447c6251044740e73019c65de11f716542"
        "bd70f8f898845b1e2f58202ecebfd49ccb930a2d9ba323d681d1ac37ca26161033794010044e13643ed3e158202a37828dbd"
        "df8aa2e2a61b4595115b9f6b8d1d0ac2752cf01b25c13621af53df845820d051f64766c50496fe2e198320c1e85a036a3903"
        "5b65af8917430d1e9794acb7582044e0d6e9e0ac14d57f578291db3ad9fe45c79c59a6a4fd3efe1669d362add46758202ece"
        "bfd49ccb930a2d9ba323d681d1ac37ca26161033794010044e13643ed3e158202a37828dbddf8aa2e2a61b4595115b9f6b8d"
        "1d0ac2752cf01b25c13621af53df825820a3df63e3f1ca8de361f3f5e0f536f5b4c3557af4205fdac231be3f8914499fbe58"
        "20d9fb2e1212959c8cdbbe8b56c022630fd0f87422fc7892b8159e4c72961c3aaf5840dfe12313bec3672661ca5e4f378847"
        "fb6637104153722ea1c48cf7f50ea0318088d7859e0dd483b6d3edd27d2c25f25b0137d92be99132154b0ca152ef0ed10a"
    ),
    "cp4-other-unprotected": (
        "d2845865a30132045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0fa2017818687474"
        "70733a2f2f70726f64756365722e6578616d706c6502781f68747470733a2f2f70726f64756365722e6578616d706c652f6c"
        "6f67732f31a118634572657472795902d4a9646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e1068"
        "6c6f675f73697a651827696973737565645f617474323032362d31302d31335430333a30303a30305a69707265765f73697a"
        "650b6a636f6d6d69746d656e7458608b98ce521d2a00cfd43e89a53592b51038a29de124d777b673af92eb15fc41d4200fb4"
        "971134871c02ae84c90946aab14163d44375665864ff06617210dc155b768cbebfc0387181e02f9c945ceb880af9c9fdafad"
        "59bcad4681da29404a26686a6c6561665f636f756e74156f707265765f636f6d6d69746d656e745860046b6c15dfa5998f23"
        "e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bda0b64392f61d15267e0355dcc1907d30d55ebb895c425d944e9a0a"
        "e26170aea3bd0ce39b0f88ee1ff3b35c8ecf7a7eaf6041459d49c22b459c5a69d6d2ca6c6171636f6e73697374656e63795f"
        "70726f6f6659017f840b1827838258204de2a1dca927f0ca115132985b15ae71ffc17300bf13c5e4f9ddf888b7e11bdb5820"
        "07bdc12612f701fe9642b6e78325200526125277770b4cbd76eff09c61e885d8835820819a0f02024b593028634b894d480e"
        "7fe6c3b4b25eb02389afee226d8e408fca5820046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1"
        "bd582007bdc12612f701fe9642b6e78325200526125277770b4cbd76eff09c61e885d8845820f66628651cd8e53073ca96ba"
        "8572dc2425b02c20cab074e2347fd23395765fd15820a0b64392f61d15267e0355dcc1907d30d55ebb895c425d944e9a0ae2"
        "6170aea35820046b6c15dfa5998f23e49ba135f22ba0fe3ebc25078f5d087b78ed18106ba1bd582007bdc12612f701fe9642"
        "b6e78325200526125277770b4cbd76eff09c61e885d8825820200fb4971134871c02ae84c90946aab14163d44375665864ff"
        "06617210dc155b5820768cbebfc0387181e02f9c945ceb880af9c9fdafad59bcad4681da29404a26685840f35c9f4814eecc"
        "4d6d766953922f2c7570440122369ee01821504de07392d8ed77e55563a729ad8dc9df615fdd6ba16972bbc0c5e201d31a82"
        "5a2aff9670420d"
    ),
}.items()}

_SETTING = "CAPSULE_ANCHOR_ENTRIES_CONTINUITY"
_COSE = {"Content-Type": "application/cose"}
_NO_ASSERTION = "this endpoint asserts no continuity"


@pytest.fixture(autouse=True)
def _own_post_limiter(monkeypatch):
    from capsule_anchor.anchoring import router as anchor_router
    from capsule_anchor.anchoring import scrapi as scrapi_module

    own = anchor_router._SlidingWindowLimiter(max_calls=300, window_s=60.0)
    monkeypatch.setattr(anchor_router, "_POST_LIMITER", own)
    monkeypatch.setattr(scrapi_module, "_POST_LIMITER", own)


def _client(monkeypatch, setting: str | None) -> TestClient:
    if setting is None:
        monkeypatch.delenv(_SETTING, raising=False)
    else:
        monkeypatch.setenv(_SETTING, setting)
    return TestClient(create_app())


@pytest.fixture()
def on(monkeypatch):
    return _client(monkeypatch, "on")


@pytest.fixture()
def off(monkeypatch):
    return _client(monkeypatch, None)


def _post(client, name: str):
    return client.post("/entries", content=CP[name], headers=_COSE)


def _count(client, name: str, receipt: bytes):
    key = bytes.fromhex(client.get("/anchor/log-pubkey").json()["pubkey_hex"])
    return count_receipts(
        CP[name],
        [("witness", receipt)],
        services=[ContinuityService("witness", key)],
        policy=ContinuityPolicy(allowance=300, max_cadence=86400, default_cadence=3600),
        producer_key=PRODUCER_KEY,
        now=int(time.time()),
    )


def _counted(client, name: str, receipt: bytes) -> bool:
    result = _count(client, name, receipt)
    return result.counted == frozenset({"witness"})


def _chain(client, *names: str) -> dict:
    responses = {}
    for name in names:
        responses[name] = _post(client, name)
        assert responses[name].status_code == 201, (name, responses[name].content)
    return responses


def test_cp1_to_cp4_are_counted(on):
    for name, resp in _chain(on, "cp1", "cp2", "cp3", "cp4").items():
        assert _counted(on, name, resp.content), (name, _count(on, name, resp.content))
        assert "CLL-Continuity-Reason" not in resp.headers
        entry = hashlib.sha256(strip_unprotected(CP[name])).hexdigest()
        assert resp.headers["location"].endswith(f"/entries/{entry}")
        assert on.get(f"/entries/{entry}").content == resp.content


def test_a_fork_after_cp3_is_refused_with_no_receipt(on):
    _chain(on, "cp1", "cp2", "cp3")
    size = get_service().log_size()
    resp = _post(on, "cp4-fork")
    assert resp.status_code == 409, resp.content
    assert get_service().log_size() == size
    entry = hashlib.sha256(CP["cp4-fork"]).hexdigest()
    assert on.get(f"/entries/{entry}").status_code == 404
    # The honest next checkpoint is still taken and counted.
    assert _counted(on, "cp4", _chain(on, "cp4")["cp4"].content)


def test_an_earlier_checkpoint_signed_again_is_refused(on):
    _chain(on, "cp1", "cp2", "cp3")
    assert _post(on, "cp2-signed-again").status_code == 409


def test_a_checkpoint_signed_again_at_the_state_gets_no_assertion(on):
    counted = _chain(on, "cp1", "cp2", "cp3")["cp3"].content
    again = _chain(on, "cp3-signed-again")["cp3-signed-again"]
    assert again.content != counted
    assert not _counted(on, "cp3-signed-again", again.content)
    assert again.headers["CLL-Continuity-Reason"] != _NO_ASSERTION


def test_a_refusal_names_no_held_size_or_root(on):
    _chain(on, "cp1", "cp2", "cp3")
    detail = cbor2.loads(_post(on, "cp4-fork").content)
    text = str(detail)
    assert "does not extend" in text
    assert "accepted" not in text and "root" not in text


def test_a_resubmission_is_answered_before_any_check(on, monkeypatch):
    first = _chain(on, "cp1")["cp1"]

    def refuse(*args, **kwargs):
        raise CheckpointSignatureError("the key was rotated")

    monkeypatch.setattr(scrapi_module, "parse_and_verify_checkpoint_cose", refuse)
    again = _chain(on, "cp1")["cp1"]
    assert again.content == first.content


def test_the_header_follows_the_receipt_when_the_setting_is_turned_off(on):
    receipt = _chain(on, "cp1")["cp1"].content
    get_service().entries_continuity = False
    again = _chain(on, "cp1")["cp1"]
    assert again.content == receipt
    assert "CLL-Continuity-Reason" not in again.headers


@pytest.mark.parametrize("names", [("cp1",), ("cp1", "cp2"), ("cp2",)])
def test_a_pruned_receipt_is_not_replaced_by_a_new_entry(on, names):
    """A first checkpoint, a checked one and a start of history: none is registered again."""
    _chain(on, *names)
    name = names[-1]
    service = get_service()
    service._store.prune_statements_older_than(datetime.now(UTC) + timedelta(days=1))
    size = service.log_size()
    for continuity in (True, False, True):
        service.entries_continuity = continuity
        assert _post(on, name).status_code == 409, continuity
    assert on.post("/checkpoints", content=CP[name]).status_code == 409
    assert service.log_size() == size


@pytest.mark.parametrize("order", [("cp4", "cp4-other-unprotected"), ("cp4-other-unprotected", "cp4")])
def test_another_unprotected_header_is_a_resubmission(on, order):
    _chain(on, "cp1", "cp2", "cp3")
    first = _chain(on, order[0])[order[0]]
    size = get_service().log_size()
    second = _chain(on, order[1])[order[1]]
    assert second.content == first.content
    assert second.headers["location"] == first.headers["location"]
    assert get_service().log_size() == size
    for name in order:
        assert _counted(on, name, second.content), name


def test_a_start_of_history_gets_a_receipt_that_says_why_it_is_not_counted(on):
    resp = _chain(on, "cp2")["cp2"]
    assert not _counted(on, "cp2", resp.content)
    assert resp.headers["CLL-Continuity-Reason"] != _NO_ASSERTION


def test_post_checkpoints_after_entries_answers_with_the_same_receipt(on):
    receipt = _chain(on, "cp1")["cp1"].content
    size = get_service().log_size()
    resp = on.post("/checkpoints", content=CP["cp1"])
    assert resp.status_code == 200, resp.text
    assert resp.json()["entry_hash"] == hashlib.sha256(CP["cp1"]).hexdigest()
    assert get_service().log_size() == size
    assert on.get(f"/entries/{resp.json()['entry_hash']}").content == receipt


def test_a_checkpoint_post_checkpoints_took_keeps_the_plain_answer(on):
    assert on.post("/checkpoints", content=CP["cp1"]).status_code == 200
    resp = _chain(on, "cp1")["cp1"]
    assert resp.headers["CLL-Continuity-Reason"] == _NO_ASSERTION
    assert resp.headers["location"].endswith(f"/entries/{hashlib.sha256(CP['cp1']).hexdigest()}")
    assert _count(on, "cp1", resp.content).refused == (("witness", "cll-continuity is absent or malformed"),)
    assert _chain(on, "cp1")["cp1"].content == resp.content


def test_a_row_from_before_the_setting_keeps_its_receipt(monkeypatch):
    client = _client(monkeypatch, None)
    receipt = _chain(client, "cp1")["cp1"].content
    get_service().entries_continuity = True
    again = _chain(client, "cp1")["cp1"]
    assert again.content == receipt
    assert again.headers["CLL-Continuity-Reason"] == _NO_ASSERTION


def test_with_the_setting_off_the_route_behaves_as_before(off):
    responses = _chain(off, "cp1", "cp2", "cp3", "cp4-fork", "cp4", "cp4-other-unprotected")
    for name, resp in responses.items():
        assert resp.headers["CLL-Continuity-Reason"] == _NO_ASSERTION
        assert resp.headers["location"].endswith(f"/entries/{hashlib.sha256(CP[name]).hexdigest()}")
        assert not _counted(off, name, resp.content)
    assert responses["cp4"].content != responses["cp4-other-unprotected"].content
    assert off.get("/checkpoints/https://producer.example/logs/1").status_code == 404


@pytest.mark.parametrize("setting", ["off", "on"])
def test_other_requests_to_the_route_are_answered_the_same(monkeypatch, setting):
    client = _client(monkeypatch, setting)
    broken = CP["cp1"][:-1] + bytes([CP["cp1"][-1] ^ 1])
    assert client.post("/entries", content=b"not cose", headers=_COSE).status_code == 400
    assert client.post("/entries", content=CP["cp1"], headers={"Content-Type": "text/plain"}).status_code == 400
    assert client.post("/entries", content=broken, headers=_COSE).status_code == 401
    assert client.post("/entries", content=b"", headers=_COSE).status_code == 400
    plain = client.post("/register", json={"capsule_id": "5c" * 32}).json()
    assert client.get(f"/entries/{plain['entry_hash']}").status_code == 200
    assert get_service().log_size() == 1


@pytest.mark.parametrize(("setting", "named"), [(None, False), ("off", False), ("on", True)])
def test_the_published_policy_states_the_entry_rule_only_when_on(monkeypatch, setting, named):
    client = _client(monkeypatch, setting)
    policy = client.get("/transparency/registration-policy").json()
    rule = policy["receipts"]["entry"]["registered_bytes"]["POST /entries"]
    assert ("unprotected header emptied" in rule) is named


def test_a_sql_store_keeps_the_receipt_readable_across_a_restart(tmp_path):
    def service() -> AnchorerService:
        return AnchorerService(db_path=str(tmp_path / "witness.db"), entries_continuity=True)

    def parsed(name: str) -> dict:
        return parse_and_verify_checkpoint_cose(CP[name], allowlist={}, submitted_key=None)

    first = service().register_entry(CP["cp1"], parsed("cp1"))
    after = service()
    assert after.get_public_receipt(first.entry_hash)[0] == first.receipt
    assert after.register_entry(CP["cp1"], parsed("cp1")).receipt == first.receipt
    assert after.witness_checkpoint(parsed("cp1")).receipt == first.receipt
    assert after.register_entry(CP["cp2"], parsed("cp2")).continuity_grade == "continuity-witnessed"


@pytest.mark.parametrize("register_checks", ["count", "refuse"])
def test_register_statement_takes_no_fork_while_continuity_is_checked(monkeypatch, register_checks):
    monkeypatch.setenv("CAPSULE_ANCHOR_REGISTER_CHECKS", register_checks)
    client = _client(monkeypatch, "on")
    _chain(client, "cp1", "cp2", "cp3")
    size = get_service().log_size()
    body = {"signed_statement_b64": base64.b64encode(CP["cp4-fork"]).decode()}
    assert client.post("/transparency/register-statement", json=body).status_code == 409
    assert get_service().log_size() == size


def test_an_enrolled_grade_is_kept_in_the_receipt():
    service = AnchorerService(entries_continuity=True)
    cp = parse_and_verify_checkpoint_cose(CP["cp1"], allowlist={}, submitted_key=None)
    cp["grade"] = "observed-only"
    receipt = service.register_entry(CP["cp1"], cp).receipt
    assert cbor2.loads(cbor2.loads(receipt).value[0])[-65537] == "observed-only"


def test_a_resubmission_with_no_receipt_key_is_answered_501(on, monkeypatch):
    def missing(*args, **kwargs):
        raise ReceiptKeyUnavailableError("this witness has no ML-DSA-87 Receipt key configured")

    monkeypatch.setattr(get_service(), "entries_resubmission", missing)
    assert _post(on, "cp1").status_code == 501


@pytest.mark.parametrize("setting", ["off", "on"])
def test_the_policy_names_both_preimages_whatever_the_setting(monkeypatch, setting):
    entry = _client(monkeypatch, setting).get("/transparency/registration-policy").json()["receipts"]["entry"]
    assert "unprotected header emptied" in entry["countable_entries"]
    assert ("continuity_refusals" in entry) == (setting == "on")
    assert "unprotected header emptied" in entry["scheme"]


def _included(client, receipt: bytes, entry: str) -> bool:
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(client.get("/anchor/log-pubkey").json()["pubkey_hex"]))
    pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return verify_receipt(receipt, leaf_entry_hex=entry, log_public_key_pem=pem).ok


def test_both_kinds_of_receipt_still_verify_across_the_setting(monkeypatch):
    client = _client(monkeypatch, None)
    posted = _chain(client, "cp4-fork")["cp4-fork"].content
    posted_entry = hashlib.sha256(CP["cp4-fork"]).hexdigest()
    get_service().entries_continuity = True
    # This one carries an unprotected header, so its two hashes differ.
    name = "cp4-other-unprotected"
    counted = _chain(client, "cp1", "cp2", "cp3", name)[name].content
    as_posted = hashlib.sha256(CP[name]).hexdigest()
    normalized = hashlib.sha256(strip_unprotected(CP[name])).hexdigest()
    assert as_posted != normalized
    for on_again in (False, True):
        get_service().entries_continuity = on_again
        for receipt, entry in ((posted, posted_entry), (counted, normalized)):
            assert client.get(f"/entries/{entry}").content == receipt
            assert _included(client, receipt, entry)
        assert not _included(client, counted, as_posted)
        assert client.get(f"/entries/{as_posted}").status_code == 404


def test_a_held_refusal_is_counted_once_while_continuity_is_checked(monkeypatch):
    monkeypatch.setenv("CAPSULE_ANCHOR_REGISTER_CHECKS", "count")
    service = AnchorerService(entries_continuity=True, register_checks="count")
    calls = []
    held = service._held_refusal
    monkeypatch.setattr(service, "_held_refusal", lambda cp: calls.append(cp) or held(cp))
    cp = parse_and_verify_checkpoint_cose(CP["cp1"], allowlist={}, submitted_key=None)
    service.register_signed_statement_full(CP["cp1"], screen=(None, cp))
    assert len(calls) == 1


def test_a_fork_with_failing_claims_is_still_refused_as_a_fork(monkeypatch):
    """The claim checks refuse, register-statement only counts: the held state still decides."""
    service = AnchorerService(
        entries_continuity=True, checkpoint_checks="refuse", register_checks="count"
    )

    def parsed(name: str) -> dict:
        return parse_and_verify_checkpoint_cose(CP[name], allowlist={}, submitted_key=None)

    for name in ("cp1", "cp2", "cp3"):
        service.register_entry(CP[name], parsed(name))
    fork = parsed("cp4-fork")
    fork["check_refusal"] = "issued_at is not an RFC 3339 date-time"
    with pytest.raises(RollbackError):
        service.register_signed_statement_full(CP["cp4-fork"], screen=(None, fork))


def test_an_unknown_setting_refuses_to_start(monkeypatch):
    monkeypatch.setenv(_SETTING, "yes")
    with pytest.raises(RuntimeError, match=_SETTING):
        create_app()


@pytest.mark.parametrize("first_type", [None, _CLL_CONTENT_TYPE])
def test_the_same_checkpoint_in_another_form_is_not_called_a_fork(on, first_type):
    key = Ed25519PrivateKey.generate()
    other_type = _CLL_CONTENT_TYPE if first_type is None else None
    held = _stmt(key, _first(), content_type=first_type)
    assert on.post("/entries", content=held, headers=_COSE).status_code == 201
    size = get_service().log_size()
    resp = on.post("/entries", content=_stmt(key, _first(), content_type=other_type), headers=_COSE)
    assert resp.status_code == 409, resp.content
    text = str(cbor2.loads(resp.content))
    assert "already holds this checkpoint" in text and "does not extend" not in text
    assert resp.headers["CLL-Continuity-Reason"] == "this witness holds this checkpoint from another statement of it"
    assert get_service().log_size() == size
    # Another commitment at the same size is still refused as not extending.
    fork = _stmt(key, _first(commitment=_concat("fork", 4)), content_type=other_type)
    resp = on.post("/entries", content=fork, headers=_COSE)
    assert resp.status_code == 409, resp.content
    assert "does not extend" in str(cbor2.loads(resp.content))
    assert resp.headers["CLL-Continuity-Reason"] == "the checkpoint does not extend what this witness holds"

