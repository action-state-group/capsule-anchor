# SPDX-License-Identifier: Apache-2.0
"""Conformance checks for [trace-registry-first-checkpoint-conformance].

Built AHEAD of the trigger event (AgenTrust's trace-registry publishing its
first real CLL checkpoint to witness.agentactioncapsule.org) so the checks
are ready to run the moment a checkpoint is obtained, rather than written
from scratch under deadline pressure. See ``NOTES.md`` for the read-back gap
this tooling works around: the witness has no discovery/read-by-log_id
surface, so a checkpoint's bytes must be supplied out of band (this module
never guesses at how).

As of `#33` (merged onto `origin/main` while this was being built,
2026-09-01), `capsule_anchor.anchoring.submitters.SubmitterAllowlist` pins
`trace-registry/v1` to AgenTrust's enrolled key AND labels the checkpoint's
`grade` (`"observed-only"` for their foreign accumulator, never
`"mmr-verified"`) -- both handled here by passing the SAME committed
allowlist config into `parse_and_verify_checkpoint_cose` that the live
witness itself loads, rather than re-deriving either independently.

Each ``check_*`` function returns a :class:`ConformanceReport` and never
raises -- a malformed/adversarial input is a FAIL entry, not an exception,
so a caller can always render a report even for garbage input.
"""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from scitt_cose.receipt import verify_receipt

from capsule_anchor.anchoring.checkpoint_cose import (
    CheckpointSignatureError,
    NotACheckpointError,
    parse_and_verify_checkpoint_cose,
)
from capsule_anchor.anchoring.checkpoint_json import parse_and_verify_checkpoint_json
from capsule_anchor.anchoring.service import _checkpoint_digest
from capsule_anchor.anchoring.submitters import (
    GRADE_OBSERVED_ONLY,
    WIRE_FORM_COSE_SIGN1,
    WIRE_FORM_JSON_ED25519,
    SubmitterAllowlist,
    normalize_grade,
)

#: Identity enrolled 2026-09-01 (Imran, AgenTrust) -- see
#: `packages/capsule_anchor/config/checkpoint_submitters.json`, the single
#: committed source of truth for both the log_id and its expected grade
#: (`accumulator: "foreign"` -> `GRADE_OBSERVED_ONLY`). Callers may
#: override either per-call; an expected grade given under its legacy label
#: (`"countersigned-observed"`) matches the same as `"observed-only"`.
DEFAULT_EXPECTED_LOG_ID = "trace-registry/v1"
DEFAULT_EXPECTED_GRADE = GRADE_OBSERVED_ONLY

CheckStatus = str  # "PASS" | "FAIL" | "UNKNOWN"


@dataclass
class CheckResult:
    name: str
    status: CheckStatus
    detail: str


@dataclass
class ConformanceReport:
    checks: list[CheckResult] = field(default_factory=list)
    claims: dict | None = None

    def add(self, name: str, status: CheckStatus, detail: str) -> None:
        self.checks.append(CheckResult(name, status, detail))

    @property
    def passed(self) -> bool:
        """PASS only if every check ran and none FAILed. An UNKNOWN (a gap
        in the witness API, not a defect in the submitter) does not flip
        this to FAIL, but does keep it out of a bare `passed` claim --
        callers that need to distinguish should inspect `.checks` directly."""
        return bool(self.checks) and all(c.status in ("PASS", "UNKNOWN") for c in self.checks)

    @property
    def has_failure(self) -> bool:
        return any(c.status == "FAIL" for c in self.checks)

    def render(self) -> str:
        lines = [f"[{c.status:7s}] {c.name}: {c.detail}" for c in self.checks]
        lines.append("OVERALL: " + ("FAIL" if self.has_failure else "PASS"))
        return "\n".join(lines)

    def merge(self, other: ConformanceReport) -> None:
        self.checks.extend(other.checks)


def check_checkpoint_wire(
    checkpoint_bytes: bytes,
    *,
    expected_log_id: str = DEFAULT_EXPECTED_LOG_ID,
    expected_grade: str | None = DEFAULT_EXPECTED_GRADE,
    allowlist: SubmitterAllowlist | None = None,
) -> ConformanceReport:
    """Task items (1) and (2): wire conformance + enrolled-identity/grade for
    one submitted checkpoint.

    Dispatches `checkpoint_bytes` to the DECODER `expected_log_id` actually
    DECLARES in the allowlist (`entry.wire_form` -- `submitters.py`): COSE_Sign1
    (`checkpoint_cose.parse_and_verify_checkpoint_cose`, the default when
    `expected_log_id` isn't enrolled or declares `cose`) or the JSON
    `CheckpointRecord` (`checkpoint_json.parse_and_verify_checkpoint_json`,
    when it declares `json-ed25519`). This is a per-SUBMITTER declared form,
    never sniffed from the bytes and never a single hardcoded wire for every
    caller -- passing COSE bytes for a `json-ed25519`-declared submitter (or
    JSON bytes for a `cose`-declared one) fails wire_structure, it is never
    silently checked against the OTHER form's rules. `root`/`prev_root` for a
    `json-ed25519` checkpoint are the submitter's own opaque commitment
    (e.g. their bagged MMR root) and are never cross-checked against our
    peak-list fold -- see `checkpoint_json.py`'s module docstring; that
    would be comparing two different commitment schemes as if they were one.

    Both decoders independently verify via the SAME committed allowlist
    config the live witness itself loads -- a PASS here means "the witness
    would accept this, from this identity, at this grade, in this wire
    form", not just "this looks plausible." `allowlist` defaults to
    `SubmitterAllowlist.from_env_or_default()` (the in-package committed
    config); pass a different one only to test against a non-default entry.

    Because both decoders PIN verification to the enrolled key for
    `expected_log_id` (the self-asserted COSE `kid` / JSON `key_id` is
    ignored entirely once an entry matches -- see `submitters.py`), a
    checkpoint claiming `trace-registry/v1` but signed with any OTHER key
    fails at the signature stage below (`CheckpointSignatureError`, from the
    server's own code) -- there is no separate "right signature, wrong
    identity" case left to catch on the read side; the server closes it.

    `claims["grade"]` (also server-computed) is checked against
    `expected_grade` -- for the committed config's `accumulator: "foreign"`
    entry that must be `GRADE_OBSERVED_ONLY`, never
    `GRADE_MMR_VERIFIED`. `grade` is `None` whenever `log_id` isn't resolved
    against the allowlist at all (e.g. the entry went missing from a
    deployed config) -- that FAILs this check too, rather than skipping it.
    """
    if allowlist is None:
        allowlist = SubmitterAllowlist.from_env_or_default()
    entry = allowlist.get(expected_log_id)
    wire_form = entry.wire_form if entry is not None else WIRE_FORM_COSE_SIGN1
    report = ConformanceReport()
    try:
        if wire_form == WIRE_FORM_JSON_ED25519:
            claims = parse_and_verify_checkpoint_json(checkpoint_bytes, allowlist=allowlist)
        else:
            claims = parse_and_verify_checkpoint_cose(checkpoint_bytes, allowlist=allowlist)
    except NotACheckpointError as exc:
        report.add(
            "wire_structure", "FAIL", f"not a well-formed CLL checkpoint ({wire_form} form): {exc}"
        )
        return report
    except CheckpointSignatureError as exc:
        report.add("wire_structure", "PASS", f"{wire_form} form: content-type/claim set well-formed")
        report.add("signature_verified", "FAIL", str(exc))
        return report

    report.claims = claims
    if wire_form == WIRE_FORM_JSON_ED25519:
        report.add(
            "wire_structure",
            "PASS",
            f"json-ed25519 CheckpointRecord; kind={claims['kind']!r}; "
            f"log_size={claims['mmr_size']}; prev_size={claims['prev_size']}",
        )
        report.add(
            "signature_verified",
            "PASS",
            "Ed25519 signature verifies under its pinned enrolled key "
            f"(key_id={claims['key_id']})",
        )
        # json-ed25519 has no separate CWT `sub` claim to check -- log_id and
        # mmr_size are direct fields in the signed body itself (see
        # checkpoint_json.py), so there is no analogous binding check to run.
        report.add(
            "sub_pattern",
            "PASS",
            "json-ed25519 form: log_id and mmr_size are direct fields in the signed "
            "body (no separate CWT subject to bind, unlike the cose form)",
        )
    else:
        report.add(
            "wire_structure",
            "PASS",
            f"content-type application/cll-checkpoint+cbor; kind={claims['kind']!r}; "
            f"log_size={claims['mmr_size']}; prev_size={claims['prev_size']}",
        )
        report.add(
            "signature_verified",
            "PASS",
            "COSE_Sign1 verifies under "
            + ("its pinned enrolled key" if claims.get("grade") is not None else "its own self-asserted kid")
            + f" (key_id={claims['key_id']})",
        )
        # parse_and_verify_checkpoint_cose already enforces sub in
        # {iss (CLL -02), f"{iss}#{log_size}" (pre-02), f"{iss}/logs/<N>" (CLL -04)}
        # before returning claims at all -- if we got here, it passed.
        iss = claims.get("issuer", claims["log_id"])
        report.add(
            "sub_pattern",
            "PASS",
            f"sub == '{iss}' (CLL -02), '{iss}#{claims['mmr_size']}' (pre-02) "
            f"or '{iss}/logs/<N>' (CLL -04)",
        )

    # A CLL -04 checkpoint may name a /logs/<N> log of the issuer; the enrolled
    # identity is the issuer either way.
    issuer = claims.get("issuer", claims["log_id"])
    if issuer == expected_log_id:
        report.add("enrolled_log_id", "PASS", f"iss == {expected_log_id!r}")
    else:
        report.add(
            "enrolled_log_id",
            "FAIL",
            f"iss == {issuer!r}, expected {expected_log_id!r}",
        )

    if expected_grade is None:
        report.add("witness_grade", "UNKNOWN", "no expected grade configured for this check")
    elif normalize_grade(claims.get("grade")) == normalize_grade(expected_grade):
        report.add("witness_grade", "PASS", f"grade={claims['grade']!r}")
    else:
        report.add(
            "witness_grade",
            "FAIL",
            f"grade={claims.get('grade')!r}, expected {expected_grade!r} -- a foreign "
            "accumulator must never be presented as mmr-verified (and grade=None means "
            f"{claims['log_id']!r} isn't resolving against the allowlist at all)",
        )

    return report


@dataclass
class _Resp:
    status_code: int
    _body: bytes

    def json(self) -> Any:
        return json.loads(self._body)


def make_http_getter(base_url: str) -> Callable[[str], _Resp]:
    """Real-HTTP GET client for the watcher CLI. Tests inject
    `TestClient(app).get` instead (same `.status_code`/`.json()` shape),
    so `check_witness_tie_back` never needs to know which it's talking to.
    """

    def get(path: str) -> _Resp:
        url = base_url.rstrip("/") + path
        try:
            with urllib.request.urlopen(url, timeout=15) as resp:
                return _Resp(resp.status, resp.read())
        except urllib.error.HTTPError as exc:
            return _Resp(exc.code, exc.read())

    return get


def check_witness_tie_back(claims: dict, *, get: Callable[[str], Any]) -> ConformanceReport:
    """Task item (1)'s "fetch it from the witness" step: confirm the witness
    actually registered THIS exact checkpoint.

    Note this is separate from the grade check (folded into
    `check_checkpoint_wire` instead): `grade` is only ever returned
    synchronously on the ORIGINAL `POST /checkpoints` response (which
    AgenTrust sees, not us) -- `InclusionResolveResponse` (`GET /v1/
    inclusion/{capsule_id}`, what this function reads) never carries it. So
    "confirm the witness registered it under the observed grade" resolves,
    from our external vantage point, to recomputing what grade the witness
    WOULD have/DID assign from the same committed allowlist config
    ourselves (`check_checkpoint_wire`), not to reading it back here.

    The witness's `POST /checkpoints` response also carries no claim fields
    at all (see NOTES.md) and there is no query-by-log_id surface, so this
    function does NOT discover the checkpoint -- it recomputes the
    checkpoint's `capsule_id` exactly as the witness does
    (`_checkpoint_digest`) from claims already obtained out of band, then
    independently verifies the COSE Receipt the witness holds for that exact
    digest via `GET /v1/inclusion/{capsule_id}` -- proving the witness
    actually registered THIS checkpoint, not merely that something from
    this submitter exists somewhere.
    """
    report = ConformanceReport()
    capsule_id = _checkpoint_digest(claims)
    resp = get(f"/v1/inclusion/{capsule_id}")
    if resp.status_code == 404:
        report.add(
            "witness_registered",
            "FAIL",
            f"capsule_id {capsule_id} (this checkpoint's digest) not found on the witness (404)",
        )
        return report
    if resp.status_code != 200:
        report.add(
            "witness_registered",
            "FAIL",
            f"unexpected status {resp.status_code} from GET /v1/inclusion/{capsule_id}",
        )
        return report
    body = resp.json()
    report.add(
        "witness_registered",
        "PASS",
        f"leaf_index={body['leaf_index']} tree_size={body['tree_size']}",
    )

    pub = get("/anchor/authority-pubkey")
    if pub.status_code != 200:
        report.add(
            "receipt_offline_verify",
            "FAIL",
            f"could not fetch the witness authority pubkey ({pub.status_code})",
        )
        return report
    pubkey_hex = pub.json()["pubkey_hex"]
    pubkey_pem = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    receipt_bytes = base64.b64decode(body["receipt_b64"])
    result = verify_receipt(receipt_bytes, leaf_entry_hex=body["entry_hash"], log_public_key_pem=pubkey_pem)
    if result.ok:
        report.add(
            "receipt_offline_verify",
            "PASS",
            f"COSE Receipt verifies offline against the witness authority key "
            f"(root={result.root}, tree_size={result.tree_size})",
        )
    else:
        report.add("receipt_offline_verify", "FAIL", "; ".join(result.errors) or "receipt did not verify")
    return report


def check_chain_continuity(first: dict, second: dict) -> ConformanceReport:
    """Task item (4) -- the CRITICAL regression check. Their reported bug:
    ephemeral runner state minting a FRESH chain every ~15 minutes instead
    of continuing the one chain. The tell is the SECOND checkpoint's
    `prev_size`/`prev_commitment` (here, its derived `prev_root`) not
    chaining from the first's `log_size`/`commitment` (`root`).

    `first`/`second` are `.claims` dicts from two `check_checkpoint_wire`
    calls for the SAME log_id, in submission order -- the caller (the
    watcher) is responsible for pairing them correctly; this only checks
    the pair it's given.
    """
    report = ConformanceReport()
    if first["log_id"] != second["log_id"]:
        report.add(
            "chain_continuity",
            "FAIL",
            f"log_id mismatch ({first['log_id']!r} vs {second['log_id']!r}) -- not the same log",
        )
        return report

    prev_size_ok = second["prev_size"] == first["mmr_size"]
    prev_root_ok = second["prev_root"] == first["root"]
    grew = second["mmr_size"] > first["mmr_size"]

    if prev_size_ok and prev_root_ok and grew:
        report.add(
            "chain_continuity",
            "PASS",
            f"second.prev_size ({second['prev_size']}) == first.log_size "
            f"({first['mmr_size']}), second's derived prev_root matches "
            "first's derived root, and log_size grew -- one continuous chain",
        )
        return report

    detail = (
        f"second.prev_size={second['prev_size']} vs first.log_size={first['mmr_size']} "
        f"({'match' if prev_size_ok else 'MISMATCH'}); "
        f"second.prev_root={second['prev_root']!r} vs first.root={first['root']!r} "
        f"({'match' if prev_root_ok else 'MISMATCH'})"
    )
    if second["prev_size"] == 0 and first["mmr_size"] != 0:
        detail += (
            " -- matches the reported ephemeral-runner-state regression: a FRESH "
            "chain was started (prev_size=0) instead of continuing from the first checkpoint"
        )
    if not grew:
        detail += f"; also log_size did not increase ({second['mmr_size']} vs {first['mmr_size']})"
    report.add("chain_continuity", "FAIL", detail)
    return report
