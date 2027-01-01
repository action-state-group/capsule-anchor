# Cross-witness checkpoint smoke test — walkthrough

This is the hand-off for a foreign log operator (e.g. AgenTrust's trace
registry) integrating with `witness.agentactioncapsule.org` — the
wire form that `POST /checkpoints` accepts (single-host
witness ruling, 2026-08-27). Two scripts, both runnable with only this public
repo installed (`pip install -e .` from the repo root; needs `httpx`,
`cbor2`, `cryptography`, `scitt-cose`, all already declared in
`pyproject.toml`).

## What this proves

`submit_checkpoint.py` builds a CLL checkpoint from scratch, signs it,
submits it, and — independently of the submission itself — fetches it back
and verifies the witness's receipt offline. Five steps, each printed
so a run's stdout is a readable transcript:

1. Generate an Ed25519 test key + a checkpoint claims map.
2. Wrap it as a COSE_Sign1 Signed Statement.
3. `POST` the raw COSE bytes to `/checkpoints`.
4. A **separate** `GET /v1/inclusion/{digest}` call — not just trusting the
   POST response — to confirm the record is actually stored.
5. `GET /anchor/log-pubkey` (a witness that predates that route answers
   `GET /anchor/authority-pubkey`, the same body) and verify the returned COSE Receipt
   offline with `scitt_cose.verify_receipt` — no trust in the operator's own
   claims about what it did.

Run it:

```
pip install -e .
python examples/cross-witness-checkpoint-smoke/submit_checkpoint.py \
    --host https://witness.agentactioncapsule.org \
    --log-id "<your-log-id>" \
    --out /tmp/checkpoint-smoke
```

`--log-id` defaults to a clearly-synthetic test identity
(`asg-smoke-test/v1`) — swap in your own `log_id` (this becomes the CWT
issuer / the `log_id` under which the witness will record your checkpoint)
and let the script generate a fresh key, or point it at your own signing key
by adapting `build_checkpoint_cose()`.

## Current registration policy (as of this writing, 2026-09-01)

For a `log_id` enrolled in the witness's submitter allowlist
(`packages/capsule_anchor/config/checkpoint_submitters.json`), `/checkpoints`
verifies the submission under that entry's pinned key and reports the entry's
grade. A `log_id` with no entry is verified against the key its own `kid`
names, and gets no grade. A foreign accumulator is graded
**`observed-only`**: the witness records that it saw and timestamped your
checkpoint; it does **not** verify your log's own consistency proofs (that is
out of scope for v1). Never read a `/checkpoints` acceptance as an MMR-verified
claim about your log's internal consistency — inclusion is verified under the
accepted witness key; the receipt signs the log root, not a clock.

## Leg 1 vs leg 2

This directory captures **leg 1**: a full run against the live witness using
our own synthetic test identity (`asg-smoke-test/v1`), proving the wire
format and the round-trip work end-to-end today, without waiting on any
external party's state. See `leg1-transcript.txt` for the captured run and
`leg1-artifacts/` for the raw bytes (COSE checkpoint, receipt) it produced.

> **The test private key is NOT committed.** `submit_checkpoint.py` generates a
> fresh throwaway Ed25519 key on every run (step 1) and only writes it to
> `leg1-artifacts/test_key.pem` when you pass `--out .../leg1-artifacts`. That
> path is git-ignored (see the repo `.gitignore`), so committing a private key
> to this public repo can't happen by accident. Re-run the script with `--out`
> to regenerate the key and the COSE artifacts from a clean checkout.

**Leg 2** — re-running the fetch-back + offline-verify steps against a real
trace-registry checkpoint once one is actually published — is intentionally
**not run yet**. As of 2026-09-01, AgenTrust's checkpoint pipeline was a
no-op (their fix PR was still in review, staging empty, zero checkpoints
published anywhere). Leg 2 is gated on that landing; running it early would
just produce a 404.

## Files here

- `submit_checkpoint.py` — the leg-1/leg-2 script.
- `leg1-transcript.txt` — captured stdout of an actual leg-1 run against the
  live witness (2026-09-01). The script has since renamed the line it prints
  as `authority key_id=` to `log key_id=`.
- `leg1-artifacts/` — the raw bytes from that run: `checkpoint.cose` (the
  submitted COSE_Sign1 statement) and `receipt.cose` (the COSE Receipt the
  witness returned). The synthetic test private key (`test_key.pem`) is
  **generated at runtime and git-ignored, never committed** — pass
  `--out examples/cross-witness-checkpoint-smoke/leg1-artifacts` to
  `submit_checkpoint.py` to (re)generate it locally.
