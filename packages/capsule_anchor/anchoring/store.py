"""Append-only storage backends for the transparency log.

Three backends behind one interface:

* ``InMemoryLogStore`` — volatile default. Keeps exact prior in-memory behaviour;
  no deps, no disk; used in local dev and all CI tests that skip Postgres.
* ``SqliteLogStore`` — durable on-disk store (stdlib sqlite3). Useful for
  local durability testing; not the production path.
* ``PostgresLogStore`` — durable Cloud SQL / Postgres store (psycopg v3). The
  production backend; inject via ``CAPSULE_ANCHOR_DATABASE_URL``. Requires the
  [postgres] extra: ``pip install 'capsule-anchor[postgres]'``.

All backends implement the same interface:
  append_entry / all_entries / entries_after / size
  put_root / get_root
  put_capsule_id / get_capsule_id / entries_for_capsule
  put_statement / get_statement
  put_subject_index / get_by_subject
  put_checkpoint_witness / get_checkpoint_witness
  put_checkpoint_record / get_checkpoint_record / get_last_checkpoint_record
  put_checkpoint_registration / get_checkpoint_statement / get_checkpoint_statements_by_entry /
  get_checkpoint_statements_by_digest
  get_checkpoint_equivocations
  put_sth / get_latest_sth / get_sth_at
  prune_statements_older_than
  put_public_log_receipt / get_public_log_receipt / get_latest_public_log_receipt /
  get_public_log_receipts_since / get_public_log_receipt_covering / put_public_log_failure
  close

Retention (see [anchor-retention-posture-and-policy]): ``put_sth`` persists every
signed root into an indefinitely-retained HISTORY (``get_sth_at``), independent of
``CAPSULE_ANCHOR_ENTRY_RETENTION``. That knob governs only
``prune_statements_older_than`` -- the ``submitted_statements`` receipt CACHE (the
"re-issue a lost proof" convenience). ``log_entries`` is never pruned by either
knob: its row count IS ``tree_size``, so partial deletion would corrupt the CT
tree math for every future proof, not just old ones. Default (unset / unlimited)
is a no-op -- upgrading to this code changes nothing until an operator opts in.

Only the storage of records lives here; all crypto / chain / CT semantics stay
in service.py and ct.py.
"""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
import threading
import time
from collections.abc import Iterator
from datetime import datetime

from capsule_anchor.contracts.types import (
    CountersignedRoot,
    Signature,
    TransparencyLogEntry,
)

# How a receipt in ``submitted_statements`` was first registered. Written once with the
# receipt and never relabelled by a later registration of the same digest.
ORIGIN_PLAIN = "plain"
ORIGIN_CHECKPOINT = "checkpoint"
# POST /entries (capsule-anchor#207): the exact posted bytes registered under the legacy rule. Publicly
# resolvable like a plain registration, but never answers register-statement's legacy-hash fallback.
ORIGIN_ENTRY = "entry"


#: A record is UNPROVEN, and never reads as its log's state, when it was
#: registered without a consistency proof, its accumulator is not foreign, and
#: it came as a native COSE statement: an unenrolled log's (no grade; the JSON
#: form needs an enrollment), one this witness holds the statement of, or one
#: of a log enrolled as COSE today. So a JSON-form record reads as before,
#: whether or not its enrollment is still there. An SQL condition (its one
#: parameter is whether the log is enrolled as COSE) and its Python twin.
_FOREIGN_GRADES = ("observed-only", "countersigned-observed")
#: Registered without a proof this witness would check. A proven checkpoint
#: takes a position such a record holds.
_LACKS_PROOF_SQL = (
    "(COALESCE(continuity_grade, '') = 'registered' "
    "AND COALESCE(grade, '') NOT IN ('observed-only', 'countersigned-observed'))"
)
_UNPROVEN_SQL = (
    "(" + _LACKS_PROOF_SQL + " AND (grade IS NULL OR {ph} = 1 OR EXISTS (SELECT 1 FROM checkpoint_statements s "
    "WHERE s.entry_hash = checkpoint_records.entry_hash AND s.log_id = checkpoint_records.log_id)))"
)


def _proves_continuity(record: dict) -> bool:
    """A log's first checkpoint, or one whose proof this witness checked."""
    return record.get("continuity_grade") in ("first-seen", "continuity-witnessed")


def _lacks_proof(record: dict) -> bool:
    return record.get("continuity_grade") == "registered" and record.get("grade") not in _FOREIGN_GRADES


class LogIndexTaken(Exception):
    """``append_entry`` found ``log_index`` already used, by another writer
    (one without the writer lock, during a rollout). The caller compares
    ``get_entry(log_index)`` with its own entry: an identical row is not a
    conflict (capsule-anchor#109)."""


class WriterBusy(Exception):
    """The cross-instance writer lock could not be taken in time, or was lost
    with its connection; the client retries later (429 + ``Retry-After``,
    capsule-anchor#109). The section is one transaction (``writer_lock``):
    a refused request wrote nothing, or, if the drop came after its commit,
    wrote all of it, receipt included, so a retry gets that receipt."""


class StoreUnavailable(Exception):
    """The database refused or dropped every connection attempt within the
    reconnect budget (capsule-anchor#167). The cause is the last
    ``OperationalError``. The HTTP layer answers 503 + ``Retry-After``: a
    sustained Cloud SQL outage is "try again", not a server fault."""


def _sig_to_json(sig: Signature) -> str:
    return sig.model_dump_json()


def _sig_from_json(raw: str) -> Signature:
    return Signature.model_validate_json(raw)


class InMemoryLogStore:
    """Volatile append-only store. Preserves the original in-memory behaviour."""

    def __init__(self) -> None:
        self._writer_depth = 0
        self._log: list[TransparencyLogEntry] = []
        self._roots: dict[tuple[str, str], CountersignedRoot] = {}
        # Phase 3 (tail-add): sidecar map log_index -> capsule_id, written when
        # an anchor request carried a capsule binding. Not part of the entry
        # itself (TransparencyLogEntry shape is frozen by contracts.types).
        self._capsule_ids: dict[int, str] = {}
        # Idempotent dedup: entry_hash -> (receipt_bytes, leaf_index, tree_size)
        self._statements: dict[str, tuple[bytes, int, int]] = {}
        # entry_hash -> registration origin ("plain" | "checkpoint"), written once with the
        # receipt; GET /entries/{id} serves only "plain" (capsule-anchor#188).
        self._statement_origin: dict[str, str] = {}
        # A second Receipt per (entry_hash, COSE alg) over the same leaf (capsule-anchor#201).
        self._alt_receipts: dict[tuple[str, int], bytes] = {}
        # The ML-DSA public key a checkpoint was verified under, by the key's kid hex (#197).
        self._checkpoint_keys: dict[str, tuple[int, bytes]] = {}
        # Discovery mechanism 2: subject -> [(entry_hash, capsule_id_digest), ...]
        self._subject_index: dict[str, list[tuple[str, str | None, str | None]]] = {}
        # Checkpoint witness state: log_id -> last-witnessed checkpoint fields.
        self._checkpoint_witnesses: dict[str, dict] = {}
        # POST /checkpoints read surface: (log_id, mmr_size) -> full record,
        # one row per position ever witnessed (first-seen root wins the slot;
        # see put_checkpoint_record). log_id -> flagged equivocation events.
        self._checkpoint_records: dict[tuple[str, int], dict] = {}
        # statement_id -> identity of a registered checkpoint Signed Statement
        # (see put_checkpoint_registration).
        self._checkpoint_statements: dict[str, dict] = {}
        self._checkpoint_equivocations: dict[str, list[dict]] = {}
        # Latest persisted Signed Tree Head (JSON string) or None.
        self._latest_sth: str | None = None
        # (tree_size, timestamp) of the persisted STH -- the CAS ordering key
        # put_sth compares against (see put_sth docstring).
        self._latest_sth_key: tuple[int, datetime] | None = None
        # Indefinitely-retained root HISTORY, keyed by tree_size -- never
        # pruned, independent of entry retention (see module docstring).
        # First-seen wins (root_hash at a fixed tree_size is deterministic;
        # a second signer racing to the same tree_size produces an
        # equally-valid but redundant STH, so there is nothing to compare).
        self._sth_history: dict[int, str] = {}
        # [capsule-anchor-rekor-rail]: (backend, sth_tree_size, sth_root_hash) ->
        # receipt dict, one row per external-public-log publication.
        self._public_log_receipts: dict[tuple[str, int, str], dict] = {}
        # Append-only publish-failure audit trail: (backend, occurred_at, error).
        self._public_log_failures: list[tuple[str, str, str]] = []

    # --- log ---
    def append_entry(self, entry: TransparencyLogEntry) -> None:
        if entry.log_index != len(self._log):
            raise LogIndexTaken(entry.log_index)
        self._log.append(entry)

    def get_entry(self, log_index: int) -> TransparencyLogEntry | None:
        return self._log[log_index] if 0 <= log_index < len(self._log) else None

    _ROLLBACK_FIELDS = (
        "_log", "_roots", "_capsule_ids", "_statements", "_statement_origin", "_alt_receipts", "_checkpoint_keys", "_subject_index",
        "_checkpoint_witnesses", "_checkpoint_records", "_checkpoint_statements",
        "_checkpoint_equivocations", "_latest_sth", "_latest_sth_key", "_sth_history",
    )

    @contextlib.contextmanager
    def writer_lock(self, timeout_s: float = 0.0) -> Iterator[None]:  # noqa: ARG002
        """One process holds this store and the service lock serializes. The
        section is atomic as on the durable stores: when it raises, every
        write it made is undone. A volatile, single-process store: the
        snapshot copies the state once per section, and a concurrent read
        can see a section's writes before they are undone."""
        if self._writer_depth:
            self._writer_depth += 1
            try:
                yield
            finally:
                self._writer_depth -= 1
            return

        def copy(value):
            if isinstance(value, dict):
                return {k: (list(v) if isinstance(v, list) else v) for k, v in value.items()}
            return list(value) if isinstance(value, list) else value

        saved = {name: copy(getattr(self, name)) for name in self._ROLLBACK_FIELDS}
        self._writer_depth = 1
        try:
            yield
        except BaseException:
            for name, value in saved.items():
                setattr(self, name, value)
            raise
        finally:
            self._writer_depth = 0

    def all_entries(self) -> list[TransparencyLogEntry]:
        return list(self._log)

    def entries_after(self, after_index: int, limit: int | None = None) -> list[TransparencyLogEntry]:
        # append_entry keeps log_index equal to the list position.
        start = max(after_index, 0)
        return self._log[start:] if limit is None else self._log[start : start + limit]

    def size(self) -> int:
        return len(self._log)

    # --- countersigned roots ---
    def put_root(self, root: CountersignedRoot) -> None:
        self._roots[(root.tenant_id, root.root_hash)] = root

    def get_root(self, tenant_id: str, root_hash: str) -> CountersignedRoot | None:
        return self._roots.get((tenant_id, root_hash))

    # --- capsule binding (Phase 3 tail-add) ---
    def put_capsule_id(self, log_index: int, capsule_id: str) -> None:
        self._capsule_ids[log_index] = capsule_id

    def get_capsule_id(self, log_index: int) -> str | None:
        return self._capsule_ids.get(log_index)

    def entries_for_capsule(
        self, capsule_id: str, after_index: int = 0, limit: int | None = None
    ) -> list[TransparencyLogEntry]:
        # Walk the log in index order and stop at ``limit``, so a page never
        # collects every match first.
        out: list[TransparencyLogEntry] = []
        # append_entry keeps log_index equal to the list position.
        for i in range(max(after_index, 0), len(self._log)):
            if limit is not None and len(out) >= limit:
                break
            if self._capsule_ids.get(i) == capsule_id:
                out.append(self._log[i])
        return out

    # --- idempotent statement dedup ---
    def put_statement(
        self,
        entry_hash: str,
        receipt_bytes: bytes,
        leaf_index: int,
        tree_size: int,
        origin: str | None = None,
    ) -> None:
        # First write wins, receipt and origin together, as the SQL stores' INSERT OR IGNORE does.
        if entry_hash in self._statements:
            return
        self._statements[entry_hash] = (receipt_bytes, leaf_index, tree_size)
        if origin is not None:
            self._statement_origin[entry_hash] = origin

    def get_statement(self, entry_hash: str) -> tuple[bytes, int, int] | None:
        return self._statements.get(entry_hash)

    def get_public_statement(self, entry_hash: str) -> tuple[bytes, int, int] | None:
        """Like ``get_statement``, only for a receipt first written by a plain
        registration. A checkpoint receipt, and a row written before origins were
        recorded, are never returned (capsule-anchor#188)."""
        if self._statement_origin.get(entry_hash) not in (ORIGIN_PLAIN, ORIGIN_ENTRY):
            return None
        return self._statements.get(entry_hash)

    def get_statement_origin(self, entry_hash: str) -> str | None:
        """How ``entry_hash``'s receipt was first registered (``None`` when unknown or recorded before origins)."""
        return self._statement_origin.get(entry_hash)

    def prune_statements_older_than(self, cutoff: datetime) -> int:
        """Delete cached receipts (the ``submitted_statements`` re-issue
        convenience) for entries logged before ``cutoff``.

        Never touches ``log_entries``, ``signed_tree_heads`` /
        ``_sth_history``, or ``checkpoint_equivocations`` -- those are the
        indefinitely-retained half of the asymmetric trade. An already-issued
        receipt for a pruned entry_hash remains independently verifiable
        (it is self-contained bytes the holder keeps); only THIS witness's
        ability to re-issue it on request is lost.
        """
        stale = [
            entry_hash
            for entry_hash, (_receipt, leaf_index, _tree_size) in self._statements.items()
            if self._log[leaf_index].logged_at < cutoff
        ]
        for entry_hash in stale:
            del self._statements[entry_hash]
            self._statement_origin.pop(entry_hash, None)
        for key in [k for k in self._alt_receipts if k[0] not in self._statements]:
            del self._alt_receipts[key]
        return len(stale)

    def put_alt_receipt(self, entry_hash: str, alg: int, receipt: bytes) -> bytes | None:
        """Keep ``receipt`` as the Receipt of ``entry_hash`` signed under COSE ``alg`` and
        return the one held: first write wins, so a concurrent writer's bytes are the answer.
        ``None``, storing nothing, when ``entry_hash`` has no Receipt row (pruned meanwhile), so
        no alternative outlives the row it belongs to."""
        if entry_hash not in self._statements:
            return None
        return self._alt_receipts.setdefault((entry_hash, alg), receipt)

    def get_alt_receipt(self, entry_hash: str, alg: int) -> bytes | None:
        return self._alt_receipts.get((entry_hash, alg))

    def put_checkpoint_key(self, kid_hex: str, alg: int, public_key: bytes) -> None:
        """Keep the ML-DSA public key (COSE ``alg``) a checkpoint was verified under, by the
        key's ``kid`` (its thumbprint, hex). One row per distinct key, first write wins; never
        pruned: it is the collateral data of the retained log, not the receipt cache (#197)."""
        self._checkpoint_keys.setdefault(kid_hex, (alg, public_key))

    def get_checkpoint_key(self, kid_hex: str) -> tuple[int, bytes] | None:
        return self._checkpoint_keys.get(kid_hex)

    # --- subject index (discovery mechanism 2) ---
    def put_subject_index(
        self,
        subject: str,
        entry_hash: str,
        capsule_id_digest: str | None,
        payload_form: str | None = None,
    ) -> None:
        entries = self._subject_index.setdefault(subject, [])
        if not any(eh == entry_hash for eh, _, _ in entries):
            entries.append((entry_hash, capsule_id_digest, payload_form))

    def get_by_subject(self, subject: str) -> list[tuple[str, str | None, str | None]]:
        return list(self._subject_index.get(subject, []))

    # --- checkpoint witness state ---
    def put_checkpoint_witness(
        self, log_id: str, *, mmr_size: int, mmr_root: str, key_id: str, timestamp: str,
        key_alg: int | None = None,
    ) -> None:
        self._checkpoint_witnesses[log_id] = {
            "mmr_size": mmr_size,
            "mmr_root": mmr_root,
            "key_id": key_id,
            "timestamp": timestamp,
            "key_alg": key_alg,
        }

    def get_checkpoint_witness(self, log_id: str) -> dict | None:
        w = self._checkpoint_witnesses.get(log_id)
        return dict(w) if w is not None else None

    # --- checkpoint read-back + equivocation detection (POST /checkpoints) ---
    def put_checkpoint_record(self, log_id: str, mmr_size: int, record: dict) -> bool:
        key = (log_id, mmr_size)
        existing = self._checkpoint_records.get(key)
        if existing is None:
            self._checkpoint_records[key] = dict(record)
            return False
        # A proven checkpoint takes a position an unproven one holds.
        if _lacks_proof(existing) and _proves_continuity(record):
            self._checkpoint_records[key] = dict(record)
        if existing["root"] == record["root"]:
            return False  # idempotent resubmission of the same checkpoint
        # EQUIVOCATION: a different root already occupies this exact
        # (log_id, mmr_size) slot. Never overwrite the first-seen record --
        # it is the fork evidence -- and flag the conflict loudly.
        def _evidence(r: dict) -> dict:
            return {"root": r["root"], "entry_hash": r["entry_hash"], "timestamp": r["timestamp"]}

        self._checkpoint_equivocations.setdefault(log_id, []).append(
            {"mmr_size": mmr_size, "first": _evidence(existing), "conflicting": _evidence(record)}
        )
        return True

    def get_checkpoint_record(self, log_id: str, mmr_size: int) -> dict | None:
        rec = self._checkpoint_records.get((log_id, mmr_size))
        return {"mmr_size": mmr_size, **rec} if rec is not None else None

    def _is_unproven(self, log_id: str, record: dict, cose_enrolled: bool) -> bool:
        return _lacks_proof(record) and (
            record.get("grade") is None
            or cose_enrolled
            or any(
                row["log_id"] == log_id and row["entry_hash"] == record["entry_hash"]
                for row in self._checkpoint_statements.values()
            )
        )

    def _checkpoint_records_of(self, log_id: str) -> list[dict]:
        return sorted(
            (
                {"mmr_size": size, **rec}
                for (lid, size), rec in list(self._checkpoint_records.items())
                if lid == log_id
            ),
            key=lambda r: r["mmr_size"],
        )

    def get_last_checkpoint_record(self, log_id: str, cose_enrolled: bool = False) -> dict | None:
        """The largest record that is not unproven, or ``None``."""
        proven = [r for r in self._checkpoint_records_of(log_id) if not self._is_unproven(log_id, r, cose_enrolled)]
        return proven[-1] if proven else None

    def get_unproven_checkpoint_records(self, log_id: str, cose_enrolled: bool = False) -> list[dict]:
        return [r for r in self._checkpoint_records_of(log_id) if self._is_unproven(log_id, r, cose_enrolled)]

    # recognisable after its Receipt is gone.
    def put_checkpoint_registration(
        self,
        cache_key: str,
        receipt_bytes: bytes,
        leaf_index: int,
        tree_size: int,
        statement_id: str,
        log_id: str,
        sig_digest: str,
        entry_hash: str,
        continuity_grade: str | None,
    ) -> None:
        """The Receipt cache row and the statement's identity row, together
        (inside the registration's one writer transaction)."""
        if cache_key not in self._statements:
            self._statements[cache_key] = (receipt_bytes, leaf_index, tree_size)
            self._statement_origin[cache_key] = ORIGIN_CHECKPOINT
        self._checkpoint_statements.setdefault(
            statement_id,
            {
                "statement_id": statement_id,
                "log_id": log_id,
                "sig_digest": sig_digest,
                "entry_hash": entry_hash,
                "cache_key": cache_key,
                "continuity_grade": continuity_grade,
            },
        )

    def get_checkpoint_statement(self, statement_id: str) -> dict | None:
        row = self._checkpoint_statements.get(statement_id)
        return None if row is None else dict(row)

    def get_checkpoint_statements_by_entry(self, entry_hash: str) -> list[dict]:
        return [dict(r) for r in self._checkpoint_statements.values() if r["entry_hash"] == entry_hash]

    def get_checkpoint_statements_by_digest(self, log_id: str, sig_digest: str) -> list[dict]:
        return [
            dict(r)
            for r in self._checkpoint_statements.values()
            if r["log_id"] == log_id and r["sig_digest"] == sig_digest
        ]

    def get_checkpoint_equivocations(self, log_id: str) -> list[dict]:
        return [dict(e) for e in self._checkpoint_equivocations.get(log_id, [])]

    # --- persisted Signed Tree Head ---
    def put_sth(self, sth_json: str, *, tree_size: int, timestamp: datetime) -> None:
        """Persist ``sth_json`` as the latest STH -- unless a fresher one is
        already stored.

        With N concurrent writers (one per Cloud Run instance's independent
        refresh timer, see app.py's ``_start_sth_refresh_thread``), "last
        commit wins" does not imply "latest timestamp wins": a writer that
        read an earlier tree_size/timestamp can still commit AFTER a writer
        that read a later one, which would move the singleton row -- and
        therefore what a polling client observes -- backwards in time. The
        fix is a strict compare-and-swap on ``(tree_size, timestamp)``: a
        write only applies if it strictly advances that key. The SQL-backed
        stores below enforce this atomically in the UPSERT's WHERE clause,
        which is what actually closes the race (a Python-level read-compare-
        write here would not, since another writer could commit between the
        read and the write). See [anchor-instance-count-and-sth-refresh-race].
        """
        key = (tree_size, timestamp)
        self._sth_history.setdefault(tree_size, sth_json)
        if self._latest_sth_key is not None and key <= self._latest_sth_key:
            return
        self._latest_sth = sth_json
        self._latest_sth_key = key

    def get_latest_sth(self) -> str | None:
        return self._latest_sth

    def get_sth_at(self, tree_size: int) -> str | None:
        """The indefinitely-retained historical STH signed at exactly
        ``tree_size``, or ``None`` if no STH was ever signed at that size
        (STHs are signed on registration + periodic refresh, not every
        tree_size)."""
        return self._sth_history.get(tree_size)

    # --- external public-log receipts (Rekor rail) ---
    def put_public_log_receipt(self, receipt: dict) -> bool:
        key = (receipt["backend"], int(receipt["sth_tree_size"]), receipt["sth_root_hash"])
        if key in self._public_log_receipts:
            return False
        self._public_log_receipts[key] = dict(receipt)
        return True

    def get_public_log_receipt(
        self, backend: str, sth_tree_size: int, sth_root_hash: str
    ) -> dict | None:
        row = self._public_log_receipts.get((backend, int(sth_tree_size), sth_root_hash))
        return dict(row) if row is not None else None

    def get_latest_public_log_receipt(self, backend: str) -> dict | None:
        rows = [r for r in self._public_log_receipts.values() if r["backend"] == backend]
        if not rows:
            return None
        return dict(max(rows, key=lambda r: r["sth_tree_size"]))

    def get_public_log_receipts_since(self, backend: str, since_tree_size: int) -> list[dict]:
        rows = [
            dict(r)
            for r in self._public_log_receipts.values()
            if r["backend"] == backend and r["sth_tree_size"] > since_tree_size
        ]
        return sorted(rows, key=lambda r: r["sth_tree_size"])

    def get_public_log_receipt_covering(self, backend: str, min_tree_size: int) -> dict | None:
        """The earliest-published receipt whose ``sth_tree_size >= min_tree_size``.

        An append-only Merkle tree's inclusion proof for a leaf present at
        ``min_tree_size`` also holds against any LATER (larger) published
        tree -- so the first publication that covers ``min_tree_size`` is the
        one a relying party can point to as external evidence for that leaf.
        """
        rows = [
            r
            for r in self._public_log_receipts.values()
            if r["backend"] == backend and r["sth_tree_size"] >= min_tree_size
        ]
        if not rows:
            return None
        return dict(min(rows, key=lambda r: r["sth_tree_size"]))

    def put_public_log_failure(self, backend: str, occurred_at: str, error: str) -> None:
        self._public_log_failures.append((backend, occurred_at, error))


class SqliteLogStore:
    """Durable append-only store backed by a single sqlite file.

    Append-only is enforced structurally: ``log_index`` is the PRIMARY KEY and
    we only ever INSERT (never UPDATE/DELETE) log rows. Reopening the path
    rehydrates the full log + roots, so an auditor (or the authority after a
    restart) sees identical state.
    """

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        # Re-entrant: the writer section holds it for the whole section, and
        # every store call inside takes it again.
        self._lock = threading.RLock()
        self._writer_depth = 0
        # check_same_thread=False: appends are already serialized by the
        # service-level lock; this lets the (shared) connection be reused.
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS log_entries (
                    log_index     INTEGER PRIMARY KEY,
                    logged_at     TEXT NOT NULL,
                    kind          TEXT NOT NULL,
                    payload_hash  TEXT NOT NULL,
                    log_signature TEXT NOT NULL,
                    prev_log_hash TEXT
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS countersigned_roots (
                    tenant_id        TEXT NOT NULL,
                    root_hash        TEXT NOT NULL,
                    seq_from         INTEGER NOT NULL,
                    seq_to           INTEGER NOT NULL,
                    attested_at      TEXT NOT NULL,
                    countersignature TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, root_hash)
                )
                """
            )
            # Phase 3: capsule binding sidecar (additive).
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS log_capsule_bindings (
                    log_index  INTEGER PRIMARY KEY,
                    capsule_id TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_log_capsule_bindings_capsule "
                "ON log_capsule_bindings(capsule_id)"
            )
            # Idempotent dedup: one row per unique submitted statement.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS submitted_statements (
                    entry_hash   TEXT PRIMARY KEY,
                    receipt      BLOB NOT NULL,
                    leaf_index   INTEGER NOT NULL,
                    tree_size    INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alt_receipts (
                    entry_hash TEXT NOT NULL,
                    alg        INTEGER NOT NULL,
                    receipt    BLOB NOT NULL,
                    PRIMARY KEY (entry_hash, alg)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_keys (
                    kid        TEXT PRIMARY KEY,
                    alg        INTEGER NOT NULL,
                    public_key BLOB NOT NULL
                )
                """
            )
            # origin: how the receipt was first registered ("plain" | "checkpoint");
            # NULL on a row from before it was recorded, which GET /entries/{id}
            # never serves (capsule-anchor#188).
            if "origin" not in {
                row[1] for row in self._conn.execute("PRAGMA table_info(submitted_statements)")
            }:
                self._conn.execute("ALTER TABLE submitted_statements ADD COLUMN origin TEXT")
            # Discovery mechanism 2: subject -> registered statements. One row
            # per (subject, entry_hash) pair; INSERT OR IGNORE dedups a
            # resubmission of the same signing act (see put_subject_index).
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS subject_index (
                    subject           TEXT NOT NULL,
                    entry_hash        TEXT NOT NULL,
                    capsule_id_digest TEXT,
                    payload_form      TEXT,
                    PRIMARY KEY (subject, entry_hash)
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_subject_index_subject ON subject_index(subject)"
            )
            # payload_form (u480, payload_policy): a table created before it
            # gets the column; its existing rows keep NULL, meaning "stored as
            # submitted, before the policy". Forward only.
            if "payload_form" not in {
                row[1] for row in self._conn.execute("PRAGMA table_info(subject_index)")
            }:
                self._conn.execute("ALTER TABLE subject_index ADD COLUMN payload_form TEXT")
            # Singleton latest Signed Tree Head (id=1 enforced by CHECK).
            # tree_size / ts_epoch_us are the CAS ordering key put_sth's
            # UPSERT compares against -- see put_sth for why the comparison
            # must live in the WHERE clause, not in Python.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS signed_tree_heads (
                    id          INTEGER PRIMARY KEY CHECK (id = 1),
                    sth_json    TEXT NOT NULL,
                    tree_size   INTEGER NOT NULL,
                    ts_epoch_us INTEGER NOT NULL
                )
                """
            )
            # Migration for a table created before [anchor-instance-count-and-sth-refresh-race]:
            # the CREATE TABLE above is a no-op against an already-existing
            # 2-column table, so backfill the CAS columns explicitly. SQLite's
            # ALTER TABLE ADD COLUMN has no IF NOT EXISTS modifier (unlike
            # Postgres), so check PRAGMA table_info first. A legacy row's
            # NULLs are treated as "always loses" by put_sth's
            # COALESCE(..., -1), so the first write under the new code just
            # takes over.
            existing_cols = {
                row[1] for row in self._conn.execute("PRAGMA table_info(signed_tree_heads)")
            }
            if "tree_size" not in existing_cols:
                self._conn.execute("ALTER TABLE signed_tree_heads ADD COLUMN tree_size INTEGER")
            if "ts_epoch_us" not in existing_cols:
                self._conn.execute(
                    "ALTER TABLE signed_tree_heads ADD COLUMN ts_epoch_us INTEGER"
                )
            # [anchor-retention-posture-and-policy]: indefinitely-retained root
            # HISTORY, independent of the singleton "latest" row above and of
            # CAPSULE_ANCHOR_ENTRY_RETENTION. One row per tree_size an STH was
            # ever signed at; only ever INSERTed, never UPDATEd or DELETEd --
            # this is the small, forever-kept half of the asymmetric trade
            # (see the module docstring).
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS signed_tree_head_history (
                    tree_size   INTEGER PRIMARY KEY,
                    sth_json    TEXT NOT NULL,
                    ts_epoch_us INTEGER NOT NULL
                )
                """
            )
            # Checkpoint witness state: one row per log_id, the last-witnessed
            # checkpoint. Only ever INSERT OR REPLACE -- prior witness history
            # isn't retained, only the current chain-tip needed for the next
            # monotonic/chain-linkage check.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_witnesses (
                    log_id     TEXT PRIMARY KEY,
                    mmr_size   INTEGER NOT NULL,
                    mmr_root   TEXT NOT NULL,
                    key_id     TEXT NOT NULL,
                    timestamp  TEXT NOT NULL
                )
                """
            )
            # key_alg: the ML-DSA code point of the key key_id is the
            # thumbprint of; NULL for an Ed25519 key, as in every older row.
            if "key_alg" not in {
                row[1] for row in self._conn.execute("PRAGMA table_info(checkpoint_witnesses)")
            }:
                self._conn.execute("ALTER TABLE checkpoint_witnesses ADD COLUMN key_alg INTEGER")
            # POST /checkpoints read surface: one row per (log_id, mmr_size)
            # position ever witnessed. Only ever INSERTed, never UPDATEd --
            # the first root seen at a position is preserved as fork
            # evidence (see put_checkpoint_record, which checks-before-insert
            # under the caller's lock and never overwrites a conflicting row).
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_records (
                    log_id           TEXT NOT NULL,
                    mmr_size         INTEGER NOT NULL,
                    root             TEXT NOT NULL,
                    prev_size        INTEGER NOT NULL,
                    prev_root        TEXT NOT NULL,
                    key_id           TEXT NOT NULL,
                    timestamp        TEXT NOT NULL,
                    grade            TEXT,
                    entry_hash       TEXT NOT NULL,
                    entry_hash_scheme TEXT NOT NULL,
                    leaf_index       INTEGER NOT NULL,
                    tree_size        INTEGER NOT NULL,
                    receipt          BLOB NOT NULL,
                    PRIMARY KEY (log_id, mmr_size)
                )
                """
            )
            # Migration for a table created before
            # [capsule-anchor-checkpoint-aware-witness] (stage 2): backfill
            # the continuity-grade column the same way the STH table's CAS
            # columns were backfilled above -- SQLite's ALTER TABLE ADD
            # COLUMN has no IF NOT EXISTS, so check PRAGMA table_info first.
            # NULL on a legacy/registered-only row is the correct value
            # (see put_checkpoint_record/get_last_checkpoint_record).
            existing_cp_cols = {
                row[1] for row in self._conn.execute("PRAGMA table_info(checkpoint_records)")
            }
            if "continuity_grade" not in existing_cp_cols:
                self._conn.execute(
                    "ALTER TABLE checkpoint_records ADD COLUMN continuity_grade TEXT"
                )
            # The ML-DSA code point of the record's key_id; NULL for Ed25519,
            # as in every older row.
            if "key_alg" not in existing_cp_cols:
                self._conn.execute("ALTER TABLE checkpoint_records ADD COLUMN key_alg INTEGER")
            # Registered checkpoint Signed Statements (see
            # InMemoryLogStore.put_checkpoint_registration). Not pruned with
            # submitted_statements.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_statements (
                    statement_id     TEXT PRIMARY KEY,
                    log_id           TEXT NOT NULL,
                    sig_digest       TEXT NOT NULL,
                    entry_hash       TEXT NOT NULL,
                    cache_key        TEXT NOT NULL,
                    continuity_grade TEXT
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoint_statements_entry "
                "ON checkpoint_statements(entry_hash)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoint_statements_digest "
                "ON checkpoint_statements(log_id, sig_digest)"
            )
            # Loud-surface evidence: appended whenever a NEW submission's
            # root conflicts with the root already recorded for the same
            # (log_id, mmr_size) -- i.e. an equivocation/fork attempt.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_equivocations (
                    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_id                TEXT NOT NULL,
                    mmr_size              INTEGER NOT NULL,
                    first_root            TEXT NOT NULL,
                    first_entry_hash      TEXT NOT NULL,
                    first_timestamp       TEXT NOT NULL,
                    conflicting_root      TEXT NOT NULL,
                    conflicting_entry_hash TEXT NOT NULL,
                    conflicting_timestamp TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoint_equivocations_log_id "
                "ON checkpoint_equivocations(log_id)"
            )
            # [capsule-anchor-rekor-rail]: one row per STH published to an
            # external public log (Sigstore Rekor by default). Idempotent on
            # (backend, sth_tree_size, sth_root_hash) -- at most one
            # publication per tree_size per backend.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS public_log_receipts (
                    backend                TEXT NOT NULL,
                    sth_tree_size          INTEGER NOT NULL,
                    sth_root_hash          TEXT NOT NULL,
                    sth_timestamp          TEXT NOT NULL,
                    uuid                   TEXT NOT NULL,
                    log_index              INTEGER,
                    integrated_time        TEXT,
                    signed_entry_timestamp TEXT,
                    raw_response           TEXT NOT NULL,
                    submitted_at           TEXT NOT NULL,
                    PRIMARY KEY (backend, sth_tree_size, sth_root_hash)
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_public_log_receipts_backend_size "
                "ON public_log_receipts(backend, sth_tree_size)"
            )
            # Append-only audit trail of publish failures -- lets a later
            # auditor see the gap honestly rather than inferring it from
            # absence alone.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS public_log_failures (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    backend      TEXT NOT NULL,
                    occurred_at  TEXT NOT NULL,
                    error        TEXT NOT NULL
                )
                """
            )

    # --- row <-> model ---
    @staticmethod
    def _row_to_entry(row: tuple) -> TransparencyLogEntry:
        return TransparencyLogEntry(
            log_index=row[0],
            logged_at=datetime.fromisoformat(row[1]),
            kind=row[2],
            payload_hash=row[3],
            log_signature=_sig_from_json(row[4]),
            prev_log_hash=row[5],
        )

    # --- log ---
    def append_entry(self, entry: TransparencyLogEntry) -> None:
        try:
            with self._lock, self._tx():
                self._conn.execute(
                    "INSERT INTO log_entries "
                    "(log_index, logged_at, kind, payload_hash, log_signature, "
                    " prev_log_hash) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        entry.log_index,
                        entry.logged_at.isoformat(),
                        entry.kind,
                        entry.payload_hash,
                        _sig_to_json(entry.log_signature),
                        entry.prev_log_hash,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise LogIndexTaken(entry.log_index) from exc

    def get_entry(self, log_index: int) -> TransparencyLogEntry | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT log_index, logged_at, kind, payload_hash, log_signature, "
                "prev_log_hash FROM log_entries WHERE log_index = ?",
                (log_index,),
            )
            row = cur.fetchone()
        return self._row_to_entry(row) if row is not None else None

    @contextlib.contextmanager
    def _tx(self) -> Iterator[None]:
        """One store write's transaction; inside a writer section the write
        joins the section's transaction instead of committing alone."""
        if self._writer_depth:
            yield
        else:
            with self._conn:
                yield

    @contextlib.contextmanager
    def writer_lock(self, timeout_s: float = 0.0) -> Iterator[None]:  # noqa: ARG002
        """The registration section as ONE transaction (as on Postgres): the
        log entry, the receipt and its identity, the tree head, the tip and
        the read-surface record commit together or not at all, so no failure
        leaves a Receipt whose tip never moved. A SQLite file serves one
        process; this store's lock is held for the whole section, so its
        other calls wait rather than read the open transaction."""
        with self._lock:
            if self._writer_depth:
                self._writer_depth += 1
                try:
                    yield
                finally:
                    self._writer_depth -= 1
                return
            self._conn.execute("BEGIN IMMEDIATE")
            self._writer_depth = 1
            try:
                yield
                self._conn.commit()
            except BaseException:
                # A failed COMMIT leaves the transaction open: end it too.
                self._conn.rollback()
                raise
            finally:
                self._writer_depth = 0

    def all_entries(self) -> list[TransparencyLogEntry]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT log_index, logged_at, kind, payload_hash, log_signature, "
                "prev_log_hash FROM log_entries ORDER BY log_index ASC"
            )
            return [self._row_to_entry(r) for r in cur.fetchall()]

    def entries_after(self, after_index: int, limit: int | None = None) -> list[TransparencyLogEntry]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT log_index, logged_at, kind, payload_hash, log_signature, "
                "prev_log_hash FROM log_entries WHERE log_index >= ? "
                "ORDER BY log_index ASC LIMIT ?",
                (after_index, -1 if limit is None else limit),
            )
            return [self._row_to_entry(r) for r in cur.fetchall()]

    def size(self) -> int:
        with self._lock:
            cur = self._conn.execute("SELECT COUNT(*) FROM log_entries")
            return int(cur.fetchone()[0])

    # --- countersigned roots ---
    def put_root(self, root: CountersignedRoot) -> None:
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO countersigned_roots "
                "(tenant_id, root_hash, seq_from, seq_to, attested_at, "
                " countersignature) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    root.tenant_id,
                    root.root_hash,
                    int(root.seq_range[0]),
                    int(root.seq_range[1]),
                    root.attested_at.isoformat(),
                    _sig_to_json(root.countersignature),
                ),
            )

    def get_root(self, tenant_id: str, root_hash: str) -> CountersignedRoot | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT tenant_id, root_hash, seq_from, seq_to, attested_at, "
                "countersignature FROM countersigned_roots "
                "WHERE tenant_id = ? AND root_hash = ?",
                (tenant_id, root_hash),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return CountersignedRoot(
            tenant_id=row[0],
            root_hash=row[1],
            seq_range=(row[2], row[3]),
            attested_at=datetime.fromisoformat(row[4]),
            countersignature=_sig_from_json(row[5]),
        )

    # --- capsule binding (Phase 3 tail-add) ---
    def put_capsule_id(self, log_index: int, capsule_id: str) -> None:
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO log_capsule_bindings "
                "(log_index, capsule_id) VALUES (?, ?)",
                (int(log_index), capsule_id),
            )

    def get_capsule_id(self, log_index: int) -> str | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT capsule_id FROM log_capsule_bindings WHERE log_index = ?",
                (int(log_index),),
            )
            row = cur.fetchone()
        return None if row is None else str(row[0])

    def entries_for_capsule(
        self, capsule_id: str, after_index: int = 0, limit: int | None = None
    ) -> list[TransparencyLogEntry]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT le.log_index, le.logged_at, le.kind, le.payload_hash, "
                "le.log_signature, le.prev_log_hash "
                "FROM log_entries le "
                "JOIN log_capsule_bindings b ON le.log_index = b.log_index "
                "WHERE b.capsule_id = ? AND le.log_index >= ? "
                "ORDER BY le.log_index ASC LIMIT ?",
                (capsule_id, after_index, -1 if limit is None else limit),
            )
            return [self._row_to_entry(r) for r in cur.fetchall()]

    # --- idempotent statement dedup ---
    def put_statement(
        self,
        entry_hash: str,
        receipt_bytes: bytes,
        leaf_index: int,
        tree_size: int,
        origin: str | None = None,
    ) -> None:
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO submitted_statements "
                "(entry_hash, receipt, leaf_index, tree_size, origin) VALUES (?, ?, ?, ?, ?)",
                (entry_hash, receipt_bytes, leaf_index, tree_size, origin),
            )

    def get_public_statement(self, entry_hash: str) -> tuple[bytes, int, int] | None:
        """See InMemoryLogStore.get_public_statement."""
        with self._lock:
            row = self._conn.execute(
                "SELECT receipt, leaf_index, tree_size FROM submitted_statements "
                "WHERE entry_hash = ? AND origin IN (?, ?)",
                (entry_hash, ORIGIN_PLAIN, ORIGIN_ENTRY),
            ).fetchone()
        if row is None:
            return None
        return (bytes(row[0]), int(row[1]), int(row[2]))

    def get_statement_origin(self, entry_hash: str) -> str | None:
        """See InMemoryLogStore.get_statement_origin."""
        with self._lock:
            row = self._conn.execute(
                "SELECT origin FROM submitted_statements WHERE entry_hash = ?", (entry_hash,)
            ).fetchone()
        return None if row is None or row[0] is None else str(row[0])

    def get_statement(self, entry_hash: str) -> tuple[bytes, int, int] | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT receipt, leaf_index, tree_size FROM submitted_statements "
                "WHERE entry_hash = ?",
                (entry_hash,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return (bytes(row[0]), int(row[1]), int(row[2]))

    def prune_statements_older_than(self, cutoff: datetime) -> int:
        """Delete cached receipts (see InMemoryLogStore.prune_statements_older_than
        for the full contract) whose log entry's ``logged_at`` precedes
        ``cutoff``. Joins through ``leaf_index`` -- ``log_entries`` itself is
        never touched."""
        with self._lock, self._tx():
            cur = self._conn.execute(
                "DELETE FROM submitted_statements WHERE leaf_index IN "
                "(SELECT log_index FROM log_entries WHERE logged_at < ?)",
                (cutoff.isoformat(),),
            )
            deleted = cur.rowcount
            self._conn.execute(
                "DELETE FROM alt_receipts WHERE entry_hash NOT IN "
                "(SELECT entry_hash FROM submitted_statements)"
            )
            return deleted

    def put_alt_receipt(self, entry_hash: str, alg: int, receipt: bytes) -> bytes | None:
        """See InMemoryLogStore.put_alt_receipt."""
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO alt_receipts (entry_hash, alg, receipt) "
                "SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM submitted_statements WHERE entry_hash = ?)",
                (entry_hash, alg, receipt, entry_hash),
            )
            row = self._conn.execute(
                "SELECT receipt FROM alt_receipts WHERE entry_hash = ? AND alg = ?",
                (entry_hash, alg),
            ).fetchone()
        return None if row is None else bytes(row[0])

    def put_checkpoint_key(self, kid_hex: str, alg: int, public_key: bytes) -> None:
        """See InMemoryLogStore.put_checkpoint_key."""
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO checkpoint_keys (kid, alg, public_key) VALUES (?, ?, ?)",
                (kid_hex, alg, public_key),
            )

    def get_checkpoint_key(self, kid_hex: str) -> tuple[int, bytes] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT alg, public_key FROM checkpoint_keys WHERE kid = ?", (kid_hex,)
            ).fetchone()
        return None if row is None else (int(row[0]), bytes(row[1]))

    def get_alt_receipt(self, entry_hash: str, alg: int) -> bytes | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT receipt FROM alt_receipts WHERE entry_hash = ? AND alg = ?",
                (entry_hash, alg),
            ).fetchone()
        return None if row is None else bytes(row[0])

    # --- subject index (discovery mechanism 2) ---
    def put_subject_index(
        self,
        subject: str,
        entry_hash: str,
        capsule_id_digest: str | None,
        payload_form: str | None = None,
    ) -> None:
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO subject_index "
                "(subject, entry_hash, capsule_id_digest, payload_form) VALUES (?, ?, ?, ?)",
                (subject, entry_hash, capsule_id_digest, payload_form),
            )

    def get_by_subject(self, subject: str) -> list[tuple[str, str | None, str | None]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT entry_hash, capsule_id_digest, payload_form FROM subject_index "
                "WHERE subject = ? ORDER BY entry_hash ASC",
                (subject,),
            )
            rows = cur.fetchall()
        return [
            (str(r[0]), None if r[1] is None else str(r[1]), None if r[2] is None else str(r[2]))
            for r in rows
        ]

    # --- checkpoint witness state ---
    def put_checkpoint_witness(
        self, log_id: str, *, mmr_size: int, mmr_root: str, key_id: str, timestamp: str,
        key_alg: int | None = None,
    ) -> None:
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO checkpoint_witnesses "
                "(log_id, mmr_size, mmr_root, key_id, timestamp, key_alg) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (log_id, int(mmr_size), mmr_root, key_id, timestamp, key_alg),
            )

    def get_checkpoint_witness(self, log_id: str) -> dict | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT mmr_size, mmr_root, key_id, timestamp, key_alg FROM checkpoint_witnesses "
                "WHERE log_id = ?",
                (log_id,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return {
            "mmr_size": int(row[0]),
            "mmr_root": str(row[1]),
            "key_id": str(row[2]),
            "timestamp": str(row[3]),
            "key_alg": None if row[4] is None else int(row[4]),
        }

    # --- checkpoint read-back + equivocation detection (POST /checkpoints) ---
    def put_checkpoint_record(self, log_id: str, mmr_size: int, record: dict) -> bool:
        with self._lock, self._tx():
            cur = self._conn.execute(
                "SELECT root, entry_hash, timestamp FROM checkpoint_records "
                "WHERE log_id = ? AND mmr_size = ?",
                (log_id, mmr_size),
            )
            existing = cur.fetchone()
            if existing is not None and _proves_continuity(record):
                # A proven checkpoint takes a position an unproven one holds.
                self._conn.execute(
                    f"DELETE FROM checkpoint_records WHERE log_id = ? AND mmr_size = ? AND {_LACKS_PROOF_SQL}",
                    (log_id, mmr_size),
                )
            replaced = existing is not None and self._conn.execute(
                "SELECT 1 FROM checkpoint_records WHERE log_id = ? AND mmr_size = ?",
                (log_id, mmr_size),
            ).fetchone() is None
            if existing is None or replaced:
                self._conn.execute(
                    "INSERT INTO checkpoint_records (log_id, mmr_size, root, prev_size, "
                    "prev_root, key_id, timestamp, grade, entry_hash, entry_hash_scheme, "
                    "leaf_index, tree_size, receipt, continuity_grade, key_alg) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        log_id, mmr_size, record["root"], int(record["prev_size"]),
                        record["prev_root"], record["key_id"], record["timestamp"],
                        record.get("grade"), record["entry_hash"], record["entry_hash_scheme"],
                        int(record["leaf_index"]), int(record["tree_size"]), record["receipt"],
                        record.get("continuity_grade"), record.get("key_alg"),
                    ),
                )
            if existing is None or existing[0] == record["root"]:
                return False  # idempotent resubmission of the same checkpoint
            self._conn.execute(
                "INSERT INTO checkpoint_equivocations (log_id, mmr_size, first_root, "
                "first_entry_hash, first_timestamp, conflicting_root, conflicting_entry_hash, "
                "conflicting_timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    log_id, mmr_size, existing[0], existing[1], existing[2],
                    record["root"], record["entry_hash"], record["timestamp"],
                ),
            )
            return True

    _CHECKPOINT_RECORD_SELECT = (
        "SELECT mmr_size, root, prev_size, prev_root, key_id, timestamp, grade, "
        "entry_hash, entry_hash_scheme, leaf_index, tree_size, receipt, continuity_grade, key_alg "
        "FROM checkpoint_records"
    )

    @staticmethod
    def _row_to_checkpoint_record(row: tuple) -> dict:
        return {
            "mmr_size": int(row[0]), "root": str(row[1]), "prev_size": int(row[2]),
            "prev_root": str(row[3]), "key_id": str(row[4]), "timestamp": str(row[5]),
            "grade": row[6], "entry_hash": str(row[7]), "entry_hash_scheme": str(row[8]),
            "leaf_index": int(row[9]), "tree_size": int(row[10]), "receipt": bytes(row[11]),
            "continuity_grade": row[12],
            "key_alg": None if row[13] is None else int(row[13]),
        }

    def get_checkpoint_record(self, log_id: str, mmr_size: int) -> dict | None:
        with self._lock:
            cur = self._conn.execute(
                f"{self._CHECKPOINT_RECORD_SELECT} WHERE log_id = ? AND mmr_size = ?",
                (log_id, mmr_size),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_checkpoint_record(row)

    def get_last_checkpoint_record(self, log_id: str, cose_enrolled: bool = False) -> dict | None:
        """The largest record that is not unproven, or ``None``."""
        with self._lock:
            cur = self._conn.execute(
                f"{self._CHECKPOINT_RECORD_SELECT} WHERE log_id = ? "
                f"AND NOT {_UNPROVEN_SQL.format(ph='?')} ORDER BY mmr_size DESC LIMIT 1",
                (log_id, int(cose_enrolled)),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_checkpoint_record(row)

    def get_unproven_checkpoint_records(self, log_id: str, cose_enrolled: bool = False) -> list[dict]:
        with self._lock:
            cur = self._conn.execute(
                f"{self._CHECKPOINT_RECORD_SELECT} WHERE log_id = ? "
                f"AND {_UNPROVEN_SQL.format(ph='?')} ORDER BY mmr_size",
                (log_id, int(cose_enrolled)),
            )
            rows = cur.fetchall()
        return [self._row_to_checkpoint_record(row) for row in rows]

    def put_checkpoint_registration(
        self,
        cache_key: str,
        receipt_bytes: bytes,
        leaf_index: int,
        tree_size: int,
        statement_id: str,
        log_id: str,
        sig_digest: str,
        entry_hash: str,
        continuity_grade: str | None,
    ) -> None:
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO submitted_statements "
                "(entry_hash, receipt, leaf_index, tree_size, origin) VALUES (?, ?, ?, ?, ?)",
                (cache_key, receipt_bytes, leaf_index, tree_size, ORIGIN_CHECKPOINT),
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO checkpoint_statements "
                "(statement_id, log_id, sig_digest, entry_hash, cache_key, continuity_grade) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (statement_id, log_id, sig_digest, entry_hash, cache_key, continuity_grade),
            )

    _CHECKPOINT_STATEMENT_SELECT = (
        "SELECT statement_id, log_id, sig_digest, entry_hash, cache_key, continuity_grade "
        "FROM checkpoint_statements"
    )

    @staticmethod
    def _row_to_checkpoint_statement(row: tuple) -> dict:
        return {
            "statement_id": str(row[0]),
            "log_id": str(row[1]),
            "sig_digest": str(row[2]),
            "entry_hash": str(row[3]),
            "cache_key": str(row[4]),
            "continuity_grade": None if row[5] is None else str(row[5]),
        }

    def get_checkpoint_statement(self, statement_id: str) -> dict | None:
        with self._lock:
            cur = self._conn.execute(
                f"{self._CHECKPOINT_STATEMENT_SELECT} WHERE statement_id = ?", (statement_id,)
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_checkpoint_statement(row)

    def get_checkpoint_statements_by_entry(self, entry_hash: str) -> list[dict]:
        with self._lock:
            cur = self._conn.execute(
                f"{self._CHECKPOINT_STATEMENT_SELECT} WHERE entry_hash = ?", (entry_hash,)
            )
            rows = cur.fetchall()
        return [self._row_to_checkpoint_statement(r) for r in rows]

    def get_checkpoint_statements_by_digest(self, log_id: str, sig_digest: str) -> list[dict]:
        with self._lock:
            cur = self._conn.execute(
                f"{self._CHECKPOINT_STATEMENT_SELECT} WHERE log_id = ? AND sig_digest = ?",
                (log_id, sig_digest),
            )
            rows = cur.fetchall()
        return [self._row_to_checkpoint_statement(r) for r in rows]

    def get_checkpoint_equivocations(self, log_id: str) -> list[dict]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT mmr_size, first_root, first_entry_hash, first_timestamp, "
                "conflicting_root, conflicting_entry_hash, conflicting_timestamp "
                "FROM checkpoint_equivocations WHERE log_id = ? ORDER BY id ASC",
                (log_id,),
            )
            rows = cur.fetchall()
        return [
            {
                "mmr_size": int(r[0]),
                "first": {"root": str(r[1]), "entry_hash": str(r[2]), "timestamp": str(r[3])},
                "conflicting": {"root": str(r[4]), "entry_hash": str(r[5]), "timestamp": str(r[6])},
            }
            for r in rows
        ]

    # --- persisted Signed Tree Head ---
    def put_sth(self, sth_json: str, *, tree_size: int, timestamp: datetime) -> None:
        """Atomic compare-and-swap keyed on ``(tree_size, ts_epoch_us)``.

        ``INSERT ... ON CONFLICT DO UPDATE ... WHERE`` is a single statement
        the engine evaluates against the row's CURRENT state, so this is
        race-free across processes sharing this file -- unlike a Python-side
        SELECT-then-compare-then-write, where another writer could commit
        between the read and the write. See put_sth's docstring on
        InMemoryLogStore for the concurrency story this closes.
        """
        ts_us = int(timestamp.timestamp() * 1_000_000)
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT INTO signed_tree_heads (id, sth_json, tree_size, ts_epoch_us) "
                "VALUES (1, ?, ?, ?) "
                "ON CONFLICT (id) DO UPDATE SET "
                "sth_json = excluded.sth_json, tree_size = excluded.tree_size, "
                "ts_epoch_us = excluded.ts_epoch_us "
                "WHERE excluded.tree_size > COALESCE(signed_tree_heads.tree_size, -1) "
                "OR (excluded.tree_size = COALESCE(signed_tree_heads.tree_size, -1) "
                "AND excluded.ts_epoch_us > COALESCE(signed_tree_heads.ts_epoch_us, -1))",
                (sth_json, tree_size, ts_us),
            )
            # Indefinitely-retained history, additive to the CAS singleton
            # above -- INSERT OR IGNORE because the root at a fixed tree_size
            # is deterministic (see InMemoryLogStore.put_sth's comment); the
            # first signer to reach this tree_size wins the row, harmlessly.
            self._conn.execute(
                "INSERT OR IGNORE INTO signed_tree_head_history "
                "(tree_size, sth_json, ts_epoch_us) VALUES (?, ?, ?)",
                (tree_size, sth_json, ts_us),
            )

    def get_latest_sth(self) -> str | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT sth_json FROM signed_tree_heads WHERE id = 1"
            )
            row = cur.fetchone()
        return None if row is None else str(row[0])

    def get_sth_at(self, tree_size: int) -> str | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT sth_json FROM signed_tree_head_history WHERE tree_size = ?",
                (tree_size,),
            )
            row = cur.fetchone()
        return None if row is None else str(row[0])

    # --- external public-log receipts (Rekor rail) ---
    _PUBLIC_LOG_RECEIPT_SELECT = (
        "SELECT backend, sth_tree_size, sth_root_hash, sth_timestamp, uuid, "
        "log_index, integrated_time, signed_entry_timestamp, raw_response, "
        "submitted_at FROM public_log_receipts"
    )

    @staticmethod
    def _row_to_public_log_receipt(row: tuple) -> dict:
        return {
            "backend": str(row[0]),
            "sth_tree_size": int(row[1]),
            "sth_root_hash": str(row[2]),
            "sth_timestamp": str(row[3]),
            "uuid": str(row[4]),
            "log_index": None if row[5] is None else int(row[5]),
            "integrated_time": row[6],
            "signed_entry_timestamp": row[7],
            "raw_response": str(row[8]),
            "submitted_at": str(row[9]),
        }

    def put_public_log_receipt(self, receipt: dict) -> bool:
        with self._lock, self._tx():
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO public_log_receipts "
                "(backend, sth_tree_size, sth_root_hash, sth_timestamp, uuid, "
                " log_index, integrated_time, signed_entry_timestamp, raw_response, "
                " submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    receipt["backend"],
                    int(receipt["sth_tree_size"]),
                    receipt["sth_root_hash"],
                    receipt["sth_timestamp"],
                    receipt["uuid"],
                    receipt.get("log_index"),
                    receipt.get("integrated_time"),
                    receipt.get("signed_entry_timestamp"),
                    receipt["raw_response"],
                    receipt["submitted_at"],
                ),
            )
            return cur.rowcount > 0

    def get_public_log_receipt(
        self, backend: str, sth_tree_size: int, sth_root_hash: str
    ) -> dict | None:
        with self._lock:
            cur = self._conn.execute(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} "
                "WHERE backend = ? AND sth_tree_size = ? AND sth_root_hash = ?",
                (backend, int(sth_tree_size), sth_root_hash),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_public_log_receipt(row)

    def get_latest_public_log_receipt(self, backend: str) -> dict | None:
        with self._lock:
            cur = self._conn.execute(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} WHERE backend = ? "
                "ORDER BY sth_tree_size DESC LIMIT 1",
                (backend,),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_public_log_receipt(row)

    def get_public_log_receipts_since(self, backend: str, since_tree_size: int) -> list[dict]:
        with self._lock:
            cur = self._conn.execute(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} "
                "WHERE backend = ? AND sth_tree_size > ? ORDER BY sth_tree_size ASC",
                (backend, int(since_tree_size)),
            )
            rows = cur.fetchall()
        return [self._row_to_public_log_receipt(r) for r in rows]

    def get_public_log_receipt_covering(self, backend: str, min_tree_size: int) -> dict | None:
        with self._lock:
            cur = self._conn.execute(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} "
                "WHERE backend = ? AND sth_tree_size >= ? "
                "ORDER BY sth_tree_size ASC LIMIT 1",
                (backend, int(min_tree_size)),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_public_log_receipt(row)

    def put_public_log_failure(self, backend: str, occurred_at: str, error: str) -> None:
        with self._lock, self._tx():
            self._conn.execute(
                "INSERT INTO public_log_failures (backend, occurred_at, error) "
                "VALUES (?, ?, ?)",
                (backend, occurred_at, error),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()


#: How long a registration waits for the cross-instance writer lock before
#: answering 429 (capsule-anchor#109).
WRITER_LOCK_TIMEOUT_S = 10.0

#: How long a read (or a non-writer write) keeps trying to get a fresh
#: connection after the database refused or dropped one (capsule-anchor#167):
#: the same 10 s a registration waits for the writer lock. A Cloud SQL
#: maintenance refuses connections for 2 to 3 minutes, so a longer outage ends
#: in ``StoreUnavailable`` (503); a brief refusal is absorbed.
RECONNECT_BUDGET_S = 10.0

#: Backoff between connection attempts: starts here, doubles, capped below.
_RECONNECT_BACKOFF_START_S = 0.25
_RECONNECT_BACKOFF_MAX_S = 2.0

#: The advisory-lock key for the log writer: a stable 63-bit number derived
#: from a name, so no other user of the database picks it by accident.
_WRITER_LOCK_KEY = int.from_bytes(hashlib.sha256(b"capsule-anchor/log-writer").digest()[:8], "big") >> 1


class PostgresLogStore:
    """Durable append-only store backed by Cloud SQL Postgres (psycopg v3).

    Pass a standard ``postgresql://`` connection URL (including Cloud Run
    unix-socket form: ``postgresql://USER:PASS@/DB?host=/cloudsql/INSTANCE``).

    All four tables are created idempotently on first ``__init__``; no migration
    tool is needed for a fresh schema. Schema version bumps should add columns or
    tables with ``ALTER TABLE … ADD COLUMN IF NOT EXISTS``; never delete.

    Requires: ``pip install 'capsule-anchor[postgres]'`` (psycopg v3).

    Reconnect policy: Cloud SQL closes idle connections after ~10 min and
    refuses connections for minutes during maintenance. Each read catches
    ``OperationalError``, gets a fresh connection with bounded exponential
    backoff (``RECONNECT_BUDGET_S``) and retries once, so an idle-timeout
    cycle or a short refusal is transparent to callers; past the budget it
    raises ``StoreUnavailable`` (503). ``_lock`` is held across the reconnect,
    so no concurrent operation can observe the stale connection. Inside a
    writer section nothing is replayed: the session is closed (which releases
    the advisory lock) and the request gets ``WriterBusy`` (429), because the
    section's commit may or may not have landed (capsule-anchor#109).
    """

    def __init__(self, database_url: str) -> None:
        try:
            import psycopg as _psycopg
        except ImportError as exc:
            raise ImportError(
                "psycopg v3 is required for PostgresLogStore. "
                "Install it with: pip install 'capsule-anchor[postgres]'"
            ) from exc
        self._pg = _psycopg
        self._database_url = database_url
        self._lock = threading.RLock()  # held across a writer section (writer_lock)
        # writer_lock state: nesting depth, and the connection whose session
        # holds the advisory lock (None when not held).
        self._writer_depth = 0
        self._writer_lost = False
        # autocommit=True: explicit conn.transaction() blocks own each write;
        # reads happen outside a transaction (no read-snapshot overhead).
        self._conn = _psycopg.connect(database_url, autocommit=True)
        self._init_schema()

    # ------------------------------------------------------------------
    # Reconnect helpers — MUST be called while _lock is held.
    # ------------------------------------------------------------------

    def _abandon(self) -> None:
        """Close the session without opening another. Inside a writer section
        the advisory lock goes with the session, so the section is marked lost
        and its later writes refuse. The next call finds a closed connection
        and reconnects with backoff, so a database that is still refusing
        never delays the answer to this request."""
        try:
            self._conn.close()
        except Exception:  # noqa: BLE001, S110
            pass
        if self._writer_depth:
            self._writer_lost = True

    def _reconnect(self, deadline: float | None = None) -> None:
        """Replace the stale connection with a fresh one, retrying a refused
        connect with bounded backoff until ``deadline`` (default: now plus
        ``RECONNECT_BUDGET_S``), then raise ``StoreUnavailable``. A failed
        attempt leaves the closed connection in place, so the next call tries
        again. Inside a writer section the advisory lock went with the old
        session, so the section is marked lost (``_abandon``)."""
        self._abandon()
        bounded = deadline is not None  # the caller's deadline binds the first attempt too
        if deadline is None:
            deadline = time.monotonic() + RECONNECT_BUDGET_S
        delay = _RECONNECT_BACKOFF_START_S
        first, last = True, None
        while True:
            # Every attempt starts only while time is left (the first of an
            # unbounded read reconnect always starts).
            # psycopg raises a connect_timeout below 2 s to 2 s, so the first
            # attempt may overrun a nearly spent deadline by that much; a DSN
            # naming several hosts gives each the timeout (Cloud SQL's is one
            # unix socket).
            remaining = deadline - time.monotonic()
            if remaining <= 0 and (bounded or not first):
                raise StoreUnavailable(f"the database refused every connection attempt: {last}") from last
            first = False
            try:
                self._conn = self._pg.connect(
                    self._database_url, autocommit=True, connect_timeout=max(2, int(remaining))
                )
                return
            except self._pg.OperationalError as exc:
                last = exc
                if time.monotonic() + delay >= deadline:
                    raise StoreUnavailable(f"the database refused every connection attempt: {exc}") from exc
            time.sleep(delay)
            delay = min(delay * 2, _RECONNECT_BACKOFF_MAX_S)

    def _read(self, sql: str, params: tuple = ()) -> object:
        """Execute a read query; reconnect once on closed-connection error. Called under lock."""
        try:
            return self._conn.execute(sql, params)
        except self._pg.OperationalError:
            if self._writer_depth:
                # The section's session (and its lock and transaction) is
                # gone: end the section, never continue on a new session.
                self._abandon()
                raise WriterBusy("the connection dropped inside the writer section") from None
            self._reconnect()
            try:
                return self._conn.execute(sql, params)
            except self._pg.OperationalError as exc:
                raise StoreUnavailable(f"the fresh connection dropped too: {exc}") from exc

    def _transact(self, fn: object) -> None:
        """Run fn() in a transaction; reconnect once on closed-connection error. Called under lock."""
        def _run() -> None:
            with self._conn.transaction():
                fn()  # type: ignore[operator]

        if self._writer_depth and self._writer_lost:
            raise WriterBusy("the writer lock was lost with its connection")
        try:
            _run()
        except self._pg.OperationalError:
            if self._writer_depth:
                # Never replay a write without the advisory lock: another
                # instance may hold it now (capsule-anchor#109).
                self._abandon()
                raise WriterBusy("the connection dropped inside the writer section") from None
            self._reconnect()
            try:
                _run()
            except self._pg.OperationalError as exc:
                raise StoreUnavailable(f"the fresh connection dropped too: {exc}") from exc

    def _init_schema(self) -> None:
        with self._lock, self._conn.transaction():
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS log_entries (
                    log_index     BIGINT PRIMARY KEY,
                    logged_at     TIMESTAMPTZ NOT NULL,
                    kind          TEXT NOT NULL,
                    payload_hash  TEXT NOT NULL,
                    log_signature TEXT NOT NULL,
                    prev_log_hash TEXT
                )
            """)
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS countersigned_roots (
                    tenant_id        TEXT NOT NULL,
                    root_hash        TEXT NOT NULL,
                    seq_from         BIGINT NOT NULL,
                    seq_to           BIGINT NOT NULL,
                    attested_at      TIMESTAMPTZ NOT NULL,
                    countersignature TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, root_hash)
                )
            """)
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS log_capsule_bindings (
                    log_index  BIGINT PRIMARY KEY,
                    capsule_id TEXT NOT NULL
                )
            """)
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lcb_capsule "
                "ON log_capsule_bindings(capsule_id)"
            )
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS submitted_statements (
                    entry_hash  TEXT PRIMARY KEY,
                    receipt     BYTEA NOT NULL,
                    leaf_index  BIGINT NOT NULL,
                    tree_size   BIGINT NOT NULL
                )
            """)
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS alt_receipts (
                    entry_hash  TEXT NOT NULL,
                    alg         INTEGER NOT NULL,
                    receipt     BYTEA NOT NULL,
                    PRIMARY KEY (entry_hash, alg)
                )
            """)
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS checkpoint_keys (
                    kid         TEXT PRIMARY KEY,
                    alg         INTEGER NOT NULL,
                    public_key  BYTEA NOT NULL
                )
            """)
            # Discovery mechanism 2: subject -> registered statements. One row
            # per (subject, entry_hash) pair; ON CONFLICT DO NOTHING dedups a
            # resubmission of the same signing act.
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS subject_index (
                    subject           TEXT NOT NULL,
                    entry_hash        TEXT NOT NULL,
                    capsule_id_digest TEXT,
                    payload_form      TEXT,
                    PRIMARY KEY (subject, entry_hash)
                )
            """)
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_subject_index_subject ON subject_index(subject)"
            )
            # payload_form (u480): see the matching comment on SqliteLogStore.
            self._conn.execute(
                "ALTER TABLE subject_index ADD COLUMN IF NOT EXISTS payload_form TEXT"
            )
            # Singleton latest Signed Tree Head. tree_size / ts_epoch_us are
            # the CAS ordering key put_sth's UPSERT compares against.
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS signed_tree_heads (
                    id          INTEGER PRIMARY KEY CHECK (id = 1),
                    sth_json    TEXT NOT NULL,
                    tree_size   BIGINT NOT NULL,
                    ts_epoch_us BIGINT NOT NULL
                )
            """)
            # Migration for a table created before [anchor-instance-count-and-sth-refresh-race]:
            # see the matching comment on SqliteLogStore._init_schema.
            self._conn.execute(
                "ALTER TABLE signed_tree_heads ADD COLUMN IF NOT EXISTS tree_size BIGINT"
            )
            self._conn.execute(
                "ALTER TABLE signed_tree_heads ADD COLUMN IF NOT EXISTS ts_epoch_us BIGINT"
            )
            # [anchor-retention-posture-and-policy]: indefinitely-retained root
            # HISTORY -- see the matching comment on SqliteLogStore._init_schema.
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS signed_tree_head_history (
                    tree_size   BIGINT PRIMARY KEY,
                    sth_json    TEXT NOT NULL,
                    ts_epoch_us BIGINT NOT NULL
                )
            """)
            # Checkpoint witness state: one row per log_id, the last-witnessed
            # checkpoint (chain-tip only, no history retained).
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS checkpoint_witnesses (
                    log_id     TEXT PRIMARY KEY,
                    mmr_size   BIGINT NOT NULL,
                    mmr_root   TEXT NOT NULL,
                    key_id     TEXT NOT NULL,
                    timestamp  TEXT NOT NULL
                )
            """)
            # key_alg: NULL for an Ed25519 key, as in every older row.
            self._conn.execute(
                "ALTER TABLE checkpoint_witnesses ADD COLUMN IF NOT EXISTS key_alg INTEGER"
            )
            # POST /checkpoints read surface: one row per (log_id, mmr_size)
            # position ever witnessed. Only ever INSERTed, never UPDATEd --
            # the first root seen at a position is preserved as fork
            # evidence (see put_checkpoint_record).
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS checkpoint_records (
                    log_id            TEXT NOT NULL,
                    mmr_size          BIGINT NOT NULL,
                    root              TEXT NOT NULL,
                    prev_size         BIGINT NOT NULL,
                    prev_root         TEXT NOT NULL,
                    key_id            TEXT NOT NULL,
                    timestamp         TEXT NOT NULL,
                    grade             TEXT,
                    entry_hash        TEXT NOT NULL,
                    entry_hash_scheme TEXT NOT NULL,
                    leaf_index        BIGINT NOT NULL,
                    tree_size         BIGINT NOT NULL,
                    receipt           BYTEA NOT NULL,
                    PRIMARY KEY (log_id, mmr_size)
                )
            """)
            # Migration for a table created before
            # [capsule-anchor-checkpoint-aware-witness] (stage 2): backfill
            # the continuity-grade column -- NULL on a legacy/registered-only
            # row is the correct value (see put_checkpoint_record).
            self._conn.execute(
                "ALTER TABLE checkpoint_records ADD COLUMN IF NOT EXISTS continuity_grade TEXT"
            )
            self._conn.execute(
                "ALTER TABLE checkpoint_records ADD COLUMN IF NOT EXISTS key_alg INTEGER"
            )
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS checkpoint_statements (
                    statement_id     TEXT PRIMARY KEY,
                    log_id           TEXT NOT NULL,
                    sig_digest       TEXT NOT NULL,
                    entry_hash       TEXT NOT NULL,
                    cache_key        TEXT NOT NULL,
                    continuity_grade TEXT
                )
            """)
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoint_statements_entry "
                "ON checkpoint_statements(entry_hash)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoint_statements_digest "
                "ON checkpoint_statements(log_id, sig_digest)"
            )
            # Loud-surface evidence: appended whenever a NEW submission's
            # root conflicts with the root already recorded for the same
            # (log_id, mmr_size) -- i.e. an equivocation/fork attempt.
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS checkpoint_equivocations (
                    id                     BIGSERIAL PRIMARY KEY,
                    log_id                 TEXT NOT NULL,
                    mmr_size               BIGINT NOT NULL,
                    first_root             TEXT NOT NULL,
                    first_entry_hash       TEXT NOT NULL,
                    first_timestamp        TEXT NOT NULL,
                    conflicting_root       TEXT NOT NULL,
                    conflicting_entry_hash TEXT NOT NULL,
                    conflicting_timestamp  TEXT NOT NULL
                )
            """)
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoint_equivocations_log_id "
                "ON checkpoint_equivocations(log_id)"
            )
            # [capsule-anchor-rekor-rail]: see SqliteLogStore._init_schema for
            # the matching comment -- idempotent on (backend, sth_tree_size,
            # sth_root_hash).
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS public_log_receipts (
                    backend                TEXT NOT NULL,
                    sth_tree_size          BIGINT NOT NULL,
                    sth_root_hash          TEXT NOT NULL,
                    sth_timestamp          TEXT NOT NULL,
                    uuid                   TEXT NOT NULL,
                    log_index              BIGINT,
                    integrated_time        TEXT,
                    signed_entry_timestamp TEXT,
                    raw_response           TEXT NOT NULL,
                    submitted_at           TEXT NOT NULL,
                    PRIMARY KEY (backend, sth_tree_size, sth_root_hash)
                )
            """)
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_public_log_receipts_backend_size "
                "ON public_log_receipts(backend, sth_tree_size)"
            )
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS public_log_failures (
                    id           BIGSERIAL PRIMARY KEY,
                    backend      TEXT NOT NULL,
                    occurred_at  TEXT NOT NULL,
                    error        TEXT NOT NULL
                )
            """)

        # The origin column is added in a transaction of its own that touches only this table:
        # ALTER takes an exclusive table lock even with IF NOT EXISTS, and holding it while
        # waiting for another table's lock would cross a writer that takes them the other way
        # round. Skipped once the column exists, so a restart never blocks a running writer.
        with self._lock, self._conn.transaction():
            has_origin = self._conn.execute(
                "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() "
                "AND table_name = 'submitted_statements' AND column_name = 'origin'"
            ).fetchone()
            if has_origin is None:
                self._conn.execute(
                    "ALTER TABLE submitted_statements ADD COLUMN IF NOT EXISTS origin TEXT"
                )

    @staticmethod
    def _row_to_entry(row: tuple) -> TransparencyLogEntry:
        log_index, logged_at, kind, payload_hash, log_signature, prev_log_hash = row
        # psycopg3 returns timezone-aware datetime for TIMESTAMPTZ; pass through.
        return TransparencyLogEntry(
            log_index=int(log_index),
            logged_at=logged_at,
            kind=str(kind),
            payload_hash=str(payload_hash),
            log_signature=_sig_from_json(log_signature),
            prev_log_hash=str(prev_log_hash) if prev_log_hash is not None else None,
        )

    # --- log ---
    def append_entry(self, entry: TransparencyLogEntry) -> None:
        params = (
            entry.log_index,
            entry.logged_at,
            entry.kind,
            entry.payload_hash,
            _sig_to_json(entry.log_signature),
            entry.prev_log_hash,
        )
        with self._lock:
            try:
                self._transact(
                    lambda: self._conn.execute(
                        "INSERT INTO log_entries "
                        "(log_index, logged_at, kind, payload_hash, log_signature, prev_log_hash) "
                        "VALUES (%s, %s, %s, %s, %s, %s)",
                        params,
                    )
                )
            except self._pg.errors.UniqueViolation as exc:
                raise LogIndexTaken(entry.log_index) from exc

    def get_entry(self, log_index: int) -> TransparencyLogEntry | None:
        with self._lock:
            cur = self._read(
                "SELECT log_index, logged_at, kind, payload_hash, log_signature, "
                "prev_log_hash FROM log_entries WHERE log_index = %s",
                (log_index,),
            )
            row = cur.fetchone()
        return self._row_to_entry(row) if row is not None else None

    @contextlib.contextmanager
    def writer_lock(self, timeout_s: float = WRITER_LOCK_TIMEOUT_S) -> Iterator[None]:
        """Serialize the registration section across instances, and make it
        atomic (capsule-anchor#109): a session-level advisory lock on this
        store's one connection, then ONE transaction around the whole
        section. The log entry, the receipt, the subject index, the tree head
        and the checkpoint tip commit together or not at all, so a connection
        that drops mid-section leaves no half state (no stored receipt whose
        tip never moved, which would let another instance co-sign a fork).

        Postgres queues waiters for the lock in order, so a busy instance
        cannot starve the others. Re-entrant within the process; the store
        lock is held for the whole section, so this instance's other store
        calls wait behind it (and behind the lock wait, at most
        ``timeout_s``) rather than run inside the open transaction. A second
        connection for the lock alone would avoid that wait, but could drop
        unseen while the data writes go on.

        Raises ``WriterBusy`` when the lock is not granted within
        ``timeout_s``, or when the connection drops inside the section (the
        transaction is then rolled back and nothing is replayed)."""
        deadline = time.monotonic() + timeout_s
        # The deadline starts before the wait for this store's lock: a read
        # backing off to reconnect holds it, and the writer must not wait it
        # out and then spend a full timeout again.
        if not self._lock.acquire(timeout=timeout_s):
            raise WriterBusy("this instance's store was busy past the writer deadline")
        try:
            if self._writer_depth:
                self._writer_depth += 1
                try:
                    yield
                finally:
                    self._writer_depth -= 1
                return

            def _take() -> None:
                # One budget for both tries: the retry waits only what is left.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WriterBusy("the writer lock was not granted in time")
                timeout_ms = max(1, int(remaining * 1000))
                with self._conn.transaction():
                    # SET LOCAL ends with this transaction; the advisory
                    # lock is session-level and outlives it.
                    self._conn.execute(f"SET LOCAL lock_timeout = {timeout_ms}")
                    self._conn.execute("SELECT pg_advisory_lock(%s)", (_WRITER_LOCK_KEY,))

            try:
                try:
                    _take()
                except self._pg.OperationalError as exc:
                    if isinstance(exc, self._pg.errors.LockNotAvailable):
                        raise
                    # Nothing is held yet: a connection Cloud SQL closed
                    # while idle, or one refused for a moment, is replaced
                    # within the writer deadline, as every other call does.
                    self._reconnect(deadline)
                    _take()
            except self._pg.errors.LockNotAvailable as exc:
                raise WriterBusy("another instance holds the log writer lock") from exc
            except StoreUnavailable as exc:
                raise WriterBusy("the database refused connections until the writer deadline") from exc
            except self._pg.OperationalError as exc:
                self._abandon()
                raise WriterBusy("the connection dropped while taking the writer lock") from exc
            self._writer_depth = 1
            self._writer_lost = False
            try:
                try:
                    with self._conn.transaction():
                        yield
                except self._pg.OperationalError as exc:
                    # The drop rolled the transaction back with the session.
                    self._abandon()
                    raise WriterBusy("the connection dropped inside the writer section") from exc
            finally:
                self._writer_depth = 0
                lost, self._writer_lost = self._writer_lost, False
                if not lost:
                    try:
                        self._conn.execute("SELECT pg_advisory_unlock(%s)", (_WRITER_LOCK_KEY,))
                    except self._pg.Error:
                        # An unlock that did not complete may leave the
                        # session holding the lock: drop the session so the
                        # lock goes with it. The section's own outcome (a
                        # commit that landed, or its exception) stands.
                        self._abandon()
        finally:
            self._lock.release()

    def all_entries(self) -> list[TransparencyLogEntry]:
        with self._lock:
            cur = self._read(
                "SELECT log_index, logged_at, kind, payload_hash, log_signature, "
                "prev_log_hash FROM log_entries ORDER BY log_index ASC"
            )
            return [self._row_to_entry(r) for r in cur.fetchall()]

    def entries_after(self, after_index: int, limit: int | None = None) -> list[TransparencyLogEntry]:
        with self._lock:
            cur = self._read(
                "SELECT log_index, logged_at, kind, payload_hash, log_signature, "
                "prev_log_hash FROM log_entries WHERE log_index >= %s "
                "ORDER BY log_index ASC LIMIT %s",
                (after_index, limit),
            )
            return [self._row_to_entry(r) for r in cur.fetchall()]

    def size(self) -> int:
        with self._lock:
            cur = self._read("SELECT COUNT(*) FROM log_entries")
            return int(cur.fetchone()[0])

    # --- countersigned roots ---
    def put_root(self, root: CountersignedRoot) -> None:
        params = (
            root.tenant_id,
            root.root_hash,
            int(root.seq_range[0]),
            int(root.seq_range[1]),
            root.attested_at,
            _sig_to_json(root.countersignature),
        )
        with self._lock:
            self._transact(
                lambda: self._conn.execute(
                    "INSERT INTO countersigned_roots "
                    "(tenant_id, root_hash, seq_from, seq_to, attested_at, countersignature) "
                    "VALUES (%s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (tenant_id, root_hash) DO UPDATE SET "
                    "attested_at = EXCLUDED.attested_at, "
                    "countersignature = EXCLUDED.countersignature",
                    params,
                )
            )

    def get_root(self, tenant_id: str, root_hash: str) -> CountersignedRoot | None:
        with self._lock:
            cur = self._read(
                "SELECT tenant_id, root_hash, seq_from, seq_to, attested_at, "
                "countersignature FROM countersigned_roots "
                "WHERE tenant_id = %s AND root_hash = %s",
                (tenant_id, root_hash),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return CountersignedRoot(
            tenant_id=row[0],
            root_hash=row[1],
            seq_range=(int(row[2]), int(row[3])),
            attested_at=row[4],
            countersignature=_sig_from_json(row[5]),
        )

    # --- capsule binding ---
    def put_capsule_id(self, log_index: int, capsule_id: str) -> None:
        params = (int(log_index), capsule_id)
        with self._lock:
            self._transact(
                lambda: self._conn.execute(
                    "INSERT INTO log_capsule_bindings (log_index, capsule_id) "
                    "VALUES (%s, %s) ON CONFLICT (log_index) DO UPDATE SET capsule_id = EXCLUDED.capsule_id",
                    params,
                )
            )

    def get_capsule_id(self, log_index: int) -> str | None:
        with self._lock:
            cur = self._read(
                "SELECT capsule_id FROM log_capsule_bindings WHERE log_index = %s",
                (int(log_index),),
            )
            row = cur.fetchone()
        return None if row is None else str(row[0])

    def entries_for_capsule(
        self, capsule_id: str, after_index: int = 0, limit: int | None = None
    ) -> list[TransparencyLogEntry]:
        with self._lock:
            cur = self._read(
                "SELECT le.log_index, le.logged_at, le.kind, le.payload_hash, "
                "le.log_signature, le.prev_log_hash "
                "FROM log_entries le "
                "JOIN log_capsule_bindings b ON le.log_index = b.log_index "
                "WHERE b.capsule_id = %s AND le.log_index >= %s "
                "ORDER BY le.log_index ASC LIMIT %s",
                (capsule_id, after_index, limit),
            )
            return [self._row_to_entry(r) for r in cur.fetchall()]

    # --- idempotent statement dedup ---
    def put_statement(
        self,
        entry_hash: str,
        receipt_bytes: bytes,
        leaf_index: int,
        tree_size: int,
        origin: str | None = None,
    ) -> None:
        params = (entry_hash, receipt_bytes, leaf_index, tree_size, origin)
        with self._lock:
            self._transact(
                lambda: self._conn.execute(
                    "INSERT INTO submitted_statements "
                    "(entry_hash, receipt, leaf_index, tree_size, origin) "
                    "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (entry_hash) DO NOTHING",
                    params,
                )
            )

    def get_public_statement(self, entry_hash: str) -> tuple[bytes, int, int] | None:
        """See InMemoryLogStore.get_public_statement."""
        with self._lock:
            cur = self._read(
                "SELECT receipt, leaf_index, tree_size FROM submitted_statements "
                "WHERE entry_hash = %s AND origin IN (%s, %s)",
                (entry_hash, ORIGIN_PLAIN, ORIGIN_ENTRY),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return (bytes(row[0]), int(row[1]), int(row[2]))

    def get_statement_origin(self, entry_hash: str) -> str | None:
        """See InMemoryLogStore.get_statement_origin."""
        with self._lock:
            cur = self._read(
                "SELECT origin FROM submitted_statements WHERE entry_hash = %s", (entry_hash,)
            )
            row = cur.fetchone()
        return None if row is None or row[0] is None else str(row[0])

    def get_statement(self, entry_hash: str) -> tuple[bytes, int, int] | None:
        with self._lock:
            cur = self._read(
                "SELECT receipt, leaf_index, tree_size FROM submitted_statements "
                "WHERE entry_hash = %s",
                (entry_hash,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return (bytes(row[0]), int(row[1]), int(row[2]))

    def prune_statements_older_than(self, cutoff: datetime) -> int:
        """See InMemoryLogStore.prune_statements_older_than for the contract."""
        outcome = {"deleted": 0}

        def _run() -> None:
            cur = self._conn.execute(
                "DELETE FROM submitted_statements WHERE leaf_index IN "
                "(SELECT log_index FROM log_entries WHERE logged_at < %s)",
                (cutoff,),
            )
            outcome["deleted"] = cur.rowcount
            self._conn.execute(
                "DELETE FROM alt_receipts WHERE entry_hash NOT IN "
                "(SELECT entry_hash FROM submitted_statements)"
            )

        with self._lock:
            self._transact(_run)
        return outcome["deleted"]

    # FOR KEY SHARE locks the Receipt row until this transaction ends, so a prune on another
    # instance waits for the insert and then (its cleanup statement sees the committed row)
    # removes it: no alternative outlives the row it belongs to.
    _PUT_ALT_RECEIPT_SQL = (
        "INSERT INTO alt_receipts (entry_hash, alg, receipt) "
        "SELECT %s, %s, %s WHERE EXISTS "
        "(SELECT 1 FROM submitted_statements WHERE entry_hash = %s FOR KEY SHARE) "
        "ON CONFLICT (entry_hash, alg) DO NOTHING"
    )

    def put_alt_receipt(self, entry_hash: str, alg: int, receipt: bytes) -> bytes | None:
        """See InMemoryLogStore.put_alt_receipt. The insert is conditional on the Receipt row
        still existing, and holds that row against a concurrent prune until it commits."""
        def _run() -> None:
            self._conn.execute(self._PUT_ALT_RECEIPT_SQL, (entry_hash, alg, receipt, entry_hash))

        with self._lock:
            self._transact(_run)
            row = self._read(
                "SELECT receipt FROM alt_receipts WHERE entry_hash = %s AND alg = %s",
                (entry_hash, alg),
            ).fetchone()
        return None if row is None else bytes(row[0])

    def put_checkpoint_key(self, kid_hex: str, alg: int, public_key: bytes) -> None:
        """See InMemoryLogStore.put_checkpoint_key."""
        with self._lock:
            self._transact(
                lambda: self._conn.execute(
                    "INSERT INTO checkpoint_keys (kid, alg, public_key) VALUES (%s, %s, %s) "
                    "ON CONFLICT (kid) DO NOTHING",
                    (kid_hex, alg, public_key),
                )
            )

    def get_checkpoint_key(self, kid_hex: str) -> tuple[int, bytes] | None:
        with self._lock:
            row = self._read(
                "SELECT alg, public_key FROM checkpoint_keys WHERE kid = %s", (kid_hex,)
            ).fetchone()
        return None if row is None else (int(row[0]), bytes(row[1]))

    def get_alt_receipt(self, entry_hash: str, alg: int) -> bytes | None:
        with self._lock:
            row = self._read(
                "SELECT receipt FROM alt_receipts WHERE entry_hash = %s AND alg = %s",
                (entry_hash, alg),
            ).fetchone()
        return None if row is None else bytes(row[0])

    # --- subject index (discovery mechanism 2) ---
    def put_subject_index(
        self,
        subject: str,
        entry_hash: str,
        capsule_id_digest: str | None,
        payload_form: str | None = None,
    ) -> None:
        params = (subject, entry_hash, capsule_id_digest, payload_form)
        with self._lock:
            self._transact(
                lambda: self._conn.execute(
                    "INSERT INTO subject_index (subject, entry_hash, capsule_id_digest, payload_form) "
                    "VALUES (%s, %s, %s, %s) ON CONFLICT (subject, entry_hash) DO NOTHING",
                    params,
                )
            )

    def get_by_subject(self, subject: str) -> list[tuple[str, str | None, str | None]]:
        with self._lock:
            cur = self._read(
                "SELECT entry_hash, capsule_id_digest, payload_form FROM subject_index "
                "WHERE subject = %s ORDER BY entry_hash ASC",
                (subject,),
            )
            rows = cur.fetchall()
        return [
            (str(r[0]), None if r[1] is None else str(r[1]), None if r[2] is None else str(r[2]))
            for r in rows
        ]

    # --- checkpoint witness state ---
    def put_checkpoint_witness(
        self, log_id: str, *, mmr_size: int, mmr_root: str, key_id: str, timestamp: str,
        key_alg: int | None = None,
    ) -> None:
        params = (log_id, int(mmr_size), mmr_root, key_id, timestamp, key_alg)
        with self._lock:
            self._transact(
                lambda: self._conn.execute(
                    "INSERT INTO checkpoint_witnesses "
                    "(log_id, mmr_size, mmr_root, key_id, timestamp, key_alg) "
                    "VALUES (%s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (log_id) DO UPDATE SET "
                    "mmr_size = EXCLUDED.mmr_size, mmr_root = EXCLUDED.mmr_root, "
                    "key_id = EXCLUDED.key_id, timestamp = EXCLUDED.timestamp, "
                    "key_alg = EXCLUDED.key_alg",
                    params,
                )
            )

    def get_checkpoint_witness(self, log_id: str) -> dict | None:
        with self._lock:
            cur = self._read(
                "SELECT mmr_size, mmr_root, key_id, timestamp, key_alg FROM checkpoint_witnesses "
                "WHERE log_id = %s",
                (log_id,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return {
            "mmr_size": int(row[0]),
            "mmr_root": str(row[1]),
            "key_id": str(row[2]),
            "timestamp": str(row[3]),
            "key_alg": None if row[4] is None else int(row[4]),
        }

    # --- checkpoint read-back + equivocation detection (POST /checkpoints) ---
    def put_checkpoint_record(self, log_id: str, mmr_size: int, record: dict) -> bool:
        outcome = {"equivocation": False}

        def _run() -> None:
            cur = self._conn.execute(
                "INSERT INTO checkpoint_records (log_id, mmr_size, root, prev_size, "
                "prev_root, key_id, timestamp, grade, entry_hash, entry_hash_scheme, "
                "leaf_index, tree_size, receipt, continuity_grade, key_alg) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (log_id, mmr_size) DO NOTHING",
                (
                    log_id, mmr_size, record["root"], int(record["prev_size"]),
                    record["prev_root"], record["key_id"], record["timestamp"],
                    record.get("grade"), record["entry_hash"], record["entry_hash_scheme"],
                    int(record["leaf_index"]), int(record["tree_size"]), record["receipt"],
                    record.get("continuity_grade"), record.get("key_alg"),
                ),
            )
            if cur.rowcount:
                return  # freshly inserted -- first sighting of this position
            existing = self._conn.execute(
                "SELECT root, entry_hash, timestamp FROM checkpoint_records "
                "WHERE log_id = %s AND mmr_size = %s",
                (log_id, mmr_size),
            ).fetchone()
            if _proves_continuity(record):
                # A proven checkpoint takes a position an unproven one holds.
                self._conn.execute(
                    "UPDATE checkpoint_records SET root = %s, prev_size = %s, prev_root = %s, "
                    "key_id = %s, timestamp = %s, grade = %s, entry_hash = %s, "
                    "entry_hash_scheme = %s, leaf_index = %s, tree_size = %s, receipt = %s, "
                    "continuity_grade = %s, key_alg = %s "
                    f"WHERE log_id = %s AND mmr_size = %s AND {_LACKS_PROOF_SQL}",
                    (
                        record["root"], int(record["prev_size"]), record["prev_root"],
                        record["key_id"], record["timestamp"], record.get("grade"),
                        record["entry_hash"], record["entry_hash_scheme"],
                        int(record["leaf_index"]), int(record["tree_size"]), record["receipt"],
                        record.get("continuity_grade"), record.get("key_alg"),
                        log_id, mmr_size,
                    ),
                )
            if existing[0] == record["root"]:
                return  # idempotent resubmission of the same checkpoint
            # EQUIVOCATION: a different root already occupies this exact
            # (log_id, mmr_size) slot. Never overwrite the first-seen row --
            # it is the fork evidence -- and flag the conflict loudly.
            outcome["equivocation"] = True
            self._conn.execute(
                "INSERT INTO checkpoint_equivocations (log_id, mmr_size, first_root, "
                "first_entry_hash, first_timestamp, conflicting_root, conflicting_entry_hash, "
                "conflicting_timestamp) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    log_id, mmr_size, existing[0], existing[1], existing[2],
                    record["root"], record["entry_hash"], record["timestamp"],
                ),
            )

        with self._lock:
            self._transact(_run)
        return outcome["equivocation"]

    _CHECKPOINT_RECORD_SELECT = (
        "SELECT mmr_size, root, prev_size, prev_root, key_id, timestamp, grade, "
        "entry_hash, entry_hash_scheme, leaf_index, tree_size, receipt, continuity_grade, key_alg "
        "FROM checkpoint_records"
    )

    @staticmethod
    def _row_to_checkpoint_record(row: tuple) -> dict:
        return {
            "mmr_size": int(row[0]), "root": str(row[1]), "prev_size": int(row[2]),
            "prev_root": str(row[3]), "key_id": str(row[4]), "timestamp": str(row[5]),
            "grade": row[6], "entry_hash": str(row[7]), "entry_hash_scheme": str(row[8]),
            "leaf_index": int(row[9]), "tree_size": int(row[10]), "receipt": bytes(row[11]),
            "continuity_grade": row[12],
            "key_alg": None if row[13] is None else int(row[13]),
        }

    def get_checkpoint_record(self, log_id: str, mmr_size: int) -> dict | None:
        with self._lock:
            cur = self._read(
                f"{self._CHECKPOINT_RECORD_SELECT} WHERE log_id = %s AND mmr_size = %s",
                (log_id, mmr_size),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_checkpoint_record(row)

    def get_last_checkpoint_record(self, log_id: str, cose_enrolled: bool = False) -> dict | None:
        """The largest record that is not unproven, or ``None``."""
        with self._lock:
            cur = self._read(
                f"{self._CHECKPOINT_RECORD_SELECT} WHERE log_id = %s "
                f"AND NOT {_UNPROVEN_SQL.format(ph='%s')} ORDER BY mmr_size DESC LIMIT 1",
                (log_id, int(cose_enrolled)),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_checkpoint_record(row)

    def get_unproven_checkpoint_records(self, log_id: str, cose_enrolled: bool = False) -> list[dict]:
        with self._lock:
            cur = self._read(
                f"{self._CHECKPOINT_RECORD_SELECT} WHERE log_id = %s "
                f"AND {_UNPROVEN_SQL.format(ph='%s')} ORDER BY mmr_size",
                (log_id, int(cose_enrolled)),
            )
            rows = cur.fetchall()
        return [self._row_to_checkpoint_record(row) for row in rows]

    def put_checkpoint_registration(
        self,
        cache_key: str,
        receipt_bytes: bytes,
        leaf_index: int,
        tree_size: int,
        statement_id: str,
        log_id: str,
        sig_digest: str,
        entry_hash: str,
        continuity_grade: str | None,
    ) -> None:
        def write() -> None:
            self._conn.execute(
                "INSERT INTO submitted_statements "
                "(entry_hash, receipt, leaf_index, tree_size, origin) "
                "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (entry_hash) DO NOTHING",
                (cache_key, receipt_bytes, leaf_index, tree_size, ORIGIN_CHECKPOINT),
            )
            self._conn.execute(
                "INSERT INTO checkpoint_statements "
                "(statement_id, log_id, sig_digest, entry_hash, cache_key, continuity_grade) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (statement_id) DO NOTHING",
                (statement_id, log_id, sig_digest, entry_hash, cache_key, continuity_grade),
            )

        with self._lock:
            self._transact(write)

    _CHECKPOINT_STATEMENT_SELECT = SqliteLogStore._CHECKPOINT_STATEMENT_SELECT
    _row_to_checkpoint_statement = staticmethod(SqliteLogStore._row_to_checkpoint_statement)

    def get_checkpoint_statement(self, statement_id: str) -> dict | None:
        with self._lock:
            cur = self._read(
                f"{self._CHECKPOINT_STATEMENT_SELECT} WHERE statement_id = %s", (statement_id,)
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_checkpoint_statement(row)

    def get_checkpoint_statements_by_entry(self, entry_hash: str) -> list[dict]:
        with self._lock:
            cur = self._read(
                f"{self._CHECKPOINT_STATEMENT_SELECT} WHERE entry_hash = %s", (entry_hash,)
            )
            rows = cur.fetchall()
        return [self._row_to_checkpoint_statement(r) for r in rows]

    def get_checkpoint_statements_by_digest(self, log_id: str, sig_digest: str) -> list[dict]:
        with self._lock:
            cur = self._read(
                f"{self._CHECKPOINT_STATEMENT_SELECT} WHERE log_id = %s AND sig_digest = %s",
                (log_id, sig_digest),
            )
            rows = cur.fetchall()
        return [self._row_to_checkpoint_statement(r) for r in rows]

    def get_checkpoint_equivocations(self, log_id: str) -> list[dict]:
        with self._lock:
            cur = self._read(
                "SELECT mmr_size, first_root, first_entry_hash, first_timestamp, "
                "conflicting_root, conflicting_entry_hash, conflicting_timestamp "
                "FROM checkpoint_equivocations WHERE log_id = %s ORDER BY id ASC",
                (log_id,),
            )
            rows = cur.fetchall()
        return [
            {
                "mmr_size": int(r[0]),
                "first": {"root": str(r[1]), "entry_hash": str(r[2]), "timestamp": str(r[3])},
                "conflicting": {"root": str(r[4]), "entry_hash": str(r[5]), "timestamp": str(r[6])},
            }
            for r in rows
        ]

    # --- persisted Signed Tree Head ---
    def put_sth(self, sth_json: str, *, tree_size: int, timestamp: datetime) -> None:
        """Atomic compare-and-swap keyed on ``(tree_size, ts_epoch_us)`` --
        see SqliteLogStore.put_sth for the full concurrency rationale.
        """
        ts_us = int(timestamp.timestamp() * 1_000_000)
        params = (sth_json, tree_size, ts_us)

        def _run() -> None:
            self._conn.execute(
                "INSERT INTO signed_tree_heads (id, sth_json, tree_size, ts_epoch_us) "
                "VALUES (1, %s, %s, %s) "
                "ON CONFLICT (id) DO UPDATE SET "
                "sth_json = EXCLUDED.sth_json, tree_size = EXCLUDED.tree_size, "
                "ts_epoch_us = EXCLUDED.ts_epoch_us "
                "WHERE EXCLUDED.tree_size > COALESCE(signed_tree_heads.tree_size, -1) "
                "OR (EXCLUDED.tree_size = COALESCE(signed_tree_heads.tree_size, -1) "
                "AND EXCLUDED.ts_epoch_us > COALESCE(signed_tree_heads.ts_epoch_us, -1))",
                params,
            )
            # Indefinitely-retained history -- see the matching comment on
            # SqliteLogStore.put_sth.
            self._conn.execute(
                "INSERT INTO signed_tree_head_history (tree_size, sth_json, ts_epoch_us) "
                "VALUES (%s, %s, %s) ON CONFLICT (tree_size) DO NOTHING",
                (tree_size, sth_json, ts_us),
            )

        with self._lock:
            self._transact(_run)

    def get_latest_sth(self) -> str | None:
        with self._lock:
            cur = self._read(
                "SELECT sth_json FROM signed_tree_heads WHERE id = 1"
            )
            row = cur.fetchone()
        return None if row is None else str(row[0])

    def get_sth_at(self, tree_size: int) -> str | None:
        with self._lock:
            cur = self._read(
                "SELECT sth_json FROM signed_tree_head_history WHERE tree_size = %s",
                (tree_size,),
            )
            row = cur.fetchone()
        return None if row is None else str(row[0])

    # --- external public-log receipts (Rekor rail) ---
    _PUBLIC_LOG_RECEIPT_SELECT = (
        "SELECT backend, sth_tree_size, sth_root_hash, sth_timestamp, uuid, "
        "log_index, integrated_time, signed_entry_timestamp, raw_response, "
        "submitted_at FROM public_log_receipts"
    )

    @staticmethod
    def _row_to_public_log_receipt(row: tuple) -> dict:
        return {
            "backend": str(row[0]),
            "sth_tree_size": int(row[1]),
            "sth_root_hash": str(row[2]),
            "sth_timestamp": str(row[3]),
            "uuid": str(row[4]),
            "log_index": None if row[5] is None else int(row[5]),
            "integrated_time": row[6],
            "signed_entry_timestamp": row[7],
            "raw_response": str(row[8]),
            "submitted_at": str(row[9]),
        }

    def put_public_log_receipt(self, receipt: dict) -> bool:
        params = (
            receipt["backend"],
            int(receipt["sth_tree_size"]),
            receipt["sth_root_hash"],
            receipt["sth_timestamp"],
            receipt["uuid"],
            receipt.get("log_index"),
            receipt.get("integrated_time"),
            receipt.get("signed_entry_timestamp"),
            receipt["raw_response"],
            receipt["submitted_at"],
        )
        outcome = {"inserted": False}

        def _run() -> None:
            cur = self._conn.execute(
                "INSERT INTO public_log_receipts "
                "(backend, sth_tree_size, sth_root_hash, sth_timestamp, uuid, "
                " log_index, integrated_time, signed_entry_timestamp, raw_response, "
                " submitted_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (backend, sth_tree_size, sth_root_hash) DO NOTHING",
                params,
            )
            outcome["inserted"] = bool(cur.rowcount)

        with self._lock:
            self._transact(_run)
        return outcome["inserted"]

    def get_public_log_receipt(
        self, backend: str, sth_tree_size: int, sth_root_hash: str
    ) -> dict | None:
        with self._lock:
            cur = self._read(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} "
                "WHERE backend = %s AND sth_tree_size = %s AND sth_root_hash = %s",
                (backend, int(sth_tree_size), sth_root_hash),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_public_log_receipt(row)

    def get_latest_public_log_receipt(self, backend: str) -> dict | None:
        with self._lock:
            cur = self._read(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} WHERE backend = %s "
                "ORDER BY sth_tree_size DESC LIMIT 1",
                (backend,),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_public_log_receipt(row)

    def get_public_log_receipts_since(self, backend: str, since_tree_size: int) -> list[dict]:
        with self._lock:
            cur = self._read(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} "
                "WHERE backend = %s AND sth_tree_size > %s ORDER BY sth_tree_size ASC",
                (backend, int(since_tree_size)),
            )
            rows = cur.fetchall()
        return [self._row_to_public_log_receipt(r) for r in rows]

    def get_public_log_receipt_covering(self, backend: str, min_tree_size: int) -> dict | None:
        with self._lock:
            cur = self._read(
                f"{self._PUBLIC_LOG_RECEIPT_SELECT} "
                "WHERE backend = %s AND sth_tree_size >= %s "
                "ORDER BY sth_tree_size ASC LIMIT 1",
                (backend, int(min_tree_size)),
            )
            row = cur.fetchone()
        return None if row is None else self._row_to_public_log_receipt(row)

    def put_public_log_failure(self, backend: str, occurred_at: str, error: str) -> None:
        params = (backend, occurred_at, error)
        with self._lock:
            self._transact(
                lambda: self._conn.execute(
                    "INSERT INTO public_log_failures (backend, occurred_at, error) "
                    "VALUES (%s, %s, %s)",
                    params,
                )
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
