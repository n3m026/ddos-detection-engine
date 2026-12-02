"""Hash-chained, tamper-evident audit log in SQLite.

Each entry stores:
    payload_sha256 = SHA-256(canonical JSON payload)
    hash           = SHA-256(prev_hash | seq | ts | event | payload_sha256)
The first entry's prev_hash is GENESIS_PREV_HASH. Sequence numbers start at 1 with no gaps.

Concurrency: WAL mode, and every append reads the previous hash and inserts the next row
inside one BEGIN IMMEDIATE transaction. SQLite holds the write lock from the read to the
commit, so two writers can never chain onto the same parent.

What it proves, and what it does not:
- Detected: any edited, deleted, reordered or inserted row in the middle of the chain, an
  altered genesis link, and a payload that no longer matches its digest.
- Detected only with an external anchor (verify(expected_head=...)): truncating the newest
  rows, or rewriting the whole chain from some point on. Anyone with write access to the
  file can recompute SHA-256, since there is no secret key. Publish head() somewhere the
  writer cannot change (a ticket, a second host, a signed log) to close this.

Optional Ed25519 checkpoints (AUDIT_SIGNING_PRIVATE_KEY = 64 hex chars, a raw private key):
- Every entry gets signature = Ed25519(f"ddosguard-audit-checkpoint-v1|{seq}|{hash}") in a
  `signature` column, and the signed head is logged as a JSON checkpoint line (logger
  "ddosguard.audit.checkpoint"), i.e. it leaves the database.
- verify(pubkey=...) requires a valid signature on every row: someone who can write the DB
  but does not hold the private key cannot rewrite the chain from genesis, nor append.
- verify(pubkey=..., checkpoint=...) also requires the chain to still contain an exported,
  signed checkpoint: deleting the newest rows together with their signatures is caught.
  Truncation after the last exported checkpoint remains undetectable; that is the gap
  between two exports.
- The private key lives in the API process: an attacker with code execution there can sign.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

checkpoint_log = logging.getLogger("ddosguard.audit.checkpoint")

GENESIS_PREV_HASH = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq            INTEGER PRIMARY KEY,
    ts             TEXT NOT NULL,
    event          TEXT NOT NULL,
    payload        TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    prev_hash      TEXT NOT NULL,
    hash           TEXT NOT NULL
)
"""


_SELECT_SIGNED = "SELECT seq, ts, event, payload, payload_sha256, prev_hash, hash, signature FROM audit_log ORDER BY seq"
_SELECT_UNSIGNED = "SELECT seq, ts, event, payload, payload_sha256, prev_hash, hash, NULL FROM audit_log ORDER BY seq"


def checkpoint_message(seq: int, head_hash: str) -> bytes:
    return f"ddosguard-audit-checkpoint-v1|{seq}|{head_hash}".encode()


def private_key_from_hex(hex_key: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hex_key.strip()))


def public_key_from_hex(hex_key: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_key.strip()))


def _signature_ok(pub: Ed25519PublicKey, seq: int, head_hash: str, sig_hex: str | None) -> bool:
    try:
        pub.verify(bytes.fromhex(sig_hex or ""), checkpoint_message(seq, head_hash))
        return True
    except (InvalidSignature, ValueError):
        return False


def canonical_json(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def entry_hash(prev_hash: str, seq: int, ts: str, event: str, payload_sha256: str) -> str:
    return sha256_hex(f"{prev_hash}|{seq}|{ts}|{event}|{payload_sha256}")


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    head_seq: int
    head_hash: str
    error: str | None = None


class AuditLog:
    def __init__(self, path: str | Path, signing_key: Ed25519PrivateKey | None = None):
        self.path = str(path)
        self.signing_key = signing_key
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(_SCHEMA)
            if "signature" not in {r[1] for r in conn.execute("PRAGMA table_info(audit_log)")}:
                conn.execute("ALTER TABLE audit_log ADD COLUMN signature TEXT")  # pre-signing databases

    def _connect(self) -> sqlite3.Connection:
        # isolation_level=None: no implicit transactions; we issue BEGIN IMMEDIATE ourselves.
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def append(self, event: str, payload: dict) -> int:
        """Append one entry and return its sequence number."""
        body = canonical_json(payload)
        digest = sha256_hex(body)
        ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS_PREV_HASH)
            h = entry_hash(prev, seq, ts, event, digest)
            sig = self.signing_key.sign(checkpoint_message(seq, h)).hex() if self.signing_key else None
            conn.execute(
                "INSERT INTO audit_log (seq, ts, event, payload, payload_sha256, prev_hash, hash, signature) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (seq, ts, event, body, digest, prev, h, sig),
            )
            conn.execute("COMMIT")
            if sig:
                checkpoint_log.info(json.dumps({"seq": seq, "hash": h, "signature": sig}))
            return seq
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def entries(self, after_seq: int = 0, limit: int = 100) -> list[dict]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT seq, ts, event, payload, hash FROM audit_log WHERE seq > ? ORDER BY seq LIMIT ?",
                (after_seq, limit),
            ).fetchall()
        return [{"seq": s, "ts": t, "event": e, "payload": json.loads(p), "hash": h} for s, t, e, p, h in rows]

    def head(self) -> tuple[int, str]:
        """(seq, hash) of the newest entry; (0, GENESIS_PREV_HASH) when empty. Anchor this externally."""
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return (row[0], row[1]) if row else (0, GENESIS_PREV_HASH)

    def verify(self, expected_head: str | None = None, pubkey: Ed25519PublicKey | None = None,
               checkpoint: dict | None = None) -> VerifyResult:
        return verify(self.path, expected_head, pubkey, checkpoint)


def verify(path: str | Path, expected_head: str | None = None, pubkey: Ed25519PublicKey | None = None,
           checkpoint: dict | None = None) -> VerifyResult:
    """Walk the whole chain. Stops at the first broken link and reports it.

    pubkey: every row must carry a valid Ed25519 signature. checkpoint: an exported
    {"seq", "hash", "signature"} line; it must verify under pubkey and still be in the chain.
    """
    if checkpoint is not None:
        if pubkey is None:
            raise ValueError("checking a checkpoint needs the public key")
        if not _signature_ok(pubkey, int(checkpoint["seq"]), checkpoint["hash"], checkpoint["signature"]):
            return VerifyResult(False, 0, 0, GENESIS_PREV_HASH, "checkpoint signature invalid (forged or wrong key)")
    conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        has_sig = "signature" in {r[1] for r in conn.execute("PRAGMA table_info(audit_log)")}
        rows = conn.execute(_SELECT_SIGNED if has_sig else _SELECT_UNSIGNED)
        expected_seq, prev, n = 1, GENESIS_PREV_HASH, 0
        for seq, ts, event, payload, digest, prev_hash, h, sig in rows:
            def fail(msg: str) -> VerifyResult:
                return VerifyResult(False, n, expected_seq - 1, prev, f"seq {seq}: {msg}")

            if seq != expected_seq:
                return fail(f"expected seq {expected_seq} (row deleted or inserted)")
            if prev_hash != prev:
                return fail("prev_hash does not match previous entry" if seq > 1 else "genesis prev_hash altered")
            if sha256_hex(payload) != digest:
                return fail("payload does not match payload_sha256 (payload edited)")
            if entry_hash(prev_hash, seq, ts, event, digest) != h:
                return fail("entry hash mismatch (ts, event or digest edited)")
            if pubkey is not None and not _signature_ok(pubkey, seq, h, sig):
                return fail("missing or invalid Ed25519 signature (rewritten without the key)")
            if checkpoint is not None and seq == int(checkpoint["seq"]) and h != checkpoint["hash"]:
                return fail("differs from the signed checkpoint (rewritten)")
            prev, expected_seq, n = h, expected_seq + 1, n + 1
    finally:
        conn.close()
    if checkpoint is not None and n < int(checkpoint["seq"]):
        return VerifyResult(False, n, n, prev, f"chain ends at seq {n}, below signed checkpoint seq {checkpoint['seq']} (truncated)")
    if expected_head is not None and expected_head != prev:
        return VerifyResult(False, n, n, prev, "head hash differs from the anchored head (truncated or rewritten)")
    return VerifyResult(True, n, n, prev)
