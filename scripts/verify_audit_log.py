"""Verify a ddosguard audit log: genesis link, contiguous seq, payload digests, chain hashes,
and optionally Ed25519 signatures and an exported signed checkpoint.

Usage:
    python scripts/verify_audit_log.py audit.db
    python scripts/verify_audit_log.py audit.db --expect-head <hash you anchored earlier>
    python scripts/verify_audit_log.py audit.db --verify-pubkey <64 hex> [--checkpoint '<json line from the API log>']
    python scripts/verify_audit_log.py --keygen     # prints a new private key (for AUDIT_SIGNING_PRIVATE_KEY) and its public key
Exit code 0 = intact, 1 = tampering detected, 2 = file missing or bad arguments.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ddosguard.audit import public_key_from_hex, verify

RAW = serialization.Encoding.Raw


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("db", type=Path, nargs="?")
    ap.add_argument("--expect-head", help="head hash recorded outside the log; detects truncation and full rewrites")
    ap.add_argument("--verify-pubkey", help="Ed25519 public key (64 hex chars); every row must be validly signed")
    ap.add_argument("--checkpoint", help="exported JSON checkpoint {seq, hash, signature}; needs --verify-pubkey")
    ap.add_argument("--keygen", action="store_true", help="print a new key pair and exit")
    args = ap.parse_args(argv)
    if args.keygen:
        key = Ed25519PrivateKey.generate()
        priv = key.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex()
        print(f"AUDIT_SIGNING_PRIVATE_KEY={priv}")
        print(f"public key (for --verify-pubkey): {key.public_key().public_bytes(RAW, serialization.PublicFormat.Raw).hex()}")
        return 0
    if args.db is None or not args.db.is_file():
        print(f"error: {args.db} not found", file=sys.stderr)
        return 2
    if args.checkpoint and not args.verify_pubkey:
        print("error: --checkpoint needs --verify-pubkey", file=sys.stderr)
        return 2
    try:
        pub = public_key_from_hex(args.verify_pubkey) if args.verify_pubkey else None
        checkpoint = json.loads(args.checkpoint) if args.checkpoint else None
    except ValueError as e:
        print(f"error: bad key or checkpoint: {e}", file=sys.stderr)
        return 2
    r = verify(args.db, args.expect_head, pub, checkpoint)
    if r.ok:
        signed = ", all signatures valid" if pub else ""
        print(f"OK: {r.entries} entries, head seq {r.head_seq}, head hash {r.head_hash}{signed}")
        return 0
    print(f"TAMPERED: {r.error} (last good seq {r.head_seq})", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
