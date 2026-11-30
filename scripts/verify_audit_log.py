"""Verify a ddosguard audit log: genesis link, contiguous seq, payload digests, chain hashes.

Usage:
    python scripts/verify_audit_log.py audit.db
    python scripts/verify_audit_log.py audit.db --expect-head <hash you anchored earlier>
Exit code 0 = intact, 1 = tampering detected, 2 = file missing.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ddosguard.audit import verify


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("db", type=Path)
    ap.add_argument("--expect-head", help="head hash recorded outside the log; detects truncation and full rewrites")
    args = ap.parse_args(argv)
    if not args.db.is_file():
        print(f"error: {args.db} not found", file=sys.stderr)
        return 2
    r = verify(args.db, args.expect_head)
    if r.ok:
        print(f"OK: {r.entries} entries, head seq {r.head_seq}, head hash {r.head_hash}")
        return 0
    print(f"TAMPERED: {r.error} (last good seq {r.head_seq})", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
