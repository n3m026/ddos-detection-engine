import importlib.util
import json
import sqlite3
import threading
from pathlib import Path

import pytest

from ddosguard.audit import GENESIS_PREV_HASH, AuditLog, entry_hash, sha256_hex, verify

_spec = importlib.util.spec_from_file_location("verify_audit_log", Path(__file__).parents[1] / "scripts" / "verify_audit_log.py")
verify_cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_cli)


@pytest.fixture
def log(tmp_path: Path) -> AuditLog:
    a = AuditLog(tmp_path / "audit.db")
    for i in range(5):
        a.append("detection", {"src_ip": f"10.0.0.{i}", "n": i})
    return a


def sql(log: AuditLog, statement: str, params=()):
    conn = sqlite3.connect(log.path, isolation_level=None)
    try:
        conn.execute(statement, params)
    finally:
        conn.close()


def test_intact_chain_verifies(log):
    r = log.verify()
    assert r.ok and r.entries == 5 and r.head_seq == 5
    assert verify_cli.main([log.path]) == 0


def test_first_entry_links_to_genesis(log):
    assert log.entries(0, 1)[0]["seq"] == 1
    conn = sqlite3.connect(log.path)
    assert conn.execute("SELECT prev_hash FROM audit_log WHERE seq=1").fetchone()[0] == GENESIS_PREV_HASH
    conn.close()


def test_concurrent_appends_never_fork_the_chain(tmp_path):
    a = AuditLog(tmp_path / "audit.db")
    errors = []

    def worker(t):
        try:
            for i in range(40):
                a.append("detection", {"thread": t, "i": i})
        except Exception as e:  # pragma: no cover - surfaced by the assert below
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    r = a.verify()
    assert r.ok and r.entries == 320


def test_modified_payload_is_detected(log):
    sql(log, "UPDATE audit_log SET payload=? WHERE seq=3", ('{"n":2,"src_ip":"10.6.6.6"}',))
    r = log.verify()
    assert not r.ok and "seq 3" in r.error and "payload" in r.error
    assert verify_cli.main([log.path]) == 1


def test_modified_row_with_recomputed_own_hashes_breaks_the_next_link(log):
    conn = sqlite3.connect(log.path, isolation_level=None)
    seq, ts, event, prev = conn.execute("SELECT seq, ts, event, prev_hash FROM audit_log WHERE seq=3").fetchone()
    body = '{"n":2,"src_ip":"10.6.6.6"}'
    d = sha256_hex(body)
    conn.execute("UPDATE audit_log SET payload=?, payload_sha256=?, hash=? WHERE seq=3",
                 (body, d, entry_hash(prev, seq, ts, event, d)))
    conn.close()
    r = log.verify()
    assert not r.ok and r.error.startswith("seq 4: prev_hash")


def test_deleted_middle_row_is_detected(log):
    sql(log, "DELETE FROM audit_log WHERE seq=2")
    r = log.verify()
    assert not r.ok and "expected seq 2" in r.error


def test_inserted_row_is_detected(log):
    sql(log, "INSERT INTO audit_log (seq, ts, event, payload, payload_sha256, prev_hash, hash) VALUES (6, '2026-01-01T00:00:00+00:00', 'detection', '{}', ?, ?, ?)",
        (sha256_hex("{}"), "f" * 64, "e" * 64))
    r = log.verify()
    assert not r.ok and "seq 6: prev_hash" in r.error


def test_row_inserted_with_a_gap_is_detected(log):
    sql(log, "INSERT INTO audit_log (seq, ts, event, payload, payload_sha256, prev_hash, hash) VALUES (9, 'x', 'detection', '{}', ?, ?, ?)", (sha256_hex("{}"), "f" * 64, "e" * 64))
    assert "expected seq 6" in log.verify().error


def test_altered_genesis_link_is_detected(log):
    sql(log, "UPDATE audit_log SET prev_hash=? WHERE seq=1", ("1" * 64,))
    assert "genesis" in log.verify().error


def test_truncation_is_caught_only_with_an_anchored_head(log):
    _, head = log.head()
    sql(log, "DELETE FROM audit_log WHERE seq=5")
    assert log.verify().ok  # a plain chain cannot see its own missing tail
    r = log.verify(expected_head=head)
    assert not r.ok and "anchored head" in r.error
    assert verify_cli.main([log.path, "--expect-head", head]) == 1


def test_payload_with_nan_is_refused(tmp_path):
    with pytest.raises(ValueError):
        AuditLog(tmp_path / "a.db").append("detection", {"p": float("nan")})


def test_missing_file_exit_code(tmp_path):
    assert verify_cli.main([str(tmp_path / "nope.db")]) == 2


def test_verify_function_matches_method(log):
    assert verify(log.path) == log.verify()


# --- Ed25519 checkpoints -------------------------------------------------------------

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from ddosguard.audit import checkpoint_message  # noqa: E402


@pytest.fixture
def signed(tmp_path):
    key = Ed25519PrivateKey.generate()
    log = AuditLog(tmp_path / "signed.db", signing_key=key)
    for i in range(5):
        log.append("detection", {"n": i})
    return log, key, key.public_key()


def _pub_hex(pub):
    from cryptography.hazmat.primitives import serialization as s
    return pub.public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex()


def test_signed_chain_verifies_with_the_public_key(signed):
    log, _, pub = signed
    assert log.verify(pubkey=pub).ok
    assert verify_cli.main([log.path, "--verify-pubkey", _pub_hex(pub)]) == 0


def test_full_rewrite_from_genesis_without_the_key_is_detected(signed):
    log, _, pub = signed
    # Attacker rebuilds a perfectly consistent SHA-256 chain with different payloads, keeping old signatures.
    conn = sqlite3.connect(log.path, isolation_level=None)
    prev = GENESIS_PREV_HASH
    for seq, ts, event in conn.execute("SELECT seq, ts, event FROM audit_log ORDER BY seq").fetchall():
        body = '{"n":999}'
        d = sha256_hex(body)
        h = entry_hash(prev, seq, ts, event, d)
        conn.execute("UPDATE audit_log SET payload=?, payload_sha256=?, prev_hash=?, hash=? WHERE seq=?", (body, d, prev, h, seq))
        prev = h
    conn.close()
    assert log.verify().ok  # the unsigned check cannot tell
    r = log.verify(pubkey=pub)
    assert not r.ok and "signature" in r.error and r.error.startswith("seq 1")


def test_truncation_below_an_exported_checkpoint_is_detected(signed):
    log, key, pub = signed
    seq, head = log.head()
    checkpoint = {"seq": seq, "hash": head, "signature": key.sign(checkpoint_message(seq, head)).hex()}
    sql(log, "DELETE FROM audit_log WHERE seq >= 4")
    assert log.verify(pubkey=pub).ok  # remaining rows are all validly signed
    r = log.verify(pubkey=pub, checkpoint=checkpoint)
    assert not r.ok and "truncated" in r.error
    assert verify_cli.main([log.path, "--verify-pubkey", _pub_hex(pub), "--checkpoint", json.dumps(checkpoint)]) == 1


def test_forged_checkpoint_and_wrong_key_are_rejected(signed):
    log, _, pub = signed
    seq, head = log.head()
    forged = {"seq": seq, "hash": head, "signature": "00" * 64}
    assert "checkpoint signature invalid" in log.verify(pubkey=pub, checkpoint=forged).error
    assert not log.verify(pubkey=Ed25519PrivateKey.generate().public_key()).ok


def test_unsigned_rows_fail_when_a_key_is_required(log):
    assert "signature" in log.verify(pubkey=Ed25519PrivateKey.generate().public_key()).error


def test_checkpoint_is_logged_outside_the_database(tmp_path, caplog):
    key = Ed25519PrivateKey.generate()
    with caplog.at_level("INFO", logger="ddosguard.audit.checkpoint"):
        AuditLog(tmp_path / "c.db", signing_key=key).append("detection", {"n": 1})
    line = json.loads(caplog.records[-1].getMessage())
    assert line["seq"] == 1 and len(line["signature"]) == 128


def test_old_unsigned_database_is_migrated(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE audit_log (seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, event TEXT NOT NULL, payload TEXT NOT NULL,"
                 " payload_sha256 TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)")
    conn.commit()
    conn.close()
    a = AuditLog(db)
    a.append("detection", {"n": 1})
    assert a.verify().ok


def test_keygen_prints_a_usable_key_pair(capsys):
    assert verify_cli.main(["--keygen"]) == 0
    out = capsys.readouterr().out
    assert "AUDIT_SIGNING_PRIVATE_KEY=" in out and len(out.split("AUDIT_SIGNING_PRIVATE_KEY=")[1].split()[0]) == 64
