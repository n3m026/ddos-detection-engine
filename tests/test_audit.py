import importlib.util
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
    sql(log, "INSERT INTO audit_log VALUES (6, '2026-01-01T00:00:00+00:00', 'detection', '{}', ?, ?, ?)",
        (sha256_hex("{}"), "f" * 64, "e" * 64))
    r = log.verify()
    assert not r.ok and "seq 6: prev_hash" in r.error


def test_row_inserted_with_a_gap_is_detected(log):
    sql(log, "INSERT INTO audit_log VALUES (9, 'x', 'detection', '{}', ?, ?, ?)", (sha256_hex("{}"), "f" * 64, "e" * 64))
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
