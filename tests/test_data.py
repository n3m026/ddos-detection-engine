from pathlib import Path

import pytest

from ddosguard import data
from ddosguard.data import (
    SHARED_FAMILIES,
    DataIntegrityError,
    harmonize_label,
    infer_day,
    load_day,
    sha256_file,
    verify,
)

# Every raw label string present in the release (both days).
RAW_LABELS_01_12 = ["Benign", "DrDoS_DNS", "DrDoS_LDAP", "DrDoS_MSSQL", "DrDoS_NTP", "DrDoS_NetBIOS",
                    "DrDoS_SNMP", "Syn", "TFTP", "DrDoS_UDP", "UDP-lag", "WebDDoS"]
RAW_LABELS_03_11 = ["Benign", "LDAP", "MSSQL", "NetBIOS", "Portmap", "Syn", "UDP", "UDPLag"]


def test_shared_families_harmonize_to_same_name():
    a = {harmonize_label(x) for x in RAW_LABELS_01_12} - {"Benign"}
    b = {harmonize_label(x) for x in RAW_LABELS_03_11} - {"Benign"}
    assert a & b == set(SHARED_FAMILIES)
    assert b - a == {"Portmap"}


def test_unknown_label_is_rejected():
    with pytest.raises(ValueError):
        harmonize_label("DDoS Type 7")


def test_infer_day_from_day_only_families():
    assert infer_day({"Benign", "NTP", "LDAP"}) == "01-12"
    assert infer_day({"Benign", "Portmap", "LDAP"}) == "03-11"
    with pytest.raises(DataIntegrityError):
        infer_day({"Benign", "LDAP"})  # shared families only: ambiguous
    with pytest.raises(DataIntegrityError):
        infer_day({"NTP", "Portmap"})  # mixed days


def test_verify_detects_missing_and_altered_file(tmp_path: Path):
    f = tmp_path / "a.parquet"
    f.write_bytes(b"original bytes")
    files = {"a.parquet": {"sha256": sha256_file(f)}, "b.parquet": {"sha256": "0" * 64}}
    problems = verify(tmp_path, files)
    assert problems == [f"missing: {tmp_path / 'b.parquet'}"]

    f.write_bytes(b"tampered bytes")
    assert any(p.startswith("sha256 mismatch") for p in verify(tmp_path, files))


def test_manifest_covers_both_days():
    days = {m["day"] for m in data.load_manifest()["files"].values()}
    assert days == set(data.DAYS)


raw_data_present = not verify()
needs_data = pytest.mark.skipif(not raw_data_present, reason="raw parquet not fetched (python -m ddosguard.data fetch)")


@needs_data
@pytest.mark.parametrize("day", data.DAYS)
def test_real_day_loads_with_manifest_row_count(day):
    df = load_day(day)
    expected = sum(m["rows"] for m in data.load_manifest()["files"].values() if m["day"] == day)
    assert len(df) == expected
    assert "Label" not in df.columns
    assert df["is_attack"].equals(df["family"] != "Benign")
