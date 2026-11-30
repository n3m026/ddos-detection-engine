"""Load the raw CIC-DDoS2019 parquet files with SHA-256 and row-count verification.

The capture day of each file is checked from its labels, never trusted from its
name: in the dhoogla release, the *-training files hold Portmap, which CIC only
captured on day 03-11.

CLI:
    python -m ddosguard.data fetch --from-dir PATH   # copy from a local folder
    python -m ddosguard.data fetch --kaggle          # download with the kaggle CLI
    python -m ddosguard.data verify
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
# subprocess only runs the kaggle CLI, with a fixed argv and no shell.
import subprocess  # nosec B404
import sys
from functools import cache
from importlib import resources
from pathlib import Path

import pandas as pd

DAYS = ("01-12", "03-11")
RAW_LABEL = "Label"
META_COLS = ("family", "is_attack", "source_file")

SHARED_FAMILIES = ("LDAP", "MSSQL", "NetBIOS", "Syn", "UDP", "UDPLag")
# Attack families CIC captured on one day only (Sharafaldin et al., ICCST 2019).
# SSDP belongs to day 01-12 in CIC but is not present in this release.
DAY_ONLY_FAMILIES = {
    "01-12": frozenset({"DNS", "NTP", "SNMP", "SSDP", "TFTP", "WebDDoS"}),
    "03-11": frozenset({"Portmap"}),
}
KNOWN_FAMILIES = frozenset(
    {"Benign", *SHARED_FAMILIES, *DAY_ONLY_FAMILIES["01-12"], *DAY_ONLY_FAMILIES["03-11"]}
)
_RENAME = {"UDP-lag": "UDPLag"}


class DataIntegrityError(RuntimeError):
    """A raw file is missing, altered, or does not match its recorded capture day."""


def harmonize_label(raw: str) -> str:
    """Map the label spellings of both days to one family name.

    Day 01-12 writes 'DrDoS_LDAP' and 'UDP-lag'; day 03-11 writes 'LDAP' and 'UDPLag'.
    """
    stripped = raw.removeprefix("DrDoS_")
    family = _RENAME.get(stripped, stripped)
    if family not in KNOWN_FAMILIES:
        raise ValueError(f"unknown CIC-DDoS2019 label: {raw!r}")
    return family


def infer_day(families: set[str]) -> str:
    """Return the capture day whose day-only attack families appear in `families`."""
    hits = [day for day, only in DAY_ONLY_FAMILIES.items() if families & only]
    if len(hits) != 1:
        raise DataIntegrityError(f"cannot infer capture day from families {sorted(families)}")
    return hits[0]


@cache
def load_manifest() -> dict:
    text = resources.files("ddosguard").joinpath("data_manifest.json").read_text("utf-8")
    return json.loads(text)


def default_data_dir() -> Path:
    return Path(os.environ.get("DDOSGUARD_DATA_DIR", "data/raw"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(data_dir: Path | None = None, files: dict | None = None) -> list[str]:
    """Return one problem string per missing or altered file. Empty list means all good."""
    data_dir = data_dir or default_data_dir()
    files = files if files is not None else load_manifest()["files"]
    problems = []
    for name, meta in files.items():
        path = data_dir / name
        if not path.is_file():
            problems.append(f"missing: {path}")
        elif (digest := sha256_file(path)) != meta["sha256"]:
            problems.append(f"sha256 mismatch: {path} ({digest} != {meta['sha256']})")
    return problems


def load_day(day: str, data_dir: Path | None = None) -> pd.DataFrame:
    """Load every verified flow of one CIC capture day.

    Returns the CICFlowMeter feature columns plus META_COLS. The raw 'Label' column
    is replaced by 'family' (harmonized) and 'is_attack'.
    """
    if day not in DAYS:
        raise ValueError(f"day must be one of {DAYS}, got {day!r}")
    data_dir = data_dir or default_data_dir()
    files = {n: m for n, m in load_manifest()["files"].items() if m["day"] == day}
    if problems := verify(data_dir, files):
        raise DataIntegrityError("; ".join(problems) + " (run: python -m ddosguard.data fetch)")

    frames = []
    for name, meta in files.items():
        df = pd.read_parquet(data_dir / name)
        if len(df) != meta["rows"]:
            raise DataIntegrityError(f"{name}: {len(df)} rows, manifest says {meta['rows']}")
        df["source_file"] = name
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)

    raw = df.pop(RAW_LABEL).astype(str)
    df["family"] = raw.map({u: harmonize_label(u) for u in raw.unique()})
    df["is_attack"] = df["family"] != "Benign"
    df["source_file"] = df["source_file"].astype("category")

    if (found := infer_day(set(df["family"]))) != day:
        raise DataIntegrityError(f"files recorded as day {day} contain day {found} attacks")
    return df


def feature_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in META_COLS]


def row_hashes(df: pd.DataFrame, cols: list[str]):
    """64-bit hash per row of `cols`, to find identical feature vectors (collision odds ~1e-8 here)."""
    return pd.util.hash_pandas_object(df[cols], index=False).to_numpy()


def fetch_from_dir(src: Path, dest: Path) -> None:
    """Copy the manifest files from anywhere under `src` into `dest`, then verify."""
    dest.mkdir(parents=True, exist_ok=True)
    for name in load_manifest()["files"]:
        matches = sorted(src.rglob(name))
        if not matches:
            raise DataIntegrityError(f"{name} not found under {src}")
        shutil.copy2(matches[0], dest / name)
    if problems := verify(dest):
        raise DataIntegrityError("; ".join(problems))


def fetch_from_kaggle(dest: Path) -> None:
    """Download the release with the kaggle CLI (needs ~/.kaggle/kaggle.json), then verify."""
    kaggle = shutil.which("kaggle")
    if kaggle is None:
        raise SystemExit("kaggle CLI not found: pip install kaggle, then add an API token")
    tmp = dest / "_kaggle_download"
    argv = [kaggle, "datasets", "download", "-d", load_manifest()["kaggle_slug"], "-p", str(tmp), "--unzip"]
    subprocess.run(argv, check=True)  # nosec B603
    try:
        fetch_from_dir(tmp, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m ddosguard.data")
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="copy or download the raw parquet files, then verify")
    src = f.add_mutually_exclusive_group(required=True)
    src.add_argument("--from-dir", type=Path, help="local folder that contains the parquet files")
    src.add_argument("--kaggle", action="store_true", help="download with the kaggle CLI")
    f.add_argument("--dest", type=Path, default=None)
    v = sub.add_parser("verify", help="check SHA-256 of the raw files")
    v.add_argument("--dir", type=Path, default=None)
    args = p.parse_args(argv)

    if args.cmd == "fetch":
        dest = args.dest or default_data_dir()
        fetch_from_dir(args.from_dir, dest) if args.from_dir else fetch_from_kaggle(dest)
        print(f"OK: {len(load_manifest()['files'])} files verified in {dest}")
        return 0
    problems = verify(args.dir)
    for line in problems:
        print(line, file=sys.stderr)
    if not problems:
        print(f"OK: {len(load_manifest()['files'])} files match the manifest")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
