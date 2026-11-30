import json
import shutil
from pathlib import Path

import pytest

from ddosguard.cli import main
from ddosguard.model import ArtifactIntegrityError, verify_artifacts

PCAP = Path(__file__).parent / "data" / "sample.pcap"
MODELS = Path(__file__).parents[1] / "models"


def _have_models() -> bool:
    try:
        verify_artifacts(MODELS)
        return True
    except ArtifactIntegrityError:
        return False


pytestmark = pytest.mark.skipif(not _have_models(), reason="no verified models/ directory")


def run(capsys, *args):
    code = main(["detect-pcap", str(PCAP), "--models", str(MODELS), *args])
    return code, capsys.readouterr().out


def test_detect_pcap_json_lists_every_flow_with_valid_fields(capsys):
    code, out = run(capsys, "--json", "--all")
    rows = [json.loads(line) for line in out.splitlines()]
    assert len(rows) == 23  # flows in tests/data/sample.pcap
    assert code == (2 if any(r["verdict"] == "attack" for r in rows) else 0)
    for r in rows:
        assert 0.0 <= r["attack_probability"] <= 1.0
        assert r["verdict"] in ("attack", "benign")
        assert (r["family"] is None) == (r["verdict"] == "benign")
        assert len(r["reasons"]) == (3 if r["verdict"] == "attack" else 0)


def test_detect_pcap_is_deterministic(capsys):
    assert run(capsys, "--json", "--all") == run(capsys, "--json", "--all")


def test_tampered_model_is_refused(capsys, tmp_path):
    bad = tmp_path / "models"
    shutil.copytree(MODELS, bad)
    with open(bad / "binary_xgb.onnx", "ab") as f:
        f.write(b"\x00")
    assert main(["detect-pcap", str(PCAP), "--models", str(bad)]) == 1
    assert "sha256 mismatch" in capsys.readouterr().err
