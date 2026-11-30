from pathlib import Path

import numpy as np
import pytest

from ddosguard.model import ArtifactIntegrityError, Detector, default_model_dir, verify_artifacts, write_manifest


def test_manifest_detects_tampered_and_missing_artifacts(tmp_path: Path):
    (tmp_path / "a.onnx").write_bytes(b"model bytes")
    write_manifest(tmp_path, ["a.onnx"], {"features": []})
    assert verify_artifacts(tmp_path)["artifacts"]["a.onnx"]

    (tmp_path / "a.onnx").write_bytes(b"model bytes, modified")
    with pytest.raises(ArtifactIntegrityError, match="sha256 mismatch"):
        verify_artifacts(tmp_path)

    (tmp_path / "a.onnx").unlink()
    with pytest.raises(ArtifactIntegrityError, match="missing artifact"):
        verify_artifacts(tmp_path)


def test_missing_manifest_is_an_error(tmp_path: Path):
    with pytest.raises(ArtifactIntegrityError):
        verify_artifacts(tmp_path)


def _trained() -> bool:
    try:
        verify_artifacts()
        return True
    except ArtifactIntegrityError:
        return False


needs_model = pytest.mark.skipif(not _trained(), reason="no trained artifacts (python scripts/train.py)")


@pytest.fixture(scope="module")
def flows():
    # Committed pcap, not the raw dataset, so these tests also run in CI.
    from ddosguard.features import model_matrix
    from ddosguard.flows import flows_from_pcap

    return model_matrix(flows_from_pcap(Path(__file__).parent / "data" / "sample.pcap"))


@needs_model
def test_onnx_matches_xgboost_and_shap_is_additive(flows):
    det = Detector(default_model_dir())
    p_onnx = det.attack_probability(flows)
    margin = det.shap_values(flows).sum(axis=1)  # TreeSHAP: contributions + bias = model log-odds
    p_shap = 1 / (1 + np.exp(-margin))
    assert np.abs(p_onnx - p_shap).max() < 1e-4


@needs_model
def test_explain_returns_top_features_by_absolute_shap(flows):
    det = Detector(default_model_dir())
    top = det.explain(flows[0], top_k=5)
    assert len(top) == 5
    mags = [abs(t["shap_log_odds"]) for t in top]
    assert mags == sorted(mags, reverse=True)
    assert all(t["feature"] in det.features for t in top)


@needs_model
def test_wrong_input_width_is_rejected(flows):
    with pytest.raises(ValueError):
        Detector(default_model_dir()).attack_probability(flows[:, :-1])
