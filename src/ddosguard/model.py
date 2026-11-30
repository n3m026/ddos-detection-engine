"""Verified model artifacts, ONNX inference and per-flow SHAP explanations.

Artifacts are never pickles: XGBoost native JSON for explanations, ONNX for inference.
models/manifest.json records the SHA-256 of every artifact. Detector refuses to load
if any hash differs.

Explanations use XGBoost's built-in TreeSHAP (Booster.predict(pred_contribs=True)):
exact SHAP values for tree ensembles, without the separate `shap` package.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import numpy as np
import onnxruntime as ort
import xgboost as xgb

from ddosguard.data import sha256_file

MANIFEST = "manifest.json"


class ArtifactIntegrityError(RuntimeError):
    """A model artifact is missing or its SHA-256 differs from models/manifest.json."""


def default_model_dir() -> Path:
    return Path(os.environ.get("DDOSGUARD_MODEL_DIR", "models"))


def write_manifest(model_dir: Path, artifacts: list[str], meta: dict) -> dict:
    manifest = {**meta, "artifacts": {name: sha256_file(model_dir / name) for name in artifacts}}
    (model_dir / MANIFEST).write_text(json.dumps(manifest, indent=2), "utf-8")
    return manifest


def verify_artifacts(model_dir: Path | None = None) -> dict:
    """Return the manifest after checking every artifact hash; raise ArtifactIntegrityError otherwise."""
    model_dir = model_dir or default_model_dir()
    path = model_dir / MANIFEST
    if not path.is_file():
        raise ArtifactIntegrityError(f"{path} missing (run: python scripts/train.py)")
    manifest = json.loads(path.read_text("utf-8"))
    for name, expected in manifest["artifacts"].items():
        f = model_dir / name
        if not f.is_file():
            raise ArtifactIntegrityError(f"missing artifact: {f}")
        if (digest := sha256_file(f)) != expected:
            raise ArtifactIntegrityError(f"sha256 mismatch: {f} ({digest} != {expected})")
    return manifest


def onnx_session(path: Path, threads: int = 1) -> ort.InferenceSession:
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = threads
    opts.inter_op_num_threads = 1
    return ort.InferenceSession(str(path), opts, providers=["CPUExecutionProvider"])


class Detector:
    """Binary Benign/DDoS detector over MODEL_FEATURES rows (see ddosguard.features)."""

    def __init__(self, model_dir: Path | None = None, threads: int = 1):
        self.model_dir = model_dir = model_dir or default_model_dir()
        self.manifest = verify_artifacts(model_dir)
        b = self.manifest["binary"]
        self.features: list[str] = self.manifest["features"]
        self.threshold: float = b["threshold"]
        self.session = onnx_session(model_dir / b["onnx"], threads)
        self.input_name = self.session.get_inputs()[0].name
        self.booster = xgb.Booster()
        self.booster.load_model(model_dir / b["xgboost_json"])
        fam = self.manifest["family"]
        self.family_classes: list[str] = fam["classes"]
        self.family_session = onnx_session(model_dir / fam["onnx"], threads)

    def family(self, x: np.ndarray) -> list[str]:
        """Most likely of Benign + the 6 shared families. Unseen families (e.g. Portmap) get the nearest one."""
        p = self.family_session.run(["probabilities"], {self.input_name: np.ascontiguousarray(x, dtype=np.float32)})[0]
        return [self.family_classes[i] for i in p.argmax(axis=1)]

    def attack_probability(self, x: np.ndarray) -> np.ndarray:
        x = np.ascontiguousarray(x, dtype=np.float32)
        if x.ndim != 2 or x.shape[1] != len(self.features):
            raise ValueError(f"expected shape (n, {len(self.features)}), got {x.shape}")
        return self.session.run(["probabilities"], {self.input_name: x})[0][:, 1]

    def shap_values(self, x: np.ndarray) -> np.ndarray:
        """TreeSHAP values in log-odds, shape (n, features + 1); the last column is the bias."""
        return self.booster.predict(xgb.DMatrix(np.asarray(x, dtype=np.float32)), pred_contribs=True)

    def explain(self, row: np.ndarray, top_k: int = 5) -> list[dict]:
        """Top-k features pushing one flow's verdict, largest absolute SHAP value first."""
        contrib = self.shap_values(row.reshape(1, -1))[0, :-1]
        order = np.argsort(-np.abs(contrib))[:top_k]
        return [
            {"feature": self.features[i], "value": float(row[i]), "shap_log_odds": float(contrib[i])}
            for i in order
        ]
