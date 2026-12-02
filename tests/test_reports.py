"""Regression gates on the committed, generated reports (CI has no dataset to regenerate them).

The reports come from scripts/train.py and scripts/benign_replay.py on the full dataset; these
tests stop a retrain or a policy change from silently weakening the published numbers.
"""

import json
from pathlib import Path

from ddosguard.features import MODEL_FEATURES

REPORTS = Path(__file__).parents[1] / "reports"
MODELS = Path(__file__).parents[1] / "models"


def load(name: str) -> dict:
    return json.loads((REPORTS / name).read_text("utf-8"))


def test_report_and_deployed_model_use_the_current_feature_set():
    assert load("evaluation.json")["setup"]["n_features"] == len(MODEL_FEATURES)
    assert json.loads((MODELS / "manifest.json").read_text("utf-8"))["features"] == list(MODEL_FEATURES)


def test_padding_robustness_stays_under_10_percent_degradation():
    assert load("evaluation.json")["padding_robustness"]["relative_degradation"] < 0.10


def test_cross_day_syn_detection_does_not_regress():
    syn_recall = load("evaluation.json")["binary"]["xgboost"]["all"]["recall_by_family"]["Syn"]
    assert syn_recall >= 0.90  # was 0.53 before v2.1 (36 features, no augmentation)


def test_benign_replay_made_zero_automated_blocks():
    r = load("benign_replay.json")
    assert r["benign_flows"] == 97_831
    assert all(s["automated_blocks"] == 0 for s in r["scenarios"])
