"""Cross-day training and evaluation: train on CIC day 01-12, test on day 03-11.

(a) Binary Benign vs DDoS. Trained on every 01-12 flow, tested on every 03-11 flow,
    including Portmap, which never appears in training. Portmap recall is reported separately.
(b) Family classifier over Benign + the 6 shared families. Tested on the 03-11 flows of
    those classes (Portmap excluded, since it has no class).

Each evaluation runs twice: on all test rows, and with the 03-11 rows removed whose full
77-column feature vector also occurs in 01-12.

Training data is augmented: every 01-12 flow (benign and attack alike, so padding carries no
label signal) gets AUG_COPIES padded copies, each with a random 0-256 B added to each forward packet
(ddosguard.augment.pad, capped at the MTU payload). The test day is never augmented; padding
robustness is measured separately (recall at +100 B vs +0 B on real 03-11 attacks).

Hyperparameters are fixed in this file and were not tuned on day 03-11. XGBoost is the
deployed model because it has an ONNX export path and exact TreeSHAP, not because of its
test score. The other models are baselines.

Writes models/ (JSON + ONNX + manifest.json with SHA-256) and reports/evaluation.{json,md}.
Usage: python scripts/train.py [--seed 42]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import time
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

import numpy as np
import onnx
import onnxruntime
import pandas as pd
import sklearn
import xgboost as xgb
from onnxmltools import convert_xgboost
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight

from ddosguard.augment import pad
from ddosguard.data import SHARED_FAMILIES, feature_columns, load_day, row_hashes
from ddosguard.features import MODEL_FEATURES, model_matrix
from ddosguard.model import onnx_session, write_manifest

FAMILY_CLASSES = ("Benign", *SHARED_FAMILIES)
THRESHOLD = 0.5
PAD_AUGMENT_MAX = 256
AUG_COPIES = 2  # chosen by scripts/ablation.py: 1 copy degraded 10.6% at +100 B, 2 copies 9.7%
PAD_EVAL = 100
ONNX_OPSET = 15


def signed_log1p(x):
    return np.sign(x) * np.log1p(np.abs(x))


def make_models(n_classes: int, seed: int) -> dict:
    xgb_params = dict(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist", random_state=seed, n_jobs=-1)
    if n_classes > 2:
        xgb_params["objective"] = "multi:softprob"
    return {
        "logistic_regression": Pipeline([
            ("log", FunctionTransformer(signed_log1p)),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(max_iter=3000)),
        ]),
        "random_forest": RandomForestClassifier(n_estimators=200, min_samples_leaf=2, n_jobs=-1, random_state=seed),
        "xgboost": xgb.XGBClassifier(**xgb_params),
    }


def fit(model, x, y) -> float:
    w = compute_sample_weight("balanced", y)  # both tasks are imbalanced; weight classes equally
    t = time.perf_counter()
    if isinstance(model, Pipeline):
        model.fit(x, y, clf__sample_weight=w)
    else:
        model.fit(x, y, sample_weight=w)
    return round(time.perf_counter() - t, 2)


def binary_metrics(y: np.ndarray, p: np.ndarray, families: np.ndarray) -> dict:
    pred = p >= THRESHOLD
    prec, rec, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[False, True]).ravel()
    by_family = {f: round(float(pred[families == f].mean()), 4) for f in sorted(set(families) - {"Benign"})}
    return {
        "n": int(len(y)), "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
        "roc_auc": round(roc_auc_score(y, p), 4), "pr_auc": round(average_precision_score(y, p), 4),
        "benign_fpr": round(fp / (fp + tn), 4), "portmap_recall": by_family.get("Portmap"),
        "portmap_n": int((families == "Portmap").sum()),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "recall_by_family": by_family,
    }


def family_metrics(y: np.ndarray, pred: np.ndarray) -> dict:
    k = len(FAMILY_CLASSES)
    cm = confusion_matrix(y, pred, labels=range(k))
    total = cm.sum()
    per_class = {}
    for i, name in enumerate(FAMILY_CLASSES):
        tp = cm[i, i]
        fp, fn = cm[:, i].sum() - tp, cm[i, :].sum() - tp
        tn = total - tp - fp - fn
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[name] = {
            "support": int(cm[i, :].sum()), "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4), "fpr": round(fp / (fp + tn), 4),
        }
    attack_f1 = [per_class[f]["f1"] for f in SHARED_FAMILIES]
    return {
        "n": int(total), "macro_f1_attack_families": round(float(np.mean(attack_f1)), 4),
        "macro_f1_all": round(float(np.mean([c["f1"] for c in per_class.values()])), 4),
        "per_class": per_class, "confusion": {"labels": list(FAMILY_CLASSES), "matrix": cm.tolist()},
    }


def export_onnx(model: xgb.XGBClassifier, x_check: np.ndarray, path: Path) -> float:
    """Write the ONNX model and return the max |p_onnx - p_xgboost| over x_check."""
    proto = convert_xgboost(model, initial_types=[("input", FloatTensorType([None, x_check.shape[1]]))], target_opset=ONNX_OPSET)
    onnx.checker.check_model(proto)
    path.write_bytes(proto.SerializeToString())
    p_onnx = onnx_session(path, threads=0).run(["probabilities"], {"input": x_check})[0]
    diff = float(np.abs(p_onnx - model.predict_proba(x_check)).max())
    if diff > 1e-4:
        raise SystemExit(f"ONNX parity failed for {path.name}: max diff {diff}")
    return diff


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--models", type=Path, default=Path("models"))
    ap.add_argument("--reports", type=Path, default=Path("reports"))
    args = ap.parse_args()
    args.models.mkdir(exist_ok=True)
    args.reports.mkdir(exist_ok=True)

    train, test = load_day("01-12"), load_day("03-11")
    rng = np.random.default_rng(args.seed)
    copies = [model_matrix(pad(train, rng.integers(0, PAD_AUGMENT_MAX + 1, len(train)))) for _ in range(AUG_COPIES)]
    x_tr = np.vstack([model_matrix(train), *copies])
    x_te = model_matrix(test)
    fam_tr = np.concatenate([train["family"].to_numpy()] * (AUG_COPIES + 1))
    fam_te = test["family"].to_numpy()
    raw_cols = feature_columns(train)
    overlap = np.isin(row_hashes(test, raw_cols), row_hashes(train, raw_cols))
    overlap_model_space = np.isin(row_hashes(pd.DataFrame(x_te), list(range(x_te.shape[1]))),
                                  row_hashes(pd.DataFrame(x_tr[:len(train)]), list(range(x_tr.shape[1]))))
    variants = {"all": np.ones(len(test), bool), "no_overlap": ~overlap}

    report = {
        "setup": {
            "train_day": "01-12", "test_day": "03-11", "seed": args.seed, "threshold": THRESHOLD,
            "n_features": len(MODEL_FEATURES), "train_rows": len(train), "test_rows": len(test),
            "train_rows_after_padding_augmentation": len(x_tr), "pad_augment_max_bytes": PAD_AUGMENT_MAX,
            "test_rows_overlapping_train_77_columns": int(overlap.sum()),
            "test_rows_overlapping_train_model_features": int(overlap_model_space.sum()),
        },
        "binary": {}, "family": {}, "fit_seconds": {"binary": {}, "family": {}},
    }

    # (a) Binary
    y_tr, y_te = np.concatenate([train["is_attack"].to_numpy()] * (AUG_COPIES + 1)), test["is_attack"].to_numpy()
    binary_models = make_models(2, args.seed)
    for name, model in binary_models.items():
        report["fit_seconds"]["binary"][name] = fit(model, x_tr, y_tr)
        p = model.predict_proba(x_te)[:, 1]
        report["binary"][name] = {v: binary_metrics(y_te[m], p[m], fam_te[m]) for v, m in variants.items()}
        print(f"binary {name}: {report['binary'][name]['all']['f1']} F1, Portmap recall {report['binary'][name]['all']['portmap_recall']}")

    # (b) Family
    cls_index = {c: i for i, c in enumerate(FAMILY_CLASSES)}
    tr_mask, te_mask = np.isin(fam_tr, FAMILY_CLASSES), np.isin(fam_te, FAMILY_CLASSES)
    yf_tr = np.array([cls_index[f] for f in fam_tr[tr_mask]])
    yf_te = np.array([cls_index[f] for f in fam_te[te_mask]])
    family_models = make_models(len(FAMILY_CLASSES), args.seed)
    for name, model in family_models.items():
        report["fit_seconds"]["family"][name] = fit(model, x_tr[tr_mask], yf_tr)
        pred = model.predict(x_te[te_mask])
        report["family"][name] = {v: family_metrics(yf_te[m[te_mask]], pred[m[te_mask]]) for v, m in variants.items()}
        print(f"family {name}: macro F1 (attack families) {report['family'][name]['all']['macro_f1_attack_families']}")

    # Deployed artifacts: XGBoost only
    bin_xgb, fam_xgb = binary_models["xgboost"], family_models["xgboost"]
    bin_xgb.save_model(args.models / "binary_xgb.json")
    parity = {
        "binary": export_onnx(bin_xgb, x_te, args.models / "binary_xgb.onnx"),
        "family": export_onnx(fam_xgb, x_te[te_mask], args.models / "family_xgb.onnx"),
    }

    # Padding robustness of the deployed model on real 03-11 attack flows
    attacks = test[test["is_attack"].to_numpy()]
    r0 = float((bin_xgb.predict_proba(model_matrix(attacks))[:, 1] >= THRESHOLD).mean())
    r_pad = float((bin_xgb.predict_proba(model_matrix(pad(attacks, PAD_EVAL)))[:, 1] >= THRESHOLD).mean())
    report["padding_robustness"] = {"pad_bytes": PAD_EVAL, "recall_unpadded": round(r0, 4), "recall_padded": round(r_pad, 4),
                                    "relative_degradation": round((r0 - r_pad) / r0, 4) if r0 else None}

    # Global SHAP importance (TreeSHAP, log-odds) on a random sample of test flows
    sample = x_te[rng.choice(len(x_te), size=min(5000, len(x_te)), replace=False)]
    contrib = bin_xgb.get_booster().predict(xgb.DMatrix(sample), pred_contribs=True)[:, :-1]
    mean_abs = np.abs(contrib).mean(axis=0)
    report["shap_global_top15"] = [
        {"feature": MODEL_FEATURES[i], "mean_abs_shap": round(float(mean_abs[i]), 4)} for i in np.argsort(-mean_abs)[:15]
    ]
    report["onnx_parity_max_abs_diff"] = parity

    data_manifest = resources.files("ddosguard").joinpath("data_manifest.json").read_bytes()
    write_manifest(args.models, ["binary_xgb.json", "binary_xgb.onnx", "family_xgb.onnx"], {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "features": list(MODEL_FEATURES),
        "binary": {"xgboost_json": "binary_xgb.json", "onnx": "binary_xgb.onnx", "threshold": THRESHOLD},
        "family": {"onnx": "family_xgb.onnx", "classes": list(FAMILY_CLASSES)},
        "training": {"train_day": "01-12", "seed": args.seed, "data_manifest_sha256": hashlib.sha256(data_manifest).hexdigest(),
                     "xgboost_params": bin_xgb.get_params() | {"missing": None}},
        "onnx_opset": ONNX_OPSET, "onnx_parity_max_abs_diff": parity,
        "versions": {"python": platform.python_version(), "xgboost": xgb.__version__, "scikit-learn": sklearn.__version__,
                     "onnx": onnx.__version__, "onnxruntime": onnxruntime.__version__, "numpy": np.__version__},
    })

    (args.reports / "evaluation.json").write_text(json.dumps(report, indent=2), "utf-8")
    md = to_markdown(report)
    (args.reports / "evaluation.md").write_text(md, "utf-8")
    print(md)


def to_markdown(r: dict) -> str:
    s = r["setup"]
    out = [
        "# Cross-day evaluation (generated by scripts/train.py)", "",
        f"Train day {s['train_day']} ({s['train_rows']} flows), test day {s['test_day']} ({s['test_rows']} flows). "
        f"{s['n_features']} features recomputable from packets (ddosguard.flows). Threshold {s['threshold']}. Seed {s['seed']}.",
        f"`no_overlap` removes {s['test_rows_overlapping_train_77_columns']} test rows whose full 77-column vector occurs in training. "
        f"In the model's {s['n_features']}-feature space, {s['test_rows_overlapping_train_model_features']} test rows occur in training.",
        "", "## (a) Binary detection, all 03-11 flows (Portmap unseen in training)", "",
        "| Model | Variant | Precision | Recall | F1 | ROC-AUC | PR-AUC | Benign FPR | Portmap recall |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, by_v in r["binary"].items():
        for v, m in by_v.items():
            out.append(f"| {name} | {v} | {m['precision']} | {m['recall']} | {m['f1']} | {m['roc_auc']} | {m['pr_auc']} | {m['benign_fpr']} | {m['portmap_recall']} (n={m['portmap_n']}) |")
    xb = r["binary"]["xgboost"]
    out += ["", "Recall per attack family, XGBoost:", "", "| Family | all | no_overlap |", "|---|---:|---:|"]
    for fam, val in xb["all"]["recall_by_family"].items():
        out.append(f"| {fam} | {val} | {xb['no_overlap']['recall_by_family'].get(fam)} |")
    c = xb["all"]["confusion"]
    out += ["", f"XGBoost confusion (all): TN {c['tn']}, FP {c['fp']}, FN {c['fn']}, TP {c['tp']}.", ""]

    out += ["## (b) Family classification, Benign + 6 shared families", "",
            "| Model | Variant | Macro F1 (6 attack families) | Macro F1 (all 7) |", "|---|---|---:|---:|"]
    for name, by_v in r["family"].items():
        for v, m in by_v.items():
            out.append(f"| {name} | {v} | {m['macro_f1_attack_families']} | {m['macro_f1_all']} |")
    for v in ("all", "no_overlap"):
        m = r["family"]["xgboost"][v]
        out += ["", f"XGBoost per class ({v}):", "", "| Class | Support | Precision | Recall | F1 | FPR |", "|---|---:|---:|---:|---:|---:|"]
        for cls, pc in m["per_class"].items():
            out.append(f"| {cls} | {pc['support']} | {pc['precision']} | {pc['recall']} | {pc['f1']} | {pc['fpr']} |")
    cm = r["family"]["xgboost"]["all"]["confusion"]
    out += ["", "XGBoost family confusion matrix (all; rows = true, columns = predicted):", "",
            "| true \\ pred | " + " | ".join(cm["labels"]) + " |", "|---|" + "---:|" * len(cm["labels"])]
    for label, row in zip(cm["labels"], cm["matrix"]):
        out.append(f"| {label} | " + " | ".join(str(v) for v in row) + " |")

    out += ["", "## Global SHAP importance (binary XGBoost, mean |SHAP| in log-odds, 5000 test flows)", "",
            "| Feature | Mean abs SHAP |", "|---|---:|"]
    out += [f"| {x['feature']} | {x['mean_abs_shap']} |" for x in r["shap_global_top15"]]
    pr = r["padding_robustness"]
    out += ["", "## Padding robustness (deployed XGBoost, real 03-11 attack flows)", "",
            f"Recall {pr['recall_unpadded']} unpadded, {pr['recall_padded']} with +{pr['pad_bytes']} B per forward packet: "
            f"relative degradation {pr['relative_degradation']:.2%}. Training used padding augmentation of 0-{s['pad_augment_max_bytes']} B "
            f"({s['train_rows_after_padding_augmentation']} training rows)."]
    out += ["", f"ONNX parity, max abs probability difference vs XGBoost: {r['onnx_parity_max_abs_diff']}",
            f"Fit seconds: {r['fit_seconds']}", ""]
    return "\n".join(out)


if __name__ == "__main__":
    main()
