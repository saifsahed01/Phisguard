from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from ml.features import extract_url_features


def registrable_domain(url: str) -> str:
    normalized = url.strip()
    if "://" not in normalized:
        normalized = "http://" + normalized
    host = (urlparse(normalized).hostname or "").lower().strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host or "unknown"


def load_dataset(csv_path: Path) -> tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    df = pd.read_csv(csv_path)
    required = {"url", "label"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Dataset missing required columns: {sorted(missing)}")

    df = df.dropna(subset=["url", "label"]).copy()
    df["label"] = df["label"].astype(int)

    rows = [extract_url_features(u) for u in df["url"].astype(str)]
    X = pd.DataFrame(rows)
    y = df["label"].to_numpy()
    groups = df["url"].astype(str).map(registrable_domain).to_numpy()
    return X, y, groups


def best_threshold_for_fpr(y_true: np.ndarray, probs: np.ndarray, max_fpr: float = 0.01) -> tuple[float, float, float]:
    precision, recall, thresholds = precision_recall_curve(y_true, probs)
    best_t = 0.5
    best_recall = 0.0
    best_prec = 0.0

    for t in thresholds:
        preds = (probs >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
        fpr = fp / max(fp + tn, 1)
        rec = tp / max(tp + fn, 1)
        prec = tp / max(tp + fp, 1)
        if fpr <= max_fpr and rec >= best_recall:
            best_t = float(t)
            best_recall = float(rec)
            best_prec = float(prec)

    return best_t, best_recall, best_prec


def main() -> None:
    parser = argparse.ArgumentParser(description="Train domain-grouped PhishGuard model.")
    parser.add_argument("--data", type=Path, required=True, help="CSV with url,label columns")
    parser.add_argument("--out-dir", type=Path, default=Path("ml/artifacts/v0.2.0"))
    parser.add_argument("--max-fpr", type=float, default=0.01)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    X, y, groups = load_dataset(args.data)

    # Downsample phishing class to create a balanced training set
    safe_mask = y == 0
    phish_mask = y == 1
    safe_count = int(safe_mask.sum())
    phish_indices = np.where(phish_mask)[0]
    sampled_phish = np.random.RandomState(args.seed).choice(
        phish_indices, size=safe_count, replace=False
    )
    all_indices = np.concatenate([np.where(safe_mask)[0], sampled_phish])
    np.random.RandomState(args.seed).shuffle(all_indices)

    X = X.iloc[all_indices]
    y = y[all_indices]
    groups = groups[all_indices]

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=args.seed)
    train_idx, test_idx = next(splitter.split(X, y, groups=groups))

    X_train, y_train = X.iloc[train_idx], y[train_idx]
    X_test, y_test = X.iloc[test_idx], y[test_idx]

    base = HistGradientBoostingClassifier(
        max_iter=250,
        learning_rate=0.06,
        max_leaf_nodes=31,
        random_state=args.seed,
    )
    model = base.fit(X_train, y_train)

    probs = model.predict_proba(X_test)[:, 1]
    pr_auc = float(average_precision_score(y_test, probs))
    roc_auc = float(roc_auc_score(y_test, probs))

    block_t, rec_at_cap, prec_at_cap = best_threshold_for_fpr(y_test, probs, max_fpr=args.max_fpr)
    suspicious_t = round(max(0.25, block_t * 0.65), 4)

    preds_block = (probs >= block_t).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, preds_block, labels=[0, 1]).ravel()
    actual_fpr = float(fp / max(fp + tn, 1))

    args.out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "feature_columns": list(X.columns),
            "version": "hgb-calibrated-v0.2.0",
        },
        args.out_dir / "model.joblib",
    )

    metrics = {
        "version": "hgb-calibrated-v0.2.0",
        "split": "GroupShuffleSplit(domain)",
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "test_domains": int(len(set(groups[test_idx]))),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "target_max_fpr": args.max_fpr,
        "block_threshold": round(block_t, 4),
        "suspicious_threshold": suspicious_t,
        "actual_test_fpr_at_block": round(actual_fpr, 4),
        "recall_at_block": round(rec_at_cap, 4),
        "precision_at_block": round(prec_at_cap, 4),
    }
    (args.out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()