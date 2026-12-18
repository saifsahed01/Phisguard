from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml.features import extract_url_features

DEFAULT_PROBES = [
    ("https://accounts.google.com/ServiceLogin", 0),
    ("https://github.com/login", 0),
    ("https://www.cloudflare.com/en-gb/", 0),
    ("https://docs.python.org/3/library/urllib.parse.html", 0),
    ("http://192.168.1.1/login", 1),
    ("http://xn--pple-43d.com/auth", 1),
]


def percentile_ms(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    return round(float(np.percentile(values, q)), 3)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate PhishGuard model artifact.")
    parser.add_argument(
        "--model",
        type=Path,
        default=Path("ml/artifacts/v0.2.0/model.joblib"),
    )
    parser.add_argument("--data", type=Path, default=None, help="Optional CSV with url,label")
    parser.add_argument("--threshold", type=float, default=0.8587)
    parser.add_argument("--limit", type=int, default=5000)
    args = parser.parse_args()

    bundle = joblib.load(args.model)
    model = bundle["model"]
    cols: list[str] = bundle["feature_columns"]

    if args.data is not None:
        df = pd.read_csv(args.data).dropna(subset=["url", "label"]).head(args.limit)
        urls = df["url"].astype(str).tolist()
        y_true = df["label"].astype(int).to_numpy()
    else:
        urls = [u for u, _ in DEFAULT_PROBES]
        y_true = np.array([y for _, y in DEFAULT_PROBES], dtype=int)

    feats_rows = [extract_url_features(u) for u in urls]
    X = pd.DataFrame([{c: r.get(c, 0) for c in cols} for r in feats_rows])[cols]

    latencies_ms: list[float] = []
    probs = np.zeros(len(urls), dtype=float)
    for i in range(len(urls)):
        t0 = time.perf_counter()
        probs[i] = float(model.predict_proba(X.iloc[[i]])[0, 1])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    y_pred = (probs >= args.threshold).astype(int)
    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())

    fpr = fp / max(fp + tn, 1)
    recall = tp / max(tp + fn, 1)
    precision = tp / max(tp + fp, 1)

    report = {
        "model_version": bundle.get("version", "unknown"),
        "rows": len(urls),
        "threshold": args.threshold,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "fpr": round(fpr, 4),
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "latency_p50_ms": percentile_ms(latencies_ms, 50),
        "latency_p95_ms": percentile_ms(latencies_ms, 95),
    }
    print(json.dumps(report, indent=2))

    if args.data is None:
        for u, p, pred in zip(urls, probs, y_pred):
            print(f"{'BLOCK' if pred else 'ALLOW'}  prob={p:.4f}  {u}")


if __name__ == "__main__":
    main()