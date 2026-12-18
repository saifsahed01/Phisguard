from __future__ import annotations

import json
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal, Set

import joblib
import pandas as pd
from fastapi import FastAPI
from pydantic import BaseModel, Field

from ml.features import score_heuristic_baseline

logger = logging.getLogger("phishguard.api")

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARTIFACT_PATH = REPO_ROOT / "ml" / "artifacts" / "v0.4.3" / "model.joblib"
DEFAULT_METRICS_PATH = REPO_ROOT / "ml" / "artifacts" / "v0.4.3" / "metrics.json"

DEFAULT_BLOCK_THRESHOLD = 0.8587
DEFAULT_SUSPICIOUS_THRESHOLD = 0.5582

Verdict = Literal["safe", "suspicious", "blocked"]

# Known trusted domains exempt from ML-based blocking.
# Path-level lexical anomalies on these domains (e.g. Kaggle dataset about
# phishing URLs) are treated as false positives from the ML model.
TRUSTED_DOMAINS: Set[str] = {
    "google.com", "www.google.com",
    "github.com", "www.github.com",
    "microsoft.com", "www.microsoft.com",
    "apple.com", "www.apple.com",
    "amazon.com", "www.amazon.com",
    "facebook.com", "www.facebook.com",
    "twitter.com", "www.twitter.com",
    "linkedin.com", "www.linkedin.com",
    "kaggle.com", "www.kaggle.com",
    "wikipedia.org", "www.wikipedia.org",
    "stackoverflow.com", "www.stackoverflow.com",
}


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class ScanResponse(BaseModel):
    verdict: Verdict
    risk_score: float
    reasons: list[str]
    model_version: str
    latency_ms: float


MODEL_BUNDLE: dict[str, Any] | None = None
ACTIVE_ARTIFACT_PATH: Path = DEFAULT_ARTIFACT_PATH
BLOCK_THRESHOLD: float = DEFAULT_BLOCK_THRESHOLD
SUSPICIOUS_THRESHOLD: float = DEFAULT_SUSPICIOUS_THRESHOLD


def _load_thresholds() -> tuple[float, float]:
    block_t = DEFAULT_BLOCK_THRESHOLD
    susp_t = DEFAULT_SUSPICIOUS_THRESHOLD
    if DEFAULT_METRICS_PATH.exists():
        try:
            data = json.loads(DEFAULT_METRICS_PATH.read_text(encoding="utf-8"))
            block_t = float(data.get("block_threshold", block_t))
            susp_t = float(data.get("suspicious_threshold", susp_t))
        except Exception as exc:
            logger.warning("Failed to read metrics.json thresholds (%s); using defaults", exc)
    return block_t, susp_t


def _load_artifact(artifact_path: Path) -> dict[str, Any] | None:
    if not artifact_path.exists():
        logger.warning("Model artifact not found at %s; using heuristic fallback", artifact_path)
        return None
    try:
        bundle = joblib.load(artifact_path)
        if not isinstance(bundle, dict) or "model" not in bundle or "feature_columns" not in bundle:
            logger.warning("Invalid artifact schema at %s; using heuristic fallback", artifact_path)
            return None
        return bundle
    except Exception as exc:
        logger.exception("Failed to load model artifact (%s); using heuristic fallback", exc)
        return None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global MODEL_BUNDLE, ACTIVE_ARTIFACT_PATH, BLOCK_THRESHOLD, SUSPICIOUS_THRESHOLD
    import os

    override = os.getenv("PHISHGUARD_MODEL_PATH")
    ACTIVE_ARTIFACT_PATH = Path(override).expanduser().resolve() if override else DEFAULT_ARTIFACT_PATH
    BLOCK_THRESHOLD, SUSPICIOUS_THRESHOLD = _load_thresholds()
    MODEL_BUNDLE = _load_artifact(ACTIVE_ARTIFACT_PATH)
    yield
    MODEL_BUNDLE = None


app = FastAPI(title="PhishGuard API", version="0.2.0", lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, Any]:
    mode = str(MODEL_BUNDLE.get("version", "hgb-calibrated-v0.2.0")) if MODEL_BUNDLE else "heuristic-baseline-v0.1.1"
    return {
        "status": "ok",
        "model": mode,
        "artifact_loaded": MODEL_BUNDLE is not None,
        "artifact_path": str(ACTIVE_ARTIFACT_PATH),
        "block_threshold": BLOCK_THRESHOLD,
        "suspicious_threshold": SUSPICIOUS_THRESHOLD,
    }


def _registrable_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


@app.post("/v1/scan", response_model=ScanResponse)
def scan_url(payload: ScanRequest) -> ScanResponse:
    start = time.perf_counter()
    heuristic_score, reasons, feats = score_heuristic_baseline(payload.url)

    if MODEL_BUNDLE is not None:
        cols: list[str] = MODEL_BUNDLE["feature_columns"]
        row = pd.DataFrame([{col: feats.get(col, 0) for col in cols}])[cols]
        prob = float(MODEL_BUNDLE["model"].predict_proba(row)[0, 1])

        # Trusted domain override: known legitimate domains are never blocked,
        # even if the ML model flags path-level lexical anomalies (e.g. Kaggle
        # dataset about phishing URLs, Google Drive folder links).
        host = payload.url.split("://", 1)[-1].split("/")[0].lower()
        registrable = _registrable_domain(host)
        is_trusted = registrable in TRUSTED_DOMAINS

        if prob >= BLOCK_THRESHOLD and not is_trusted:
            verdict: Verdict = "blocked"
        elif prob >= SUSPICIOUS_THRESHOLD and not is_trusted:
            verdict = "suspicious"
        else:
            verdict = "safe"

        if verdict != "safe" and not reasons:
            reasons = ["ml_lexical_anomaly"]

        model_version = str(MODEL_BUNDLE.get("version", "hgb-calibrated-v0.2.0"))
        risk_score = round(prob, 4)
        if is_trusted:
            risk_score = 0.0
    else:
        if heuristic_score >= 0.70:
            verdict = "blocked"
        elif heuristic_score >= 0.35:
            verdict = "suspicious"
        else:
            verdict = "safe"

        model_version = "heuristic-baseline-v0.1.1"
        risk_score = round(heuristic_score, 4)

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    return ScanResponse(
        verdict=verdict,
        risk_score=risk_score,
        reasons=reasons,
        model_version=model_version,
        latency_ms=latency_ms,
    )