# PhishGuard Project Memory

## Project Overview
PhishGuard is a phishing URL detection system with three main components:
- **Backend API** (`api/main.py`): FastAPI service on port 8000 with `/health` and `/v1/scan` endpoints
- **ML Model** (`ml/`): HistGradientBoostingClassifier with 18 URL features + heuristic fallback
- **Chrome Extension** (`extension/`): UI that connects to the API and displays verdicts

## Key Files and Structure
- `api/main.py` - FastAPI app, scan logic, thresholds (fixed: defaults now match metrics.json)
- `api/Dockerfile` - New: Docker configuration for API service
- `ml/features.py` - URL feature extraction (18 features), heuristic scoring
- `ml/train.py` - Training script with domain-grouped split
- `ml/artifacts/v0.3.1/` - Latest model (PR AUC 0.9986, ROC AUC 0.998)
- `extension/manifest.json` - Chrome extension manifest v3
- `extension/background.js` - Fetches from API, caches 5min
- `extension/popup.html/js` - UI popup

## Important Observations
- **Threshold fix**: `api/main.py` defaults updated from `BLOCK_THRESHOLD=0.8587`, `SUSPICIOUS_THRESHOLD=0.5582` to `0.3725`/`0.25` to match `ml/artifacts/v0.3.1/metrics.json`
- **Dockerfile added**: `api/Dockerfile` created to support `docker-compose.yml` (was referenced but missing)
- Model artifact path: `ml/artifacts/v0.3.1/model.joblib`
- Metrics path used by API: `ml/artifacts/v0.3.1/metrics.json`
- Raw training data: `raw.csv` (labeled URLs)
- Not a git repository

## API Endpoints
- `GET /health` - Returns status, model mode, thresholds, artifact path
- `POST /v1/scan` - Scans a URL, returns verdict, risk_score, reasons, model_version, latency_ms
