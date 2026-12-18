# PhishGuard – Real‑Time Phishing URL Detection  

**Version:** **v0.4.4** (2026‑12‑18)  

---  

## 📖 Overview  

**PhishGuard** is an open‑source, real‑time phishing URL detection system that protects users and web applications from malicious links. It combines a lightweight FastAPI backend with a powerful machine‑learning model (HistGradientBoosting) and a browser extension that warns users directly in their browser.

### What the project does  

| Component | Purpose |
|-----------|---------|
| **FastAPI backend** (`api/`) | Exposes two endpoints: <br>• `GET /health` – health check (model status, thresholds). <br>• `POST /v1/scan` – evaluates a URL and returns a verdict (`safe`, `suspicious`, `blocked`) together with a risk score, reasons, and model metadata. |
| **Machine‑learning model** (`ml/`) | A **HistGradientBoostingClassifier** trained on a large, imbalanced dataset of phishing URLs. The model extracts 18+ engineered features (URL length, host length, TLD, brand tokens, entropy, etc.) and learns to distinguish phishing from benign URLs. |
| **Trusted‑domain feature** | A curated list of high‑traffic, reputable domains (`TRUSTED_DOMAINS`) is extracted from each URL and fed to the model as a binary feature. This eliminates false positives on legitimate sites that contain “phishing” keywords in the URL path (e.g., Kaggle dataset URLs). |
| **Browser extension** (`extension/`) | A Chrome extension that automatically calls the backend, caches results for 5 minutes, and displays a coloured badge (green = safe, orange = suspicious, red = blocked) plus a popup with the verdict, risk score, and reasons. |
| **Docker support** | `docker-compose.yml` + `api/Dockerfile` let you run the whole stack in containers. |
| **CI/CD‑ready** | Dockerfile, `requirements.txt`, and a health‑check endpoint make the service ready for CI/CD pipelines. |

### Why PhishGuard matters  

- **Protects users** from malicious links on social media, email, forums, and other web platforms.  
- **Reduces phishing attacks** by flagging suspicious URLs before users click.  
- **Provides real‑time protection** without requiring browser extensions on every device (API can be used by any client).  
- **Open‑source & extensible** – anyone can audit, extend, or embed the system in other products.  

### What PhishGuard **does**  

| Action | Description |
|--------|-------------|
| **Detects** | Analyzes any URL (including long, encoded, or encoded‑URL‑encoded URLs). |
| **Classifies** | Returns one of three verdicts: **safe**, **suspicious**, **blocked**. |
| **Explains** | Returns a list of reasons (e.g., `suspicious_tld`, `ip_literal_host`, `brand_token_over_http`). |
| **Scores** | Returns a risk score (0 – 1.0) that can be used for additional policies. |
| **Caches** | Results are cached for 5 minutes to avoid repeated scans of the same URL. |
| **Extensible** | Add new features, retrain the model, or extend the trusted‑domain list without code changes. |

## 🏗️ Architecture Diagram  

The following diagram shows how data flows through the system:  

```mermaid
flowchart LR
    subgraph Client
        User[User]
        Browser[Browser Tab]
        Ext[Chrome Extension<br/>background.js + popup.js]
    end

    subgraph API["FastAPI Backend<br/>(api/main.py)"]
        Health[GET /health]
        Scan[POST /v1/scan]
    end

    subgraph ML["ML Model<br/>(ml/features.py + model.joblib)"]
        Features[extract_url_features]
        Model[HistGradientBoostingClassifier<br/>+ CalibratedClassifierCV]
    end

    User --> Browser
    Browser -->|Navigation| Ext
    Ext -->|POST /v1/scan| Scan
    Scan --> Features
    Features --> Model
    Model -->|prob / verdict| Scan
    Scan -->|verdict, risk_score,<br/>reasons, latency_ms| Ext
    Ext -->|Badge + Popup| Browser
    Health -.->|Health check| Scan

    style Ext fill:#e1f5fe,stroke:#01579b,stroke-width:2px
    style Scan fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    style Model fill:#fff3e0,stroke:#ef6c00,stroke-width:2px
```

## 🔧 Class Diagram  

```mermaid
classDiagram
    class FastAPIApp {
        +app: FastAPI
        +MODEL_BUNDLE: dict | None
        +ACTIVE_ARTIFACT_PATH: Path
        +BLOCK_THRESHOLD: float
        +SUSPICIOUS_THRESHOLD: float
        +health(): dict
        +scan_url(payload: ScanRequest): ScanResponse
    }

    class ScanRequest {
        +url: str
    }

    class ScanResponse {
        +verdict: str
        +risk_score: float
        +reasons: list[str]
        +model_version: str
        +latency_ms: float
    }

    class FeatureExtractor {
        +extract_url_features(url: str): dict[str, float|int|bool]
        +score_heuristic_baseline(url: str): tuple[float, list[str], dict]
    }

    class MLModel {
        +model: HistGradientBoostingClassifier
        +feature_columns: list[str]
        +version: str
        +predict_proba(row): float
    }

    class BackgroundScript {
        +cache: Map<string, any>
        +scanUrl(url: string): Promise<object>
        +handleNavigation(tabId: number, url: string): void
        +setBadge(tabId: number, verdict: string): void
    }

    class PopupUI {
        +render(result: object): void
    }

    FastAPIApp --> ScanRequest : receives
    FastAPIApp --> ScanResponse : returns
    FastAPIApp --> FeatureExtractor : calls
    FeatureExtractor --> MLModel : uses features
    BackgroundScript --> FastAPIApp : HTTP POST /v1/scan
    PopupUI --> BackgroundScript : queries cache

    style FastAPIApp fill:#e1f5fe,stroke:#01579b,stroke-width:2px
    style MLModel fill:#fff3e0,stroke:#ef6c00,stroke-width:2px
    style BackgroundScript fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
```

### What PhishGuard **doesn’t** do  

* It does **not** inspect the content of the URL after the request is made (no sandbox).  
* It does **not** protect against drive‑by downloads that exploit browser vulnerabilities.  
* It is **not** a substitute for network‑level security controls (firewalls, DNS filtering, etc.).  

### How to use PhishGuard  

#### 1️⃣  Install the backend (Python)  

```bash
# Clone the repo (if you haven’t already)
git clone https://github.com/saifsahed01/Phisguard.git
cd PhishGuard

# Create a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

> **Note:** The `requirements.txt` file is included in the repository and contains the exact versions used during development.

#### 2️⃣  Install the Chrome extension (optional but recommended)

1. Open Chrome → `chrome://extensions/`.  
2. Enable **Developer mode** (toggle in the top‑right).  
2. Click **Load unpacked** → select the `extension/` folder.  
3. The extension will automatically request permission to read the URL of the current tab.  

The extension will now:
* Call the local API (`http://127.0.0.1:8000/v1/scan`) whenever you navigate to a new URL.  
* Show a coloured badge in the address bar (green = safe, orange = suspicious, red = blocked).  
* Open a popup with the verdict, risk score, and reasons when you click the badge.

#### 3️⃣  Run the backend locally (Docker or plain Python)

**Option A – Docker (recommended for reproducibility)**  

```bash
# From the project root
docker compose up --build
```

The compose file will:
* Build the FastAPI container (`api/Dockerfile`)  
* Expose port **8000**  
* Mount the `ml/artifacts` directory so the model persists between restarts.

**Option B – Plain Python** (useful for quick testing)

```bash
# Activate the virtual environment
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# Install the backend dependencies (if not already done)
pip install -r requirements.txt

# Start the API server
uvicorn api.main:app --host 0.0.0.0 --port 8000
```

The API will be reachable at **http://127.0.0.1:8000**.  

**Health check** (quick verification):  

```bash
curl http://127.0.0.1:8000/health
```

You should see a JSON response similar to:

```json
{
  "status": "ok",
  "model": "hgb-calibrated-v0.2.0",
  "artifact_loaded": true,
  "artifact_path": "F:/My Projects/Phisguard/ml/artifacts/v0.4.2/model.joblib",
  "block_threshold": 0.7461,
  "suspicious_threshold": 0.485
}
```

**Testing the API** (quick `curl` examples):

```bash
# Safe URL – should return "safe"
curl -X POST http://127.0.0.1:8000/v1/scan \
     -H "Content-Type: application/json" \
     -d '{"url":"https://www.google.com/"}'

# Suspicious TLD (e.g., .tk) – should be flagged as suspicious
curl -X POST http://127.0.0.1:8000/v1/scan \
     -H "Content-Type: application/json" \
     -d '{"url":"http://example.tk/"}'
```

### 📚 API Specification  

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Returns status, model version, artifact path, and current thresholds. |
| `POST` | `/v1/scan` | **Body:** `{ "url": "https://example.com/" }` <br> **Response:** <br>```json { "verdict": "safe|suspicious|blocked", "risk_score": 0.0‑1.0, "reasons": ["reason1","reason2"], "model_version": "hgb-calibrated-v0.2.0", "latency_ms": 12.3 } ``` |

**Verdict meanings**

| Verdict | Meaning |
|---------|---------|
| `safe` | URL is considered benign. No phishing indicators detected. |
| `suspicious` | URL shows signs of possible phishing (e.g., suspicious TLD, IP host). Human review recommended. |
| `blocked` | URL is considered high‑risk and should be blocked. |

### 📦 How to test the system locally  

1. **Start the backend** (Docker or `uvicorn`).  
2. **Start the Chrome extension** (load unpacked in Chrome).  
3. **Visit a URL** – the badge in the address bar updates instantly.  
4. **Open the extension popup** to see the verdict, risk score, and reasons.  

### 📦 Development & Contributing  

1. **Clone the repo**  

   ```bash
   git clone https://github.com/saifsahed01/Phisguard.git
   cd PhishGuard
   ```

2. **Create a virtual environment** (recommended)  

   ```bash
   python -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   ```

3. **Install dependencies**  

   ```bash
   pip install -r requirements.txt
   ```

4. **Run tests** (optional, requires `pytest`):  

   ```bash
   pip install pytest
   pytest -q
   ```


### 📦 Versioning & Change Log  

| Version | Date       | Highlights |
|---------|----------|------------|
| **v0.4.0** | 2026‑12‑18 | Initial public release – basic API, basic model, basic extension. |
| **v0.4.2** | 2026‑12‑18 | Added trusted‑domain feature (`domain_in_trusted`) and fixed registrable‑domain extraction. |
| **v0.4.3** | 2026‑12‑18 | Fixed threshold handling, added Dockerfile, improved model training (class‑weight, balanced down‑sampling). |
| **v0.4.4** (current) | 2026‑12‑18 | Added `domain_in_trusted` feature extraction, retrained model with balanced data, updated API to use trusted‑domain list, added `requirements.txt`, added health‑check endpoint, added Docker support. |

### 📜 License

This project is licensed under the [MIT License](LICENSE).


