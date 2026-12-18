import joblib, pandas as pd
from ml.features import extract_url_features
from pathlib import Path

bundle = joblib.load(Path("ml/artifacts/v0.4.3/model.joblib"))
feature_cols = bundle["feature_columns"]
model = bundle["model"]

print("Feature columns:", feature_cols)

test_urls = [
    ("https://www.google.com/", "safe"),
    ("https://drive.google.com/", "safe"),
    ("https://www.kaggle.com/datasets/test", "safe"),
    ("http://example.tk/", "suspicious"),
    ("https://example.com/", "safe"),
]

for url, expected in test_urls:
    feats = extract_url_features(url)
    row_data = {col: feats.get(col, 0) for col in feature_cols}
    row = pd.DataFrame([row_data])[feature_cols]
    probs = model.predict_proba(row)
    print(f"\nURL: {url}")
    print(f"  Features: url_len={feats['url_len']}, host_len={feats['host_len']}, suspicious_tld={feats['suspicious_tld']}, domain_in_trusted={feats['domain_in_trusted']}, brand_token_hits={feats['brand_token_hits']}")
    print(f"  Phishing prob: {probs[0, 1]:.6f}")
    print(f"  Expected: {expected}")
