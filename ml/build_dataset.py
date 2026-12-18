from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

HARD_NEGATIVE_BENIGN_URLS = [
    "https://accounts.google.com/ServiceLogin",
    "https://myaccount.google.com/?utm_source=OGB&tab=rk",
    "https://github.com/login",
    "https://github.com/features/actions",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://login.microsoftonline.com/",
    "https://support.apple.com/en-us/102656",
    "https://www.cloudflare.com/learning/security/threats/what-is-phishing/",
    "https://stackoverflow.com/questions/tagged/python",
]


def normalize_url(raw: str) -> str:
    url = raw.strip()
    if not url:
        return ""
    if "://" not in url:
        url = f"https://{url}"
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    scheme = (parsed.scheme or "https").lower()
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    port = f":{parsed.port}" if parsed.port else ""
    return f"{scheme}://{host}{port}{path}{query}"


def detect_columns(df: pd.DataFrame) -> tuple[str, str]:
    url_candidates = ["url", "urls", "link", "domain", "URI"]
    label_candidates = ["label", "labels", "target", "class", "is_phishing", "status"]

    url_col = next((c for c in url_candidates if c in df.columns), None)
    label_col = next((c for c in label_candidates if c in df.columns), None)
    if not url_col or not label_col:
        raise ValueError(f"Could not auto-detect url/label columns from: {df.columns.tolist()}")
    return url_col, label_col


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize raw.csv into leak-free urls.csv")
    parser.add_argument("--input", type=Path, default=Path("raw.csv"))
    parser.add_argument("--output", type=Path, default=Path("urls.csv"))
    parser.add_argument("--invert-labels", action="store_true", help="Flip 0<->1 if inverted in raw.csv")
    parser.add_argument("--max-per-class", type=int, default=50000)
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    url_col, label_col = detect_columns(df)

    work = pd.DataFrame({
        "url": df[url_col].astype(str).map(normalize_url),
        "label": pd.to_numeric(df[label_col], errors="coerce"),
    }).dropna(subset=["label"])

    work = work[work["url"] != ""]
    work["label"] = work["label"].astype(int)

    if args.invert_labels:
        work["label"] = 1 - work["label"]

    extras = pd.DataFrame({"url": [normalize_url(u) for u in HARD_NEGATIVE_BENIGN_URLS], "label": 0})
    work = pd.concat([work, extras], ignore_index=True)

    work = work.drop_duplicates(subset=["url"]).reset_index(drop=True)

    # Cap each class to prevent extreme skew while keeping maximum balanced rows
    benign = work[work["label"] == 0]
    phish = work[work["label"] == 1]
    target_n = min(len(benign), len(phish), args.max_per_class)
    if target_n == 0:
        raise RuntimeError(f"One class is empty after filtering (benign={len(benign)}, phish={len(phish)})")

    balanced = pd.concat([
        benign.sample(n=target_n, random_state=42),
        phish.sample(n=target_n, random_state=42),
    ], ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)

    balanced.to_csv(args.output, index=False)

    s = balanced["url"]
    print(f"Saved {len(balanced)} rows to {args.output}")
    print(balanced["label"].value_counts().to_dict())
    print("has_scheme crosstab:")
    print(pd.crosstab(balanced["label"], s.str.contains("://")))
    print("has_path crosstab:")
    print(pd.crosstab(balanced["label"], s.str.replace(r"^https?://[^/]+", "", regex=True).str.len() > 1))


if __name__ == "__main__":
    main()