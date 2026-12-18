from __future__ import annotations

import argparse
import io
import zipfile
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd
import requests

TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
BENIGN_PATHS = [
    "/",
    "/login",
    "/signin",
    "/account",
    "/docs",
    "/support",
    "/about",
    "/pricing",
    "/search?q=python",
    "/en-us/docs",
]
HARD_NEGATIVE_BENIGN_URLS = [
    "https://accounts.google.com/ServiceLogin",
    "https://accounts.google.com/",
    "https://github.com/login",
    "https://login.microsoftonline.com/",
    "https://www.paypal.com/signin",
    "https://docs.python.org/3/",
    "https://en.wikipedia.org/wiki/Phishing",
]


def normalize_url(raw: str) -> str:
    url = str(raw or "").strip()
    if not url or url.startswith("#"):
        return ""
    if "://" not in url:
        url = f"https://{url}"
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return ""
    scheme = (parsed.scheme or "https").lower()
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    port = f":{parsed.port}" if parsed.port else ""
    return f"{scheme}://{host}{port}{path}{query}"


def has_real_path(url: str) -> bool:
    parsed = urlparse(url)
    return bool(parsed.path and parsed.path != "/") or bool(parsed.query)


def fetch_tranco_expanded(limit_domains: int = 15000) -> pd.DataFrame:
    resp = requests.get(TRANCO_ZIP_URL, timeout=60)
    resp.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        name = zf.namelist()[0]
        df = pd.read_csv(zf.open(name), names=["rank", "domain"], header=None)

    domains = df["domain"].dropna().astype(str).head(limit_domains).tolist()
    rows: list[dict[str, object]] = []
    for i, dom in enumerate(domains):
        dom = dom.strip().lower()
        # Keep a minority pathless, expand the rest with realistic paths/queries
        chosen_paths = ["/"] if (i % 6 == 0) else [BENIGN_PATHS[i % len(BENIGN_PATHS)]]
        for p in chosen_paths:
            rows.append({"url": normalize_url(f"https://{dom}{p}"), "label": 0})

    for u in HARD_NEGATIVE_BENIGN_URLS:
        rows.append({"url": normalize_url(u), "label": 0})
    return pd.DataFrame(rows)


def load_raw_phishing(raw_csv: Path, invert_labels: bool) -> pd.DataFrame:
    df = pd.read_csv(raw_csv)
    url_col = next((c for c in ["url", "urls", "link", "domain", "URI"] if c in df.columns), None)
    label_col = next((c for c in ["label", "labels", "target", "class", "is_phishing"] if c in df.columns), None)
    if not url_col or not label_col:
        raise ValueError(f"Missing url/label columns in {df.columns.tolist()}")

    out = pd.DataFrame({
        "url": df[url_col].map(normalize_url),
        "label": pd.to_numeric(df[label_col], errors="coerce"),
    }).dropna(subset=["label"])
    out["label"] = out["label"].astype(int)
    if invert_labels:
        out["label"] = 1 - out["label"]
    out = out[(out["url"] != "") & (out["label"] == 1)]
    return out


def load_urlhaus_csv(path: Path | None) -> pd.DataFrame:
    if path is None or not path.exists():
        return pd.DataFrame(columns=["url", "label"])
    # URLhaus CSV dumps contain comment lines starting with '#'
    df = pd.read_csv(path, comment="#", header=None)
    url_col = 2 if df.shape[1] > 2 else 0
    urls = df[url_col].dropna().astype(str).map(normalize_url)
    urls = urls[urls != ""]
    return pd.DataFrame({"url": urls, "label": 1})


def sample_bucket(df: pd.DataFrame, n: int, seed: int) -> pd.DataFrame:
    if len(df) <= n:
        return df
    return df.sample(n=n, random_state=seed)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-csv", type=Path, default=Path("raw.csv"))
    parser.add_argument("--urlhaus-csv", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=Path("urls.csv"))
    parser.add_argument("--invert-labels", action="store_true")
    parser.add_argument("--per-class", type=int, default=25000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    benign_df = fetch_tranco_expanded(limit_domains=args.per_class)
    phish_df = pd.concat([
        load_raw_phishing(args.raw_csv, args.invert_labels),
        load_urlhaus_csv(args.urlhaus_csv),
    ], ignore_index=True)

    combined = pd.concat([benign_df, phish_df], ignore_index=True)
    combined = combined.drop_duplicates(subset=["url"]).reset_index(drop=True)
    combined["has_path"] = combined["url"].map(has_real_path)

    # Match path-bearing vs pathless ratios across both classes so has_path is not a shortcut
    target_with_path = int(args.per_class * 0.75)
    target_no_path = args.per_class - target_with_path

    parts = []
    for label in (0, 1):
        sub = combined[combined["label"] == label]
        with_p = sample_bucket(sub[sub["has_path"]], target_with_path, args.seed + label)
        no_p = sample_bucket(sub[~sub["has_path"]], target_no_path, args.seed + 10 + label)
        parts.extend([with_p, no_p])

    balanced = (
        pd.concat(parts, ignore_index=True)
        .drop(columns=["has_path"])
        .sample(frac=1.0, random_state=args.seed)
        .reset_index(drop=True)
    )
    balanced.to_csv(args.output, index=False)

    s = balanced["url"]
    print(f"Wrote {len(balanced)} rows to {args.output}")
    print(balanced["label"].value_counts().to_dict())
    print(pd.crosstab(balanced["label"], s.str.contains("://"), rownames=["label"], colnames=["has_scheme"]))
    print(pd.crosstab(balanced["label"], s.map(has_real_path), rownames=["label"], colnames=["has_path"]))


if __name__ == "__main__":
    main()