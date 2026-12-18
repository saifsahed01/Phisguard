from __future__ import annotations

import ipaddress
import math
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "xyz", "click", "loan", "work"
}
BRAND_TOKENS = {
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "meta",
    "instagram", "facebook", "bank", "bkash", "nagad", "binance", "coinbase",
}

# Top-tier trusted domains (Alexa/Cisco Umbrella top list subset).
# These domains are high-traffic, legitimate sites where path-level
# lexical anomalies are often false positives (e.g. Kaggle dataset
# URLs about phishing URLs).
TRUSTED_DOMAINS: set[str] = {
    "google.com", "www.google.com",
    "youtube.com", "www.youtube.com",
    "facebook.com", "www.facebook.com",
    "twitter.com", "www.twitter.com",
    "instagram.com", "www.instagram.com",
    "linkedin.com", "www.linkedin.com",
    "github.com", "www.github.com",
    "microsoft.com", "www.microsoft.com",
    "apple.com", "www.apple.com",
    "amazon.com", "www.amazon.com",
    "netflix.com", "www.netflix.com",
    "wikipedia.org", "www.wikipedia.org",
    "stackoverflow.com", "www.stackoverflow.com",
    "reddit.com", "www.reddit.com",
    "kaggle.com", "www.kaggle.com",
    "dropbox.com", "www.dropbox.com",
    "slack.com", "www.slack.com",
    "discord.com", "www.discord.com",
    "zoom.us", "www.zoom.us",
    "office.com", "www.office.com",
    "adobe.com", "www.adobe.com",
    "salesforce.com", "www.salesforce.com",
    "atlassian.com", "www.atlassian.com",
    "notion.so", "www.notion.so",
    "airbnb.com", "www.airbnb.com",
    "uber.com", "www.uber.com",
    "lyft.com", "www.lyft.com",
    "paypal.com", "www.paypal.com",
    "stripe.com", "www.stripe.com",
    "shopify.com", "www.shopify.com",
    "ebay.com", "www.ebay.com",
    "etsy.com", "www.etsy.com",
    "craigslist.org", "www.craigslist.org",
    "walmart.com", "www.walmart.com",
    "target.com", "www.target.com",
    "bestbuy.com", "www.bestbuy.com",
    "nytimes.com", "www.nytimes.com",
    "cnn.com", "www.cnn.com",
    "bbc.com", "www.bbc.com",
    "reuters.com", "www.reuters.com",
    "ap.org", "www.ap.org",
    "who.int", "www.who.int",
    "cdc.gov", "www.cdc.gov",
    "nih.gov", "www.nih.gov",
    "noaa.gov", "www.noaa.gov",
    "nasa.gov", "www.nasa.gov",
    "mit.edu", "www.mit.edu",
    "harvard.edu", "www.harvard.edu",
    "stanford.edu", "www.stanford.edu",
    "oxford.ac.uk", "www.oxford.ac.uk",
    "cam.ac.uk", "www.cam.ac.uk",
}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def is_ip_host(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def extract_url_features(url: str) -> dict[str, float | int | bool]:
    normalized = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", normalized):
        normalized = "http://" + normalized

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if len(labels) >= 2 else ""

    clean_host_for_hyphens = host.replace("xn--", "")
    hyphen_count = clean_host_for_hyphens.count("-")
    digit_count = sum(ch.isdigit() for ch in host)
    brand_hits = sum(1 for token in BRAND_TOKENS if token in host or token in path.lower())

    parts = [lbl for lbl in host.split(".") if lbl]
    registrable_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    domain_in_trusted = int(registrable_domain in TRUSTED_DOMAINS)
    if domain_in_trusted:
        brand_hits = 0  # Trusted domains don't count brand tokens as risk

    return {
        "url_len": len(normalized),
        "host_len": len(host),
        "path_len": len(path),
        "query_len": len(query),
        "subdomain_count": max(0, len(labels) - 2),
        "host_hyphen_count": hyphen_count,
        "host_digit_count": digit_count,
        "has_at_symbol": int("@" in normalized),
        "has_ip_host": int(is_ip_host(host)),
        "is_punycode": int("xn--" in host),
        "is_https": int(parsed.scheme == "https"),
        "has_non_std_port": int(parsed.port not in (None, 80, 443)),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "brand_token_hits": brand_hits,
        "host_entropy": round(shannon_entropy(host), 4),
        "path_entropy": round(shannon_entropy(path), 4),
        "domain_in_trusted": domain_in_trusted,
    }


def score_heuristic_baseline(url: str) -> tuple[float, list[str], dict[str, float | int | bool]]:
    feats = extract_url_features(url)
    reasons: list[str] = []
    score = 0.05

    if feats["has_ip_host"]:
        score += 0.35
        reasons.append("ip_literal_host")
    if feats["is_punycode"]:
        score += 0.35
        reasons.append("punycode_domain")
    if feats["has_at_symbol"]:
        score += 0.25
        reasons.append("userinfo_at_symbol")
    if feats["suspicious_tld"]:
        score += 0.15
        reasons.append("suspicious_tld")
    if feats["subdomain_count"] >= 3:
        score += 0.15
        reasons.append("excessive_subdomains")
    if feats["host_hyphen_count"] >= 3:
        score += 0.10
        reasons.append("heavy_hyphenation")
    if feats["brand_token_hits"] >= 1 and not feats["is_https"]:
        score += 0.15
        reasons.append("brand_token_over_http")
    if feats["host_entropy"] >= 3.8:
        score += 0.10
        reasons.append("high_host_entropy")

    return min(score, 0.99), reasons, feats