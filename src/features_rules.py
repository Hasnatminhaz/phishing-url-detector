"""Lightweight lexical URL features, binary (0/1) rule flags, and explainable analysis.

Everything in this module works on the URL string only. No page is fetched,
no HTML/DOM is parsed, and no third-party URL library is required.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol, Sequence, Union
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

# --------------------------------------------------------------------------- #
# Base 7 lexical features + 7 binary rule flags = 14 model features
# --------------------------------------------------------------------------- #

BASE_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "has_https",
    "has_ip_address",
    "has_at_symbol",
    "subdomain_count",
    "suspicious_keyword_count",
    "special_character_count",
)

RULE_FLAG_NAMES: tuple[str, ...] = (
    "rule_url_length",
    "rule_no_https",
    "rule_ip_address",
    "rule_at_symbol",
    "rule_subdomains",
    "rule_suspicious_keyword",
    "rule_special_chars",
)

FEATURE_NAMES: tuple[str, ...] = BASE_FEATURE_NAMES + RULE_FLAG_NAMES

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "password",
    "passwd",
    "bank",
    "paypal",
    "wallet",
    "crypto",
    "invoice",
    "billing",
    "suspend",
    "security",
    "webscr",
    "ebayisapi",
    "cmd",
)

SPECIAL_CHARACTERS: str = "@-_=?&%."

_KEYWORD_RE: re.Pattern[str] = re.compile(
    r"(?<![a-z0-9])(?:"
    + "|".join(re.escape(k) for k in sorted(SUSPICIOUS_KEYWORDS, key=len, reverse=True))
    + r")(?![a-z0-9])"
)

_SCHEME_RE: re.Pattern[str] = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://")

_GENERIC_SLDS: frozenset[str] = frozenset(
    {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "mil"}
)

# Rule thresholds
URL_LENGTH_THRESHOLD: int = 75
SUBDOMAIN_THRESHOLD: int = 2
KEYWORD_THRESHOLD: int = 1
SPECIAL_CHAR_THRESHOLD: int = 8


# --------------------------------------------------------------------------- #
# URL parsing helpers
# --------------------------------------------------------------------------- #

def _split_url(url: str) -> tuple[str, str]:
    """Return (scheme, hostname) for a URL without raising."""
    url = url.strip()
    match = _SCHEME_RE.match(url)
    scheme = match.group(1).lower() if match else ""
    target = url if match else "//" + url
    try:
        hostname = urlsplit(target).hostname or ""
    except ValueError:
        hostname = ""
    return scheme, hostname


def normalize_hostname(hostname: str) -> str:
    """Lower-case, drop trailing dot and leading www."""
    host = hostname.strip().lower().rstrip(".")
    if host.startswith("www.") and len(host) > 4:
        host = host[4:]
    return host


def is_ip_address(host: str) -> bool:
    """True if host is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _suffix_length(labels: Sequence[str]) -> int:
    """Number of trailing labels forming the public suffix (1 or 2)."""
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _GENERIC_SLDS:
        return 2
    return 1


def count_subdomains(host: str) -> int:
    """Subdomains in a normalized hostname."""
    if not host or is_ip_address(host):
        return 0
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 1:
        return 0
    return max(0, len(labels) - _suffix_length(labels) - 1)


def registered_domain(url: str) -> str:
    """Registered domain used for leakage-free domain-grouped splitting."""
    _, raw_host = _split_url(url)
    host = normalize_hostname(raw_host)
    if not host:
        return ""
    if is_ip_address(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 1:
        return host
    return ".".join(labels[-(_suffix_length(labels) + 1):])


# --------------------------------------------------------------------------- #
# Binary (0/1) Rule Definitions
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class BinaryRuleSpec:
    flag_name: str
    condition_label: str
    predicate: Callable[[Mapping[str, int]], bool]
    reason: str


RULES: tuple[BinaryRuleSpec, ...] = (
    BinaryRuleSpec(
        "rule_url_length",
        "url_length > 75",
        lambda f: f["url_length"] > URL_LENGTH_THRESHOLD,
        "The link is {url_length} characters long (warning starts above 75 characters).",
    ),
    BinaryRuleSpec(
        "rule_no_https",
        "has_https == 0",
        lambda f: f["has_https"] == 0,
        "The link does not use https://, so the connection is unencrypted.",
    ),
    BinaryRuleSpec(
        "rule_ip_address",
        "has_ip_address == 1",
        lambda f: f["has_ip_address"] == 1,
        "The link uses a raw numeric IP address instead of a standard domain name.",
    ),
    BinaryRuleSpec(
        "rule_at_symbol",
        "has_at_symbol == 1",
        lambda f: f["has_at_symbol"] == 1,
        "The link contains an '@' symbol, often used to mask the true destination.",
    ),
    BinaryRuleSpec(
        "rule_subdomains",
        "subdomain_count >= 2",
        lambda f: f["subdomain_count"] >= SUBDOMAIN_THRESHOLD,
        "The domain has {subdomain_count} subdomains stacked before the main domain.",
    ),
    BinaryRuleSpec(
        "rule_suspicious_keyword",
        "suspicious_keyword_count >= 1",
        lambda f: f["suspicious_keyword_count"] >= KEYWORD_THRESHOLD,
        "The link contains {suspicious_keyword_count} phishing-related keyword(s) (e.g., login, verify, bank).",
    ),
    BinaryRuleSpec(
        "rule_special_chars",
        "special_character_count >= 8",
        lambda f: f["special_character_count"] >= SPECIAL_CHAR_THRESHOLD,
        "The link contains {special_character_count} special characters (@ - _ = ? & % .).",
    ),
)


# --------------------------------------------------------------------------- #
# Feature extraction (7 lexical + 7 binary rule flags = 14 features)
# --------------------------------------------------------------------------- #

def extract_base_features(url: str) -> dict[str, int]:
    """Compute the 7 lexical/structural features of a URL."""
    url = url.strip()
    scheme, raw_host = _split_url(url)
    host = normalize_hostname(raw_host)

    return {
        "url_length": len(url),
        "has_https": int(scheme == "https"),
        "has_ip_address": int(bool(host) and is_ip_address(host)),
        "has_at_symbol": int("@" in url),
        "subdomain_count": count_subdomains(host),
        "suspicious_keyword_count": len(_KEYWORD_RE.findall(url.lower())),
        "special_character_count": sum(url.count(ch) for ch in SPECIAL_CHARACTERS),
    }


def extract_features(url: str) -> dict[str, int]:
    """Compute all 14 features: 7 lexical features + 7 binary (0/1) rule flags."""
    feats = extract_base_features(url)
    for rule in RULES:
        feats[rule.flag_name] = int(bool(rule.predicate(feats)))
    return feats


def features_to_vector(features: Mapping[str, int]) -> list[float]:
    """Convert feature dictionary into an ordered 14-element float vector."""
    return [float(features[name]) for name in FEATURE_NAMES]


def build_feature_frame(urls: Union[pd.Series, Sequence[str]]) -> pd.DataFrame:
    """Extract all 14 features for a collection of URLs into a DataFrame."""
    rows = [extract_features(str(u)) for u in urls]
    return pd.DataFrame(rows, columns=list(FEATURE_NAMES)).astype(np.int64)


# --------------------------------------------------------------------------- #
# Explainable binary rule evaluation
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class RuleResult:
    active_rule_count: int
    total_rules: int
    triggered_rules: list[dict[str, Any]]


def evaluate_rules(features: Mapping[str, int]) -> RuleResult:
    """Evaluate all 7 binary (0/1) rules and return human-readable explanations."""
    triggered: list[dict[str, Any]] = []
    count = 0
    for rule in RULES:
        flag = int(bool(rule.predicate(features)))
        if flag == 1:
            count += 1
            triggered.append(
                {
                    "flag": rule.flag_name,
                    "rule": rule.condition_label,
                    "value": 1,
                    "reason": rule.reason.format(**features),
                }
            )
    return RuleResult(
        active_rule_count=count,
        total_rules=len(RULES),
        triggered_rules=triggered,
    )


# --------------------------------------------------------------------------- #
# Single-URL prediction & explanation
# --------------------------------------------------------------------------- #

class SupportsPredictProba(Protocol):
    classes_: Any

    def predict_proba(self, X: Any) -> Any: ...


def phishing_probability(model: SupportsPredictProba, X: Any) -> np.ndarray:
    """Return P(phishing) = probability of class 1."""
    classes = list(model.classes_)
    proba = np.asarray(model.predict_proba(X))
    if 1 not in classes:
        return np.zeros(proba.shape[0], dtype=float)
    return proba[:, classes.index(1)]


def analyze_url(url: str, model: SupportsPredictProba) -> dict[str, Any]:
    """Analyze a single URL using the 14-feature Rule-Augmented Decision Tree."""
    url = url.strip()
    if not url:
        raise ValueError("URL is empty")

    features = extract_features(url)
    rules = evaluate_rules(features)
    vec = np.array([features_to_vector(features)], dtype=float)
    p_phishing = float(phishing_probability(model, vec)[0])
    is_phishing = p_phishing >= 0.5

    return {
        "url": url,
        "verdict": "Phishing" if is_phishing else "Legitimate",
        "phishing_probability": round(p_phishing, 6),
        "active_rule_count": rules.active_rule_count,
        "total_rules": rules.total_rules,
        "triggered_rules": rules.triggered_rules,
        "features": features,
    }