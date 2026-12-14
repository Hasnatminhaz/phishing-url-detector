"""Command-line interface for single-URL phishing detection (14-feature DT)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib

from features_rules import analyze_url

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = ROOT / "models" / "decision_tree_14feat.pkl"


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze a single URL for phishing.")
    parser.add_argument("url", help="URL string to analyze.")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL, help="Path to trained .pkl model.")
    args = parser.parse_args()

    if not args.model.exists():
        raise FileNotFoundError(f"Model not found at {args.model}. Run train_eval.py first.")

    model = joblib.load(args.model)
    result = analyze_url(args.url, model)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()