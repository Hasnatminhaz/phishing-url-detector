"""Train and evaluate the 14-feature Rule-Augmented Decision Tree classifier."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.tree import DecisionTreeClassifier

from features_rules import (
    BASE_FEATURE_NAMES,
    FEATURE_NAMES,
    RULE_FLAG_NAMES,
    RULES,
    analyze_url,
    build_feature_frame,
    phishing_probability,
    registered_domain,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CSV = ROOT / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
DEFAULT_OUT_DIR = ROOT / "models"
MODEL_FILENAME = "decision_tree_14feat.pkl"
CONFIG_FILENAME = "config_and_metrics.json"

DT_PARAMS: dict[str, Any] = {
    "max_depth": 12,
    "min_samples_leaf": 20,
    "random_state": 42,
}


def load_and_clean(csv_path: Path, max_rows: Optional[int] = None) -> tuple[pd.DataFrame, dict[str, int]]:
    """Load PhiUSIIL CSV, standardize labels (1=Phishing, 0=Legitimate), and deduplicate."""
    df = pd.read_csv(csv_path, usecols=["URL", "label"], nrows=max_rows)
    raw_rows = len(df)
    df = df.dropna(subset=["URL", "label"]).copy()
    df["URL"] = df["URL"].astype(str).str.strip()
    df = df[df["URL"] != ""].copy()

    # In PhiUSIIL dataset: original label 1 = Legitimate, 0 = Phishing -> invert so 1 = Phishing
    raw_label = pd.to_numeric(df["label"], errors="coerce")
    df = df[raw_label.isin([0, 1])].copy()
    df["is_phishing"] = (1 - raw_label.loc[df.index].astype(int))

    df = df.drop_duplicates(subset=["URL"]).reset_index(drop=True)
    df["domain_group"] = df["URL"].map(registered_domain)
    empty_mask = df["domain_group"] == ""
    df.loc[empty_mask, "domain_group"] = "unknown_" + df.index[empty_mask].astype(str)

    stats = {
        "raw_rows": int(raw_rows),
        "clean_unique_urls": int(len(df)),
        "n_domain_groups": int(df["domain_group"].nunique()),
    }
    return df, stats


def grouped_split(df: pd.DataFrame, seed: int = 42) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Leakage-free 70/15/15 split grouped by registered domain."""
    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=seed)
    train_idx, temp_idx = next(gss1.split(df, df["is_phishing"], groups=df["domain_group"]))
    train_df = df.iloc[train_idx].reset_index(drop=True)
    temp_df = df.iloc[temp_idx].reset_index(drop=True)

    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=seed)
    val_idx, test_idx = next(gss2.split(temp_df, temp_df["is_phishing"], groups=temp_df["domain_group"]))
    val_df = temp_df.iloc[val_idx].reset_index(drop=True)
    test_df = temp_df.iloc[test_idx].reset_index(drop=True)
    return train_df, val_df, test_df


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 6),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def measure_latency(model: DecisionTreeClassifier, urls: list[str]) -> dict[str, float]:
    times_ms: list[float] = []
    for u in urls:
        t0 = time.perf_counter()
        analyze_url(u, model)
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    arr = np.asarray(times_ms)
    return {
        "mean_ms": round(float(np.mean(arr)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Rule-Augmented Decision Tree (14 features).")
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-rows", type=int, default=None)
    args = parser.parse_args()

    if not args.csv.exists():
        raise FileNotFoundError(f"Dataset not found at {args.csv}")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    print(f"Loading {args.csv} ...")
    df, data_stats = load_and_clean(args.csv, args.max_rows)
    train_df, val_df, test_df = grouped_split(df, seed=args.seed)

    print(f"Clean unique URLs: {len(df):,} | domain groups: {data_stats['n_domain_groups']:,}")
    for name, part in (("train", train_df), ("val", val_df), ("test", test_df)):
        print(f"  {name:<5}: {len(part):>8,} URLs ({len(part)/len(df):.1%}), phishing ratio {part['is_phishing'].mean():.3f}")

    print("Extracting 14 features (7 lexical + 7 binary rule flags) ...")
    X_train = build_feature_frame(train_df["URL"])
    X_val = build_feature_frame(val_df["URL"])
    X_test = build_feature_frame(test_df["URL"])

    y_train = train_df["is_phishing"].to_numpy()
    y_val = val_df["is_phishing"].to_numpy()
    y_test = test_df["is_phishing"].to_numpy()

    # Baseline: 7 lexical features only
    dt_7 = DecisionTreeClassifier(**DT_PARAMS)
    dt_7.fit(X_train[list(BASE_FEATURE_NAMES)].to_numpy(dtype=float), y_train)
    p_test_7 = phishing_probability(dt_7, X_test[list(BASE_FEATURE_NAMES)].to_numpy(dtype=float))
    metrics_test_7 = compute_metrics(y_test, (p_test_7 >= 0.5).astype(int), p_test_7)

    # Proposed: 14 features (7 lexical + 7 binary 0/1 rule flags)
    dt_14 = DecisionTreeClassifier(**DT_PARAMS)
    dt_14.fit(X_train[list(FEATURE_NAMES)].to_numpy(dtype=float), y_train)
    p_val_14 = phishing_probability(dt_14, X_val[list(FEATURE_NAMES)].to_numpy(dtype=float))
    p_test_14 = phishing_probability(dt_14, X_test[list(FEATURE_NAMES)].to_numpy(dtype=float))

    metrics_val_14 = compute_metrics(y_val, (p_val_14 >= 0.5).astype(int), p_val_14)
    metrics_test_14 = compute_metrics(y_test, (p_test_14 >= 0.5).astype(int), p_test_14)

    print("\nTEST Metrics Comparison (Held-out Set)")
    print(f"{'Model':<34} {'Acc':>8} {'Prec':>8} {'Rec':>8} {'F1':>8} {'AUC':>8}")
    for label, m in [
        ("Decision Tree (7 Lexical Only)", metrics_test_7),
        ("Rule-Augmented DT (14 Features)", metrics_test_14),
    ]:
        print(f"{label:<34} {m['accuracy']:>8.4f} {m['precision']:>8.4f} {m['recall']:>8.4f} {m['f1']:>8.4f} {m['roc_auc']:>8.4f}")

    sample_urls = test_df["URL"].head(1000).tolist()
    latency = measure_latency(dt_14, sample_urls)
    print(f"\nSingle-URL Latency (1,000 test URLs): mean {latency['mean_ms']:.4f} ms | p95 {latency['p95_ms']:.4f} ms")
    print("Test Confusion Matrix [[TN, FP], [FN, TP]]:", metrics_test_14["confusion_matrix"])

    importances = {
        name: round(float(imp), 6)
        for name, imp in zip(FEATURE_NAMES, dt_14.feature_importances_)
    }

    model_path = args.out_dir / MODEL_FILENAME
    config_path = args.out_dir / CONFIG_FILENAME
    joblib.dump(dt_14, model_path)

    artifact_meta = {
        "project": "Explainable Rule-Augmented Decision Tree Phishing URL Detector",
        "architecture": "7 Lexical Features + 7 Binary (0/1) Rule Flags -> Decision Tree (14 Features)",
        "base_features": list(BASE_FEATURE_NAMES),
        "rule_flags": list(RULE_FLAG_NAMES),
        "all_features": list(FEATURE_NAMES),
        "rules": [{"flag": r.flag_name, "condition": r.condition_label} for r in RULES],
        "dt_params": DT_PARAMS,
        "feature_importances": importances,
        "data_stats": data_stats,
        "validation_metrics_14feat": metrics_val_14,
        "test_metrics_7feat_baseline": metrics_test_7,
        "test_metrics_14feat_proposed": metrics_test_14,
        "latency_ms": latency,
    }
    config_path.write_text(json.dumps(artifact_meta, indent=2), encoding="utf-8")

    print(f"\nSaved model  -> {model_path}")
    print(f"Saved config -> {config_path}")


if __name__ == "__main__":
    main()