"""Streamlit UI for the 14-Feature Rule-Augmented Decision Tree Phishing URL Detector."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from features_rules import BASE_FEATURE_NAMES, RULE_FLAG_NAMES, analyze_url  # noqa: E402

ROOT = SRC_DIR.parent
MODEL_PATH = ROOT / "models" / "decision_tree_14feat.pkl"
CONFIG_PATH = ROOT / "models" / "config_and_metrics.json"

EXAMPLES = {
    "Select an example URL...": "",
    "Legitimate — Wikipedia": "https://en.wikipedia.org/wiki/Phishing",
    "Legitimate — University": "https://www.uap-bd.edu/",
    "Phishing — IP + Bank Login": "http://192.168.10.5/bank/secure/login.php",
    "Phishing — @ Masking + Subdomains": "http://login.verify.account-update.example.com@evil-site.net/signin",
}

st.set_page_config(page_title="Hybrid Phishing URL Detector", page_icon="🛡️", layout="wide")


@st.cache_resource
def load_artifacts():
    model = joblib.load(MODEL_PATH)
    meta = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return model, meta


st.title("🛡️ Explainable Rule-Augmented Phishing URL Detector")
st.caption("7 Lexical Features + 7 Binary (0/1) Rule Flags → Decision Tree Classifier (Offline & Lightweight)")

if not MODEL_PATH.exists() or not CONFIG_PATH.exists():
    st.error("Model artifacts not found. Run `python src\\train_eval.py` first.")
    st.stop()

model, meta = load_artifacts()

with st.sidebar:
    st.header("Model Architecture")
    st.markdown(
        "- **Inputs:** 14 Features (7 Lexical + 7 Binary `0/1` Rules)\n"
        "- **Classifier:** Decision Tree (`max_depth=12`)\n"
        "- **Weights:** 100% Data-Driven (No manual fusion weights)"
    )
    test_m = meta["test_metrics_14feat_proposed"]
    st.divider()
    st.subheader("Held-out Test Performance")
    st.metric("F1 Score", f"{test_m['f1']:.4f}")
    st.metric("Accuracy", f"{test_m['accuracy']:.4f}")
    st.metric("ROC-AUC", f"{test_m['roc_auc']:.4f}")

selected = st.selectbox("Quick test examples", list(EXAMPLES.keys()))
default_url = EXAMPLES[selected] if EXAMPLES[selected] else "http://192.168.10.5/bank/secure/login.php"
url_input = st.text_input("Enter a URL to inspect", value=default_url)

if st.button("Analyze URL", type="primary") and url_input.strip():
    report = analyze_url(url_input.strip(), model)
    verdict = report["verdict"]
    prob = report["phishing_probability"]

    if verdict == "Phishing":
        st.error(f"🚨 **PHISHING DETECTED** — Decision Tree Phishing Probability: **{prob:.2%}**")
    else:
        st.success(f"✅ **LEGITIMATE URL** — Decision Tree Phishing Probability: **{prob:.2%}**")

    c1, c2, c3 = st.columns(3)
    c1.metric("Final Verdict", verdict)
    c2.metric("Phishing Probability", f"{prob:.4f}")
    c3.metric("Active Binary Rules", f"{report['active_rule_count']} / {report['total_rules']}")

    st.subheader("Triggered Binary Rules (Explainability)")
    if report["triggered_rules"]:
        for item in report["triggered_rules"]:
            st.warning(f"**[{item['flag']} = 1]** (`{item['rule']}`) — {item['reason']}")
    else:
        st.info("All 7 binary rule flags are `0` (no heuristic red flags triggered).")

    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("7 Lexical Features")
        df_base = pd.DataFrame(
            [{"Feature": k, "Value": report["features"][k]} for k in BASE_FEATURE_NAMES]
        )
        st.dataframe(df_base, use_container_width=True, hide_index=True)

    with col_right:
        st.subheader("7 Binary Rule Flags (0 / 1)")
        df_flags = pd.DataFrame(
            [{"Rule Flag": k, "Binary Value": report["features"][k]} for k in RULE_FLAG_NAMES]
        )
        st.dataframe(df_flags, use_container_width=True, hide_index=True)