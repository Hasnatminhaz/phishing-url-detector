<div align="center">

# 🛡️ Explainable Phishing URL Detector

**Lightweight and Explainable Phishing URL Detection Using a Rule-Augmented Decision Tree**

Checks a link by reading **only the URL text**. It never opens the website, runs offline, and explains every decision in plain words.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Open%20App-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://phishing-detector-uap.streamlit.app)

![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Decision%20Tree-F7931E?logo=scikitlearn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Web%20App-FF4B4B?logo=streamlit&logoColor=white)
![F1](https://img.shields.io/badge/Test%20F1-0.968-2ea44f)
![Accuracy](https://img.shields.io/badge/Test%20Accuracy-97.7%25-2ea44f)

<img src="docs/demo.webp" alt="App screenshot: a URL flagged as phishing with the triggered rules shown" width="640">

*CSE 400 Final Year Design Project · Department of CSE · University of Asia Pacific*

</div>

---

## 📑 Contents

- [Why this project](#-why-this-project)
- [How it works](#️-how-it-works)
- [The 7 rules](#-the-7-rules)
- [Results](#-results)
- [Run it locally](#-run-it-locally)
- [Project structure](#-project-structure)
- [Limitations](#️-limitations)
- [Team](#-team)

## 💡 Why this project

Many phishing detectors are black boxes, or they need to visit the website, which is slow and unsafe. This detector:

- ✅ Uses **only the URL string**, so it is safe, fast and offline.
- ✅ Gives a **plain-language reason** for every warning.
- ✅ Is **tiny**. The model is a single Decision Tree of about 50 KB, and one URL takes about **0.1 ms**.

## ⚙️ How it works

```mermaid
flowchart LR
    A[URL text] --> B[7 lexical features]
    B --> C[7 rule flags 0/1]
    B --> D[14 inputs]
    C --> D
    D --> E[Decision Tree<br/>max_depth = 12]
    E --> F{P phishing ≥ 0.5?}
    F -- Yes --> G[🚨 Phishing]
    F -- No --> H[✅ Legitimate]
    C --> I[Triggered rules<br/>= explanation]
```

1. **7 features** are computed from the link text: URL length, HTTPS, IP address as host, `@` symbol, subdomain count, suspicious keyword count and special character count.
2. **7 rules** check those features and become 0/1 flags.
3. The **14 values** go into a Decision Tree (`max_depth=12`, `min_samples_leaf=20`).
4. A URL is labelled **Phishing** when the predicted probability is **0.5 or more**. The rules that fired are shown as the explanation.

## 📏 The 7 rules

| Flag | Fires when | What it means |
| --- | --- | --- |
| `rule_url_length` | `url_length > 75` | Very long link |
| `rule_no_https` | `has_https == 0` | Not encrypted (no `https://`) |
| `rule_ip_address` | `has_ip_address == 1` | Raw IP used instead of a domain name |
| `rule_at_symbol` | `has_at_symbol == 1` | `@` can hide the real destination |
| `rule_subdomains` | `subdomain_count >= 2` | Many stacked subdomains |
| `rule_suspicious_keyword` | `suspicious_keyword_count >= 1` | Words like *login, verify, bank* |
| `rule_special_chars` | `special_character_count >= 8` | Many of `@ - _ = ? & % .` |

## 📊 Results

Trained and tested on the [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website) (235,370 unique URLs after cleaning). The split is **grouped by website** (registered domain) into about 70 / 15 / 15 (train / validation / test), so test websites are never seen during training.

**Held-out test set (31,724 URLs)**

| Metric | Score |
| --- | --- |
| Accuracy | **0.9772** |
| Precision | **0.9754** |
| Recall | **0.9610** |
| F1-score | **0.9681** |
| ROC-AUC | **0.9882** |
| Mean latency per URL | **~0.11 ms** |

**Confusion matrix (test)**

| | Predicted Legitimate | Predicted Phishing |
| --- | --- | --- |
| **Actual Legitimate** | 20,015 | 277 |
| **Actual Phishing** | 446 | 10,986 |

The 7-feature tree and the 14-input tree give the same predictions, because every rule flag is a threshold on one of the features. The rules add **explainability**, not accuracy.

## 🚀 Run it locally

Requires **Python 3.13** (3.12 also works).

```bash
git clone https://github.com/Hasnatminhaz/phishing-url-detector.git
cd phishing-url-detector

python -m venv venv
# Windows (PowerShell)
venv\Scripts\Activate.ps1
# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

**Web app**

```bash
streamlit run src/app.py
```

**Check one URL from the terminal** (JSON output)

```bash
python src/predict_cli.py "http://192.168.10.5/bank/secure/login.php"
```

**Retrain the model** (download the dataset first, see [`data/README.md`](data/README.md))

```bash
python src/train_eval.py --csv data/PhiUSIIL_Phishing_URL_Dataset.csv
```

## 📂 Project structure

```
phishing-url-detector/
├── src/
│   ├── features_rules.py      # 7 features, 7 rules, single-URL analysis
│   ├── train_eval.py          # cleaning, website-grouped split, training, evaluation
│   ├── predict_cli.py         # check one URL from the terminal
│   └── app.py                 # Streamlit web app
├── models/
│   ├── decision_tree_14feat.pkl
│   └── config_and_metrics.json
├── data/
│   └── README.md              # how to get the dataset (not stored here)
├── docs/
│   └── demo.webp              # app screenshot
└── requirements.txt
```

## ⚠️ Limitations

- Short phishing links that use HTTPS and contain no suspicious pattern can be missed.
- Legitimate links with subdomains or long paths can be flagged, because the legitimate URLs in the dataset are mostly short home pages.
- When no rule fires, the user does not get a rule-based reason.
- The model was tested on one dataset only.

## 👥 Team

| Name | ID |
| --- | --- |
| Md. Tanvir Rahman Emon | 22101204 |
| Shams Shahriar Haque | 22201041 |
| Shah Abul Hasnat | 22201052 |

**Supervisor:** Molla Rashied Hussein, Assistant Professor
**Co-supervisor:** Nayeema Sultana, Assistant Professor

## 📚 Dataset citation

A. Prasad and S. Chandra, "PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning," *Computers & Security*, vol. 136, p. 103545, 2024.
