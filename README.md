# Lightweight and Explainable Phishing URL Detection Using a Rule-Augmented Decision Tree

A phishing URL detector that reads **only the text of the link**. It never opens the website, works offline, and explains every decision in plain words.

**Live demo:** _add your Streamlit app link here after deployment_

CSE 400 Final Year Design Project, Department of Computer Science & Engineering, University of Asia Pacific.

| Team | ID |
| --- | --- |
| Md. Tanvir Rahman Emon | 22101204 |
| Shams Shahriar Haque | 22201041 |
| Shah Abul Hasnat | 22201052 |

Supervisor: Molla Rashied Hussein, Assistant Professor
Co-supervisor: Nayeema Sultana, Assistant Professor

---

## How it works

1. **7 URL features** are computed from the link text: URL length, HTTPS, IP address as host, `@` symbol, subdomain count, suspicious keyword count and special character count.
2. **7 rules** are checked on these features (for example, "the link does not use HTTPS") and stored as 0/1 flags. Each rule has a plain-language reason.
3. The **14 values** (7 features + 7 rule flags) go to a **Decision Tree** (`max_depth=12`, `min_samples_leaf=20`).
4. A URL is called **Phishing** when the predicted probability is 0.5 or more. The triggered rules are shown as the explanation.

The model was trained on the [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website), using only the `URL` and `label` columns. The data was split by website (`GroupShuffleSplit` on the registered domain), so the test set contains only websites the model never saw during training.

## Results (held-out test set, 31,724 URLs)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
| --- | --- | --- | --- | --- | --- |
| Decision Tree, 7 features | 0.9772 | 0.9754 | 0.9610 | 0.9681 | 0.9882 |
| Decision Tree, 14 inputs (proposed) | 0.9772 | 0.9754 | 0.9610 | 0.9681 | 0.9882 |

Both models give the same predictions, because every rule flag is a threshold on one of the features. The rules do not change accuracy; they make each decision explainable. One URL is analysed in about 0.1 ms on a normal CPU.

## Project structure

```
.
├── requirements.txt
├── data/
│   └── README.md               # how to get the dataset (not stored here)
├── models/
│   ├── decision_tree_14feat.pkl
│   └── config_and_metrics.json
└── src/
    ├── features_rules.py       # 7 features, 7 rules, single-URL analysis
    ├── train_eval.py           # cleaning, website-grouped split, training, evaluation
    ├── predict_cli.py          # check one URL from the terminal (JSON output)
    └── app.py                  # Streamlit web app
```

## Run it on your computer

Requires Python 3.13 (3.12 also works).

```bash
python -m venv venv
# Windows (PowerShell)
venv\Scripts\Activate.ps1
# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt

# Web app
streamlit run src/app.py

# Check one URL from the terminal
python src/predict_cli.py "http://192.168.10.5/bank/secure/login.php"
```

To train the model again, download the dataset (see `data/README.md`) and run:

```bash
python src/train_eval.py --csv data/PhiUSIIL_Phishing_URL_Dataset.csv
```

## Limitations

- Short phishing links that use HTTPS and contain no suspicious pattern can be missed.
- Legitimate links with subdomains or long paths can be flagged, because the legitimate URLs in the dataset are mostly short home pages.
- When no rule fires, the user does not get a rule-based reason.
- The model was tested on one dataset only.

## Dataset citation

A. Prasad and S. Chandra, "PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning," *Computers & Security*, vol. 136, p. 103545, 2024.
