# CloudGuard

**Machine-learning intrusion detection for AWS VPC Flow Logs, with a live SOC dashboard.**

[![Tests](https://github.com/mohamedojaheen/cloudguard/actions/workflows/ci.yml/badge.svg)](https://github.com/mohamedojaheen/cloudguard/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch-autoencoders-EE4C2C?logo=pytorch&logoColor=white)
![XGBoost](https://img.shields.io/badge/XGBoost-classifier-337AB7)
![Django](https://img.shields.io/badge/Django-dashboard-092E20?logo=django&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-VPC%20Flow%20Logs-FF9900?logo=amazonwebservices&logoColor=white)

![CloudGuard dashboard showing sample alerts](docs/dashboard.png)

<sub>Dashboard running locally with made-up sample events.</sub>

## How it works

Two engines look at every network flow. One knows what specific attacks look like; the other only knows what normal looks like.

```mermaid
flowchart LR
    A[VPC Flow Logs] --> B[CloudWatch poller]
    B --> C[Feature engineering<br/>31 features, 60 s window]
    C --> D[Engine A<br/>anomaly ensemble]
    C --> E[Engine B<br/>attack classifier]
    D --> F{Hybrid decision}
    E --> F
    F --> G[Django dashboard]
```

| Engine | Models | Job |
|---|---|---|
| **A: anomaly detection** | One-Class SVM, PCA reconstruction, MLP autoencoder, Transformer autoencoder, Elliptic Envelope | Flag traffic unlike anything seen as normal |
| **B: classification** | Ensemble trained on labelled attacks (XGBoost, Random Forest, SVM and DNN compared) | Name the attack: SYN flood, port scan, brute force |

Engine A's detectors are rank-normalised and fused with F1-proportional weights. A high-confidence "normal" verdict from Engine B suppresses weak anomaly signals.

## Results on lab data

| Model | Accuracy | F1 | Cohen's kappa |
|---|---|---|---|
| XGBoost | 0.9991 | 0.9992 | 0.944 |
| DNN | 0.9985 | 0.9978 | 0.910 |
| Ensemble | 0.9983 | 0.9986 | 0.897 |
| Random Forest | 0.9960 | 0.9968 | 0.764 |
| SVM | 0.9951 | 0.9950 | 0.675 |

> **Read these with care.** Training and test flows come from the same controlled lab environment and the same attack windows, so these figures show the models learned that environment. They are **not** evidence of production performance. A small hand-written test of an earlier model version produced many false positives on unfamiliar normal traffic.

<details>
<summary>Feature analysis</summary>

![Feature distributions](docs/feature-distributions.png)
![Feature correlation](docs/feature-correlation.png)

</details>

## Repository layout

```
dashboard/   Django app: alert ingestion API and live dashboard
inference/   CloudWatch poller and Lambda alert forwarder
notebooks/   Data cleaning, feature engineering, training, evaluation
docs/        Figures
```

## Run the dashboard

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cd dashboard
python manage.py migrate
python manage.py runserver
```

Send it a test alert:

```bash
curl -X POST http://127.0.0.1:8000/api/alerts/receive/ \
  -H "Content-Type: application/json" \
  -d '{"src_ip":"203.0.113.24","classification":"SYN_Flood","threat_level":"CRITICAL","anomaly_score":0.94,"action":"DROP"}'
```

## Run live detection

1. Run the notebook on your own flow logs to export the models into `cloudguard_v2_models/`.
2. Configure AWS credentials through an IAM role or `aws configure`. Never put keys in code.
3. Set `AWS_ACCOUNT_ID`, then adjust `LOG_GROUP` and `REGION` in `inference/poller.py`.
4. `python inference/poller.py`

Trained models and datasets are not included.

## Before deploying

This is a research prototype.

- The ingestion endpoints have **no authentication**. Keep them on a private network.
- Set `DJANGO_SECRET_KEY`, `DJANGO_DEBUG=False` and `DJANGO_ALLOWED_HOSTS`.
- Only load model files you created yourself: `joblib` and `torch.load` can execute code.
- The `DROP` action is a recommendation. Nothing here changes firewall rules.
