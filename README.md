# UrlXplain — Explainable Phishing URL Detection

UrlXplain is a four-service local research application for URL risk classification. It extracts the same deterministic lexical URL features for training and live scans, compares Logistic Regression, Random Forest, and XGBoost, returns feature-level explanations, persists scans in PostgreSQL, and provides a responsive dashboard and optional Chrome extension.

> **Important:** this is a research/awareness tool, not a guarantee of safety and not a replacement for browser, endpoint, or email security controls. Use only datasets you are authorized to process.

## Architecture and ports

| Component | Technology | Port | Responsibility |
|---|---|---:|---|
| Frontend | React + Vite build, Nginx runtime | 3000 | Scanner, model/evaluation views, robustness and scan history |
| Backend | Java 17, Spring Boot 3, Spring Data JPA | 8080 | Validates scans, calls ML service, stores/query scan records, analytics |
| ML service | Python 3.11, FastAPI, pandas, scikit-learn, XGBoost | 8000 | Feature extraction, training, scoring, evaluation and explanations |
| Database | PostgreSQL 16 | 5432 | Persistent scan history |

```mermaid
flowchart LR
  Browser[Dashboard / Chrome extension] --> Backend[Spring Boot API]
  Backend --> Database[(PostgreSQL)]
  Backend --> ML[FastAPI ML service]
  ML --> Artifacts[Model and evaluation artifacts]
  ML --> Data[PhiUSIIL or generated sample data]
```

The key HTTP routes are `POST /api/v1/scans`, `GET /api/v1/scans`, `GET /api/v1/analytics/summary`, `GET /api/v1/models/evaluation`, and `GET /api/v1/health` on the backend. The ML service exposes `POST /api/ml/predict`, `GET /api/ml/evaluation`, `POST /api/ml/retrain`, and `GET /api/ml/health`.

## Run with Docker Compose

Requirements: Docker Engine and Docker Compose v2. The ML image uses Python 3.11. For a local Python install, use Python 3.11 with the pinned requirements (very new interpreter releases may not yet have compatible scientific-package wheels).

```sh
cp .env.example .env
# Change POSTGRES_PASSWORD if exposing the database beyond localhost.
# Change POSTGRES_PORT if host port 5432 is already occupied.
docker compose up --build
```

Open `http://localhost:3000`. The first ML service startup creates a deterministic URL sample dataset if no CSV exists, trains the three available models, selects the holdout F1 winner, and writes model/evaluation artifacts to the persistent `ml_artifacts` volume. PostgreSQL data is persisted in `postgres_data`. Startup can take a few minutes while Python dependencies are installed and the first model training run finishes.

Stop services with `docker compose down`; use `docker compose down -v` only if you also intend to erase the database and model artifacts.

## Dataset setup and training

Place the official PhiUSIIL CSV at `data/PhiUSIIL_Phishing_URL_Dataset.csv` (or `data/phiusiil.csv`) before starting the ML service. The raw-URL mode recognizes columns named `URL`, `url`, `WebsiteURL`, `website_url`, `URLAddress`, or `url_address`; features are then recomputed with `app/features.py` so training and live inference use the identical 25-feature schema. For feature calculation, a leading `www.` and an omitted root slash are canonicalized so equivalent homepage forms produce the same feature vector; the URL shown in API responses is left unchanged. The scanner also applies a small exact-host trusted policy for common sites (including LeetCode); it only matches the exact hostname over HTTPS, rejects credentials and non-standard ports, and reports that the decision came from policy rather than model inference. This local list is not an external reputation service. Override it with comma-separated exact domains in `URLXPLAIN_TRUSTED_DOMAINS` in `.env` (for example `leetcode.com,github.com`). Labels are interpreted as `1 = legitimate`, `0 = phishing`; recognized label columns include `label`, `Label`, `CLASS_LABEL`, `class_label`, `status`, `target`, and `phishing`.

### Reputation checks and uncertainty

The ML score is one signal, not proof. Every URL is checked against the local `data/phishing_hosts.txt` list first (one hostname per line; subdomains are included using DNS-label boundaries). Add and review entries yourself; there are no unverified threat entries bundled. If `GOOGLE_SAFE_BROWSING_API_KEY` is configured in `.env`, UrlXplain also submits the scanned URL to Google's Safe Browsing Lookup API. This shares the full URL with Google; without a key, no external request is made. A Safe Browsing no-match means only "not known to this feed", never "safe". Confirmed blocklist/API matches override the model; the dashboard shows the evidence source, reputation status, and a model-agreement confidence estimate. The three-model probability average was tested and not selected because it did not improve holdout F1.

When no raw URL column is available, the loader maps only URL-derived numeric fields into the same model schema. Exact numeric fallback mapping:

| Shared feature | PhiUSIIL input column candidates |
|---|---|
| `url_length` | `URLLength`, `url_length` |
| `domain_length` | `DomainLength`, `domain_length` |
| `tld_length` | `TLDLength`, `tld_length` |
| `is_https` | `IsHTTPS`, `is_https` |
| `num_subdomains` | `NoOfSubDomain`, `NoOfSubdomains`, `num_subdomains` |
| `num_dots` | `NoOfDotsInURL`, `num_dots` |
| `num_hyphens` | `NoOfHyphenInURL`, `num_hyphens` |
| `num_underscores` | `NoOfUnderScoreInURL`, `num_underscores` |
| `num_slashes` | `NoOfSlashInURL`, `num_slashes` |
| `num_digits` | `NoOfDegitsInURL`, `NoOfDigitsInURL`, `num_digits` |
| `num_query_params` | `NoOfQueryParameters`, `num_query_params` |
| `num_ampersands` | `NoOfAmpersandInURL`, `num_ampersands` |
| `has_ip_address` | `IsDomainIP`, `has_ip_address` |
| `has_punycode` | `HasPunycode`, `has_punycode` |

Unmapped lexical features are set to zero in numeric fallback mode. Page/source-code fields, semantic similarity scores, and HTML-derived features are deliberately excluded. Verify the source dataset's label encoding before use; this application follows PhiUSIIL's stated convention (legitimate 1, phishing 0).

Generate development data or train explicitly:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r ml-service/requirements.txt
# Only needed for the registered-domain research evaluation:
pip install -r ml-service/requirements-research.txt
cd ml-service
python scripts/generate_sample_data.py --output ../data/sample_urls.csv --rows 1200
python -m app.train --dataset ../data/sample_urls.csv --sample-size 800
python -m app.evaluate
# With an optional labeled external CSV:
python -m app.evaluate --external-dataset ../data/external_urls.csv
# Reproducible five-fold random vs registered-domain-disjoint research evaluation:
python -m app.evaluate --research-dataset ../data/PhiUSIIL_Phishing_URL_Dataset.csv --folds 5 --repeats 3
```

The research command trains each available classifier in both five-fold protocols, groups all subdomains by eTLD+1 using the bundled Public Suffix List, and writes pooled out-of-fold scores, per-fold metrics, means, standard deviations, and paired 95% domain-cluster bootstrap intervals for F1 and the split-method difference to `ml-service/artifacts/research_evaluation.json`. The bootstrap defaults to 1,000 repetitions and seed `2026`; override with `--bootstrap-repetitions`. The intervals condition on the repeated out-of-fold predictions and do not capture all model-training or dataset-source uncertainty. The evaluation does not use trusted-host policy or Safe Browsing results; it isolates the trained models. No Public Suffix List network fetch is performed.

For the optional **DeepURLBench external evaluation**, place the official `urls_without_dns.parquet` file at `data/external/DeepURLBench/urls_without_dns.parquet`, then run:

```sh
docker compose build ml-service
docker compose run --rm --no-deps ml-service python -m app.evaluate_external \
  --phiusiil /app/data/PhiUSIIL_Phishing_URL_Dataset.csv \
  --deepurlbench /app/data/external/DeepURLBench/urls_without_dns.parquet \
  --sample-size 10000 --sampling-seed 42026 --bootstrap-repetitions 2000
```

This scans the Parquet file in batches to create two estimates, excluding malware: (1) a uniform sample of eligible unseen registered domains across the full corpus, with one seeded-random URL selected per domain, and (2) a separate uniform sample of URL rows, with training URL/domain overlaps removed. It reports domain-bootstrap intervals for each. The two samples have different label proportions because they use different sampling units; neither proportion estimates live-web prevalence. The source data is licensed CC BY-NC 4.0; cite the dataset and its paper, do not redistribute the raw file, and check publication reuse terms. URLs are treated as offline data and must never be visited or resolved. The raw file and `data/external/` are Git-ignored. See `research/dataset_audit_deepurlbench.md` for the sampling audit, limitations, and current results.

For the second external source, obtain **URL-Phish version 2** from [Mendeley Data](https://data.mendeley.com/datasets/65z9twcx3r/2) and place `Dataset.csv` at `data/external/URL-Phish-v2/Dataset.csv`. Rebuild the ML image and run:

```sh
docker compose build ml-service
docker compose run --rm --no-deps ml-service python -m app.evaluate_url_phish \
  --phiusiil /app/data/PhiUSIIL_Phishing_URL_Dataset.csv \
  --url-phish /app/data/external/URL-Phish-v2/Dataset.csv \
  --sample-size 10000 --seed 42028 --bootstrap-repetitions 2000
```

The evaluator uses only raw URLs and labels, excludes all PhiUSIIL registered domains, samples one URL per unseen domain, and reports a paired domain-bootstrap comparison with an always-phishing baseline. The CSV's source labels have limitations and it has no per-URL timestamps; do not describe this as a temporal evaluation. The dataset record lists CC BY 4.0; attribute the source and confirm upstream and venue reuse terms. Never visit the URLs. Full audit and results are in `research/dataset_audit_url_phish.md`; raw data stays local and Git-ignored.

Sample data is deterministic and intended only for smoke tests and interface development; it is not a meaningful benchmark.

## Run locally without Docker

1. Start PostgreSQL 16 and create database/user credentials matching the values in `backend/src/main/resources/application.properties` or override `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, and `SPRING_DATASOURCE_PASSWORD`.
2. Start the ML service:
   ```sh
   cd ml-service
   python -m venv .venv && . .venv/bin/activate
   pip install -r requirements.txt
   uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
3. Start the Java API in another shell:
   ```sh
   cd backend
   mvn spring-boot:run
   ```
4. Start the dashboard in a third shell:
   ```sh
   cd frontend
   npm install
   npm run dev
   ```
   The Vite dev server listens on port 3000 and calls `http://localhost:8080/api/v1`. Set `VITE_API_URL` to change that URL.

## Chrome extension

1. Start the backend and ML service (the extension submits scans through the backend at `http://localhost:8080/api/v1`).
2. In Chrome, open `chrome://extensions` and enable **Developer mode**.
3. Choose **Load unpacked** and select this repository's `extension/` directory.
4. Pin **UrlXplain URL Security**, open a website, and click the extension. It will populate the active tab URL; click **Scan** to submit it.
5. The popup's **BACKEND API URL** field lets you configure a different backend base URL; the value is synced in Chrome storage. Enable **Navigation protection** to check completed HTTP(S) navigations and inject a warning banner when the returned verdict is Phishing with High risk. The extension requests access to visited pages for this optional behavior; disable the toggle when it is not wanted.

## API examples

```sh
curl -s http://localhost:8080/api/v1/health
curl -s -X POST http://localhost:8080/api/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://secure-login.example.xyz/verify?token=123","source":"WEB_DASHBOARD"}'
curl -s 'http://localhost:8080/api/v1/scans?page=0&size=20'
curl -s http://localhost:8080/api/v1/models/evaluation
```

The prediction response contains the normalized URL, `prediction` (`Legitimate` or `Phishing`), label, phishing probability, risk score/level, model name, all extracted features, and top human-readable indicators. Comparison metrics treat phishing as the positive class, so confusion-matrix TP/FP/TN/FN are in phishing-positive order. A scan's source is `WEB_DASHBOARD` or `CHROME_EXTENSION`.

## Tests

```sh
cd ml-service && python -m pytest -q
cd ../backend && mvn test
cd ../frontend && npm run build
```

The Python suite covers shared feature extraction, prediction validation and response consistency, URL perturbations, raw-URL and PhiUSIIL numeric-column loading, class-stratified sampling, cross-dataset metrics, and evaluation/error-analysis structure. Java tests cover request validation, ML client failures, and scan persistence behavior. Tests may train the generated sample dataset on initial ML startup when no saved artifact exists.

GitHub Actions runs the Python suite, Spring Boot tests, frontend production build, and Chrome extension JavaScript syntax checks on pushes and pull requests targeting `main` (`.github/workflows/ci.yml`).
