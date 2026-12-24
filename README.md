# AuthGuard

AuthGuard is a Flask educational web app for secure login learning, controlled password guessing simulations, phishing awareness, URL structure checks, and personal security reports. It is designed for a local university project demonstration.

## Objectives

- Demonstrate secure registration and authentication using bcrypt and server-side sessions.
- Explain password strength and predictable patterns.
- Demonstrate password guessing only against fixed internal samples.
- Teach phishing warning signs without collecting credentials.
- Assess URL structure locally without opening or fetching the submitted address.
- Keep reports scoped to their owner and restrict educator pages by role.

## Technologies

Python 3.10+, Flask, Flask-SQLAlchemy, Flask-Migrate, SQLite, bcrypt, Flask-WTF, Flask-Session, Flask-Limiter, Jinja2, HTML, CSS, and vanilla JavaScript.

## Features

- Registration, login, logout, email-based password reset, bcrypt password hashes, CSRF protection, server-side sessions, throttling, and temporary failed-login lockouts.
- Password strength scoring on a consistent 0–6 scale with live feedback and an accessible show/hide eye control on password inputs.
- Bounded internal brute-force demonstration with weak, medium, and strong fixed samples; no real accounts or network targets.
- Fictional phishing exercise with answer scoring, missed and incorrect selections, and explanations; no credential submission.
- Explainable local URL heuristic score (0–100), findings, and recommendations. The app does not visit submitted links.
- Account-scoped security reports, an activity dashboard with database-backed statistics, and a role-protected educator console.
- SQLite schema migrations and automated unittest coverage.

## Project structure

    AuthGuard/
    ├── __init__.py                 Flask app factory and routes
    ├── config.py                   Environment and cookie configuration
    ├── models.py                   SQLAlchemy models
    ├── security.py                 Password and URL analysis
    ├── run.py                      Local app entry point
    ├── static/                     JavaScript and CSS
    ├── templates/                  Jinja pages
    ├── migrations/                 Flask-Migrate revision history
    ├── tests/                      unittest suite
    ├── requirements.txt
    ├── .env.example
    └── README.md

The Desktop folder itself is the Python package directory. run.py adds its parent folder to Python's import path, so the folder does not need to be renamed.

## Requirements and installation (Windows PowerShell)

Python 3.10 or newer is required. On this computer, Python is available at the LocalAppData Python 3.12 path. In PowerShell:

    Set-Location 'C:\Users\it\Desktop\AuthGuard'
    $python = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe'
    & $python -m venv .venv
    & .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    Copy-Item .env.example .env

If Python is installed at a different location, update $python to that python.exe path. The commands call the environment interpreter directly and do not require running Activate.ps1, so PowerShell execution policy does not need to be changed.

Set SECRET_KEY in .env to a unique random value before deployment. APP_ENV=production requires a configured SECRET_KEY and forces secure session cookies. For local HTTP, keep APP_ENV=development and COOKIE_SECURE=false. The default SQLite database is authguard.db in this project folder. Do not commit .env or the local database.

## Initialize and run

Apply the included migration, then start the development server:

    & .\.venv\Scripts\python.exe -m flask --app run:app db upgrade
    & .\.venv\Scripts\python.exe run.py

Open http://127.0.0.1:5000, choose Create an account, and register. There is no hardcoded account or password. The existing local database in this folder was created with the current schema; if it has not yet been stamped by Alembic, back it up and run the following once before db upgrade:

    & .\.venv\Scripts\python.exe -m flask --app run:app db stamp head

The stamp command records the existing schema version without recreating tables or deleting user records. For a clean database, use db upgrade directly.

## Promote an educator account

Register the account first. Stop the app, then run this command and enter the registered email when prompted:

    & .\.venv\Scripts\python.exe -m flask --app run:app promote-admin

The backend checks the educator role for every admin request.

## Automated checks

    & .\.venv\Scripts\python.exe -m compileall -q __init__.py config.py models.py run.py security.py password_reset.py migrations tests
    & .\.venv\Scripts\python.exe -m unittest discover -s tests -v
    node --check static/app.js
    & .\.venv\Scripts\python.exe -m pip check

## Configuration

- SECRET_KEY: signing key; required in production.
- APP_ENV: development or production.
- COOKIE_SECURE: enable Secure cookies for HTTPS. Production enables this automatically.
- RATELIMIT_STORAGE_URI: defaults to in-memory request limiting for a single-process local demo. Configure Redis for a multi-worker deployment.
- APP_TIMEZONE: report display timezone.
- DATABASE_URL: optional override; by default SQLite is stored in this project folder.
- SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_USE_TLS, MAIL_DEFAULT_SENDER: configure an SMTP submission server (usually STARTTLS on port 587) to deliver password-reset mail. Leave the host and sender blank until valid settings are available; credentials belong only in `.env`.
- RESET_BASE_URL: trusted public AuthGuard origin used for reset links. Set it explicitly; production requires HTTPS and SMTP TLS.

## Forgot password / password reset

The Login page links to **Forgot Password?**. Enter the account email to request a link. Valid addresses receive the same generic response whether registered or not. Requests are limited to five per source address per hour. When SMTP is not configured, the page displays a service notice and does not create or expose reset tokens.

Signed-in users can open **Account Settings** from the workspace navigation to edit their profile, request a recovery-email verification link, change their password, or delete their account. Recovery email confirmation uses the same SMTP settings above, expires after 24 hours, and stores only a hash of its single-use token. Account deletion requires the current password and explicit confirmation, removes that user's reports and activity records, and invalidates their sessions. No external account providers are currently supported. The top-bar theme control switches between dark and light themes.

Set the SMTP and reset-origin variables in `.env` to enable delivery. Reset messages contain a 256-bit random, single-use token that expires after 30 minutes. The database stores only its SHA-256 digest; a new accepted request revokes earlier unused tokens. The token is placed in the URL fragment, which the browser does not send in its HTTP request; local JavaScript moves it into the password form and removes it from the address bar before submission. Reset pages are non-cacheable and use a no-referrer policy. Passwords are checked against the existing strength policy and hashed with bcrypt. SMTP credentials and reset URLs/tokens are never logged.

Apply the additive `password_reset_token` schema migration before starting a database that has not yet been upgraded:

    & .\.venv\Scripts\python.exe -m flask --app run:app db upgrade

If mail delivery fails, the same generic response is shown and no token is committed. Configure a reachable SMTP server and an HTTPS `RESET_BASE_URL` in production. The current local database has been upgraded with this table; no user records were changed.

## Ethical boundaries and limitations

The Advanced Attack Simulation uses fixed synthetic fixtures for brute force, dictionary attacks, password spraying, and credential stuffing. It runs only in a bounded local engine, never contacts an authentication endpoint, and writes event-backed run details to each user's existing Security Reports. The comparison starts two runs with identical inputs and changes only the simulated defense flag. The per-account failed-attempt threshold is configurable from two to four; simulated lockout recovery occurs after six further attempt intervals. This defense is isolated from AuthGuard login controls. Reports show candidate text only for the local synthetic dictionary exercise; no real user passwords or credentials are collected or stored. The phishing exercise is fictional and does not receive credentials. URL analysis is local and heuristic; it cannot guarantee that a URL is safe or malicious, and HTTPS alone does not prove legitimacy. Google Safe Browsing or another external reputation API is not configured, so submitted URLs are not shared externally. SQLite and in-memory rate limiting are intended for local demonstration, not a multi-worker public deployment.

## Email Analyzer

Authenticated users can open **Email Analyzer** from the sidebar or Dashboard Quick Setup. Enter sender, optional Reply-To, subject, body, and optional headers, or paste a complete email into the body field. The analyzer inspects the supplied message locally, reuses the URL checker for extracted links, and never opens links or attachments. Analysis reports store classification, risk, indicators, and link domains by default, not the message body or full link. Select the privacy checkbox to store the submitted email fields in your own report. Reports are scoped to their owner.

The analyzer combines explainable local indicators with an optional TF-IDF + Logistic Regression subject classifier. No model is bundled or trained by default; without an artifact the page explicitly reports that it is using local indicators and displays no model confidence. If a model is available, its raw subject score is labeled uncalibrated and is not a probability. The heuristic risk score is separate. A low score cannot prove an email is safe. The app does not independently authenticate sender headers or call an external LLM/reputation service.

### Optional model training

The training pipeline uses the [Phishing Email Curated Cleaned dataset](https://huggingface.co/datasets/it4lia/PhishingEmailCuratedDatasets_Cleaned), whose dataset card lists CC BY 4.0, Parquet format, about 181,907 labeled phishing/legitimate rows, and an `email_clean_metadata.parquet` file with `label_str` and `email_subject` columns. It derives from multiple public corpora and the [original Zenodo dataset collection](https://doi.org/10.5281/zenodo.8339691), so keep the source attribution and collection-bias limitations in mind. AuthGuard trains on subject text only, not on the dataset's separate engineered feature matrix.

Download the Parquet file from the dataset page yourself; the project does not bundle the dataset or claim model metrics before training. Then install the optional dependencies and train:

    & .\.venv\Scripts\python.exe -m pip install -r requirements-email-ai.txt
    & .\.venv\Scripts\python.exe train_email_model.py 'C:\path\to\email_clean_metadata.parquet'

The script uses a fixed stratified 80/20 random holdout to print measured precision/recall/F1, then fits and saves the model plus vectorizer to `artifacts/email_subject_model.joblib`. It ignores empty subjects and unsupported labels, and drops rows marked `_keep_row=False`. Restart the app after training. Only load artifacts created by this trainer; joblib files can execute code. Email-model training has not been run; its separate dataset is not included.

## AI URL Threat Detection

The existing `/url` checker still runs the original heuristic analysis unchanged. When the local Random Forest artifact exists, the same submitted URL is also assessed by a model that parses only URL text; it never opens or fetches the link. The results are shown separately with a cautious agreement/disagreement summary. The two risk measures are not averaged. Without a usable model artifact, the route continues to work and reports heuristic-only analysis.

### Dataset, preparation, and training

The model was trained from the [PhiUSIIL Phishing URL (Website) dataset](https://archive.ics.uci.edu/dataset/967/phiusiil-phishing-url-dataset), UCI dataset 967, by Arvind Prasad and Shalini Chandra (2024; DOI 10.1016/j.cose.2023.103545), licensed CC BY 4.0. UCI reports 235,795 records (134,850 legitimate, 100,945 phishing), and documents label `1` as legitimate and `0` as phishing. Its donation date is 2024-03-03; the dataset page describes the included URLs as recent but does not give exact sample collection dates. It is a static, single-source snapshot and can contain collection and source bias.

The archive contains one CSV. Training uses only its raw `URL` and `label` columns; page-content and precomputed features are discarded. URLs are treated as strings and parsed locally, never visited. Empty, invalid, unsupported, overlong, and conflicting records are excluded; exact URL duplicates are removed. In the obtained copy, 8 URLs/labels were invalid, 425 duplicate rows were removed, no conflicts were found, and 235,362 samples remained (134,850 legitimate; 100,512 phishing). The archive and extracted CSV remain in ignored `data/raw/` for reproducibility.

To re-download from the official UCI archive and train in this checkout:

    New-Item -ItemType Directory -Force data\raw
    Invoke-WebRequest 'https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip' -OutFile data\raw\phiusiil.zip
    & .\.venv\Scripts\python.exe -c "import zipfile; zipfile.ZipFile('data/raw/phiusiil.zip').extract('PhiUSIIL_Phishing_URL_Dataset.csv', 'data/raw'); import pathlib; pathlib.Path('data/raw/PhiUSIIL_Phishing_URL_Dataset.csv').rename('data/raw/phiusiil.csv')"
    & .\.venv\Scripts\python.exe -m pip install -r requirements-email-ai.txt
    & .\.venv\Scripts\python.exe train_url_model.py data/raw/phiusiil.csv

The trainer shares `url_threat.py` feature extraction with live inference. It extracts 26 lexical and structural fields, then trains a 120-tree, depth-limited Random Forest. It creates a stratified, approximate registrable-domain-disjoint 64/16/20 train/validation/test split with fixed seeds. Domain groups approximate the registrable domain from the last two hostname labels (with a short list of common multi-label suffixes); this is not a full Public Suffix List. The phishing threshold is selected on validation data by maximizing F2, weighting missed phishing URLs more heavily than false alarms. Test data is evaluated only after the model and threshold are fixed.

Training writes `artifacts/url_threat_model.joblib` and `artifacts/url_threat_evaluation.json`. Joblib artifacts can execute code when loaded; use only the model generated by this project's own training script. Global feature importance is shown separately from URL-specific observable traits and is not presented as a per-URL causal explanation. The displayed phishing vote share and threshold are uncalibrated, not probabilities or confidence.

### Measured evaluation for the included model

On the untouched, domain-grouped 47,073-row test split, the trained model measured:

- Accuracy 99.18%; legitimate precision/recall/F1 99.65%/98.91%/99.28%; phishing precision/recall/F1 98.55%/99.54%/99.04%.
- ROC-AUC 0.9980; PR-AUC (average precision) 0.9985.
- Confusion matrix (actual rows; predicted columns, order legitimate then phishing): `[[26675, 295], [93, 20010]]`.
- Validation-selected phishing vote-share threshold: 8.14% (validation F2 0.9881, precision 98.30%).

At this operating point, 93 phishing samples were missed and 295 legitimate samples were flagged in the test split. These figures describe this dataset and split only; they are not a guarantee of real-world performance. The source may contain labeling/collection bias, lexical signals may reflect its collection process, and there is no independent temporal or external-dataset evaluation. The model sees no page content, redirects, DNS, TLS, domain reputation, or live threat intelligence. Phishing domains and URL patterns change over time.

The leading global feature importances were `uses_https` (22.21%), `uses_http` (21.45%), and slash count (21.01%). Their prominence may indicate dataset/source shortcuts, so the high in-split scores should be treated cautiously and do not establish performance on new sources or future campaigns.



## AI Security Assistant

The authenticated **AI Security Assistant** supports the OpenAI Responses API and a local Ollama server through the existing OpenAI SDK. Install the project dependencies and configure one provider in the server-side `.env`; never commit credentials.

For local Ollama with the downloaded Qwen model:

    AI_PROVIDER=ollama
    OLLAMA_BASE_URL=http://127.0.0.1:11434/v1
    OLLAMA_MODEL=qwen3:4b
    OLLAMA_THINK=false
    OLLAMA_TIMEOUT_SECONDS=180

Start the Ollama application/server and confirm `qwen3:4b` is installed (`ollama list`). AuthGuard makes local requests to Ollama's OpenAI-compatible Responses API using the configured base URL. The local branch sends the complete bounded conversation history on each request, uses `think=false`, and does not send OpenAI's `store` option. No OpenAI key is required and no external provider is contacted in this mode. AuthGuard does not download models automatically. A missing local server/model or timeout produces a user-safe retry/configuration message.

To use OpenAI instead, set:

    AI_PROVIDER=openai
    OPENAI_API_KEY=your-server-side-key
    OPENAI_MODEL=your-supported-model-name

Restart the Flask app after configuration. Leave provider settings blank to show the explicit unconfigured state; AuthGuard does not fabricate AI responses. Messages are limited in size/rate and are not saved by AuthGuard. Email explanations send only the stored structured findings (never saved message bodies, raw headers, or complete URLs). Simulation and report context is rebuilt server-side and scoped to the signed-in owner. No web search, tools, or actions are available to the model. The OpenAI SDK is declared in `requirements.txt`; install with `& .\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt`.
