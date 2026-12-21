# LogTrace — Application Incident Timeline Reconstructor

LogTrace is a local Python & Flask web application that ingests raw application logs (`.log` / `.txt`) and converts thousands of noisy entries into a structured incident timeline, repeated error breakdown, anomaly report, and downloadable PDF/CSV post-mortem — running 100% locally with no external AI services, paid APIs, or API keys.

## Key Capabilities

- **Multi-format Log Ingestion & Validation**: Supports ISO-8601, Python logging, Nginx/Apache CLF, Syslog, and JSON lines. Validates extensions, size limits (16 MB), empty payloads, and disguised binary files. Unrecognized lines are safely preserved as `UNKNOWN` for manual inspection rather than silently dropped.
- **Repeated Error Clustering**: Masks dynamic UUIDs, IPs, ports, hex IDs, and durations to group hundreds of repeating errors into single fault clusters with occurrence rates.
- **Chronological Incident Timeline & Gap Detection**: Collapses repetitive baseline noise into a clear progression (`First Warning` -> `Error Burst` -> `Log Silence / Time Gap` -> `Critical Failure` -> `Recovery`), alongside statistical + configurable time-gap detection.
- **Error Escalation Sequences & Root-Cause Clues**: Traces warning/error precursors immediately preceding major failures and surfaces cautious, evidence-backed investigative hypotheses (never claiming a confirmed root cause).
- **Incident Comparison**: Diffs two analyzed log files side-by-side to highlight new fault signatures, resolved patterns, and frequency shifts.
- **Visualizations & Exports**: Generates Matplotlib incident charts, ReportLab PDF post-mortem reports, and formula-sanitized CSV exports stored alongside SQLite history.

## Project Structure

```text
LogTrace/
├── app.py                   # Flask application factory, security headers, CSRF & error handlers
├── config.py                # Paths, limits, and environment config classes
├── requirements.txt
├── database/                # SQLite schema & connection context manager
├── analyzer/                # Core parsing, timestamping, grouping, timeline, anomaly & report engine
├── routes/                  # Modular Flask blueprints (main, upload, analysis, reports)
├── models/                  # SQLite data-access repository functions
├── utils/                   # Upload validation, safe path handling, and formatters
├── templates/               # Responsive Jinja2 views (Bootstrap + custom warm editorial theme)
├── static/                  # Custom CSS, interactive Canvas/AJAX JS, and logo
├── sample_logs/             # Built-in realistic logs for immediate testing
├── uploads/                 # Managed uploaded log storage
├── generated_reports/       # Generated Matplotlib charts, PDFs, and CSVs
├── instance/                # Local SQLite database (logtrace.db)
└── tests/                   # Automated pytest unit & integration suite
```

## Quick Start

```bash
cd LogTrace
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser. You can upload any `.log`/`.txt` file or click **Analyze** on one of the built-in sample logs (`checkout-outage.log`, `gateway-spike.log`, `mixed-unstructured.log`).

## Running Tests

```bash
pytest -v
```


## Architecture, API & Security Documentation
- [Architecture Overview](docs/ARCHITECTURE.md)
- [JSON API Reference](docs/API_REFERENCE.md)
- [Security Controls](docs/SECURITY.md)
- [Testing & Verification](docs/TESTING.md)
- Run `python scripts/check_quality.py` and `python scripts/verify_platform.py` before deployment.
- [Production Deployment Checklist](docs/DEPLOYMENT.md)
