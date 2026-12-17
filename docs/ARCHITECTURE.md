# LogTrace Architecture Overview

## Modules
- `analyzer/`: Log parser, timestamp extractor, severity/error classifier, cluster grouper, timeline builder, anomaly detector, and ReportLab/Matplotlib generator.
- `models/`: SQLite database layer (`models/analysis_model.py`, `database/db.py`).
- `routes/`: Blueprint web and JSON endpoints (`main`, `upload`, `analysis`, `reports`).
- `utils/`: Secure file handlers, strict validators, and CSV/time formatters.
