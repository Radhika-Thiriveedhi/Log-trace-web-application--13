# LogTrace Changelog

## Phase 1 & Phase 2 Hardening
- Removed client-side `.innerHTML` sinks across upload preview, timeline tooltip, and log explorer.
- Hardened response headers (`Permissions-Policy`, `COOP`), XHR CSRF JSON handling, redirect guard, and export sandboxing.
- Eliminated duplicate ReportLab `TableStyle` and blueprint helper wrappers.
- Added REST telemetry APIs, CI pipeline, offline QA scripts (`scripts/check_quality.py`, `scripts/verify_platform.py`), and technical manuals.
- Completed Phase 2 accessibility styles, QA verification tools, CI workflow, docs, and E2E regression tests.
- Added cluster dominance detection, normalized severity density rates, and log threshold validators.
- Added Day 2 timeline milestone telemetry, silence gap summary API, and cluster badge helper.
- Finalized Day 2 release hardening, API documentation sync, deployment guide, and full pytest sweep.
