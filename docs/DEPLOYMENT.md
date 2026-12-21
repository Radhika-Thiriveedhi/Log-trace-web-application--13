# LogTrace Production Deployment Checklist

1. Configure `LOGTRACE_SECRET_KEY` (`>= 32` characters) and keep `WTF_CSRF_ENABLED=True`.
2. Ensure `MAX_CONTENT_LENGTH` and `MAX_LOG_LINES` match your infrastructure memory limits.
3. Run `python scripts/check_quality.py`, `python scripts/verify_platform.py`, and `pytest -v` before rollout.

4. Keep `uploads/`, `generated_reports/`, and `instance/` writable with non-executable permissions.
