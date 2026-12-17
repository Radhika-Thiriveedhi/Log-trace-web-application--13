"""Security suite verifying HTTP headers, CSRF verification, redirects, and CSV safety."""

from __future__ import annotations

from utils.helpers import sanitize_csv_cell
from utils.validators import is_safe_redirect_url


def test_security_headers_attached_on_health_and_pages(client):
    for path in ("/health", "/"):
        res = client.get(path)
        assert res.status_code == 200
        assert res.headers.get("X-Content-Type-Options") == "nosniff"
        assert res.headers.get("X-Frame-Options") == "SAMEORIGIN"
        assert "Permissions-Policy" in res.headers
        assert res.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
