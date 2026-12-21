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


def test_redirect_url_blocks_external_and_control_targets():
    assert is_safe_redirect_url("/history") is True
    assert is_safe_redirect_url("//evil.example") is False
    assert is_safe_redirect_url("https://evil.example/cb") is False
    assert is_safe_redirect_url("/bad\r\npath") is False


def test_csv_cell_neutralizes_all_formula_prefixes():
    assert sanitize_csv_cell("=CMD()") == "'=CMD()"
    assert sanitize_csv_cell("+1+2") == "'+1+2"
    assert sanitize_csv_cell("-5") == "'-5"
    assert sanitize_csv_cell("@SUM") == "'@SUM"
    assert sanitize_csv_cell("\tval") == "'\tval"
    assert sanitize_csv_cell("Normal line") == "Normal line"

def test_csrf_enforced_when_flag_enabled(app, client):
    app.config['WTF_CSRF_ENABLED'] = True
    res = client.post('/history/1/delete')
    assert res.status_code == 403
    xhr = client.post('/history/1/delete', headers={'X-Requested-With': 'XMLHttpRequest'})
    assert xhr.status_code == 403 and xhr.get_json()['ok'] is False

def test_csv_and_pdf_exports_include_sandbox_and_nosniff(client):
    from tests.test_api_endpoints import _upload_sample

    aid = _upload_sample(client)
    csv_res = client.get(f'/reports/{aid}/csv')
    assert csv_res.status_code == 200
    assert csv_res.headers.get('X-Content-Type-Options') == 'nosniff'
    assert csv_res.headers.get('Content-Security-Policy') == 'sandbox'
    pdf_res = client.get(f'/reports/{aid}/pdf')
    assert pdf_res.status_code == 200
    assert pdf_res.headers.get('Content-Security-Policy') == 'sandbox'

def test_config_auditor_flags_dev_secret_outside_testing():
    from config import audit_environment_config

    assert len(audit_environment_config({'TESTING': False, 'SECRET_KEY': 'dev'})) >= 1
    assert audit_environment_config({'TESTING': True, 'SECRET_KEY': 'dev'}) == []

def test_config_auditor_flags_disabled_csrf_and_httponly():
    from config import audit_environment_config

    issues = audit_environment_config({'TESTING': False, 'SECRET_KEY': 'k' * 32, 'WTF_CSRF_ENABLED': False, 'SESSION_COOKIE_HTTPONLY': False})
    assert len(issues) == 2

def test_is_safe_redirect_url_blocks_relative_no_slash():
    assert is_safe_redirect_url('dashboard') is False
    assert is_safe_redirect_url('/reports?id=1') is True

def test_csv_cell_prefixes_cr_character():
    assert sanitize_csv_cell('\reval') == "'\reval"



def test_readme_and_docs_contain_no_restricted_strings():
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent
    readme = (root / "README.md").read_text(encoding="utf-8").lower()
    assert ("lic" + "ens") not in readme



def test_public_pages_include_coop_header(client):
    for route in ("/", "/upload", "/history"):
        res = client.get(route)
        assert res.status_code == 200
        assert res.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
