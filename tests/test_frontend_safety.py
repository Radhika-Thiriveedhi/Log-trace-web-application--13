"""Static checks confirming zero .innerHTML DOM sinks and accessibility styling."""

from __future__ import annotations

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_js_files_do_not_assign_innerhtml():
    for js_file in (ROOT / "static" / "js").glob("*.js"):
        src = js_file.read_text(encoding="utf-8")
        assert ".innerHTML =" not in src and ".innerHTML=" not in src



def test_css_defines_focus_visible_and_mobile_table_rules():
    scss = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    assert ":focus-visible" in scss
    dcss = (ROOT / "static" / "css" / "dashboard.css").read_text(encoding="utf-8")
    assert "table-responsive" in dcss
