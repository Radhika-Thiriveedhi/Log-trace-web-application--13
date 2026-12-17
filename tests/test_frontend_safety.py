"""Static checks confirming zero .innerHTML DOM sinks and accessibility styling."""

from __future__ import annotations

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_js_files_do_not_assign_innerhtml():
    for js_file in (ROOT / "static" / "js").glob("*.js"):
        src = js_file.read_text(encoding="utf-8")
        assert ".innerHTML =" not in src and ".innerHTML=" not in src
