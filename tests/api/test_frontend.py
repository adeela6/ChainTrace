"""Static checks on the frontend in app/static (C), run against every page.

- the admin pages are served by the app
- every form control has a label (test plan section 9: "every input has a label")
- every dialog has a title, every button an explicit type
- no script writes HTML from data (innerHTML) or uses inline event handlers
- every API path the JavaScript calls is a real route with that method
"""

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[2] / "app" / "static"
PAGES = sorted(STATIC.glob("*.html"))
SCRIPTS = sorted(STATIC.glob("*.js"))


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.label_for, self.controls, self.dialogs, self.buttons = set(), set(), [], [], []
        self._label_depth = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "label":
            self._label_depth += 1
            if a.get("for"):
                self.label_for.add(a["for"])
        elif tag in {"input", "select", "textarea"} and a.get("type") not in {"hidden", "submit", "button"}:
            self.controls.append((a, self._label_depth > 0))
        elif tag == "dialog":
            self.dialogs.append(a)
        elif tag == "button":
            self.buttons.append(a)

    def handle_endtag(self, tag):
        if tag == "label":
            self._label_depth -= 1


def parse(page: Path) -> PageParser:
    parser = PageParser()
    parser.feed(page.read_text(encoding="utf-8"))
    return parser


def test_admin_pages_are_served(client):
    for name in ("audit.html", "audit.js", "settings.html", "settings.js", "case.html", "case.js"):
        r = client.get(f"/{name}")
        assert r.status_code == 200, name


@pytest.mark.parametrize("page", PAGES, ids=[p.name for p in PAGES])
def test_every_form_control_has_a_label(page):
    parsed = parse(page)
    for attrs, inside_label in parsed.controls:
        labelled = (
            inside_label
            or attrs.get("id") in parsed.label_for
            or attrs.get("aria-label")
            or attrs.get("aria-labelledby")
        )
        assert labelled, f"{page.name}: control {attrs} has no label"


@pytest.mark.parametrize("page", PAGES, ids=[p.name for p in PAGES])
def test_dialogs_have_titles_and_buttons_have_types(page):
    parsed = parse(page)
    for dialog in parsed.dialogs:
        assert dialog.get("aria-labelledby") in parsed.ids, f"{page.name}: dialog {dialog} has no title"
    for button in parsed.buttons:
        assert button.get("type") in {"button", "submit"}, f"{page.name}: button {button} has no type"


@pytest.mark.parametrize("script", SCRIPTS, ids=[s.name for s in SCRIPTS])
def test_scripts_never_write_html_from_data(script):
    source = script.read_text(encoding="utf-8")
    for pattern in (r"\.innerHTML\s*=", r"\.outerHTML\s*=", r"insertAdjacentHTML", r"document\.write"):
        assert not re.search(pattern, source), f"{script.name} uses {pattern}"
    for page in PAGES:
        assert not re.search(r"\son[a-z]+\s*=", page.read_text(encoding="utf-8")), f"{page.name}: inline handler"


CALL = re.compile(r'apiRequest\(\s*"(GET|POST|PUT|PATCH|DELETE)",\s*[`"]([^`"?]+)')


def test_every_api_call_in_the_frontend_is_a_real_route(client):
    routes = []  # from the OpenAPI schema: this FastAPI version nests included routers
    for path, operations in client.app.openapi()["paths"].items():
        pattern = re.sub(r"\{[^}]+\}", "[^/]+", path.removeprefix("/api/v1"))
        routes.append(({m.upper() for m in operations}, re.compile(f"^{pattern}$")))

    calls = []
    for script in SCRIPTS:
        for method, path in CALL.findall(script.read_text(encoding="utf-8")):
            calls.append((script.name, method, re.sub(r"\$\{[^}]+\}", "X", path)))
    assert len(calls) >= 15, "the call pattern stopped matching; update CALL"

    for name, method, path in calls:
        assert any(method in methods and rx.match(path) for methods, rx in routes), \
            f"{name}: {method} {path} is not an API route"
