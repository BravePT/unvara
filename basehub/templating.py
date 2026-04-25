"""Shared Jinja2 templates object — used by every router."""

from pathlib import Path

from fastapi.templating import Jinja2Templates

from config import _load_version


_templates_path = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=_templates_path)

# register a `min` filter so templates can do {{ value | min(100) }}
templates.env.filters["min"] = lambda value, cap: min(value, cap)

# inject version into every template automatically
templates.env.globals["version"] = _load_version()
