"""Shared Jinja2 templates object — used by every router."""

from pathlib import Path

from fastapi.templating import Jinja2Templates

from config import _load_version
from csrf import generate_csrf_token


_templates_path = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=_templates_path)

# register a `min` filter so templates can do {{ value | min(100) }}
templates.env.filters["min"] = lambda value, cap: min(value, cap)


def _sparkline_points(data: list[dict]) -> str:
    """Convert [{cpu, mem, disk}] to SVG polyline points string.

    X = sample index, Y = 100 - cpu% (inverted: high CPU = low Y = top of SVG).
    """
    return " ".join(f"{i},{100 - d.get('cpu', 0):.1f}" for i, d in enumerate(data))


templates.env.filters["sparkline_points"] = _sparkline_points

# inject version into every template automatically
templates.env.globals["version"] = _load_version()

# csrf_token(request) → signed token for the current session, or "" if no session
templates.env.globals["csrf_token"] = lambda req: getattr(
    getattr(req, "state", None), "csrf_token", ""
)
