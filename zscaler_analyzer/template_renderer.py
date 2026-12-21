"""
Template rendering for Sift HTML reports using Jinja2.

Provides a clean interface to render HTML reports with Jinja2 templates,
with fallback support for environments without Jinja2.
"""

import os
from typing import Dict, Any, Optional

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    from markupsafe import Markup
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False
    Markup = str  # type: ignore[misc,assignment]


def _escape_html(text: Any) -> Any:
    """Escape HTML special characters once and mark safe for Jinja2 autoescape."""
    if JINJA2_AVAILABLE and isinstance(text, Markup):
        return text
    s = text if isinstance(text, str) else str(text)
    escaped = (
        s.replace("&", "&amp;")
         .replace("<", "&lt;")
         .replace(">", "&gt;")
         .replace('"', "&quot;")
         .replace("'", "&#39;")
    )
    return Markup(escaped) if JINJA2_AVAILABLE else escaped


def _severity_color(severity: str) -> str:
    """Map severity level to hex color."""
    colors = {
        "CRITICAL": "#dc2626",
        "HIGH":     "#ea580c",
        "MEDIUM":   "#d97706",
        "LOW":      "#2563eb",
        "INFO":     "#64748b",
    }
    return colors.get(severity, "#64748b")


def _severity_bg(severity: str) -> str:
    """Map severity level to background color."""
    bgs = {
        "CRITICAL": "#fef2f2",
        "HIGH":     "#fff7ed",
        "MEDIUM":   "#fffbeb",
        "LOW":      "#eff6ff",
        "INFO":     "#f8fafc",
    }
    return bgs.get(severity, "#f8fafc")


def _format_number(num: int) -> str:
    """Format number with thousands separator."""
    return f"{num:,}"


def _custom_filters(env: "Environment") -> None:
    """Register custom Jinja2 filters."""
    env.filters['escape_html'] = _escape_html
    env.filters['severity_color'] = _severity_color
    env.filters['severity_bg'] = _severity_bg
    env.filters['format_number'] = _format_number


def _get_bundled_templates_dir() -> str:
    """Resolve the bundled templates directory across all runtime modes."""
    import sys
    # Nuitka compiled: __compiled__ is set in module globals; __file__ is valid
    if "__compiled__" in globals():
        # Go up two levels: zscaler_analyzer/template_renderer.py → zscaler_analyzer/ → base/
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cand = os.path.join(base, "zscaler_analyzer", "templates")
        if os.path.isdir(cand):
            return cand
        res_cand = os.path.normpath(os.path.join(base, "..", "Resources", "zscaler_analyzer", "templates"))
        if os.path.isdir(res_cand):
            return res_cand
        return cand
    # PyInstaller: sys._MEIPASS is the extraction dir
    if getattr(sys, 'frozen', False):
        base = getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))
        return os.path.join(base, "zscaler_analyzer", "templates")
    # Normal Python execution
    return os.path.join(os.path.dirname(__file__), "templates")


def _get_user_templates_dir() -> str:
    """Return ~/.{app_id}/templates/ — user-writable override for HTML templates."""
    try:
        from .product_config import app_id
        _app_id = app_id()
    except (ImportError, RecursionError):
        _app_id = "sift"
    import sys
    if sys.platform == "win32":
        base = os.path.join(
            os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), _app_id
        )
    else:
        base = os.path.join(os.path.expanduser("~"), f".{_app_id}")
    return os.path.join(base, "templates")


def render_html_report(context: Dict[str, Any]) -> str:
    """
    Render an HTML report using Jinja2 templates.

    Template lookup order (first directory with report.html wins):
      1. ~/.{app_id}/templates/   — user override, no rebuild required
      2. Bundled templates/        — shipped with the app

    Returns:
        Rendered HTML string, or empty string if Jinja2 is unavailable.
    """
    if not JINJA2_AVAILABLE:
        return ""

    # Determine template search path (user override takes priority)
    search_dirs = []
    user_dir = _get_user_templates_dir()
    if os.path.isfile(os.path.join(user_dir, "report.html")):
        search_dirs.append(user_dir)
    search_dirs.append(_get_bundled_templates_dir())

    env = Environment(
        loader=FileSystemLoader(search_dirs),
        autoescape=select_autoescape(["html", "xml"]),
    )
    _custom_filters(env)

    template = env.get_template("report.html")
    return template.render(context)
