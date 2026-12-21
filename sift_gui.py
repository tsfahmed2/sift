#!/usr/bin/env python3
"""
Sift — YAML-driven log diagnostics (GUI)

Author and product branding come from product.yaml — edit that file (or use
the in-GUI Product Config editor) to retarget Sift at a different product.

Uses subprocess for analysis so Stop actually kills the process.
Self-invokes with --cli flag — works both interpreted and Nuitka-compiled.

Build (Nuitka):
  Mac .app: python -m nuitka --standalone --macos-create-app-bundle --macos-app-name=Sift --enable-plugin=tk-inter --include-data-dir=detections=detections --include-data-files=product.yaml=product.yaml --include-module=yaml --include-module=sqlite3 --include-module=zscaler_analyzer sift_gui.py
  Mac bin:  python -m nuitka --standalone --onefile --disable-console --enable-plugin=tk-inter --include-data-dir=detections=detections --include-data-files=product.yaml=product.yaml --include-module=yaml --include-module=sqlite3 --include-module=zscaler_analyzer sift_gui.py
  Windows:  python -m nuitka --standalone --onefile --disable-console --enable-plugin=tk-inter --include-data-dir=detections=detections --include-data-files=product.yaml=product.yaml --include-module=yaml --include-module=sqlite3 --include-module=zscaler_analyzer sift_gui.py

Build (PyInstaller):
  Both:     pyinstaller sift_gui.spec

Or use the build script (recommended):
  Mac:      ./build.sh --gui --app
  Windows:  build.bat --gui
"""

import os
import sys
import platform
import threading
import subprocess
import signal
import datetime
import queue
from pathlib import Path
from typing import Optional, List, Tuple


def _ensure_std_streams() -> None:
    """Ensure sys.stdout/sys.stderr are valid streams in windowed (--disable-console) builds."""
    need_console = any(
        flag in sys.argv for flag in ("--cli", "--gui-smoke-test", "--help", "-h")
    )
    if sys.platform == "win32" and need_console and (sys.stdout is None or sys.stderr is None):
        try:
            import ctypes
            if ctypes.windll.kernel32.AttachConsole(-1):
                if sys.stdout is None:
                    sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
                if sys.stderr is None:
                    sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")
        except Exception:
            pass
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8", errors="replace")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8", errors="replace")


_ensure_std_streams()

# Import analyzer so Nuitka compiles it into the binary
try:
    import zscaler_analyzer  # noqa: F401 — imported for Nuitka compilation
    ANALYZER_AVAILABLE = True
except ImportError:
    ANALYZER_AVAILABLE = False

# ── Handle --cli mode BEFORE importing tkinter ────────────────────────────────
# This allows the compiled GUI binary to run the analyzer in headless mode
# (used by the GUI subprocess, and also for --validate-detections) even on
# systems where tkinter is not installed.
if "--cli" in sys.argv:
    sys.argv.remove("--cli")
    if ANALYZER_AVAILABLE:
        sys.exit(zscaler_analyzer.main())
    else:
        print("ERROR: analyzer module not found.", file=sys.stderr)
        sys.exit(2)


# ── GUI diagnostic tracing (opt-in) ───────────────────────────────────────────
# The analyzer subprocess gets a `--diagnostic <prefix>` flag that produces
# phase_log.txt / tracemalloc_top.txt / rss_timeline.csv / summary.txt /
# rss_timeline.html. The GUI is a separate process — these artifacts only
# describe analyzer memory, not GUI memory. To diagnose GUI-side memory
# pressure (Text-widget growth, after-queue leaks, etc.) wire the same
# tracer in here, gated on:
#
#     env  SIFT_GUI_DIAGNOSTIC=<dir>
#     cli  --gui-diagnostic <dir>
#
# The CLI flag takes priority. Both place artifacts under
# <dir>/gui_<YYYYMMDD_HHMMSS>/ so multiple runs don't overwrite. When neither
# is set, _maybe_enable_gui_diagnostic() returns immediately and the GUI runs
# with zero overhead — the tracer object is never constructed.
def _maybe_enable_gui_diagnostic() -> None:
    out_dir = os.environ.get("SIFT_GUI_DIAGNOSTIC", "")
    if "--gui-diagnostic" in sys.argv:
        i = sys.argv.index("--gui-diagnostic")
        if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("--"):
            out_dir = sys.argv[i + 1]
            del sys.argv[i:i + 2]
        else:
            del sys.argv[i:i + 1]
    if not out_dir:
        return
    out_dir = os.path.expanduser(out_dir)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(out_dir, f"gui_{ts}")
    try:
        from zscaler_analyzer.diagnostic import enable as _enable_diag
        _enable_diag(out_dir)
        # Surface the path on stderr so the user knows where to look.
        print(f"[Sift GUI] diagnostic tracing enabled: {out_dir}", file=sys.stderr)
    except Exception as _e:
        print(f"[Sift GUI] could not enable diagnostic tracing: {_e}", file=sys.stderr)


def _gui_phase(name: str) -> None:
    """Record a GUI lifecycle phase if diagnostic tracing is active.

    No-op (and free) when SIFT_GUI_DIAGNOSTIC / --gui-diagnostic was not set.
    """
    try:
        from zscaler_analyzer.diagnostic import get_tracer
        tr = get_tracer()
        if tr:
            tr.phase(name)
    except Exception:
        pass


def _gui_diag_finish() -> None:
    """Flush the diagnostic tracer (writes summary.txt + rss_timeline.html)."""
    try:
        from zscaler_analyzer.diagnostic import get_tracer
        tr = get_tracer()
        if tr:
            tr.finish()
    except Exception:
        pass


def _gui_diag_activate(out_dir: str) -> Optional[str]:
    """Activate the GUI-process tracer at runtime (e.g. from the Analyze
    button). Returns the actual output directory if tracing is on, None
    otherwise.

    Idempotent: if env var / --gui-diagnostic already activated the tracer
    at startup, the existing tracer is reused (and the original directory
    is returned) so we don't fragment artifacts across two folders.
    """
    try:
        from zscaler_analyzer.diagnostic import get_tracer, enable as _enable_diag
    except Exception:
        return None
    tr = get_tracer()
    if tr is not None:
        # Already active from env var or --gui-diagnostic. Reuse it.
        return getattr(tr, "out_dir", None)
    try:
        os.makedirs(out_dir, exist_ok=True)
        _enable_diag(out_dir)
        return out_dir
    except Exception:
        return None


def _gui_diag_note(msg: str) -> None:
    """Add a free-form annotation to the active tracer's phase log."""
    try:
        from zscaler_analyzer.diagnostic import get_tracer
        tr = get_tracer()
        if tr:
            tr.note(msg)
    except Exception:
        pass


_maybe_enable_gui_diagnostic()


# tkinter is only needed for the GUI — imported after --cli check
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

GUI_VERSION = "2.5.0"


# ---------------------------------------------------------------------------
# Product config — all branding and log paths come from product.yaml
# ---------------------------------------------------------------------------
try:
    from zscaler_analyzer.loaders import DETECTIONS_VERSION as _DETECTIONS_VERSION
    from zscaler_analyzer.loaders import load_yaml_version as _load_yaml_version
except ImportError:
    _DETECTIONS_VERSION = "unknown"
    def _load_yaml_version(_fname):
        return "unknown"

try:
    from zscaler_analyzer.product_config import (
        product_name, product_full_name, analyzer_name, app_id,
        log_dirs_for_platform, report_filename_prefix,
        _find_product_yaml,
    )
    _HAS_PRODUCT_CONFIG = True
except ImportError:
    _HAS_PRODUCT_CONFIG = False
    def product_name(): return ""
    def product_full_name(): return ""
    def analyzer_name(): return "Sift"
    def app_id(): return "sift"
    def log_dirs_for_platform(t=None): return []
    def report_filename_prefix(): return "sift_report"
    def _find_product_yaml(): return ""


def _detect_local_log_dir() -> Optional[str]:
    plat = "macos" if platform.system() == "Darwin" else "windows"
    dirs = log_dirs_for_platform(plat)
    # Also expand user-level paths that may have ~ in them
    expanded = [os.path.expanduser(d) for d in dirs]
    for d in expanded:
        if os.path.isdir(d):
            if any(f.suffix in (".log", ".zip") for f in Path(d).rglob("*") if f.is_file()):
                return d
    return None


def _get_self_cmd() -> List[str]:
    """Return the command to re-invoke Sift in --cli mode from any working directory.

    Dev mode (python interpreter):  [python3, -B, /abs/path/to/sift_gui.py, --cli]
    Compiled (Nuitka/.app/exe):     [/path/to/binary]  (--cli added by _build_cmd)
    """
    exe_name = os.path.basename(sys.executable).lower()
    is_python_interpreter = exe_name.startswith("python")

    if is_python_interpreter:
        return [sys.executable, "-B", os.path.abspath(__file__), "--cli"]
    # Compiled binary (Nuitka, PyInstaller) — call self, _build_cmd adds --cli
    return [sys.executable]


def _is_elevated() -> bool:
    """Check if the current process has elevated privileges."""
    if platform.system() == "Windows":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    else:
        # macOS/Linux — check for root
        return os.geteuid() == 0


def _has_full_disk_access() -> bool:
    """Check if we likely have Full Disk Access on macOS (heuristic)."""
    if platform.system() != "Darwin":
        return True
    # Try reading a TCC-protected path as a heuristic
    try:
        test_path = os.path.expanduser("~/Library/Mail")
        if os.path.isdir(test_path):
            os.listdir(test_path)
        return True
    except PermissionError:
        return False
    except Exception:
        return True  # Can't tell — assume yes


# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------
class Theme:
    BG          = "#1a1f2e"
    BG_CARD     = "#232938"
    BG_INPUT    = "#2a3142"
    FG          = "#e4e7ed"
    FG_DIM      = "#8892a4"
    FG_HEADING  = "#ffffff"
    ACCENT      = "#00875a"
    ACCENT_HVR  = "#00a86b"
    BORDER      = "#353d50"
    CRITICAL    = "#e74c3c"
    HIGH        = "#e67e22"
    MEDIUM      = "#f1c40f"
    LOW         = "#3498db"
    SUCCESS     = "#2ecc71"
    WARNING     = "#f39c12"
    STOP_BG     = "#c0392b"
    STOP_HVR    = "#e74c3c"

    W = platform.system() == "Windows"
    M = platform.system() == "Darwin"
    _SANS = "Segoe UI" if W else ("SF Pro Text" if M else "DejaVu Sans")
    _MONO = "Consolas" if W else ("SF Mono" if M else "Liberation Mono")
    FONT         = (_SANS, 10) if not M else (_SANS, 12)
    FONT_SM      = (_SANS, 9)  if not M else (_SANS, 11)
    FONT_LG      = (_SANS, 13, "bold") if not M else (_SANS, 15, "bold")
    FONT_XL      = (_SANS, 18, "bold") if not M else (_SANS, 20, "bold")
    FONT_MONO    = (_MONO, 9)  if not M else (_MONO, 11)
    FONT_MONO_SM = (_MONO, 8)  if not M else (_MONO, 10)


# ---------------------------------------------------------------------------
# Widget helpers
# ---------------------------------------------------------------------------
def _label(parent, text, **kw):
    return tk.Label(parent, text=text, font=Theme.FONT, fg=Theme.FG,
                    bg=kw.pop("bg", Theme.BG_CARD), **kw)

def _label_sm(parent, text, **kw):
    return tk.Label(parent, text=text, font=Theme.FONT_SM, fg=Theme.FG_DIM,
                    bg=kw.pop("bg", Theme.BG_CARD), **kw)

def _checkbox(parent, text, var, **kw):
    return tk.Checkbutton(parent, text=text, variable=var, font=Theme.FONT_SM,
                          fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                          activebackground=Theme.BG_CARD, activeforeground=Theme.FG, **kw)


def _styled_entry(parent, textvariable=None, **kw):
    return tk.Entry(parent, textvariable=textvariable, font=Theme.FONT_MONO,
                    bg=Theme.BG_INPUT, fg=Theme.FG, insertbackground=Theme.FG,
                    relief="flat", bd=0, highlightthickness=1,
                    highlightbackground=Theme.BORDER, highlightcolor=Theme.ACCENT, **kw)


def _styled_button(parent, text, command, bg=None, **kw):
    return tk.Button(parent, text=text, command=command, font=Theme.FONT,
                     bg=bg or Theme.ACCENT, fg="#fff",
                     activebackground=Theme.ACCENT_HVR, activeforeground="#fff",
                     relief="flat", bd=0, padx=12, pady=4, cursor="hand2", **kw)


# ---------------------------------------------------------------------------
# YAML Helpers for the editor
# ---------------------------------------------------------------------------
def _get_bundled_detections_dir() -> str:
    """Return the BUNDLED (read-only) detections/ directory."""
    if ANALYZER_AVAILABLE:
        try:
            from zscaler_analyzer.paths import _get_bundled_detections_dir as _pkg_bundled_dir
            d = _pkg_bundled_dir()
            if os.path.isdir(d):
                return d
        except Exception:
            pass
    if "__compiled__" in globals():
        base = os.path.dirname(os.path.abspath(__file__))
        res_dir = os.path.normpath(os.path.join(base, "..", "Resources"))
        if not os.path.isdir(os.path.join(base, "detections")) and os.path.isdir(os.path.join(res_dir, "detections")):
            base = res_dir
    elif getattr(sys, 'frozen', False):
        base = getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    d = os.path.join(base, "detections")
    if not os.path.isdir(d) and ANALYZER_AVAILABLE and hasattr(zscaler_analyzer, '__file__'):
        # Wheel install (_bundled/detections) or editable/repo checkout (../detections)
        pkg_dir = os.path.dirname(os.path.abspath(zscaler_analyzer.__file__))
        bundled_d = os.path.join(pkg_dir, "_bundled", "detections")
        d = bundled_d if os.path.isdir(bundled_d) else os.path.join(os.path.dirname(pkg_dir), "detections")
    return d


def _get_user_detections_dir() -> str:
    """Return the user-writable detections directory (~/.{app_id}/detections/)."""
    _app_id = app_id()
    if platform.system() == "Windows":
        base = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                            _app_id)
    else:
        base = os.path.join(os.path.expanduser("~"), f".{_app_id}")
    return os.path.join(base, "detections")


def _ensure_user_detections() -> str:
    """Ensure the user detections directory EXISTS (without copying anything).

    Earlier versions copied the entire bundled detection set into
    ``~/.sift/detections/`` on first run. That snapshot then went stale
    on every subsequent Sift release and silently shadowed the new
    bundled set, leading to bugs like "validator says I have 159
    detections but the manifest says 199." We don't pre-populate any
    more — the per-file resolver in ``zscaler_analyzer.paths`` falls
    back to the bundled copy automatically, and the GUI editor only
    writes a YAML to the user dir when the user actually saves a
    change.
    """
    user_dir = _get_user_detections_dir()
    os.makedirs(user_dir, exist_ok=True)
    return user_dir


def _resolve_detection_file(filename: str) -> str:
    """Per-file resolver: user copy if it's a real edit, else bundled.

    Delegates to ``zscaler_analyzer.paths.resolve_detection_file`` when
    available so the GUI's read flow matches the runtime exactly.
    """
    try:
        from zscaler_analyzer.paths import resolve_detection_file
        return resolve_detection_file(filename)
    except Exception:
        user_path = os.path.join(_get_user_detections_dir(), filename)
        if os.path.isfile(user_path):
            return user_path
        return os.path.join(_get_bundled_detections_dir(), filename)


def _list_detection_files() -> List[str]:
    """List of resolved YAML paths the GUI should display in the editor."""
    try:
        from zscaler_analyzer.paths import list_detection_yaml_files
        return list_detection_yaml_files()
    except Exception:
        bundled = _get_bundled_detections_dir()
        if not os.path.isdir(bundled):
            return []
        return [os.path.join(bundled, f)
                for f in sorted(os.listdir(bundled)) if f.endswith(".yaml")]


def _get_detections_dir() -> str:
    """Return a directory path for legacy callers that still expect one.

    For new code, prefer :func:`_resolve_detection_file` /
    :func:`_list_detection_files` so per-file user overrides are
    respected. This shim returns the bundled directory.
    """
    return _get_bundled_detections_dir()


def _reset_detections_to_defaults():
    """Reset user detections to bundled defaults.

    Implementation is now trivial: blow away every YAML in the user
    dir. The resolver will fall back to the bundled copies automatically
    and the next save will repopulate selectively.
    """
    user_dir = _get_user_detections_dir()
    bundled_dir = _get_bundled_detections_dir()
    if not os.path.isdir(bundled_dir):
        return False
    if os.path.isdir(user_dir):
        for fname in os.listdir(user_dir):
            if fname.endswith(".yaml"):
                try:
                    os.remove(os.path.join(user_dir, fname))
                except OSError:
                    pass
    return True


def _load_all_detections() -> dict:
    """Load all detection YAML files. Returns {filename: [list of dicts]}.

    Reads through the per-file resolver so the editor shows the same
    set the analyzer is actually executing.
    """
    import yaml
    result = {}
    skip = {"cause_effects.yaml", "bypass_sequences.yaml",
            "trace_detections.yaml", "detections_manifest.yaml",
            "trace_events.yaml", "categories.yaml"}
    for fpath in _list_detection_files():
        fname = os.path.basename(fpath)
        if fname in skip:
            continue
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if isinstance(data, list):
                result[fname] = data
        except Exception:
            pass
    return result


def _load_cause_effects() -> list:
    """Load cause-effect pairs from YAML (resolved, user/bundled aware)."""
    import yaml
    fpath = _resolve_detection_file("cause_effects.yaml")
    if not os.path.isfile(fpath):
        return []
    try:
        with open(fpath, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _bundled_file_version(filename: str) -> str:
    """Return the bundled manifest's recorded version for ``filename``."""
    import yaml
    bundled_manifest = os.path.join(_get_bundled_detections_dir(),
                                    "detections_manifest.yaml")
    if not os.path.isfile(bundled_manifest):
        return "0"
    try:
        with open(bundled_manifest, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception:
        return "0"
    if filename == "detections_manifest.yaml":
        return str(data.get("version") or "0")
    files_map = (data.get("files") or {}) if isinstance(data, dict) else {}
    entry = files_map.get(filename)
    if isinstance(entry, dict):
        return str(entry.get("version") or "0")
    return "0"


def _bump_user_manifest_version(filename: str) -> None:
    """Stamp the user's per-file version above the bundled one.

    The resolver picks user over bundled when the user's recorded
    version is >= the bundled version. We append ``.1`` to the bundled
    version so the user's edit wins UNTIL the next Sift release bumps
    that file's version above this — at which point the user gets a
    "stale override" notice and can re-apply if they still want their
    edit.
    """
    import yaml
    user_dir = _ensure_user_detections()
    user_manifest = os.path.join(user_dir, "detections_manifest.yaml")
    bundled_v = _bundled_file_version(filename) or "0"
    user_v = f"{bundled_v}.1"

    data = {}
    if os.path.isfile(user_manifest):
        try:
            with open(user_manifest, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        except Exception:
            data = {}
    if not isinstance(data, dict):
        data = {}

    if filename == "detections_manifest.yaml":
        data["version"] = user_v
    else:
        files_map = data.get("files")
        if not isinstance(files_map, dict):
            files_map = {}
        entry = files_map.get(filename)
        if not isinstance(entry, dict):
            entry = {}
        entry["version"] = user_v
        entry["updated"] = datetime.date.today().isoformat()
        files_map[filename] = entry
        data["files"] = files_map
        data.setdefault("version", _bundled_file_version("detections_manifest.yaml") or "0")

    try:
        with open(user_manifest, "w", encoding="utf-8") as fh:
            yaml.safe_dump(data, fh, default_flow_style=False, sort_keys=False)
    except Exception:
        pass


def _save_detections_file(filename: str, detections: list):
    """Save edited detections into the USER dir + bump per-file version.

    Preserves any existing top-of-file `# ...` header comment block when
    present so file-level metadata comments are not lost on form edits.
    """
    import yaml
    existing_header: List[str] = []
    prev_path = _resolve_detection_file(filename)
    if prev_path and os.path.isfile(prev_path):
        try:
            with open(prev_path, "r", encoding="utf-8") as prev_f:
                for ln in prev_f:
                    if ln.lstrip().startswith("#") or not ln.strip():
                        existing_header.append(ln)
                    else:
                        break
        except OSError:
            existing_header = []

    user_dir = _ensure_user_detections()
    fpath = os.path.join(user_dir, filename)
    with open(fpath, "w", encoding="utf-8") as f:
        if existing_header and any(ln.lstrip().startswith("#") for ln in existing_header):
            f.writelines(existing_header)
            if existing_header[-1].strip():
                f.write("\n")
        else:
            f.write(f"# {filename.replace('.yaml', '').title()} Issue Definitions\n")
            f.write(f"# {len(detections)} detection(s)\n")
            f.write("#\n# Severity levels: CRITICAL, HIGH, MEDIUM, LOW, INFO\n")
            f.write("# Patterns are Python regex (re module)\n#\n\n")
        yaml.dump(detections, f, default_flow_style=False, sort_keys=False,
                  allow_unicode=True, width=120)
    _bump_user_manifest_version(filename)


def _save_cause_effects(pairs: list):
    """Save cause-effect pairs into the USER dir + bump per-file version."""
    user_dir = _ensure_user_detections()
    fpath = os.path.join(user_dir, "cause_effects.yaml")
    with open(fpath, "w", encoding="utf-8") as f:
        f.write("# CAUSE-EFFECT PAIRS\n")
        f.write(f"# {len(pairs)} relationships\n")
        f.write("#\n# Format: [\"CAUSE-ID\", \"EFFECT-ID\"]\n#\n\n")
        for pair in pairs:
            f.write(f'- ["{pair[0]}", "{pair[1]}"]\n')
    _bump_user_manifest_version("cause_effects.yaml")


# ---------------------------------------------------------------------------
# Detection Editor Panel
# ---------------------------------------------------------------------------
class DetectionEditorPanel(tk.Frame):
    """Tabbed editor for YAML detection definitions and cause-effect pairs."""

    SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    def __init__(self, parent, **kw):
        super().__init__(parent, bg=Theme.BG, **kw)
        self._detections = {}    # {filename: [list of dicts]}
        self._cause_effects = []
        self._all_flat = []      # flattened list of (filename, idx, det_dict)
        self._filtered = []      # current filter result
        self._selected_idx = None
        self._dirty = False

        self._build_ui()
        self._load_data()

    # ── Build the two-pane layout ──────────────────────────────────────
    def _build_ui(self):
        # Sub-tabs: Detections | Correlations | Raw YAML
        self._tab_bar = tk.Frame(self, bg=Theme.BG)
        self._tab_bar.pack(fill="x", padx=16, pady=(8, 0))

        self._tab_btns = {}
        self._tab_frames = {}
        for label in ("Detections", "Correlations", "Raw YAML", "Branding",
                      "product.yaml", "timeline.yaml"):
            btn = tk.Button(self._tab_bar, text=label, font=Theme.FONT,
                            bg=Theme.BG_CARD, fg=Theme.FG_DIM, relief="flat",
                            bd=0, padx=16, pady=6, cursor="hand2",
                            command=lambda l=label: self._switch_tab(l))
            btn.pack(side="left", padx=(0, 2))
            self._tab_btns[label] = btn
            frame = tk.Frame(self, bg=Theme.BG)
            self._tab_frames[label] = frame

        self._build_detections_tab(self._tab_frames["Detections"])
        self._build_correlations_tab(self._tab_frames["Correlations"])
        self._build_raw_yaml_tab(self._tab_frames["Raw YAML"])
        self._build_branding_tab(self._tab_frames["Branding"])
        self._build_product_yaml_tab(self._tab_frames["product.yaml"])
        self._build_timeline_yaml_tab(self._tab_frames["timeline.yaml"])

        self._switch_tab("Detections")

    def _switch_tab(self, label):
        for name, frame in self._tab_frames.items():
            frame.pack_forget()
            self._tab_btns[name].configure(bg=Theme.BG_CARD, fg=Theme.FG_DIM)
        self._tab_frames[label].pack(fill="both", expand=True, padx=16, pady=(4, 8))
        self._tab_btns[label].configure(bg=Theme.ACCENT, fg="#fff")
        if label == "product.yaml":
            self._load_product_yaml()
        elif label == "timeline.yaml":
            self._load_timeline_yaml()
        elif label == "Branding":
            self._load_branding_form()
        elif label == "Raw YAML":
            self._refresh_raw_yaml()
        elif label == "Correlations":
            self._refresh_correlations_list()

    # ══════════════════════════════════════════════════════════════════════
    #  TAB 1: Form-based Detection Editor
    # ══════════════════════════════════════════════════════════════════════
    def _build_detections_tab(self, parent):
        # ── Top bar: search + filter + actions ──
        top = tk.Frame(parent, bg=Theme.BG)
        top.pack(fill="x", pady=(4, 4))

        _label(top, "Search:", bg=Theme.BG).pack(side="left")
        self._search_var = tk.StringVar()
        self._search_var.trace_add("write", lambda *_: self._apply_filter())
        _styled_entry(top, textvariable=self._search_var).pack(
            side="left", fill="x", expand=True, ipady=4, padx=(4, 8))

        _label(top, "Severity:", bg=Theme.BG).pack(side="left")
        self._sev_filter = tk.StringVar(value="All")
        ttk.Combobox(top, textvariable=self._sev_filter, width=10,
                     values=["All"] + self.SEVERITIES,
                     state="readonly").pack(side="left", padx=(4, 8))
        self._sev_filter.trace_add("write", lambda *_: self._apply_filter())

        _label(top, "File:", bg=Theme.BG).pack(side="left")
        self._file_filter = tk.StringVar(value="All")
        self._file_combo = ttk.Combobox(top, textvariable=self._file_filter,
                                        width=16, state="readonly")
        self._file_combo.pack(side="left", padx=(4, 0))
        self._file_filter.trace_add("write", lambda *_: self._apply_filter())

        _styled_button(top, "Reset to Defaults", self._reset_to_defaults,
                       bg=Theme.STOP_BG).pack(side="right")
        _styled_button(top, "Test Rule vs Log…", self._test_selected_rule,
                       bg=Theme.ACCENT).pack(side="right", padx=(0, 6))

        # Show active detections directory
        det_dir = _get_detections_dir()
        dir_label = det_dir if len(det_dir) < 60 else "..." + det_dir[-57:]
        path_row = tk.Frame(parent, bg=Theme.BG)
        path_row.pack(fill="x", pady=(0, 2))
        tk.Label(path_row, text=f"Detections dir: {dir_label}",
                 font=Theme.FONT_SM, fg=Theme.FG_DIM, bg=Theme.BG).pack(side="left")

        # ── Left pane: detection list ──
        panes = tk.PanedWindow(parent, orient="horizontal", bg=Theme.BORDER,
                               sashwidth=4, sashrelief="flat")
        panes.pack(fill="both", expand=True, pady=(4, 0))

        left = tk.Frame(panes, bg=Theme.BG_CARD)
        panes.add(left, minsize=260)

        # List header with count
        lh = tk.Frame(left, bg=Theme.BG_CARD)
        lh.pack(fill="x", padx=8, pady=(8, 4))
        self._list_count_var = tk.StringVar(value="0 detections")
        tk.Label(lh, textvariable=self._list_count_var, font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG_CARD).pack(side="left")
        _styled_button(lh, "+ New", self._new_detection, bg=Theme.ACCENT).pack(side="right")

        # Listbox
        lf = tk.Frame(left, bg=Theme.BG_INPUT)
        lf.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self._det_listbox = tk.Listbox(lf, font=Theme.FONT_MONO,
                                       bg=Theme.BG_INPUT, fg=Theme.FG,
                                       selectbackground=Theme.ACCENT,
                                       selectforeground="#fff",
                                       relief="flat", bd=0, highlightthickness=0,
                                       activestyle="none")
        sb = tk.Scrollbar(lf, command=self._det_listbox.yview)
        self._det_listbox.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._det_listbox.pack(side="left", fill="both", expand=True)
        self._det_listbox.bind("<<ListboxSelect>>", self._on_select)

        # ── Right pane: form editor ──
        right = tk.Frame(panes, bg=Theme.BG_CARD)
        panes.add(right, minsize=400)

        # Scrollable form
        canvas = tk.Canvas(right, bg=Theme.BG_CARD, highlightthickness=0)
        form_sb = tk.Scrollbar(right, orient="vertical", command=canvas.yview)
        self._form_frame = tk.Frame(canvas, bg=Theme.BG_CARD)
        self._form_frame.bind("<Configure>",
                              lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=self._form_frame, anchor="nw")
        canvas.configure(yscrollcommand=form_sb.set)
        form_sb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        self._build_form(self._form_frame)

    def _build_form(self, parent):
        pad = dict(padx=12, pady=(6, 0), sticky="w")

        # ID
        tk.Label(parent, text="ID", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=0, column=0, **pad)
        self._f_id = tk.StringVar()
        _styled_entry(parent, textvariable=self._f_id, width=20).grid(
            row=0, column=1, padx=12, pady=(6, 0), sticky="ew")

        # Name
        tk.Label(parent, text="Name", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=1, column=0, **pad)
        self._f_name = tk.StringVar()
        _styled_entry(parent, textvariable=self._f_name, width=50).grid(
            row=1, column=1, padx=12, pady=(6, 0), sticky="ew")

        # Severity + Min Count on same row
        tk.Label(parent, text="Severity", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=2, column=0, **pad)
        sev_row = tk.Frame(parent, bg=Theme.BG_CARD)
        sev_row.grid(row=2, column=1, padx=12, pady=(6, 0), sticky="w")
        self._f_severity = tk.StringVar(value="HIGH")
        ttk.Combobox(sev_row, textvariable=self._f_severity, width=12,
                     values=self.SEVERITIES, state="readonly").pack(side="left")
        tk.Label(sev_row, text="    Min count:", font=Theme.FONT_SM,
                 fg=Theme.ACCENT, bg=Theme.BG_CARD).pack(side="left", padx=(16, 4))
        self._f_min_count = tk.StringVar(value="1")
        _styled_entry(sev_row, textvariable=self._f_min_count, width=6).pack(side="left")
        tk.Label(sev_row, text="(occurrences needed to trigger)",
                 font=Theme.FONT_SM, fg=Theme.FG_DIM,
                 bg=Theme.BG_CARD).pack(side="left", padx=(6, 0))

        # Category
        tk.Label(parent, text="Category", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=3, column=0, **pad)
        self._f_category = tk.StringVar()
        _styled_entry(parent, textvariable=self._f_category, width=20).grid(
            row=3, column=1, padx=12, pady=(6, 0), sticky="ew")

        # File (read-only display) + per-file version (updated when a
        # detection is selected so the user can see which file revision
        # this detection belongs to without opening the Raw YAML tab).
        tk.Label(parent, text="File", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=4, column=0, **pad)
        _file_row = tk.Frame(parent, bg=Theme.BG_CARD)
        _file_row.grid(row=4, column=1, padx=12, pady=(6, 0), sticky="w")
        self._f_file = tk.StringVar()
        self._f_file_combo = ttk.Combobox(_file_row, textvariable=self._f_file,
                                          width=24, state="readonly")
        self._f_file_combo.pack(side="left")
        self._f_file_version = tk.StringVar(value="")
        tk.Label(_file_row, textvariable=self._f_file_version,
                 font=Theme.FONT_SM, fg=Theme.FG_DIM,
                 bg=Theme.BG_CARD).pack(side="left", padx=(8, 0))

        # Description
        tk.Label(parent, text="Description", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=5, column=0, padx=12, pady=(10, 0), sticky="nw")
        self._f_desc = tk.Text(parent, font=Theme.FONT_MONO, height=4, width=60,
                               bg=Theme.BG_INPUT, fg=Theme.FG, insertbackground=Theme.FG,
                               relief="flat", wrap="word", highlightthickness=1,
                               highlightbackground=Theme.BORDER, highlightcolor=Theme.ACCENT)
        self._f_desc.grid(row=5, column=1, padx=12, pady=(10, 0), sticky="ew")

        # Patterns
        tk.Label(parent, text="Patterns", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=6, column=0, padx=12, pady=(10, 0), sticky="nw")
        pf = tk.Frame(parent, bg=Theme.BG_CARD)
        pf.grid(row=6, column=1, padx=12, pady=(10, 0), sticky="ew")
        tk.Label(pf, text="One regex per line", font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG_CARD).pack(anchor="w")
        self._f_patterns = tk.Text(pf, font=Theme.FONT_MONO, height=6, width=60,
                                   bg=Theme.BG_INPUT, fg=Theme.FG,
                                   insertbackground=Theme.FG, relief="flat", wrap="none",
                                   highlightthickness=1,
                                   highlightbackground=Theme.BORDER,
                                   highlightcolor=Theme.ACCENT)
        self._f_patterns.pack(fill="x")

        # Pattern validation indicator
        self._pattern_status = tk.StringVar(value="")
        tk.Label(pf, textvariable=self._pattern_status, font=Theme.FONT_SM,
                 bg=Theme.BG_CARD).pack(anchor="w")

        # Fixes
        tk.Label(parent, text="Fixes", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=7, column=0, padx=12, pady=(10, 0), sticky="nw")
        ff = tk.Frame(parent, bg=Theme.BG_CARD)
        ff.grid(row=7, column=1, padx=12, pady=(10, 0), sticky="ew")
        tk.Label(ff, text="One fix per line", font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG_CARD).pack(anchor="w")
        self._f_fixes = tk.Text(ff, font=Theme.FONT_MONO, height=5, width=60,
                                bg=Theme.BG_INPUT, fg=Theme.FG,
                                insertbackground=Theme.FG, relief="flat", wrap="word",
                                highlightthickness=1,
                                highlightbackground=Theme.BORDER,
                                highlightcolor=Theme.ACCENT)
        self._f_fixes.pack(fill="x")

        # ── Log sources (top-level field; one regex per line) ─────────────
        tk.Label(parent, text="Log sources", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=8, column=0, padx=12, pady=(10, 0), sticky="nw")
        lsf = tk.Frame(parent, bg=Theme.BG_CARD)
        lsf.grid(row=8, column=1, padx=12, pady=(10, 0), sticky="ew")
        tk.Label(lsf, text="One file pattern per line — used by reporters",
                 font=Theme.FONT_SM, fg=Theme.FG_DIM, bg=Theme.BG_CARD).pack(anchor="w")
        self._f_log_sources = tk.Text(lsf, font=Theme.FONT_MONO, height=3, width=60,
                                      bg=Theme.BG_INPUT, fg=Theme.FG,
                                      insertbackground=Theme.FG, relief="flat", wrap="none",
                                      highlightthickness=1,
                                      highlightbackground=Theme.BORDER,
                                      highlightcolor=Theme.ACCENT)
        self._f_log_sources.pack(fill="x")

        # ── Match sources (engine-level scoping; defaults to log_sources) ─
        tk.Label(parent, text="Match sources", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=9, column=0, padx=12, pady=(10, 0), sticky="nw")
        msf = tk.Frame(parent, bg=Theme.BG_CARD)
        msf.grid(row=9, column=1, padx=12, pady=(10, 0), sticky="ew")
        tk.Label(msf, text="Engine-level filter — leave empty to use Log sources",
                 font=Theme.FONT_SM, fg=Theme.FG_DIM, bg=Theme.BG_CARD).pack(anchor="w")
        self._f_match_sources = tk.Text(msf, font=Theme.FONT_MONO, height=3, width=60,
                                        bg=Theme.BG_INPUT, fg=Theme.FG,
                                        insertbackground=Theme.FG, relief="flat", wrap="none",
                                        highlightthickness=1,
                                        highlightbackground=Theme.BORDER,
                                        highlightcolor=Theme.ACCENT)
        self._f_match_sources.pack(fill="x")

        # ── Platforms (windows / macos / linux) ───────────────────────────
        tk.Label(parent, text="Platforms", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=10, column=0, padx=12, pady=(10, 0), sticky="nw")
        pf2 = tk.Frame(parent, bg=Theme.BG_CARD)
        pf2.grid(row=10, column=1, padx=12, pady=(10, 0), sticky="ew")
        self._f_plat_windows = tk.BooleanVar(value=False)
        self._f_plat_macos = tk.BooleanVar(value=False)
        self._f_plat_linux = tk.BooleanVar(value=False)
        tk.Checkbutton(pf2, text="windows", variable=self._f_plat_windows,
                       font=Theme.FONT_SM, fg=Theme.FG, bg=Theme.BG_CARD,
                       selectcolor=Theme.BG_INPUT, activebackground=Theme.BG_CARD,
                       activeforeground=Theme.FG).pack(side="left", padx=(0, 14))
        tk.Checkbutton(pf2, text="macos", variable=self._f_plat_macos,
                       font=Theme.FONT_SM, fg=Theme.FG, bg=Theme.BG_CARD,
                       selectcolor=Theme.BG_INPUT, activebackground=Theme.BG_CARD,
                       activeforeground=Theme.FG).pack(side="left", padx=(0, 14))
        tk.Checkbutton(pf2, text="linux", variable=self._f_plat_linux,
                       font=Theme.FONT_SM, fg=Theme.FG, bg=Theme.BG_CARD,
                       selectcolor=Theme.BG_INPUT, activebackground=Theme.BG_CARD,
                       activeforeground=Theme.FG).pack(side="left")
        tk.Label(pf2, text="(leave all unchecked = applies to every platform)",
                 font=Theme.FONT_SM, fg=Theme.FG_DIM, bg=Theme.BG_CARD).pack(side="left", padx=(12, 0))

        # ── Advanced-blocks summary (read-only) ───────────────────────────
        # Surfaces which DSL blocks the detection has that the form CAN'T
        # edit (enrich, evidence, verification, recovery, burst, correlate,
        # unresolved, state_machine, wide_context, extract_domains). The
        # full deep-copy round-trip in _collect_form() preserves them on
        # save — this label just makes the unseen state visible.
        tk.Label(parent, text="Advanced", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).grid(row=11, column=0, padx=12, pady=(10, 0), sticky="nw")
        self._f_advanced_var = tk.StringVar(value="")
        tk.Label(parent, textvariable=self._f_advanced_var, font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG_CARD, anchor="w", justify="left",
                 wraplength=620).grid(row=11, column=1, padx=12, pady=(10, 0), sticky="ew")

        # Buttons
        btn_row = tk.Frame(parent, bg=Theme.BG_CARD)
        btn_row.grid(row=12, column=0, columnspan=2, padx=12, pady=(14, 12), sticky="ew")

        _styled_button(btn_row, "Save Detection", self._save_current).pack(side="left")
        _styled_button(btn_row, "Delete", self._delete_current,
                       bg=Theme.STOP_BG).pack(side="left", padx=(8, 0))
        _styled_button(btn_row, "Validate Patterns", self._validate_patterns,
                       bg=Theme.BG_CARD).pack(side="left", padx=(8, 0))
        self._form_status = tk.StringVar(value="")
        tk.Label(btn_row, textvariable=self._form_status, font=Theme.FONT_SM,
                 bg=Theme.BG_CARD).pack(side="left", padx=(12, 0))

        parent.columnconfigure(1, weight=1)

    # ══════════════════════════════════════════════════════════════════════
    #  TAB 2: Cause-Effect Correlations
    # ══════════════════════════════════════════════════════════════════════
    def _build_correlations_tab(self, parent):
        top = tk.Frame(parent, bg=Theme.BG)
        top.pack(fill="x", pady=(4, 4))

        _label(top, "Filter:", bg=Theme.BG).pack(side="left")
        self._ce_search = tk.StringVar()
        self._ce_search.trace_add("write", lambda *_: self._refresh_correlations_list())
        _styled_entry(top, textvariable=self._ce_search).pack(
            side="left", fill="x", expand=True, ipady=4, padx=(4, 8))

        _styled_button(top, "+ Add Pair", self._add_cause_effect).pack(side="right")

        self._ce_count_var = tk.StringVar(value="0 pairs")
        tk.Label(top, textvariable=self._ce_count_var, font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG).pack(side="right", padx=(0, 12))

        # Column headers
        hdr = tk.Frame(parent, bg=Theme.BG_CARD)
        hdr.pack(fill="x")
        tk.Label(hdr, text="Cause", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD, width=14, anchor="w").pack(side="left", padx=(12, 0))
        tk.Label(hdr, text="→", font=Theme.FONT, fg=Theme.FG_DIM,
                 bg=Theme.BG_CARD, width=3).pack(side="left")
        tk.Label(hdr, text="Effect", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD, width=14, anchor="w").pack(side="left")
        tk.Label(hdr, text="", bg=Theme.BG_CARD).pack(side="left", fill="x", expand=True)

        # Scrollable pair list
        canvas_f = tk.Frame(parent, bg=Theme.BG_CARD)
        canvas_f.pack(fill="both", expand=True)
        self._ce_canvas = tk.Canvas(canvas_f, bg=Theme.BG_CARD, highlightthickness=0)
        ce_sb = tk.Scrollbar(canvas_f, orient="vertical", command=self._ce_canvas.yview)
        self._ce_list_frame = tk.Frame(self._ce_canvas, bg=Theme.BG_CARD)
        self._ce_list_frame.bind("<Configure>",
                                 lambda e: self._ce_canvas.configure(
                                     scrollregion=self._ce_canvas.bbox("all")))
        self._ce_canvas.create_window((0, 0), window=self._ce_list_frame, anchor="nw")
        self._ce_canvas.configure(yscrollcommand=ce_sb.set)
        ce_sb.pack(side="right", fill="y")
        self._ce_canvas.pack(side="left", fill="both", expand=True)

    # ══════════════════════════════════════════════════════════════════════
    #  TAB 3: Raw YAML Editor
    # ══════════════════════════════════════════════════════════════════════
    def _build_raw_yaml_tab(self, parent):
        top = tk.Frame(parent, bg=Theme.BG)
        top.pack(fill="x", pady=(4, 4))

        _label(top, "File:", bg=Theme.BG).pack(side="left")
        self._raw_file_var = tk.StringVar()
        self._raw_file_combo = ttk.Combobox(top, textvariable=self._raw_file_var,
                                            width=28, state="readonly")
        self._raw_file_combo.pack(side="left", padx=(4, 8))
        self._raw_file_var.trace_add("write", lambda *_: self._load_raw_file())

        _styled_button(top, "Save File", self._save_raw_file).pack(side="left", padx=(0, 8))
        _styled_button(top, "Reload", self._load_raw_file, bg=Theme.BG_CARD).pack(side="left")

        # Per-file version label (populated when a file is loaded)
        self._raw_version_var = tk.StringVar(value="")
        tk.Label(top, textvariable=self._raw_version_var,
                 font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG).pack(side="left", padx=(12, 0))

        self._raw_status = tk.StringVar(value="")
        tk.Label(top, textvariable=self._raw_status, font=Theme.FONT_SM,
                 bg=Theme.BG).pack(side="right", padx=8)

        # Text editor with line numbers
        ef = tk.Frame(parent, bg=Theme.BG_INPUT)
        ef.pack(fill="both", expand=True, pady=(4, 0))
        self._raw_text = tk.Text(ef, font=Theme.FONT_MONO,
                                 bg=Theme.BG_INPUT, fg=Theme.FG,
                                 insertbackground=Theme.FG, relief="flat",
                                 wrap="none", undo=True, maxundo=-1,
                                 highlightthickness=0, padx=8, pady=6,
                                 tabs=("2c",))
        raw_sb_y = tk.Scrollbar(ef, command=self._raw_text.yview)
        raw_sb_x = tk.Scrollbar(ef, orient="horizontal", command=self._raw_text.xview)
        self._raw_text.configure(yscrollcommand=raw_sb_y.set,
                                 xscrollcommand=raw_sb_x.set)
        raw_sb_y.pack(side="right", fill="y")
        raw_sb_x.pack(side="bottom", fill="x")
        self._raw_text.pack(side="left", fill="both", expand=True)

        # Syntax highlighting tags
        self._raw_text.tag_configure("key", foreground=Theme.ACCENT)
        self._raw_text.tag_configure("string", foreground="#e6db74")
        self._raw_text.tag_configure("comment", foreground="#75715e")
        self._raw_text.tag_configure("id_val", foreground=Theme.CRITICAL)

    # ══════════════════════════════════════════════════════════════════════
    #  Data Loading
    # ══════════════════════════════════════════════════════════════════════
    def _load_data(self):
        self._detections = _load_all_detections()
        self._cause_effects = _load_cause_effects()
        self._rebuild_flat_list()
        self._apply_filter()

        # Populate file combos
        fnames = sorted(self._detections.keys())
        all_files = ["All"] + fnames
        self._file_combo["values"] = all_files
        self._f_file_combo["values"] = fnames
        # Raw YAML editor: surface ALL editable YAMLs in the detections dir,
        # not just the detection files. This includes cause_effects.yaml,
        # categories.yaml, detections_manifest.yaml, trace_events.yaml,
        # bypass_sequences.yaml, trace_detections.yaml — any YAML the user
        # might want to inspect or edit.
        try:
            import glob as _glob
            all_yamls = sorted(
                os.path.basename(p)
                for p in _glob.glob(
                    os.path.join(_get_detections_dir(), "*.yaml"))
            )
        except Exception:
            all_yamls = sorted(set(fnames) | {"cause_effects.yaml"})
        self._raw_file_combo["values"] = all_yamls
        if all_yamls:
            self._raw_file_var.set(all_yamls[0])

    def _rebuild_flat_list(self):
        self._all_flat = []
        for fname, dets in sorted(self._detections.items()):
            for idx, det in enumerate(dets):
                self._all_flat.append((fname, idx, det))

    def _apply_filter(self):
        query = self._search_var.get().lower().strip()
        sev = self._sev_filter.get()
        filt_file = self._file_filter.get()

        self._filtered = []
        for fname, idx, det in self._all_flat:
            # Severity filter
            if sev != "All" and det.get("severity", "").upper() != sev:
                continue
            # File filter
            if filt_file != "All" and fname != filt_file:
                continue
            # Text search
            if query:
                searchable = f"{det.get('id', '')} {det.get('name', '')} {det.get('description', '')} {' '.join(det.get('patterns', []))}".lower()
                if query not in searchable:
                    continue
            self._filtered.append((fname, idx, det))

        self._refresh_listbox()

    def _refresh_listbox(self):
        self._det_listbox.delete(0, "end")
        for fname, idx, det in self._filtered:
            did = det.get("id", "???")
            name = det.get("name", "Untitled")
            sev = det.get("severity", "?")[0]  # first letter
            self._det_listbox.insert("end", f"[{sev}] {did}  {name}")

        # Color severity indicators
        for i, (fname, idx, det) in enumerate(self._filtered):
            sev = det.get("severity", "").upper()
            color_map = {"CRITICAL": Theme.CRITICAL, "HIGH": Theme.HIGH,
                         "MEDIUM": Theme.MEDIUM, "LOW": Theme.LOW}
            self._det_listbox.itemconfig(i, fg=color_map.get(sev, Theme.FG))

        # Surface the manifest version alongside the count so the user
        # can tell at a glance which detection catalog is loaded. Falls
        # back gracefully when the loaders import was unavailable.
        _ver = _DETECTIONS_VERSION if _DETECTIONS_VERSION else "?"
        self._list_count_var.set(
            f"{len(self._filtered)} of {len(self._all_flat)} detections "
            f"  ·  manifest v{_ver}"
        )

    # ══════════════════════════════════════════════════════════════════════
    #  Form Interaction
    # ══════════════════════════════════════════════════════════════════════
    def _on_select(self, event=None):
        sel = self._det_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        if idx >= len(self._filtered):
            return
        fname, didx, det = self._filtered[idx]
        self._selected_idx = idx
        self._populate_form(fname, det)

    @staticmethod
    def _extract_dsl_patterns(det):
        """Return the patterns from ``detect.match.any_of`` if present.

        All 187 current detections are DSL-only — the legacy top-level
        ``patterns:`` field was fully migrated. This helper reads the
        canonical location.
        """
        try:
            any_of = det.get("detect", {}).get("match", {}).get("any_of", [])
            if isinstance(any_of, list):
                return [str(p) for p in any_of]
        except Exception:
            pass
        return []

    def _populate_form(self, fname, det):
        self._f_id.set(det.get("id", ""))
        self._f_name.set(det.get("name", ""))
        self._f_severity.set(det.get("severity", "HIGH"))
        self._f_min_count.set(str(det.get("min_count", 1)))
        self._f_category.set(det.get("category", ""))
        self._f_file.set(fname)
        # Per-file version next to the File combobox. Falls back to "" when
        # the manifest has no entry for this file (e.g. a new detection
        # in a not-yet-tracked YAML).
        try:
            _ver = _load_yaml_version(fname)
        except Exception:
            _ver = ""
        self._f_file_version.set(f"v{_ver}" if _ver and _ver != "unknown" else "")

        self._f_desc.delete("1.0", "end")
        self._f_desc.insert("1.0", det.get("description", ""))

        self._f_patterns.delete("1.0", "end")
        self._f_patterns.insert("1.0", "\n".join(self._extract_dsl_patterns(det)))

        self._f_fixes.delete("1.0", "end")
        self._f_fixes.insert("1.0", "\n".join(det.get("fixes", []) or []))

        # ── Source scoping ────────────────────────────────────────────────
        log_sources = det.get("log_sources", []) or []
        self._f_log_sources.delete("1.0", "end")
        self._f_log_sources.insert("1.0", "\n".join(log_sources))

        # detect.match.sources — engine-level filter. Show ONLY when it
        # differs from log_sources (otherwise leave empty so the user
        # knows it falls back to log_sources).
        detect_block = det.get("detect", {}) or {}
        match_block = detect_block.get("match", {}) or {}
        match_sources = match_block.get("sources", []) or []
        self._f_match_sources.delete("1.0", "end")
        if match_sources and list(match_sources) != list(log_sources):
            self._f_match_sources.insert("1.0", "\n".join(match_sources))

        # Platforms — checkbox row
        plats = [str(p).lower() for p in (det.get("platforms", []) or [])]
        self._f_plat_windows.set("windows" in plats)
        self._f_plat_macos.set("macos" in plats)
        self._f_plat_linux.set("linux" in plats)

        # ── Advanced-blocks summary (read-only) ───────────────────────────
        # Lists EVERY non-form-editable thing the detection carries, so
        # the user can see at a glance what's preserved-but-hidden.
        adv_bits: List[str] = []
        non_match_ops = [k for k in detect_block.keys() if k != "match"]
        for op in non_match_ops:
            adv_bits.append(f"detect.{op}")
        for k in ("enrich", "evidence", "verification", "recovery",
                  "wide_context", "extract_domains", "references"):
            if det.get(k):
                adv_bits.append(k)
        if adv_bits:
            self._f_advanced_var.set(
                "Preserved on save but not shown here (edit YAML to change): "
                + ", ".join(adv_bits)
            )
            self._form_status.set("")  # superseded by the advanced row
        else:
            self._f_advanced_var.set("(none)")
            self._form_status.set("")
        self._pattern_status.set("")

    def _collect_form(self) -> dict:
        """Merge form fields onto the original detection so DSL blocks
        (``detect.match.sources``, ``detect.match.threshold``, ``enrich``,
        ``log_sources``, ``platforms``, ``wide_context`` etc.) survive a
        round-trip through the editor. Patterns from the textarea are
        written back to ``detect.match.any_of`` — the canonical location
        — never to the legacy top-level ``patterns:`` field (which is no
        longer used by any detection).
        """
        import copy
        patterns = [p for p in self._f_patterns.get("1.0", "end").strip().split("\n") if p.strip()]
        fixes = [f for f in self._f_fixes.get("1.0", "end").strip().split("\n") if f.strip()]

        # Start from a deep copy of the original detection so unmanaged
        # keys (enrich:, log_sources:, platforms:, wide_context:, etc.)
        # are preserved verbatim. Fall back to an empty dict for "+ New".
        if (self._selected_idx is not None
                and self._selected_idx < len(self._filtered)):
            _, _, original = self._filtered[self._selected_idx]
            det = copy.deepcopy(original)
        else:
            det = {}

        # Editor-managed top-level fields
        det["id"] = self._f_id.get().strip()
        det["name"] = self._f_name.get().strip()
        det["severity"] = self._f_severity.get()
        det["category"] = self._f_category.get().strip()
        det["description"] = self._f_desc.get("1.0", "end").strip()
        det["fixes"] = fixes

        # Patterns → detect.match.any_of (creating the path if missing).
        # Preserve threshold, sources, etc. that already live alongside.
        if patterns:
            det.setdefault("detect", {})
            det["detect"].setdefault("match", {})
            det["detect"]["match"]["any_of"] = patterns
        elif "detect" in det and "match" in det["detect"]:
            # User cleared the textarea — drop just the any_of list.
            det["detect"]["match"].pop("any_of", None)

        # Drop the legacy patterns: field if it ever ended up there.
        det.pop("patterns", None)

        # Only include min_count if > 1 (keeps YAML clean)
        try:
            mc = int(self._f_min_count.get().strip())
        except (ValueError, TypeError):
            mc = 1
        if mc > 1:
            det["min_count"] = mc
        else:
            det.pop("min_count", None)

        # ── Source scoping ────────────────────────────────────────────────
        log_sources = [
            s.strip() for s in
            self._f_log_sources.get("1.0", "end").strip().split("\n")
            if s.strip()
        ]
        if log_sources:
            det["log_sources"] = log_sources
        else:
            det.pop("log_sources", None)

        # detect.match.sources — explicit override only. Empty textarea
        # means "fall back to log_sources" so we drop the key in that case.
        match_sources = [
            s.strip() for s in
            self._f_match_sources.get("1.0", "end").strip().split("\n")
            if s.strip()
        ]
        if match_sources:
            det.setdefault("detect", {})
            det["detect"].setdefault("match", {})
            det["detect"]["match"]["sources"] = match_sources
        elif "detect" in det and "match" in det["detect"]:
            det["detect"]["match"].pop("sources", None)

        # ── Platforms (omit when no boxes ticked) ─────────────────────────
        plats: List[str] = []
        if self._f_plat_windows.get(): plats.append("windows")
        if self._f_plat_macos.get():   plats.append("macos")
        if self._f_plat_linux.get():   plats.append("linux")
        if plats:
            det["platforms"] = plats
        else:
            det.pop("platforms", None)

        return det

    def _validate_patterns(self):
        """Check all patterns compile as valid regex."""
        import re
        patterns = [p for p in self._f_patterns.get("1.0", "end").strip().split("\n") if p.strip()]
        errors = []
        for i, pat in enumerate(patterns):
            try:
                re.compile(pat)
            except re.error as e:
                errors.append(f"  Line {i+1}: {e}")
        if errors:
            self._pattern_status.set(f"✗ {len(errors)} invalid pattern(s)")
            self._pattern_status_label_color(Theme.CRITICAL)
            messagebox.showerror("Invalid Patterns", "\n".join(errors))
        else:
            self._pattern_status.set(f"✓ All {len(patterns)} patterns valid")
            self._pattern_status_label_color(Theme.SUCCESS)

    def _pattern_status_label_color(self, color):
        """Update pattern status label color."""
        for w in self._form_frame.winfo_children():
            if hasattr(w, 'cget') and hasattr(w, 'configure'):
                try:
                    if w.cget("textvariable") and str(w.cget("textvariable")) == str(self._pattern_status):
                        w.configure(fg=color)
                except Exception:
                    pass

    def _save_current(self):
        """Save the currently edited detection back to its YAML file."""
        det = self._collect_form()

        # Validation
        if not det["id"]:
            self._form_status.set("✗ ID is required")
            return
        if not det["name"]:
            self._form_status.set("✗ Name is required")
            return
        # Patterns now live under detect.match.any_of (DSL-native);
        # accept either that or any other DSL operator (burst, correlate,
        # unresolved) so detections that don't use match: can still save.
        any_of = det.get("detect", {}).get("match", {}).get("any_of", [])
        other_dsl = [k for k in det.get("detect", {}).keys() if k != "match"]
        if not any_of and not other_dsl:
            self._form_status.set("✗ At least one pattern (or DSL operator) required")
            return

        # Validate regex on whatever's in detect.match.any_of
        import re
        for i, pat in enumerate(any_of):
            try:
                re.compile(pat)
            except re.error as e:
                self._form_status.set(f"✗ Pattern {i+1} invalid: {e}")
                return

        fname = self._f_file.get()
        if not fname or fname not in self._detections:
            self._form_status.set("✗ No file selected")
            return

        # Find and update in the data structure
        if self._selected_idx is not None and self._selected_idx < len(self._filtered):
            orig_fname, orig_idx, _ = self._filtered[self._selected_idx]
            if orig_fname == fname:
                self._detections[fname][orig_idx] = det
            else:
                # Moved to different file — remove from old, add to new
                self._detections[orig_fname].pop(orig_idx)
                self._detections[fname].append(det)
        else:
            # New detection
            self._detections[fname].append(det)

        try:
            _save_detections_file(fname, self._detections[fname])
            self._form_status.set(f"✓ Saved {det['id']} to {fname}")
            self._dirty = True
            self._rebuild_flat_list()
            self._apply_filter()
        except Exception as e:
            self._form_status.set(f"✗ Save failed: {e}")

    def _delete_current(self):
        if self._selected_idx is None or self._selected_idx >= len(self._filtered):
            return
        fname, idx, det = self._filtered[self._selected_idx]
        did = det.get("id", "???")
        if not messagebox.askyesno("Delete Detection",
                                   f"Delete {did} ({det.get('name', '')})?\n\nThis cannot be undone."):
            return
        self._detections[fname].pop(idx)
        try:
            _save_detections_file(fname, self._detections[fname])
            self._form_status.set(f"✓ Deleted {did}")
            self._dirty = True
            self._rebuild_flat_list()
            self._apply_filter()
            self._clear_form()
        except Exception as e:
            self._form_status.set(f"✗ Delete failed: {e}")

    def _new_detection(self):
        """Prepare form for a new detection."""
        self._selected_idx = None
        self._clear_form()
        # Pre-fill with sensible defaults
        filt_file = self._file_filter.get()
        if filt_file != "All" and filt_file in self._detections:
            self._f_file.set(filt_file)
        elif self._detections:
            self._f_file.set(sorted(self._detections.keys())[0])
        self._f_severity.set("HIGH")
        self._form_status.set("New detection — fill in fields and press Save")

    def _clear_form(self):
        self._f_id.set("")
        self._f_name.set("")
        self._f_severity.set("HIGH")
        self._f_min_count.set("1")
        self._f_category.set("")
        self._f_file.set("")
        self._f_desc.delete("1.0", "end")
        self._f_patterns.delete("1.0", "end")
        self._f_fixes.delete("1.0", "end")
        if hasattr(self, "_f_log_sources"):
            self._f_log_sources.delete("1.0", "end")
        if hasattr(self, "_f_match_sources"):
            self._f_match_sources.delete("1.0", "end")
        for plat_attr in ("_f_plat_windows", "_f_plat_macos", "_f_plat_linux"):
            if hasattr(self, plat_attr):
                getattr(self, plat_attr).set(False)
        self._pattern_status.set("")
        self._form_status.set("")

    def _test_selected_rule(self):
        """Run a step-by-step single-rule debug trace against a chosen log file."""
        from zscaler_analyzer.authoring import test_rule, format_rule_test_report
        rule_id = (self._f_id.get() or "").strip() if hasattr(self, "_f_id") else ""
        fname = (self._f_file.get() or "").strip() if hasattr(self, "_f_file") else ""
        if not fname:
            filt = (self._file_filter.get() or "").strip() if hasattr(self, "_file_filter") else ""
            if filt and filt != "All":
                fname = filt
        if not fname and rule_id and hasattr(self, "_all_flat"):
            for fn, _, entry in self._all_flat:
                if isinstance(entry, dict) and entry.get("id") == rule_id and fn:
                    fname = fn
                    break
        if not fname or fname == "All":
            messagebox.showinfo(
                "Test Rule",
                "Select a detection (or choose a specific YAML file in the File filter) first.",
            )
            return
        yaml_path = fname if os.path.isabs(fname) else _resolve_detection_file(fname)
        if not os.path.isfile(yaml_path):
            messagebox.showerror("Test Rule", f"YAML file not found:\n{yaml_path}")
            return
        log_path = filedialog.askopenfilename(
            title=f"Select sample log to test {rule_id or fname} against…",
            filetypes=[("Log files", "*.log *.txt *.csv *.har *.ips *.gz *.zip"), ("All files", "*.*")],
        )
        if not log_path:
            return
        try:
            trace = test_rule(yaml_path, log_path, rule_id=rule_id or None)
            report = format_rule_test_report(trace)
        except Exception as exc:
            report = f"Error running test_rule: {exc}"
        win = tk.Toplevel(self)
        win.title(f"Rule Test Trace — {rule_id or os.path.basename(yaml_path)}")
        win.geometry("760x480")
        win.configure(bg=Theme.BG)
        txt = scrolledtext.ScrolledText(
            win, font=Theme.FONT_MONO, bg=Theme.BG_CARD, fg=Theme.FG,
            relief="flat", wrap="word",
        )
        txt.pack(fill="both", expand=True, padx=12, pady=12)
        txt.insert("1.0", report)
        txt.configure(state="disabled")

    def _reset_to_defaults(self):
        """Reset all detections to bundled defaults."""
        if not messagebox.askyesno(
            "Reset to Defaults",
            "This will replace ALL custom detection edits with the original bundled defaults.\n\n"
            f"User directory: {_get_user_detections_dir()}\n\n"
            "This cannot be undone. Continue?"
        ):
            return
        try:
            if _reset_detections_to_defaults():
                self._load_data()
                self._form_status.set("✓ Detections reset to bundled defaults")
                messagebox.showinfo("Reset Complete",
                    f"Detections restored to defaults.\n\n"
                    f"Location: {_get_detections_dir()}")
            else:
                messagebox.showerror("Reset Failed",
                    "Could not find bundled detections directory.")
        except Exception as e:
            messagebox.showerror("Reset Failed", str(e))

    # ══════════════════════════════════════════════════════════════════════
    #  Cause-Effect Correlation Methods
    # ══════════════════════════════════════════════════════════════════════
    def _refresh_correlations_list(self):
        # Clear existing
        for w in self._ce_list_frame.winfo_children():
            w.destroy()

        query = self._ce_search.get().lower().strip()
        shown = 0
        for i, pair in enumerate(self._cause_effects):
            if not isinstance(pair, (list, tuple)) or len(pair) < 2:
                continue
            cause, effect = str(pair[0]), str(pair[1])
            if query and query not in cause.lower() and query not in effect.lower():
                continue

            row = tk.Frame(self._ce_list_frame, bg=Theme.BG_CARD)
            row.pack(fill="x", padx=4, pady=1)

            tk.Label(row, text=cause, font=Theme.FONT_MONO, fg=Theme.HIGH,
                     bg=Theme.BG_CARD, width=14, anchor="w").pack(side="left", padx=(8, 0))
            tk.Label(row, text="→", font=Theme.FONT, fg=Theme.FG_DIM,
                     bg=Theme.BG_CARD, width=3).pack(side="left")
            tk.Label(row, text=effect, font=Theme.FONT_MONO, fg=Theme.LOW,
                     bg=Theme.BG_CARD, width=14, anchor="w").pack(side="left")

            del_btn = tk.Button(row, text="✗", font=Theme.FONT_SM,
                                bg=Theme.BG_CARD, fg=Theme.STOP_BG,
                                activebackground=Theme.STOP_BG, activeforeground="#fff",
                                relief="flat", bd=0, cursor="hand2",
                                command=lambda idx=i: self._delete_cause_effect(idx))
            del_btn.pack(side="right", padx=(0, 8))
            shown += 1

        self._ce_count_var.set(f"{shown} of {len(self._cause_effects)} pairs")

    def _add_cause_effect(self):
        """Show dialog to add a new cause-effect pair."""
        dlg = tk.Toplevel(self)
        dlg.title("Add Cause-Effect Pair")
        dlg.configure(bg=Theme.BG_CARD)
        dlg.resizable(False, False)
        dlg.geometry("400x200")
        dlg.transient(self)
        dlg.grab_set()

        # Collect all known IDs for autocomplete
        known_ids = sorted({det.get("id", "") for _, _, det in self._all_flat if det.get("id")})

        tk.Label(dlg, text="Cause ID", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).pack(padx=16, pady=(16, 0), anchor="w")
        cause_var = tk.StringVar()
        cause_combo = ttk.Combobox(dlg, textvariable=cause_var, values=known_ids, width=30)
        cause_combo.pack(padx=16, pady=(2, 0), anchor="w")

        tk.Label(dlg, text="Effect ID", font=Theme.FONT_SM, fg=Theme.ACCENT,
                 bg=Theme.BG_CARD).pack(padx=16, pady=(10, 0), anchor="w")
        effect_var = tk.StringVar()
        effect_combo = ttk.Combobox(dlg, textvariable=effect_var, values=known_ids, width=30)
        effect_combo.pack(padx=16, pady=(2, 0), anchor="w")

        status = tk.StringVar()
        tk.Label(dlg, textvariable=status, font=Theme.FONT_SM, fg=Theme.CRITICAL,
                 bg=Theme.BG_CARD).pack(padx=16, pady=(8, 0), anchor="w")

        def _do_add():
            c, e = cause_var.get().strip(), effect_var.get().strip()
            if not c or not e:
                status.set("Both fields are required")
                return
            if c == e:
                status.set("Cause and effect cannot be the same")
                return
            # Check for duplicate
            for pair in self._cause_effects:
                if pair[0] == c and pair[1] == e:
                    status.set("This pair already exists")
                    return
            self._cause_effects.append([c, e])
            try:
                _save_cause_effects(self._cause_effects)
                dlg.destroy()
                self._refresh_correlations_list()
            except Exception as ex:
                status.set(f"Save failed: {ex}")

        btn_f = tk.Frame(dlg, bg=Theme.BG_CARD)
        btn_f.pack(padx=16, pady=(12, 16), anchor="w")
        _styled_button(btn_f, "Add", _do_add).pack(side="left")
        _styled_button(btn_f, "Cancel", dlg.destroy, bg=Theme.BG_INPUT).pack(side="left", padx=(8, 0))

    def _delete_cause_effect(self, idx):
        if idx < 0 or idx >= len(self._cause_effects):
            return
        pair = self._cause_effects[idx]
        if not messagebox.askyesno("Delete Pair",
                                   f"Delete {pair[0]} → {pair[1]}?"):
            return
        self._cause_effects.pop(idx)
        try:
            _save_cause_effects(self._cause_effects)
            self._refresh_correlations_list()
        except Exception:
            pass

    # ══════════════════════════════════════════════════════════════════════
    #  Raw YAML Editor Methods
    # ══════════════════════════════════════════════════════════════════════
    def _refresh_raw_yaml(self):
        files = sorted(self._detections.keys()) + ["cause_effects.yaml"]
        self._raw_file_combo["values"] = files
        if self._raw_file_var.get() not in files and files:
            self._raw_file_var.set(files[0])
        else:
            self._load_raw_file()

    def _load_raw_file(self, *_):
        fname = self._raw_file_var.get()
        if not fname:
            return
        fpath = _resolve_detection_file(fname)
        if not os.path.isfile(fpath):
            return
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                content = f.read()
            self._raw_text.delete("1.0", "end")
            self._raw_text.insert("1.0", content)
            self._highlight_yaml()
            try:
                ver = _load_yaml_version(fname)
            except Exception:
                ver = "unknown"
            self._raw_version_var.set(f"v{ver}" if ver else "")
            self._raw_status.set(f"Loaded {fname}")
        except Exception as e:
            self._raw_version_var.set("")
            self._raw_status.set(f"Error: {e}")

    def _save_raw_file(self):
        fname = self._raw_file_var.get()
        if not fname:
            return
        content = self._raw_text.get("1.0", "end")

        # Validate YAML syntax before saving
        import yaml
        try:
            yaml.safe_load(content)
        except yaml.YAMLError as e:
            messagebox.showerror("YAML Syntax Error",
                                 f"Cannot save — invalid YAML syntax:\n\n{e}")
            return

        try:
            user_dir = _ensure_user_detections()
            fpath = os.path.join(user_dir, os.path.basename(fname))
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(content)
            _bump_user_manifest_version(os.path.basename(fname))
            self._raw_status.set(f"✓ Saved {fname}")
            # Reload structured data
            self._load_data()
        except Exception as e:
            self._raw_status.set(f"✗ Save failed: {e}")

    # ══════════════════════════════════════════════════════════════════════
    #  product.yaml tab
    # ══════════════════════════════════════════════════════════════════════
    def _build_product_yaml_tab(self, parent):
        top = tk.Frame(parent, bg=Theme.BG)
        top.pack(fill="x", pady=(4, 4))

        _styled_button(top, "Save", self._save_product_yaml).pack(side="left", padx=(0, 8))
        _styled_button(top, "Reload", self._load_product_yaml, bg=Theme.BG_CARD).pack(side="left")

        self._prod_status = tk.StringVar(value="")
        tk.Label(top, textvariable=self._prod_status, font=Theme.FONT_SM,
                 bg=Theme.BG).pack(side="right", padx=8)

        self._prod_path_var = tk.StringVar(value="")
        tk.Label(parent, textvariable=self._prod_path_var, font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG, anchor="w").pack(fill="x", padx=0, pady=(0, 2))

        ef = tk.Frame(parent, bg=Theme.BG_INPUT)
        ef.pack(fill="both", expand=True, pady=(0, 0))
        self._prod_text = tk.Text(ef, font=Theme.FONT_MONO,
                                  bg=Theme.BG_INPUT, fg=Theme.FG,
                                  insertbackground=Theme.FG, relief="flat",
                                  wrap="none", undo=True, maxundo=-1,
                                  highlightthickness=0, padx=8, pady=6,
                                  tabs=("2c",))
        prod_sb_y = tk.Scrollbar(ef, command=self._prod_text.yview)
        prod_sb_x = tk.Scrollbar(ef, orient="horizontal", command=self._prod_text.xview)
        self._prod_text.configure(yscrollcommand=prod_sb_y.set,
                                  xscrollcommand=prod_sb_x.set)
        prod_sb_y.pack(side="right", fill="y")
        prod_sb_x.pack(side="bottom", fill="x")
        self._prod_text.pack(side="left", fill="both", expand=True)

        # Reuse same syntax highlighting tags
        self._prod_text.tag_configure("key", foreground=Theme.ACCENT)
        self._prod_text.tag_configure("string", foreground="#e6db74")
        self._prod_text.tag_configure("comment", foreground="#75715e")
        self._prod_text.tag_configure("id_val", foreground=Theme.CRITICAL)

    def _load_product_yaml(self, *_):
        fpath = _find_product_yaml() if _HAS_PRODUCT_CONFIG else ""
        if not fpath or not os.path.isfile(fpath):
            self._prod_status.set("product.yaml not found")
            self._prod_path_var.set("")
            return
        self._prod_path_var.set(fpath)
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                content = f.read()
            self._prod_text.delete("1.0", "end")
            self._prod_text.insert("1.0", content)
            self._highlight_yaml(self._prod_text)
            self._prod_status.set("Loaded")
        except Exception as e:
            self._prod_status.set(f"Error: {e}")

    def _save_product_yaml(self):
        fpath = _find_product_yaml() if _HAS_PRODUCT_CONFIG else ""
        if not fpath:
            messagebox.showerror("Save Error", "product.yaml path could not be determined.")
            return
        content = self._prod_text.get("1.0", "end")
        import yaml
        try:
            yaml.safe_load(content)
        except yaml.YAMLError as e:
            messagebox.showerror("YAML Syntax Error",
                                 f"Cannot save — invalid YAML syntax:\n\n{e}")
            return
        try:
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(content)
            self._prod_status.set("✓ Saved")
        except Exception as e:
            self._prod_status.set(f"✗ Save failed: {e}")

    def _highlight_yaml(self, text=None):
        """Basic YAML syntax highlighting. Pass a tk.Text widget or defaults to raw YAML editor."""
        if text is None:
            text = self._raw_text
        # Clear existing tags
        for tag in ("key", "string", "comment", "id_val"):
            text.tag_remove(tag, "1.0", "end")

        content = text.get("1.0", "end")
        for i, line in enumerate(content.split("\n"), 1):
            # Comments
            stripped = line.lstrip()
            if stripped.startswith("#"):
                text.tag_add("comment", f"{i}.0", f"{i}.end")
                continue
            # Key: value pairs
            if ":" in line and not line.lstrip().startswith("-"):
                colon_pos = line.index(":")
                text.tag_add("key", f"{i}.0", f"{i}.{colon_pos}")
            # ID values
            if "id:" in line:
                val_start = line.index("id:") + 3
                text.tag_add("id_val", f"{i}.{val_start}", f"{i}.end")
            # Quoted strings
            import re
            for m in re.finditer(r"'[^']*'|\"[^\"]*\"", line):
                text.tag_add("string", f"{i}.{m.start()}", f"{i}.{m.end()}")

    # ══════════════════════════════════════════════════════════════════════
    #  TAB: Branding (structured form — the product-agnostic retarget panel)
    # ══════════════════════════════════════════════════════════════════════
    def _build_branding_tab(self, parent):
        """Form-based editor for the most commonly-edited product.yaml fields.

        Writes back into product.yaml preserving everything else. Think of this
        as the "Retarget Sift at a new product" wizard — fill in names and log
        paths, hit Save, and the rest of the YAML stays intact.
        """
        top = tk.Frame(parent, bg=Theme.BG)
        top.pack(fill="x", pady=(4, 4))
        _styled_button(top, "Save", self._save_branding_form).pack(side="left", padx=(0, 8))
        _styled_button(top, "Reload", self._load_branding_form,
                       bg=Theme.BG_CARD).pack(side="left")
        self._brand_status = tk.StringVar(value="")
        tk.Label(top, textvariable=self._brand_status, font=Theme.FONT_SM,
                 bg=Theme.BG).pack(side="right", padx=8)

        # Scrollable form area
        outer = tk.Frame(parent, bg=Theme.BG)
        outer.pack(fill="both", expand=True, pady=(4, 0))
        canvas = tk.Canvas(outer, bg=Theme.BG, highlightthickness=0)
        vsb = tk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        form = tk.Frame(canvas, bg=Theme.BG)
        form_id = canvas.create_window((0, 0), window=form, anchor="nw")
        def _resize(_e):
            canvas.configure(scrollregion=canvas.bbox("all"))
            canvas.itemconfigure(form_id, width=canvas.winfo_width())
        form.bind("<Configure>", _resize)
        canvas.bind("<Configure>", _resize)

        # ── Branding & identity ──────────────────────────────────────────
        self._brand_vars = {}
        _section_hdr(form, "Branding & identity",
                     "These fields appear in the report header, window title, "
                     "CLI banner, and auto-generated filenames.")
        self._brand_vars["analyzer_name"]    = _form_row(form, "Analyzer name",
            "The name of this tool. Shown in the report header and window title. "
            "Leave as 'Sift' unless you fork it.")
        self._brand_vars["analyzer_tagline"] = _form_row(form, "Tagline",
            "Optional subtitle shown under the main header.")
        self._brand_vars["product_name"]     = _form_row(form, "Product name (short)",
            "Short name of the product being analyzed (e.g. 'endpoint client', 'Okta').")
        self._brand_vars["product_full_name"] = _form_row(form, "Product name (full)",
            "Long name of the product being analyzed (e.g. 'endpoint client connector').")
        self._brand_vars["author"]           = _form_row(form, "Author",
            "Shown in the report footer. Leave blank to omit.")
        self._brand_vars["report_title"]     = _form_row(form, "Report title",
            "Title of the generated HTML report (e.g. 'Log Analysis Report').")
        self._brand_vars["app_id"]           = _form_row(form, "App ID (slug)",
            "Used for user-writable config dirs (~/.sift/, %LOCALAPPDATA%/sift/). "
            "Lowercase, no spaces.")
        self._brand_vars["report_filename_prefix"] = _form_row(form, "Report filename prefix",
            "Prefix for auto-generated report filenames (e.g. 'sift_report').")

        _section_hdr(form, "CLI banner",
                     "Multi-line banner text shown when the CLI starts. Leave blank for auto.")
        self._brand_vars["cli_banner"] = _form_row_multiline(form, "Banner text", height=3)

        self._brand_form_ready = True

    def _load_branding_form(self, *_):
        """Populate the form from the on-disk product.yaml (not the cached one)."""
        if not getattr(self, "_brand_form_ready", False):
            return
        fpath = _find_product_yaml() if _HAS_PRODUCT_CONFIG else ""
        if not fpath or not os.path.isfile(fpath):
            self._brand_status.set("product.yaml not found")
            return
        try:
            import yaml
            with open(fpath, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except Exception as e:
            self._brand_status.set(f"Load error: {e}")
            return
        for key, var in self._brand_vars.items():
            val = data.get(key, "")
            if hasattr(var, "delete"):  # Text widget
                var.delete("1.0", "end")
                if val:
                    var.insert("1.0", str(val))
            else:
                var.set(str(val) if val is not None else "")
        self._brand_status.set("Loaded")

    def _save_branding_form(self):
        """Merge the form values back into product.yaml, preserving other keys."""
        fpath = _find_product_yaml() if _HAS_PRODUCT_CONFIG else ""
        if not fpath or not os.path.isfile(fpath):
            messagebox.showerror("Save Error", "product.yaml not found.")
            return
        try:
            import yaml
            with open(fpath, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except Exception as e:
            messagebox.showerror("Save Error", f"Could not read product.yaml:\n{e}")
            return
        # Update each branding field from the form
        for key, var in self._brand_vars.items():
            if hasattr(var, "get") and not hasattr(var, "delete"):
                v = var.get().strip()
            else:
                v = var.get("1.0", "end").strip()
            if v:
                data[key] = v
            else:
                # Empty means "remove key"
                data.pop(key, None)
        try:
            with open(fpath, "w", encoding="utf-8") as f:
                yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True,
                               default_flow_style=False, width=120)
            self._brand_status.set("✓ Saved — restart Sift to apply")
        except Exception as e:
            self._brand_status.set(f"✗ Save failed: {e}")

    # ══════════════════════════════════════════════════════════════════════
    #  TAB: timeline.yaml (raw YAML editor, mirrors product.yaml tab)
    # ══════════════════════════════════════════════════════════════════════
    def _build_timeline_yaml_tab(self, parent):
        top = tk.Frame(parent, bg=Theme.BG)
        top.pack(fill="x", pady=(4, 4))
        _styled_button(top, "Save", self._save_timeline_yaml).pack(side="left", padx=(0, 8))
        _styled_button(top, "Reload", self._load_timeline_yaml,
                       bg=Theme.BG_CARD).pack(side="left")
        self._tl_status = tk.StringVar(value="")
        tk.Label(top, textvariable=self._tl_status, font=Theme.FONT_SM,
                 bg=Theme.BG).pack(side="right", padx=8)

        self._tl_path_var = tk.StringVar(value="")
        tk.Label(parent, textvariable=self._tl_path_var, font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG, anchor="w").pack(
            fill="x", padx=0, pady=(0, 2))

        ef = tk.Frame(parent, bg=Theme.BG_INPUT)
        ef.pack(fill="both", expand=True, pady=(0, 0))
        self._tl_text = tk.Text(ef, font=Theme.FONT_MONO,
                                bg=Theme.BG_INPUT, fg=Theme.FG,
                                insertbackground=Theme.FG, relief="flat",
                                wrap="none", undo=True, maxundo=-1,
                                highlightthickness=0, padx=8, pady=6,
                                tabs=("2c",))
        tl_sb_y = tk.Scrollbar(ef, command=self._tl_text.yview)
        tl_sb_x = tk.Scrollbar(ef, orient="horizontal", command=self._tl_text.xview)
        self._tl_text.configure(yscrollcommand=tl_sb_y.set,
                                xscrollcommand=tl_sb_x.set)
        tl_sb_y.pack(side="right", fill="y")
        tl_sb_x.pack(side="bottom", fill="x")
        self._tl_text.pack(side="left", fill="both", expand=True)
        self._tl_text.tag_configure("key", foreground=Theme.ACCENT)
        self._tl_text.tag_configure("string", foreground="#e6db74")
        self._tl_text.tag_configure("comment", foreground="#75715e")
        self._tl_text.tag_configure("id_val", foreground=Theme.CRITICAL)

    def _resolve_timeline_yaml_path(self) -> str:
        """Locate timeline.yaml next to product.yaml (or in user override dir)."""
        try:
            from zscaler_analyzer.product_config import timeline_yaml_path as _tp
            p = _tp()
            if p and os.path.isfile(p):
                return p
        except Exception:
            pass
        # Fallback: sibling of product.yaml, or candidate locations
        prod = _find_product_yaml() if _HAS_PRODUCT_CONFIG else ""
        if prod:
            sibling = os.path.join(os.path.dirname(prod), "timeline.yaml")
            if os.path.isfile(sibling):
                return sibling
        for c in (
            os.path.expanduser("~/.config/sift/timeline.yaml"),
            os.path.expanduser("~/.sift/timeline.yaml"),
        ):
            if os.path.isfile(c):
                return c
        return ""

    def _load_timeline_yaml(self, *_):
        fpath = self._resolve_timeline_yaml_path()
        if not fpath:
            self._tl_status.set("timeline.yaml not found (create one next to product.yaml)")
            self._tl_path_var.set("")
            self._tl_text.delete("1.0", "end")
            return
        self._tl_path_var.set(fpath)
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                content = f.read()
            self._tl_text.delete("1.0", "end")
            self._tl_text.insert("1.0", content)
            self._highlight_yaml(self._tl_text)
            self._tl_status.set("Loaded")
        except Exception as e:
            self._tl_status.set(f"Error: {e}")

    def _save_timeline_yaml(self):
        fpath = self._resolve_timeline_yaml_path()
        if not fpath:
            # If missing, offer to create it next to product.yaml
            prod = _find_product_yaml() if _HAS_PRODUCT_CONFIG else ""
            if not prod:
                messagebox.showerror("Save Error", "Cannot determine timeline.yaml location.")
                return
            fpath = os.path.join(os.path.dirname(prod), "timeline.yaml")
            if not messagebox.askyesno("Create timeline.yaml?",
                f"No timeline.yaml found. Create a new one at:\n\n{fpath}\n\nOK?"):
                return
        content = self._tl_text.get("1.0", "end")
        import yaml
        try:
            yaml.safe_load(content)
        except yaml.YAMLError as e:
            messagebox.showerror("YAML Syntax Error",
                                 f"Cannot save — invalid YAML syntax:\n\n{e}")
            return
        try:
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(content)
            self._tl_path_var.set(fpath)
            self._tl_status.set("✓ Saved — restart Sift to apply")
        except Exception as e:
            self._tl_status.set(f"✗ Save failed: {e}")


# ---------------------------------------------------------------------------
# Small form-field helpers used by the Branding tab
# ---------------------------------------------------------------------------
def _section_hdr(parent, title, note=""):
    frm = tk.Frame(parent, bg=Theme.BG)
    frm.pack(fill="x", pady=(12, 4), padx=4)
    tk.Label(frm, text=title, font=Theme.FONT_LG, bg=Theme.BG,
             fg=Theme.FG, anchor="w").pack(fill="x")
    if note:
        tk.Label(frm, text=note, font=Theme.FONT_SM, bg=Theme.BG,
                 fg=Theme.FG_DIM, anchor="w", justify="left",
                 wraplength=720).pack(fill="x", pady=(2, 0))


def _form_row(parent, label, tip=""):
    row = tk.Frame(parent, bg=Theme.BG)
    row.pack(fill="x", pady=(2, 0), padx=4)
    tk.Label(row, text=label, font=Theme.FONT, bg=Theme.BG, fg=Theme.FG_DIM,
             width=22, anchor="w").pack(side="left")
    var = tk.StringVar()
    ent = _styled_entry(row, textvariable=var)
    ent.pack(side="left", fill="x", expand=True, ipady=3, padx=(0, 4))
    if tip:
        tk.Label(parent, text=tip, font=Theme.FONT_SM, bg=Theme.BG,
                 fg=Theme.FG_DIM, anchor="w", justify="left",
                 wraplength=720).pack(fill="x", padx=(32, 4), pady=(0, 4))
    return var


def _form_row_multiline(parent, label, tip="", height=3):
    row = tk.Frame(parent, bg=Theme.BG)
    row.pack(fill="x", pady=(2, 0), padx=4)
    tk.Label(row, text=label, font=Theme.FONT, bg=Theme.BG, fg=Theme.FG_DIM,
             width=22, anchor="nw").pack(side="left", anchor="n")
    txt = tk.Text(row, font=Theme.FONT_MONO, bg=Theme.BG_INPUT, fg=Theme.FG,
                  insertbackground=Theme.FG, relief="flat",
                  highlightthickness=0, height=height, padx=6, pady=4)
    txt.pack(side="left", fill="both", expand=True, padx=(0, 4))
    if tip:
        tk.Label(parent, text=tip, font=Theme.FONT_SM, bg=Theme.BG,
                 fg=Theme.FG_DIM, anchor="w", justify="left",
                 wraplength=720).pack(fill="x", padx=(32, 4), pady=(0, 4))
    return txt


# ---------------------------------------------------------------------------
# Main application
# ---------------------------------------------------------------------------
class SiftApp(tk.Tk):
    def __init__(self):
        super().__init__()
        _gui_phase("gui_init")
        _pfn = product_full_name()
        if _pfn and _pfn.lower() not in ("", "log analyzer"):
            self.title(f"{analyzer_name()} — {_pfn}")
        else:
            self.title(analyzer_name())
        self.configure(bg=Theme.BG)
        self.resizable(True, True)

        w, h = 1020, 860
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")
        self.minsize(800, 700)

        self.selected_dir: Optional[str] = None
        self.output_path: Optional[str] = None
        self.proc: Optional[subprocess.Popen] = None
        self.running = False
        self._local_log_dir = _detect_local_log_dir()
        # Bounded log pipeline (see _drain_log_queue / _worker).
        # The analyzer subprocess can flood stdout in verbose mode
        # (one line per detection × N pattern hits). Without bounds the
        # GUI's Tk after() event queue grew to 21+ GB on a real run.
        # Cap the queue + the Text widget so memory stays predictable.
        self._log_queue: "queue.Queue[Tuple[str, str]]" = queue.Queue(maxsize=10000)
        self._log_dropped = 0
        self._log_lines_in_widget = 0
        # Schedule the periodic drain. Runs even when no analysis is
        # active — that's harmless (queue stays empty).
        self.after(80, self._drain_log_queue)

        self._build_header()

        # ── Main tab bar: Analyze | Detection Editor ──
        self._main_tab_bar = tk.Frame(self, bg=Theme.BG)
        self._main_tab_bar.pack(fill="x", padx=24, pady=(0, 4))

        self._main_tab_btns = {}
        self._main_tab_frames = {}
        for label in ("Analyze", "Detection Editor"):
            btn = tk.Button(self._main_tab_bar, text=label, font=Theme.FONT_LG,
                            bg=Theme.BG_CARD, fg=Theme.FG_DIM, relief="flat",
                            bd=0, padx=20, pady=6, cursor="hand2",
                            command=lambda l=label: self._switch_main_tab(l))
            btn.pack(side="left", padx=(0, 4))
            self._main_tab_btns[label] = btn

        # Analyze tab content
        self._analyze_frame = tk.Frame(self, bg=Theme.BG)
        self._main_tab_frames["Analyze"] = self._analyze_frame

        # Build analyze sections — use a PanedWindow so the user can drag
        # the sash between the config area and the output console.
        self._paned = tk.PanedWindow(
            self._analyze_frame, orient="vertical", bg=Theme.BORDER,
            sashwidth=6, sashrelief="flat", sashpad=1,
            opaqueresize=True,
        )
        self._paned.pack(fill="both", expand=True, padx=0, pady=0)

        # Top pane — scrollable config area (must be child of the PanedWindow)
        self._top_config = tk.Frame(self._paned, bg=Theme.BG)
        # Canvas + scrollbar for scrollable top pane
        self._top_canvas = tk.Canvas(self._top_config, bg=Theme.BG,
                                     highlightthickness=0, bd=0)
        self._top_scrollbar = tk.Scrollbar(self._top_config, orient="vertical",
                                            command=self._top_canvas.yview)
        self._top_inner = tk.Frame(self._top_canvas, bg=Theme.BG)
        self._top_inner.bind("<Configure>", lambda e: self._top_canvas.configure(
            scrollregion=self._top_canvas.bbox("all")))
        self._top_canvas.create_window((0, 0), window=self._top_inner,
                                       anchor="nw", tags="inner")
        self._top_canvas.configure(yscrollcommand=self._top_scrollbar.set)
        self._top_scrollbar.pack(side="right", fill="y")
        self._top_canvas.pack(side="left", fill="both", expand=True)
        # Resize inner frame width to match canvas width
        self._top_canvas.bind("<Configure>", lambda e: self._top_canvas.itemconfigure(
            "inner", width=e.width))
        # Mousewheel scrolling for the top pane
        def _on_top_mousewheel(event):
            if not self._top_canvas.winfo_exists():
                return
            # Only scroll if mouse is over the top config area
            try:
                mx, my = event.x_root, event.y_root
                cx = self._top_config.winfo_rootx()
                cy = self._top_config.winfo_rooty()
                cw = self._top_config.winfo_width()
                ch = self._top_config.winfo_height()
                if not (cx <= mx <= cx + cw and cy <= my <= cy + ch):
                    return
            except tk.TclError:
                return
            if platform.system() == "Darwin":
                self._top_canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")
            else:
                self._top_canvas.yview_scroll(-1 * (event.delta // 120), "units")
        # Bind globally but the handler checks mouse position
        self.bind_all("<MouseWheel>", _on_top_mousewheel, add="+")
        # Linux uses Button-4/5 for scroll
        self.bind_all("<Button-4>", lambda e: self._top_canvas.yview_scroll(-3, "units")
                      if self._top_canvas.winfo_exists() else None, add="+")
        self.bind_all("<Button-5>", lambda e: self._top_canvas.yview_scroll(3, "units")
                      if self._top_canvas.winfo_exists() else None, add="+")

        self._build_input_section(self._top_inner)
        self._build_options_section(self._top_inner)
        self._build_action_section(self._top_inner)
        self._paned.add(self._top_config, minsize=180, stretch="never")

        # Bottom pane — output console (must be child of the PanedWindow)
        self._bottom_output = tk.Frame(self._paned, bg=Theme.BG)
        self._build_log_section(self._bottom_output)
        self._build_footer(self._bottom_output)
        self._paned.add(self._bottom_output, minsize=120, stretch="always")

        # Give the output pane generous initial space (60% of window)
        self.update_idletasks()
        try:
            self._paned.sash_place(0, 0, 340)
        except tk.TclError:
            pass  # sash_place can fail if window hasn't rendered yet

        # Detection Editor tab content — ensure user detections dir exists first
        _ensure_user_detections()
        self._editor = DetectionEditorPanel(self)
        self._main_tab_frames["Detection Editor"] = self._editor

        # Show Analyze tab by default
        self._switch_main_tab("Analyze")

        if not ANALYZER_AVAILABLE:
            self.after(500, lambda: messagebox.showwarning(
                "Analyzer Not Found",
                "Could not import the analyzer module.\n\n"
                "Ensure the analyzer package is in the same directory,\n"
                "or that both files were compiled together with Nuitka."))

    def _switch_main_tab(self, label):
        for name, frame in self._main_tab_frames.items():
            frame.pack_forget()
            self._main_tab_btns[name].configure(bg=Theme.BG_CARD, fg=Theme.FG_DIM)
        self._main_tab_frames[label].pack(fill="both", expand=True)
        self._main_tab_btns[label].configure(bg=Theme.ACCENT, fg="#fff")

    # ── Header ──────────────────────────────────────────────────────────
    def _build_header(self):
        hdr = tk.Frame(self, bg=Theme.BG, padx=24, pady=14)
        hdr.pack(fill="x")
        tk.Label(hdr, text="⬡",
                 font=("Segoe UI", 28) if Theme.W else ("SF Pro Text", 30),
                 fg=Theme.ACCENT, bg=Theme.BG).pack(side="left", padx=(0, 10))
        tf = tk.Frame(hdr, bg=Theme.BG)
        tf.pack(side="left")
        tk.Label(tf, text=f"{product_name()} {analyzer_name()}", font=Theme.FONT_XL,
                 fg=Theme.FG_HEADING, bg=Theme.BG).pack(anchor="w")
        tk.Label(tf, text="Fleet Diagnostics", font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG).pack(anchor="w")
        ver_frame = tk.Frame(hdr, bg=Theme.BG)
        ver_frame.pack(side="right", anchor="ne")
        tk.Label(ver_frame, text=f"v{GUI_VERSION}", font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG).pack(anchor="e")
        tk.Label(ver_frame, text=f"detections v{_DETECTIONS_VERSION}", font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG).pack(anchor="e")

    # ── Input section ───────────────────────────────────────────────────
    def _build_input_section(self, container=None):
        container = container or self
        card = tk.Frame(container, bg=Theme.BG_CARD, padx=20, pady=14,
                        highlightbackground=Theme.BORDER, highlightthickness=1)
        card.pack(fill="x", padx=24, pady=(0, 6))

        tk.Label(card, text="Target", font=Theme.FONT_LG,
                 fg=Theme.FG_HEADING, bg=Theme.BG_CARD).pack(anchor="w")

        # Mode selector
        mode_row = tk.Frame(card, bg=Theme.BG_CARD)
        mode_row.pack(fill="x", pady=(4, 8))
        self.mode_var = tk.StringVar(value="folder")
        tk.Radiobutton(mode_row, text="Analyze a diagnostic bundle folder",
                       variable=self.mode_var, value="folder", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left", padx=(0, 16))
        tk.Radiobutton(mode_row, text="Scan this device",
                       variable=self.mode_var, value="local", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left", padx=(0, 16))
        tk.Radiobutton(mode_row, text="Trace file only (.har / .etl / .pcap / .evtx / …)",
                       variable=self.mode_var, value="trace_only", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left", padx=(0, 16))
        # Multi-bundle modes (compare = side-by-side diff, trend = over-time)
        tk.Radiobutton(mode_row, text="Compare bundles (fleet diff)",
                       variable=self.mode_var, value="compare", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left", padx=(0, 16))
        tk.Radiobutton(mode_row, text="Trend (same device, multiple bundles)",
                       variable=self.mode_var, value="trend", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left")
        # Second mode row — diff modes that take exactly 2 bundles each.
        diff_row = tk.Frame(card, bg=Theme.BG_CARD)
        diff_row.pack(fill="x", pady=(4, 8))
        tk.Radiobutton(diff_row, text="Fix verify (BEFORE vs AFTER)",
                       variable=self.mode_var, value="fix_verify", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left", padx=(0, 16))
        tk.Radiobutton(diff_row, text="Config diff (2 bundles)",
                       variable=self.mode_var, value="config_diff", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left", padx=(0, 16))
        tk.Radiobutton(diff_row, text="Evidence diff (what's different in the logs)",
                       variable=self.mode_var, value="evidence_diff", font=Theme.FONT_SM,
                       fg=Theme.FG, bg=Theme.BG_CARD, selectcolor=Theme.BG_INPUT,
                       activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
                       command=self._on_mode_change).pack(side="left")

        # Folder picker
        self.folder_frame = tk.Frame(card, bg=Theme.BG_CARD)
        self.folder_frame.pack(fill="x")
        self.dir_var = tk.StringVar(value="No folder selected")
        tk.Entry(self.folder_frame, textvariable=self.dir_var, font=Theme.FONT_MONO,
                 bg=Theme.BG_INPUT, fg=Theme.FG, insertbackground=Theme.FG,
                 relief="flat", bd=0, highlightthickness=1,
                 highlightbackground=Theme.BORDER, highlightcolor=Theme.ACCENT,
                 ).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        tk.Button(self.folder_frame, text="Browse…", font=Theme.FONT,
                  bg=Theme.ACCENT, fg="#fff", activebackground=Theme.ACCENT_HVR,
                  activeforeground="#fff", relief="flat", bd=0, padx=16, pady=4,
                  cursor="hand2", command=self._browse).pack(side="right")
        # Compare/Trend modes need to add folders too. Tk's filedialog can
        # multi-select files OR pick one folder, never both in one dialog.
        # This second button is only shown in compare/trend modes (toggled
        # by _on_mode_change) so single-bundle workflow stays uncluttered.
        self._add_folder_btn = tk.Button(
            self.folder_frame, text="+ Folder", font=Theme.FONT,
            bg=Theme.BG_CARD, fg=Theme.FG,
            activebackground=Theme.BG_CARD, activeforeground=Theme.FG,
            relief="flat", bd=1, highlightbackground=Theme.BORDER,
            padx=12, pady=4, cursor="hand2",
            command=self._add_bundle_folder)
        # Not packed by default — _on_mode_change shows it when needed.

        # Local device info (hidden initially)
        self.local_frame = tk.Frame(card, bg=Theme.BG_CARD)
        self.local_info_var = tk.StringVar(value="")
        _label_sm(self.local_frame, "", textvariable=self.local_info_var).pack(anchor="w")

        self.file_count_var = tk.StringVar(value="")
        _label_sm(card, "", textvariable=self.file_count_var).pack(anchor="w", pady=(4, 0))

    # ── Options section ─────────────────────────────────────────────────
    def _build_options_section(self, container=None):
        container = container or self
        card = tk.Frame(container, bg=Theme.BG_CARD, padx=20, pady=12,
                        highlightbackground=Theme.BORDER, highlightthickness=1)
        card.pack(fill="x", padx=24, pady=(0, 6))
        hdr_row = tk.Frame(card, bg=Theme.BG_CARD); hdr_row.pack(fill="x", pady=(0, 6))
        tk.Label(hdr_row, text="Options", font=Theme.FONT_LG,
                 fg=Theme.FG_HEADING, bg=Theme.BG_CARD).pack(side="left")
        tk.Button(
            hdr_row, text="Recent Runs…", font=Theme.FONT_SM,
            bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
            highlightbackground=Theme.BORDER, cursor="hand2",
            command=self._open_recent_runs_dialog,
        ).pack(side="right")

        r1 = tk.Frame(card, bg=Theme.BG_CARD); r1.pack(fill="x")
        _label(r1, "Time window:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        # Value + unit, anchored on the most-recent log event in offline mode.
        # `hours_var` keeps its name for backward compat and stores the raw
        # value the user typed; `unit_var` controls how it's converted to
        # hours when we build the CLI args.
        self.hours_var = tk.StringVar(value="48")
        ttk.Combobox(r1, textvariable=self.hours_var, width=10,
                     values=["No limit", "30", "60", "120", "300", "1", "2", "5", "10",
                             "6", "12", "24", "48", "72", "168", "720"],
                     state="normal").grid(row=0, column=1, sticky="w")
        self.time_unit_var = tk.StringVar(value="hours")
        ttk.Combobox(r1, textvariable=self.time_unit_var, width=8,
                     values=["seconds", "minutes", "hours", "days"],
                     state="readonly").grid(row=0, column=2, sticky="w", padx=(4, 20))
        _label(r1, "Target OS:").grid(row=0, column=3, sticky="w", padx=(0, 6))
        self.os_var = tk.StringVar(value="auto")
        ttk.Combobox(r1, textvariable=self.os_var, width=10,
                     values=["auto", "macos", "windows", "linux"],
                     state="readonly").grid(row=0, column=4, sticky="w")
        # Hint clarifies the "from latest event" semantics for offline bundles.
        _label_sm(card,
                  "Window is counted back from the latest event in the logs "
                  "(use 'No limit' to disable).").pack(anchor="w", pady=(2, 0))

        # Date/time range (overrides hours when both filled in)
        r1b = tk.Frame(card, bg=Theme.BG_CARD); r1b.pack(fill="x", pady=(4, 0))
        _label(r1b, "Date range:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.from_date_var = tk.StringVar(value="")
        e_from = ttk.Entry(r1b, textvariable=self.from_date_var, width=20)
        e_from.grid(row=0, column=1, sticky="w")
        _label_sm(r1b, "to").grid(row=0, column=2, sticky="w", padx=(6, 6))
        self.to_date_var = tk.StringVar(value="")
        e_to = ttk.Entry(r1b, textvariable=self.to_date_var, width=20)
        e_to.grid(row=0, column=3, sticky="w")
        _label_sm(r1b, "(YYYY-MM-DD or YYYY-MM-DD HH:MM — overrides hours)").grid(
            row=0, column=4, sticky="w", padx=(6, 0))

        r2 = tk.Frame(card, bg=Theme.BG_CARD); r2.pack(fill="x", pady=(6, 0))
        _label(r2, "Max lines:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.maxlines_var = tk.StringVar(value="No limit")
        ttk.Combobox(r2, textvariable=self.maxlines_var, width=10,
                     values=["No limit", "250000", "500000", "1000000", "2000000"],
                     state="readonly").grid(row=0, column=1, sticky="w")
        _label_sm(r2, "lines").grid(row=0, column=2, sticky="w", padx=(4, 20))
        _label(r2, "Verbosity:").grid(row=0, column=3, sticky="w", padx=(0, 6))
        self.verbosity_var = tk.StringVar(value="Normal")
        ttk.Combobox(r2, textvariable=self.verbosity_var, width=10,
                     values=["Normal", "Verbose", "Trace"],
                     state="readonly").grid(row=0, column=4, sticky="w")

        r3 = tk.Frame(card, bg=Theme.BG_CARD); r3.pack(fill="x", pady=(6, 0))
        _label(r3, "Syslog timeout:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.timeout_var = tk.StringVar(value="60")
        ttk.Combobox(r3, textvariable=self.timeout_var, width=10,
                     values=["30", "60", "120", "180", "300"],
                     state="readonly").grid(row=0, column=1, sticky="w")
        _label_sm(r3, "seconds").grid(row=0, column=2, sticky="w", padx=(4, 20))

        _label(r3, "Product pack:").grid(row=0, column=3, sticky="w", padx=(0, 6))
        pack_choices = ["default", "palo_alto_gp", "linux_systemd", "iot_gateway"]
        if ANALYZER_AVAILABLE:
            try:
                from zscaler_analyzer.product_config import list_builtin_products
                for pname, _ in list_builtin_products():
                    if pname not in pack_choices:
                        pack_choices.append(pname)
            except Exception:
                pass
        self.product_pack_var = tk.StringVar(value="default")
        ttk.Combobox(r3, textvariable=self.product_pack_var, width=16,
                     values=pack_choices, state="normal").grid(row=0, column=4, sticky="w")
        tk.Button(r3, text="Custom…", font=Theme.FONT_SM,
                  bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
                  highlightbackground=Theme.BORDER,
                  command=self._browse_product_pack).grid(row=0, column=5, sticky="w", padx=(6, 0))

        # Report outputs
        tk.Frame(card, bg=Theme.BORDER, height=1).pack(fill="x", pady=(10, 6))
        _label_sm(card, "Report outputs:").pack(anchor="w")
        chk1 = tk.Frame(card, bg=Theme.BG_CARD); chk1.pack(fill="x", pady=(2, 0))
        self.text_var = tk.BooleanVar(value=True)
        _checkbox(chk1, "Text report (.txt)", self.text_var).pack(side="left", padx=(0, 14))
        self.markdown_var = tk.BooleanVar(value=False)
        _checkbox(chk1, "Markdown (.md)", self.markdown_var).pack(side="left", padx=(0, 14))
        self.json_var = tk.BooleanVar(value=False)
        _checkbox(chk1, "JSON (.json)", self.json_var).pack(side="left", padx=(0, 14))
        self.redact_var = tk.BooleanVar(value=False)
        _checkbox(chk1, "Redact PII (--redact)", self.redact_var).pack(side="left", padx=(0, 14))
        self.auto_open_var = tk.BooleanVar(value=True)
        _checkbox(chk1, "Open report when done", self.auto_open_var).pack(side="left", padx=(0, 14))
        # Timeline is now built into the unified HTML report by default —
        # no separate checkbox needed. Keep the variable for internal use
        # (always True) so older code paths that reference it still work.
        self.timeline_var = tk.BooleanVar(value=True)

        # Optional baseline/suppression YAML (--ignore)
        ign_row = tk.Frame(card, bg=Theme.BG_CARD); ign_row.pack(fill="x", pady=(4, 0))
        _label(ign_row, "Baseline ignore:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.ignore_path_var = tk.StringVar(value="")
        ttk.Entry(ign_row, textvariable=self.ignore_path_var, width=50).grid(row=0, column=1, sticky="w")
        tk.Button(ign_row, text="Browse…", font=Theme.FONT_SM,
                  bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
                  highlightbackground=Theme.BORDER,
                  command=self._browse_ignore_file).grid(row=0, column=2, sticky="w", padx=(6, 0))
        _label_sm(ign_row, "(optional baselines.yaml to suppress known findings)").grid(
            row=0, column=3, sticky="w", padx=(8, 0))

        # Collapsible Advanced Options (keeps first-run UI clean & focused)
        tk.Frame(card, bg=Theme.BORDER, height=1).pack(fill="x", pady=(8, 4))
        self._adv_open = tk.BooleanVar(value=False)
        self._adv_btn = tk.Button(
            card,
            text="▸ Show Advanced Options (Sidecars, Traces, Zscaler API, Diagnostics)",
            font=Theme.FONT_SM, bg=Theme.BG_CARD, fg=Theme.ACCENT,
            relief="flat", bd=0, cursor="hand2", anchor="w",
            command=self._toggle_advanced_options,
        )
        self._adv_btn.pack(fill="x")
        self._adv_frame = tk.Frame(card, bg=Theme.BG_CARD)

        # ── Sidecar outputs (post-detection scoring + SIEM export) ─────
        _label_sm(self._adv_frame, "Sidecar outputs (saved next to the main report):").pack(anchor="w", pady=(4, 0))
        chk_side = tk.Frame(self._adv_frame, bg=Theme.BG_CARD); chk_side.pack(fill="x", pady=(2, 0))
        self.triage_var = tk.BooleanVar(value=False)
        _checkbox(chk_side, "Triage / 'Fix Order' ranking",
                  self.triage_var).pack(side="left", padx=(0, 16))
        self.anomaly_var = tk.BooleanVar(value=False)
        _checkbox(chk_side, "Temporal anomaly detection",
                  self.anomaly_var).pack(side="left", padx=(0, 16))

        cef_row = tk.Frame(self._adv_frame, bg=Theme.BG_CARD); cef_row.pack(fill="x", pady=(4, 0))
        _label(cef_row, "CEF for SIEM:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.cef_path_var = tk.StringVar(value="")
        ttk.Entry(cef_row, textvariable=self.cef_path_var,
                  width=50).grid(row=0, column=1, sticky="w")
        tk.Button(cef_row, text="Browse…", font=Theme.FONT_SM,
                  bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
                  highlightbackground=Theme.BORDER,
                  command=self._browse_cef_output).grid(row=0, column=2, sticky="w", padx=(6, 0))
        _label_sm(cef_row, "(empty = skip; otherwise writes ArcSight CEF to this path)").grid(
            row=0, column=3, sticky="w", padx=(8, 0))

        # Log collection
        tk.Frame(self._adv_frame, bg=Theme.BORDER, height=1).pack(fill="x", pady=(8, 6))
        _label_sm(self._adv_frame, "Log collection:").pack(anchor="w")
        chk2 = tk.Frame(self._adv_frame, bg=Theme.BG_CARD); chk2.pack(fill="x", pady=(2, 0))
        self.syslog_var = tk.BooleanVar(value=False)
        self.syslog_chk = _checkbox(chk2, "Include OS system log (local scan only)", self.syslog_var)
        self.syslog_chk.pack(side="left", padx=(0, 16))
        self.syslog_chk.configure(state="disabled")  # Only enabled in local scan mode
        self.dbg_lines_var = tk.BooleanVar(value=False)
        _checkbox(chk2, f"Include DBG/DEBUG lines from {product_name()} logs", self.dbg_lines_var).pack(side="left")

        # Trace files (ETL, pcap, etc.)
        tk.Frame(self._adv_frame, bg=Theme.BORDER, height=1).pack(fill="x", pady=(8, 6))
        _label_sm(self._adv_frame, "Trace files (.har, .etl, .pcap, .pcapng, .evtx, .cab, .plist, .ips, .crash, .reg, .nettrace):").pack(anchor="w")
        trace_row = tk.Frame(self._adv_frame, bg=Theme.BG_CARD); trace_row.pack(fill="x", pady=(2, 0))
        self.trace_files_var = tk.StringVar(value="")
        self.trace_files_entry = ttk.Entry(trace_row, textvariable=self.trace_files_var, width=60)
        self.trace_files_entry.pack(side="left", padx=(0, 6))
        tk.Button(trace_row, text="Browse…", font=Theme.FONT_SM,
                  bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
                  highlightbackground=Theme.BORDER,
                  command=self._browse_trace_files).pack(side="left")
        _label_sm(trace_row, "(separate multiple files with ;)").pack(side="left", padx=(8, 0))

        # Zscaler API enrichment — pulls live ZIA / ZPA / ZDX policy at
        # report-generation time and cross-references it against observed
        # routing decisions in the bundle. Credentials live in
        # ~/.sift/config.yaml; the dialog edits that file.
        tk.Frame(self._adv_frame, bg=Theme.BORDER, height=1).pack(fill="x", pady=(8, 6))
        _label_sm(self._adv_frame, "Zscaler API enrichment:").pack(anchor="w")
        api_row = tk.Frame(self._adv_frame, bg=Theme.BG_CARD); api_row.pack(fill="x", pady=(2, 0))
        self.zia_enrich_var = tk.BooleanVar(value=False)
        _checkbox(
            api_row,
            "Enrich report with live ZIA / ZPA / ZDX policy data (--zia-enrich)",
            self.zia_enrich_var,
        ).pack(side="left")
        tk.Button(
            api_row,
            text="Configure API credentials…",
            font=Theme.FONT_SM,
            bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
            highlightbackground=Theme.BORDER,
            command=self._open_zscaler_api_dialog,
        ).pack(side="left", padx=(12, 0))
        _label_sm(
            self._adv_frame,
            "Credentials are saved to ~/.sift/config.yaml. Only sections you fill in are used.",
        ).pack(anchor="w", padx=(0, 0), pady=(2, 0))

        # Diagnostics
        tk.Frame(self._adv_frame, bg=Theme.BORDER, height=1).pack(fill="x", pady=(8, 6))
        _label_sm(self._adv_frame, "Diagnostics (saved to output folder):").pack(anchor="w")
        chk3 = tk.Frame(self._adv_frame, bg=Theme.BG_CARD); chk3.pack(fill="x", pady=(2, 0))
        self.trace_var = tk.BooleanVar(value=False)
        _checkbox(chk3, "Trace file (matched lines)", self.trace_var).pack(side="left", padx=(0, 16))
        self.debuglog_var = tk.BooleanVar(value=False)
        _checkbox(chk3, "Debug log (every script step)", self.debuglog_var).pack(side="left")
        chk4 = tk.Frame(self._adv_frame, bg=Theme.BG_CARD); chk4.pack(fill="x", pady=(4, 0))
        self.diagnostic_var = tk.BooleanVar(value=False)
        _checkbox(
            chk4,
            "Memory/perf trace — analyzer + GUI (RSS chart, tracemalloc, source stats)",
            self.diagnostic_var,
        ).pack(side="left")

    # ── Action section ──────────────────────────────────────────────────
    def _build_action_section(self, container=None):
        container = container or self
        af = tk.Frame(container, bg=Theme.BG, padx=24, pady=4)
        af.pack(fill="x")
        row = tk.Frame(af, bg=Theme.BG); row.pack(fill="x")

        self.analyze_btn = tk.Button(
            row, text="▶  Analyze", font=Theme.FONT_LG,
            bg=Theme.ACCENT, fg="#fff", activebackground=Theme.ACCENT_HVR,
            activeforeground="#fff", relief="flat", bd=0,
            padx=28, pady=8, cursor="hand2", command=self._run_analysis)
        self.analyze_btn.pack(side="left")

        self.stop_btn = tk.Button(
            row, text="⏹  Stop", font=Theme.FONT_LG,
            bg=Theme.STOP_BG, fg="#fff", activebackground=Theme.STOP_HVR,
            activeforeground="#fff", relief="flat", bd=0,
            padx=20, pady=8, cursor="hand2", state="disabled",
            command=self._stop_analysis)
        self.stop_btn.pack(side="left", padx=(8, 0))

        self.status_var = tk.StringVar(value="")
        tk.Label(row, textvariable=self.status_var, font=Theme.FONT,
                 fg=Theme.FG_DIM, bg=Theme.BG).pack(side="left", padx=16)

        self.progress = ttk.Progressbar(af, mode="indeterminate", length=200)
        self.progress.pack(fill="x", pady=(8, 0))

    # ── Log output ──────────────────────────────────────────────────────
    def _build_log_section(self, container=None):
        container = container or self
        card = tk.Frame(container, bg=Theme.BG_CARD, padx=16, pady=10,
                        highlightbackground=Theme.BORDER, highlightthickness=1)
        card.pack(fill="both", expand=True, padx=24, pady=(6, 6))

        # Header row with label + collapse/expand hint
        hdr = tk.Frame(card, bg=Theme.BG_CARD)
        hdr.pack(fill="x", pady=(0, 4))
        tk.Label(hdr, text="Analysis Output", font=Theme.FONT_LG,
                 fg=Theme.FG_HEADING, bg=Theme.BG_CARD).pack(side="left")
        tk.Label(hdr, text="↕ drag sash above to resize", font=Theme.FONT_SM,
                 fg=Theme.FG_DIM, bg=Theme.BG_CARD).pack(side="right")

        lf = tk.Frame(card, bg=Theme.BG_INPUT); lf.pack(fill="both", expand=True)
        self.log_text = tk.Text(lf, font=Theme.FONT_MONO_SM,
                                bg=Theme.BG_INPUT, fg=Theme.FG, insertbackground=Theme.FG,
                                relief="flat", bd=0, wrap="word", state="disabled",
                                highlightthickness=0, padx=8, pady=6,
                                height=8)  # small default — PanedWindow controls real size
        sb = tk.Scrollbar(lf, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)
        for tag, color in [("critical", Theme.CRITICAL), ("high", Theme.HIGH),
                           ("medium", Theme.MEDIUM), ("low", Theme.LOW),
                           ("success", Theme.SUCCESS), ("warning", Theme.WARNING),
                           ("info", Theme.FG_DIM), ("accent", Theme.ACCENT)]:
            self.log_text.tag_configure(tag, foreground=color)
        self.log_text.tag_configure("heading", foreground=Theme.FG_HEADING, font=Theme.FONT)
        self.log_text.tag_configure("debug", foreground="#5e6b82", font=Theme.FONT_MONO_SM)

    # ── Footer ──────────────────────────────────────────────────────────
    def _build_footer(self, container=None):
        container = container or self
        ftr = tk.Frame(container, bg=Theme.BG, padx=24, pady=6)
        ftr.pack(fill="x")
        self.open_report_btn = tk.Button(
            ftr, text="Open Report", font=Theme.FONT,
            bg=Theme.BG_CARD, fg=Theme.FG, activebackground=Theme.BORDER,
            activeforeground=Theme.FG, relief="flat", bd=0,
            padx=16, pady=4, cursor="hand2", state="disabled",
            command=self._open_report)
        self.open_report_btn.pack(side="left")
        self.open_folder_btn = tk.Button(
            ftr, text="Open Output Folder", font=Theme.FONT,
            bg=Theme.BG_CARD, fg=Theme.FG, activebackground=Theme.BORDER,
            activeforeground=Theme.FG, relief="flat", bd=0,
            padx=16, pady=4, cursor="hand2", state="disabled",
            command=self._open_folder)
        self.open_folder_btn.pack(side="left", padx=(8, 0))
        # Author from product.yaml (editable in Product Config tab)
        try:
            from zscaler_analyzer.product_config import author as _cfg_author
            _author_text = _cfg_author() or ""
        except Exception:
            _author_text = ""
        if _author_text:
            tk.Label(ftr, text=_author_text, font=Theme.FONT_SM,
                     fg=Theme.FG_DIM, bg=Theme.BG).pack(side="right")

    # ── Mode toggle ─────────────────────────────────────────────────────
    def _on_mode_change(self):
        mode = self.mode_var.get()
        # Hide the compare/trend-only button by default; the compare/trend
        # branch below will re-show it. Done here so every mode-switch
        # cleanly resets the button-row state.
        try:
            self._add_folder_btn.pack_forget()
        except (AttributeError, tk.TclError):
            pass
        if mode == "folder":
            self.local_frame.pack_forget()
            self.folder_frame.pack(fill="x")
            self.file_count_var.set("")
            # Disable syslog — only available for local scan
            self.syslog_var.set(False)
            self.syslog_chk.configure(state="disabled")
        elif mode == "local":
            self.folder_frame.pack_forget()
            self.local_frame.pack(fill="x")
            # Enable syslog option
            self.syslog_chk.configure(state="normal")
            self._local_log_dir = _detect_local_log_dir()
            if self._local_log_dir:
                count = sum(1 for f in Path(self._local_log_dir).rglob("*")
                            if f.suffix in (".log", ".zip"))
                self.local_info_var.set(f"Detected: {self._local_log_dir}")
                self.file_count_var.set(f"Found {count} log file(s)")
            else:
                self.local_info_var.set(f"⚠ No {product_name()} log directory found on this device")
                self.file_count_var.set("")
        elif mode == "trace_only":
            self.folder_frame.pack_forget()
            self.local_frame.pack_forget()
            self.syslog_var.set(False)
            self.syslog_chk.configure(state="disabled")
            trace_val = self.trace_files_var.get().strip()
            if trace_val:
                count = len([f for f in trace_val.split(";") if f.strip()])
                self.file_count_var.set(f"{count} trace file(s) selected")
            else:
                self.file_count_var.set("Select trace/HAR files below in Options → Trace files")
        elif mode in ("compare", "trend", "fix_verify", "config_diff", "evidence_diff"):
            # Re-use the folder picker but the entry holds a `;`-separated
            # list of bundle paths (.zip files or unpacked dirs).
            # compare/trend: 2+ bundles. fix_verify/config_diff/evidence_diff: exactly 2.
            self.local_frame.pack_forget()
            self.folder_frame.pack(fill="x")
            self.syslog_var.set(False)
            self.syslog_chk.configure(state="disabled")
            # Show the dedicated "+ Folder" button so users can add unpacked
            # bundles too (Tk's askopenfilenames is files-only).
            self._add_folder_btn.pack(side="right", padx=(0, 8))
            cur = self.dir_var.get().strip()
            hints = {
                "compare":       "Pick 2+ bundles to diff",
                "trend":         "Pick 2+ bundles from the same device, oldest first",
                "fix_verify":    "Pick exactly 2 bundles: BEFORE-fix first, AFTER-fix second",
                "config_diff":   "Pick exactly 2 bundles to compare configuration",
                "evidence_diff": "Pick exactly 2 bundles to compare matched-line evidence",
            }
            if cur and cur != "No folder selected" and ";" in cur:
                n = len([s for s in cur.split(";") if s.strip()])
                self.file_count_var.set(
                    f"{n} bundle(s) selected — Browse… for zips, "
                    f"+ Folder for unpacked dirs")
            else:
                self.file_count_var.set(
                    hints.get(mode, "Pick bundles") +
                    " · Browse… for zips, + Folder for unpacked dirs")

    # ── Browse ──────────────────────────────────────────────────────────
    def _browse(self):
        mode = self.mode_var.get()
        if mode in ("compare", "trend", "fix_verify", "config_diff", "evidence_diff"):
            # Multi-file picker for zip bundles. For unpacked directories,
            # the dedicated "+ Folder" button is shown next to this one.
            files = filedialog.askopenfilenames(
                title=f"Select {product_name()} bundle .zip(s) — use '+ Folder' for dirs",
                filetypes=[("Zip bundles", "*.zip"), ("All files", "*.*")],
            )
            if files:
                self._merge_into_bundle_list(list(files))
            return
        d = filedialog.askdirectory(title=f"Select {product_name()} Diagnostic Bundle Folder")
        if d:
            self.selected_dir = d
            self.dir_var.set(d)
            count = sum(1 for f in Path(d).rglob("*") if f.suffix in (".log", ".zip"))
            self.file_count_var.set(f"Found {count} log file(s)")

    def _add_bundle_folder(self):
        """Append an unpacked bundle directory to the compare/trend list.

        Tk's filedialog can multi-select files (`askopenfilenames`) or pick
        ONE folder (`askdirectory`), never both in a single dialog. So this
        button is one-folder-per-click; users repeat to add more."""
        d = filedialog.askdirectory(
            title=f"Add unpacked {product_name()} bundle folder")
        if d:
            self._merge_into_bundle_list([d])

    def _merge_into_bundle_list(self, new_paths):
        """Append paths to the `;`-separated bundle list in dir_var,
        de-duplicating while preserving insertion order. Refreshes the
        per-mode hint label so the user sees the current count."""
        cur = self.dir_var.get().strip()
        merged = []
        if cur and cur != "No folder selected":
            merged = [p for p in cur.split(";") if p.strip()]
        merged.extend(new_paths)
        seen = set()
        uniq = [p for p in merged if not (p in seen or seen.add(p))]
        self.dir_var.set(";".join(uniq))
        self.file_count_var.set(f"{len(uniq)} bundle(s) selected")

    def _toggle_advanced_options(self):
        if self._adv_open.get():
            self._adv_frame.pack_forget()
            self._adv_open.set(False)
            self._adv_btn.configure(
                text="▸ Show Advanced Options (Sidecars, Traces, Zscaler API, Diagnostics)"
            )
        else:
            self._adv_frame.pack(fill="x", pady=(4, 0))
            self._adv_open.set(True)
            self._adv_btn.configure(
                text="▾ Hide Advanced Options (Sidecars, Traces, Zscaler API, Diagnostics)"
            )

    def _browse_ignore_file(self):
        path = filedialog.askopenfilename(
            title="Select baseline suppression YAML (--ignore)…",
            filetypes=[("YAML files", "*.yaml *.yml"), ("All files", "*.*")],
        )
        if path:
            self.ignore_path_var.set(path)

    def _browse_product_pack(self):
        d = filedialog.askdirectory(
            title="Select Sift Product Pack Directory (containing product.yaml)"
        )
        if not d:
            return
        if not os.path.isfile(os.path.join(d, "product.yaml")):
            messagebox.showwarning(
                "Missing product.yaml",
                f"Selected folder does not contain product.yaml:\n\n{d}",
            )
            return
        self.product_pack_var.set(d)

    def _open_recent_runs_dialog(self):
        """Show the last 20 analysis runs with one-click reopen or bundle reload."""
        import json as _json
        import webbrowser
        rec_file = Path(os.path.expanduser("~/.sift/recent_runs.json"))
        entries = []
        if rec_file.is_file():
            try:
                entries = _json.loads(rec_file.read_text(encoding="utf-8"))
            except Exception:
                entries = []
        win = tk.Toplevel(self)
        win.title("Recent Sift Runs")
        win.geometry("760x380")
        win.configure(bg=Theme.BG)
        if not entries:
            tk.Label(win, text="No recent runs recorded yet.", font=Theme.FONT,
                     fg=Theme.FG_DIM, bg=Theme.BG).pack(pady=32)
            return
        lb = tk.Listbox(win, font=Theme.FONT_MONO, bg=Theme.BG_CARD, fg=Theme.FG,
                        selectbackground=Theme.ACCENT, selectforeground="#fff")
        lb.pack(fill="both", expand=True, padx=12, pady=(12, 6))
        for e in entries:
            lb.insert("end", f"{e.get('timestamp', '')}  |  {e.get('summary', '')}  |  {os.path.basename(e.get('bundle', ''))}")

        btns = tk.Frame(win, bg=Theme.BG); btns.pack(fill="x", padx=12, pady=(0, 12))

        def _open_sel():
            sel = lb.curselection()
            if not sel:
                return
            rp = entries[sel[0]].get("report", "")
            if rp and os.path.isfile(rp):
                webbrowser.open(Path(rp).resolve().as_uri())
            else:
                messagebox.showwarning("Missing Report", f"Report not found:\n{rp}")

        def _load_bundle():
            sel = lb.curselection()
            if not sel:
                return
            bp = entries[sel[0]].get("bundle", "")
            if bp and (os.path.isdir(bp) or os.path.isfile(bp)):
                self.dir_var.set(bp)
                win.destroy()

        _styled_button(btns, "Open HTML Report", _open_sel, bg=Theme.ACCENT).pack(side="left", padx=(0, 8))
        _styled_button(btns, "Load Bundle Path", _load_bundle, bg=Theme.BG_CARD).pack(side="left")

    def _browse_cef_output(self):
        path = filedialog.asksaveasfilename(
            title="Save CEF (Common Event Format) log as…",
            defaultextension=".cef",
            filetypes=[("CEF log", "*.cef"), ("All files", "*.*")],
        )
        if path:
            self.cef_path_var.set(path)

    # ── Log to text widget ──────────────────────────────────────────────
    # Cap the live log view so the Tk Text widget can't grow without
    # bound while the analyzer is dumping verbose output. Old content
    # is dropped from the top once we exceed the cap. The analyzer's
    # full output is always preserved on disk in the *_debug.log file
    # if the user passes --debug-log, so this is purely a UI cap.
    #
    # NOTE: macOS Tcl/Tk's Text widget leaks C-side btree memory on
    # every insert+delete cycle — the freed nodes go to internal pools
    # and are NEVER returned to the OS. Bounded Python queue + line
    # cap can't fix this; the only mitigation is to send LESS through
    # the widget. Hence the per-tag worker-level filter below
    # (`_GUI_SUPPRESS_RE`) and these tighter caps.
    _LOG_LINE_CAP = 2000
    _LOG_TRIM_BATCH = 500   # smaller deletes = smaller btree mutations

    def _gui_log(self, text: str, tag: str = "info"):
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text, tag)
        # Track how many lines we've inserted so we can trim cheaply.
        self._log_lines_in_widget += text.count("\n") or 1
        if self._log_lines_in_widget > self._LOG_LINE_CAP:
            # Delete the oldest TRIM_BATCH lines so we amortize the cost.
            self.log_text.delete("1.0", f"{self._LOG_TRIM_BATCH + 1}.0")
            self._log_lines_in_widget = max(
                0, self._log_lines_in_widget - self._LOG_TRIM_BATCH)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _drain_log_queue(self):
        """Pull queued analyzer stdout lines onto the Text widget.

        Runs on the Tk main thread via ``self.after(80, ...)``. Drains
        up to MAX_PER_TICK lines per call so a flood of stdout can't
        starve other UI events. If the worker thread had to drop lines
        because the queue was full, surface a single `[dropped N
        lines]` notice rather than spamming the user.

        Coalesces the per-tick drain into ONE Text widget insert per
        tag-group rather than N inserts. Tk's Text.insert+delete are
        the dominant cost under verbose-mode flood — fewer, bigger
        inserts keep the Tk main loop responsive enough that macOS
        doesn't mark the window "Not Responding".
        """
        MAX_PER_TICK = 200
        # Group consecutive same-tag lines so we issue one insert per
        # tag-run. In practice almost all lines drained in a tick share
        # the same tag (info / debug), so this collapses to a single
        # insert per tick.
        groups: List[Tuple[str, List[str]]] = []
        try:
            count = 0
            while count < MAX_PER_TICK:
                line, tag = self._log_queue.get_nowait()
                if groups and groups[-1][0] == tag:
                    groups[-1][1].append(line)
                else:
                    groups.append((tag, [line]))
                count += 1
        except queue.Empty:
            pass
        for tag, lines in groups:
            self._gui_log("".join(lines), tag)
        if self._log_dropped:
            n = self._log_dropped
            self._log_dropped = 0
            self._gui_log(
                f"[GUI] dropped {n:,} log line(s) — analyzer output too fast; "
                f"see *_debug.log for the full transcript\n",
                "warning")
        # Re-arm. Tk's after() queue holds AT MOST one of these closures
        # at a time, so this can't itself leak.
        self.after(80, self._drain_log_queue)

    def _colorize(self, line: str) -> str:
        """Return tag name for a log line."""
        if "CRITICAL" in line: return "critical"
        if "ROOT CAUSE" in line: return "critical"
        if "HIGH" in line and ("Finding" in line or "ROOT CAUSE" in line): return "high"
        if "MEDIUM" in line and "Finding" in line: return "medium"
        if "LOW" in line and "Finding" in line: return "low"
        if any(s in line for s in ("✓", "completed", "saved")): return "success"
        if "SUMMARY" in line or line.strip().startswith(("Phase", "[")): return "heading"
        if "ERROR" in line or "Traceback" in line: return "critical"
        if "⚠" in line or "WARNING" in line: return "warning"
        return "info"

    # ── Build subprocess command ────────────────────────────────────────
    # ── Zscaler API credentials dialog ──────────────────────────────────
    def _open_zscaler_api_dialog(self):
        """Modal Toplevel for entering ZIA / ZPA / ZDX API credentials.

        Reads existing values from ~/.sift/config.yaml on open. Save writes
        the same file. Test Connection calls zia_client.fetch_policy and
        surfaces the result in the status label without leaving the dialog.
        """
        # Import lazily so the GUI still launches if zia_client is missing
        try:
            from zscaler_analyzer import zia_client as _zia
        except Exception as exc:
            from tkinter import messagebox
            messagebox.showerror(
                "API support unavailable",
                f"Could not load zia_client module:\n{exc}",
                parent=self,
            )
            return

        existing = _zia.load_config()
        oneapi_cfg = existing.get("oneapi", {}) or {}
        zia_cfg = existing.get("zia", {}) or {}
        zpa_cfg = existing.get("zpa", {}) or {}
        zdx_cfg = existing.get("zdx", {}) or {}

        dlg = tk.Toplevel(self)
        dlg.title("Zscaler API Credentials")
        dlg.configure(bg=Theme.BG_CARD)
        # Resizable so users can stretch the dialog when the status area
        # surfaces long error bodies (e.g. JSON 401 responses from the
        # token endpoint).
        dlg.resizable(True, True)
        dlg.transient(self)
        dlg.grab_set()

        # Local helper: label + entry in a single row with consistent styling.
        # `show` controls masking ('*' for secrets).
        def _row(parent, label, current, show=None, width=42):
            row = tk.Frame(parent, bg=Theme.BG_CARD)
            row.pack(fill="x", padx=12, pady=2)
            tk.Label(
                row, text=label, font=Theme.FONT_SM, bg=Theme.BG_CARD,
                fg=Theme.FG_DIM, width=18, anchor="w",
            ).pack(side="left")
            var = tk.StringVar(value=str(current or ""))
            ent = ttk.Entry(row, textvariable=var, width=width, show=(show or ""))
            ent.pack(side="left", padx=(4, 0), ipady=2, fill="x", expand=True)
            return var, ent

        # Local helper: section header.
        def _section(title, hint=""):
            tk.Frame(dlg, bg=Theme.BORDER, height=1).pack(fill="x", pady=(8, 0))
            tk.Label(
                dlg, text=title, font=Theme.FONT_LG, bg=Theme.BG_CARD,
                fg=Theme.FG_HEADING, anchor="w",
            ).pack(fill="x", padx=12, pady=(8, 0))
            if hint:
                tk.Label(
                    dlg, text=hint, font=Theme.FONT_SM, bg=Theme.BG_CARD,
                    fg=Theme.FG_DIM, anchor="w", justify="left", wraplength=520,
                ).pack(fill="x", padx=12, pady=(0, 4))

        # ── OneAPI (recommended) ───────────────────────────────────────
        _section(
            "OneAPI (recommended) — OAuth2 client credentials",
            "Created in the Zscaler One portal → Administration → API Clients. "
            "A single client_id + secret (Zscaler may call it the API key) covers "
            "ZIA + ZPA + ZDX through api.zsapi.net. If your tenant uses a vanity "
            "domain (e.g. `acme` → acme.zslogin.net), enter just the prefix.",
        )
        oneapi_vanity_var,  _ = _row(dlg, "Vanity domain (optional)", oneapi_cfg.get("vanity_domain", ""))
        oneapi_cid_var,     _ = _row(dlg, "Client ID", oneapi_cfg.get("client_id", ""))
        oneapi_sec_var,     _ = _row(dlg, "Client secret / API key", oneapi_cfg.get("client_secret", ""), show="*")
        oneapi_cust_var,    _ = _row(dlg, "Customer ID (ZPA, optional)", oneapi_cfg.get("customer_id", ""))

        # ── ZIA (legacy, alternative) ──────────────────────────────────
        _section(
            "ZIA — Zscaler Internet Access (legacy admin API)",
            "Only fill these in if you do NOT have OneAPI credentials. Older "
            "tenants used a separate admin username + password + API key set "
            "from ZIA Admin Portal → Administration → API Key Management.",
        )
        zia_cloud_var,    _ = _row(dlg, "Cloud", zia_cfg.get("cloud", "zscalerthree.net"))
        zia_user_var,     _ = _row(dlg, "Admin username", zia_cfg.get("username", ""))
        zia_key_var,      _ = _row(dlg, "API key", zia_cfg.get("api_key", ""), show="*")
        zia_pass_var,     _ = _row(dlg, "Admin password", zia_cfg.get("password", ""), show="*")

        # ── ZPA ────────────────────────────────────────────────────────
        _section(
            "ZPA — Zscaler Private Access",
            "Create an API client in the ZPA Admin Portal → Administration → "
            "API Clients. Assign it a role with View-only permissions.",
        )
        zpa_cloud_var,    _ = _row(dlg, "Cloud", zpa_cfg.get("cloud", "private.zscaler.com"))
        zpa_cid_var,      _ = _row(dlg, "Client ID", zpa_cfg.get("client_id", ""))
        zpa_sec_var,      _ = _row(dlg, "Client secret", zpa_cfg.get("client_secret", ""), show="*")
        zpa_cust_var,     _ = _row(dlg, "Customer ID", zpa_cfg.get("customer_id", ""))

        # ── ZDX ────────────────────────────────────────────────────────
        _section(
            "ZDX — Zscaler Digital Experience",
            "Optional. Used to correlate Sift findings against ZDX alerts "
            "and per-app experience scores in the analysis window.",
        )
        zdx_cid_var,      _ = _row(dlg, "Client ID", zdx_cfg.get("client_id", ""))
        zdx_sec_var,      _ = _row(dlg, "Client secret", zdx_cfg.get("client_secret", ""), show="*")

        # ── Status line ────────────────────────────────────────────────
        # Scrollable Text widget instead of a fixed-height Label so long
        # error bodies (e.g. multi-line JSON responses from the token
        # endpoint) are fully readable. status_var keeps the existing
        # `.set(...)` interface; a trace pushes new values into the Text.
        tk.Frame(dlg, bg=Theme.BORDER, height=1).pack(fill="x", pady=(10, 4))
        status_var = tk.StringVar(value="")
        status_frame = tk.Frame(dlg, bg=Theme.BG_CARD)
        status_frame.pack(fill="both", expand=True, padx=12, pady=(0, 4))
        status_lbl = tk.Text(
            status_frame, height=4, wrap="word", font=Theme.FONT_SM,
            bg=Theme.BG_CARD, fg=Theme.FG_DIM, bd=0, relief="flat",
            highlightthickness=0, padx=0, pady=0, insertwidth=0,
            cursor="arrow",
        )
        status_lbl.pack(side="left", fill="both", expand=True)
        _status_scroll = tk.Scrollbar(status_frame, command=status_lbl.yview)
        _status_scroll.pack(side="right", fill="y")
        status_lbl.configure(yscrollcommand=_status_scroll.set)
        # Block keystrokes (so the widget acts read-only) but keep selection
        # and copy working so users can grab the error text for tickets.
        def _block_edit(event):
            if event.state & 0x4 and event.keysym.lower() in ("c", "a"):
                return  # allow Ctrl-C / Cmd-C copy, Ctrl-A / Cmd-A select-all
            if event.keysym in ("Left", "Right", "Up", "Down",
                                "Home", "End", "Prior", "Next"):
                return  # arrow / paging keys
            return "break"
        status_lbl.bind("<Key>", _block_edit)
        status_lbl.bind("<<Paste>>", lambda e: "break")

        def _status_sync(*_):
            status_lbl.delete("1.0", "end")
            status_lbl.insert("1.0", status_var.get())
            status_lbl.see("1.0")
        status_var.trace_add("write", _status_sync)

        # ── Footer buttons ─────────────────────────────────────────────
        footer = tk.Frame(dlg, bg=Theme.BG_CARD)
        footer.pack(fill="x", padx=12, pady=(4, 12))

        def _gather() -> dict:
            return {
                # OneAPI takes priority at fetch time when populated. Saving
                # both blocks is fine — the client picks OneAPI when it can.
                "oneapi": {
                    "client_id":     oneapi_cid_var.get().strip(),
                    "client_secret": oneapi_sec_var.get(),
                    "vanity_domain": oneapi_vanity_var.get().strip(),
                    "customer_id":   oneapi_cust_var.get().strip(),
                },
                "zia": {
                    "cloud":    zia_cloud_var.get().strip(),
                    "username": zia_user_var.get().strip(),
                    "api_key":  zia_key_var.get().strip(),
                    "password": zia_pass_var.get(),
                },
                "zpa": {
                    "cloud":         zpa_cloud_var.get().strip(),
                    "client_id":     zpa_cid_var.get().strip(),
                    "client_secret": zpa_sec_var.get(),
                    "customer_id":   zpa_cust_var.get().strip(),
                },
                "zdx": {
                    "client_id":     zdx_cid_var.get().strip(),
                    "client_secret": zdx_sec_var.get(),
                },
            }

        def _do_save():
            try:
                cfg = _gather()
                _zia.save_config(cfg)
                status_var.set(f"Saved to {_zia.config_path()}")
                status_lbl.configure(fg=Theme.ACCENT)
                # Auto-enable the enrich checkbox once credentials are saved —
                # users almost always want that.
                if hasattr(self, "zia_enrich_var"):
                    self.zia_enrich_var.set(True)
            except Exception as exc:
                status_var.set(f"Save failed: {exc}")
                status_lbl.configure(fg=Theme.CRITICAL)

        def _do_test():
            """Save first, probe configured auth methods so we can surface the
            actual error, then call fetch_policy for the data summary."""
            status_var.set("Testing — auth + fetching policy…")
            status_lbl.configure(fg=Theme.FG_DIM)
            dlg.update_idletasks()
            try:
                cfg = _gather()
                _zia.save_config(cfg)

                # Probe each configured auth method directly. fetch_policy()
                # swallows per-service auth failures, which is why this dialog
                # used to show a generic "No credentials configured" message
                # even when credentials were in fact present but failing auth.
                probes = []  # (label, ok: bool, detail: str)
                oneapi = _zia.OneAPIAuth.from_config(cfg)
                if oneapi is not None:
                    ok = oneapi.get_token() is not None
                    detail = (f"token issued from {oneapi.token_url}" if ok
                              else (oneapi.last_error or "token fetch failed"))
                    probes.append(("OneAPI", ok, detail))
                else:
                    zia_client = _zia.ZIAClient.from_config(cfg)
                    if zia_client is not None:
                        ok = zia_client.login()
                        probes.append(("ZIA (legacy)", ok,
                                       "session cookie issued" if ok
                                       else "authenticatedSession returned non-200"))
                        if ok:
                            zia_client.logout()

                if not probes:
                    status_var.set(
                        "No credentials configured — fill in OneAPI or the "
                        "legacy ZIA section, then Test again."
                    )
                    status_lbl.configure(fg=Theme.CRITICAL)
                    return

                if not any(ok for _, ok, _ in probes):
                    err = "; ".join(f"{name}: {msg}"
                                    for name, ok, msg in probes if not ok)
                    status_var.set(f"Auth failed — {err}")
                    status_lbl.configure(fg=Theme.CRITICAL)
                    return

                # At least one auth succeeded — fetch the full policy for the summary
                policy = _zia.fetch_policy(verbose=False)
                if policy is None:
                    status_var.set(
                        "Auth succeeded but no policy data was returned. "
                        "Check that the API account has read access to the "
                        "policy sections."
                    )
                    status_lbl.configure(fg=Theme.CRITICAL)
                    return
                # Build a summary of what came back
                bits = []
                if getattr(policy, "url_rules", None):
                    bits.append(f"{len(policy.url_rules)} ZIA URL rules")
                if getattr(policy, "ssl_exemptions", None):
                    bits.append(f"{len(policy.ssl_exemptions)} SSL exemptions")
                if getattr(policy, "fw_rules", None):
                    bits.append(f"{len(policy.fw_rules)} firewall rules")
                if getattr(policy, "zpa_segments", None):
                    bits.append(f"{len(policy.zpa_segments)} ZPA segments")
                if getattr(policy, "zpa_health", None):
                    bits.append("ZPA connector health loaded")
                if getattr(policy, "zdx_correlation", None):
                    bits.append("ZDX correlation loaded")
                if bits:
                    status_var.set("OK — " + ", ".join(bits))
                    status_lbl.configure(fg=Theme.ACCENT)
                else:
                    status_var.set(
                        "Auth succeeded but no data was returned. Check that the "
                        "API account has read access to the policy sections."
                    )
                    status_lbl.configure(fg=Theme.CRITICAL)
            except Exception as exc:
                status_var.set(f"Test failed: {exc}")
                status_lbl.configure(fg=Theme.CRITICAL)

        tk.Button(
            footer, text="Save", font=Theme.FONT,
            bg=Theme.ACCENT, fg="#fff", activebackground=Theme.ACCENT_HVR,
            activeforeground="#fff", relief="flat", bd=0, padx=18, pady=4,
            cursor="hand2", command=_do_save,
        ).pack(side="left")
        tk.Button(
            footer, text="Test Connection", font=Theme.FONT,
            bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
            highlightbackground=Theme.BORDER, padx=14, pady=4,
            cursor="hand2", command=_do_test,
        ).pack(side="left", padx=(8, 0))
        tk.Button(
            footer, text="Close", font=Theme.FONT,
            bg=Theme.BG_CARD, fg=Theme.FG, relief="flat", bd=1,
            highlightbackground=Theme.BORDER, padx=14, pady=4,
            cursor="hand2", command=dlg.destroy,
        ).pack(side="right")

        # Center the dialog over the parent window
        dlg.update_idletasks()
        try:
            w, h = dlg.winfo_reqwidth(), dlg.winfo_reqheight()
            px = self.winfo_rootx() + (self.winfo_width()  - w) // 2
            py = self.winfo_rooty() + (self.winfo_height() - h) // 2
            dlg.geometry(f"+{max(px, 0)}+{max(py, 0)}")
        except Exception:
            pass

    def _build_cmd(self, log_dir: str, output_path: str) -> List[str]:
        """Build the CLI command to run the analyzer."""
        cmd = _get_self_cmd()

        # If calling the GUI binary in --cli mode
        # In dev mode, cmd is [python3, -m, zscaler_analyzer] — no --cli needed
        # In compiled mode, cmd is [/path/to/binary] — needs --cli
        if len(cmd) == 1:
            cmd.append("--cli")

        prod_sel = (
            getattr(self, "product_pack_var", None)
            and self.product_pack_var.get().strip()
        )
        if prod_sel and prod_sel.lower() != "default":
            cand_dir = os.path.expanduser(prod_sel)
            if os.path.isfile(os.path.join(cand_dir, "product.yaml")):
                cmd.extend(["--product-dir", os.path.abspath(cand_dir)])
            else:
                cmd.extend(["--product", prod_sel])

        # Multi-bundle modes short-circuit the single-bundle flow on the
        # analyzer side. `log_dir` here is a `;`-separated list of bundle
        # paths produced by the multi-file picker in _browse(); we
        # expand it onto the CLI flag.
        mode = self.mode_var.get()
        _MULTI_BUNDLE_FLAG = {
            "compare":       "--compare",
            "trend":         "--trend",
            "fix_verify":    "--fix-verify",
            "config_diff":   "--config-diff",
            "evidence_diff": "--evidence-diff",
        }
        if mode in _MULTI_BUNDLE_FLAG:
            paths = [p.strip() for p in log_dir.split(";") if p.strip()]
            cmd.extend([_MULTI_BUNDLE_FLAG[mode]] + paths +
                       ["--output", output_path])
        # Use --analyze-dir for browsed folders (offline mode: skips mtime
        # filter and system log query) and --log-dir for local device scan.
        elif mode == "local":
            cmd.extend(["--log-dir", log_dir, "--output", output_path])
        else:
            cmd.extend(["--analyze-dir", log_dir, "--output", output_path])

        # Date range overrides hours if from-date is set
        from_dt = self.from_date_var.get().strip()
        to_dt = self.to_date_var.get().strip()
        if from_dt:
            cmd.extend(["--from-date", from_dt])
            if to_dt:
                cmd.extend(["--to-date", to_dt])
            # Still pass --hours as a fallback (analyzer ignores it when --from-date is set)
            cmd.extend(["--hours", "8760"])
        else:
            h_raw = self.hours_var.get().strip()
            unit = self.time_unit_var.get()
            if h_raw == "No limit" or h_raw == "":
                cmd.extend(["--hours", "8760"])
            else:
                # Convert value+unit → fractional hours. The CLI accepts
                # floats; the collector applies the window relative to the
                # latest event in the bundle.
                try:
                    n = float(h_raw)
                except ValueError:
                    n = 48.0
                if unit == "seconds":
                    hours = n / 3600.0
                elif unit == "minutes":
                    hours = n / 60.0
                elif unit == "days":
                    hours = n * 24.0
                else:
                    hours = n
                # Format compactly: integer if whole, else 6-decimal float.
                hours_str = str(int(hours)) if hours == int(hours) else f"{hours:.6f}"
                cmd.extend(["--hours", hours_str])

        ml = self.maxlines_var.get()
        if ml != "No limit":
            cmd.extend(["--max-lines", ml])

        cmd.extend(["--timeout", self.timeout_var.get()])

        os_val = self.os_var.get()
        if os_val != "auto":
            cmd.extend(["--target-os", os_val])

        verbosity = self.verbosity_var.get()
        if verbosity in ("Verbose", "Trace"):
            cmd.append("--verbose")
        if verbosity == "Trace" or self.dbg_lines_var.get():
            cmd.append("--include-debug")

        if self.text_var.get():
            cmd.append("--text")

        # Note: connectivity timeline is now built into the unified HTML report
        # by default — no --timeline flag needed.

        if self.json_var.get():
            json_path = output_path.replace(".html", ".json")
            cmd.extend(["--json-output", json_path])

        if not self.syslog_var.get() or self.mode_var.get() != "local":
            cmd.append("--no-syslog")

        if self.trace_var.get():
            trace_path = output_path.replace(".html", "_trace.txt")
            cmd.extend(["--trace-lines", trace_path])

        if self.debuglog_var.get():
            debug_path = output_path.replace(".html", "_debug.log")
            cmd.extend(["--debug-log", debug_path])

        # Memory/perf diagnostic trace — captures RSS over time + tracemalloc
        # top allocators + per-source line counts. Output goes to a folder
        # next to the report so users can find it easily.
        if getattr(self, "diagnostic_var", None) and self.diagnostic_var.get():
            diag_dir = output_path.replace(".html", "_diagnostic")
            cmd.extend(["--diagnostic", diag_dir])

        # Zscaler API enrichment — pulls live ZIA/ZPA/ZDX policy at report
        # time so the report can cross-reference observed routing decisions
        # against the actual tenant policy. Credentials come from
        # ~/.sift/config.yaml; the GUI's "Configure API credentials…"
        # button edits that file.
        if getattr(self, "zia_enrich_var", None) and self.zia_enrich_var.get():
            cmd.append("--zia-enrich")

        # Trace files (ETL, pcap, etc.)
        trace_files = self.trace_files_var.get().strip()
        if trace_files:
            for tf in trace_files.split(";"):
                tf = tf.strip()
                if tf and os.path.isfile(tf):
                    cmd.extend(["--trace-file", tf])

        # Sidecar outputs — only meaningful for the single-bundle flow.
        # The multi-bundle / diff modes produce their own dedicated reports
        # and don't go through the standard report renderer that consumes
        # these flags.
        if mode not in _MULTI_BUNDLE_FLAG:
            if getattr(self, "redact_var", None) and self.redact_var.get():
                cmd.append("--redact")
            if getattr(self, "markdown_var", None) and self.markdown_var.get():
                md_out = output_path.replace(".html", ".md") if output_path.endswith(".html") else output_path + ".md"
                cmd.extend(["--markdown", md_out])
            ign_path = (getattr(self, "ignore_path_var", None) and
                        self.ignore_path_var.get().strip())
            if ign_path:
                cmd.extend(["--ignore", ign_path])
            if getattr(self, "triage_var", None) and self.triage_var.get():
                cmd.append("--triage")
            if getattr(self, "anomaly_var", None) and self.anomaly_var.get():
                cmd.append("--anomaly")
            cef_path = (getattr(self, "cef_path_var", None) and
                        self.cef_path_var.get().strip())
            if cef_path:
                cmd.extend(["--cef-output", cef_path])

        return cmd

    def _build_trace_only_cmd(self, trace_paths: List[str], output_path: str) -> List[str]:
        """Build CLI command for trace-only analysis (no log directory scan)."""
        cmd = _get_self_cmd()
        if len(cmd) == 1:
            cmd.append("--cli")

        prod_sel = (
            getattr(self, "product_pack_var", None)
            and self.product_pack_var.get().strip()
        )
        if prod_sel and prod_sel.lower() != "default":
            cand_dir = os.path.expanduser(prod_sel)
            if os.path.isfile(os.path.join(cand_dir, "product.yaml")):
                cmd.extend(["--product-dir", os.path.abspath(cand_dir)])
            else:
                cmd.extend(["--product", prod_sel])
        cmd.extend(["--trace-only", "--output", output_path])
        for tf in trace_paths:
            cmd.extend(["--trace-file", tf])
        if self.text_var.get():
            cmd.append("--text")
        verbosity = self.verbosity_var.get()
        if verbosity in ("Verbose", "Trace"):
            cmd.append("--verbose")
        return cmd

    def _browse_trace_files(self):
        """Open file dialog to select trace/capture files."""
        from tkinter import filedialog
        files = filedialog.askopenfilenames(
            title="Select Trace / Capture File(s)",
            filetypes=[
                ("All supported trace files",
                 "*.har *.etl *.pcap *.pcapng *.cap *.evtx *.cab "
                 "*.plist *.ips *.crash *.reg *.wer *.nettrace *.tracev3"),
                ("HAR (Browser HTTP Archive)", "*.har"),
                ("ETL (Windows Event Trace)", "*.etl"),
                ("PCAP/PCAPNG (Packet Capture)", "*.pcap *.pcapng *.cap"),
                ("EVTX (Windows Event Log)", "*.evtx"),
                ("CAB (Diagnostic Bundle)", "*.cab"),
                ("Plist (macOS config/prefs)", "*.plist"),
                ("IPS/Crash (macOS crash report)", "*.ips *.crash"),
                ("REG (Windows registry export)", "*.reg"),
                ("WER (Windows Error Report)", "*.wer"),
                ("NetTrace (.nettrace)", "*.nettrace"),
                ("All files", "*.*"),
            ],
        )
        if files:
            self.trace_files_var.set("; ".join(files))

    # ── Run analysis (subprocess) ───────────────────────────────────────
    def _run_analysis(self):
        if self.running:
            return

        mode = self.mode_var.get()
        is_local = mode == "local"
        is_trace_only = mode == "trace_only"

        # ── Trace-only mode: validate trace files, skip log dir ──
        if is_trace_only:
            trace_val = self.trace_files_var.get().strip()
            trace_paths = [f.strip() for f in trace_val.split(";") if f.strip()] if trace_val else []
            if not trace_paths:
                messagebox.showwarning("No Trace Files",
                    "Select one or more trace files first.\n\n"
                    "Use Options → Trace files → Browse to pick .har, .etl, .pcap, .evtx, etc.")
                return
            missing = [f for f in trace_paths if not os.path.isfile(f)]
            if missing:
                messagebox.showwarning("Files Not Found",
                    f"These trace files were not found:\n\n" +
                    "\n".join(f"  • {m}" for m in missing[:5]))
                return
            source_label = f"{len(trace_paths)} trace file(s)"
            # Output next to the first trace file
            first_dir = os.path.dirname(trace_paths[0]) or "."
            output_dir = os.path.join(first_dir, "analysis_output")
            log_dir = None  # not used in trace-only mode

        # ── Local device scan ──
        elif is_local:
            if not self._local_log_dir:
                messagebox.showwarning("Not Found",
                    f"No {product_name()} log directory found on this device.")
                return
            log_dir = self._local_log_dir
            source_label = f"{log_dir} (this device)"

            # ── Privilege check for local device scan ──
            if platform.system() == "Windows" and not _is_elevated():
                proceed = messagebox.askyesno(
                    "Administrator Required",
                    "Local device scan works best with Administrator privileges.\n\n"
                    "Without elevation:\n"
                    "  • OS system logs will return 0 results\n"
                    f"  • Some {product_name()} log files may be unreadable\n\n"
                    "To run as Administrator:\n"
                    "  1. Close this application\n"
                    "  2. Right-click the app → 'Run as administrator'\n"
                    "  3. Or from PowerShell:\n"
                    "     Start-Process python -Verb RunAs "
                    "-ArgumentList 'sift_gui.py'\n\n"
                    "Continue without elevation?",
                )
                if not proceed:
                    return

            elif platform.system() == "Darwin" and not _has_full_disk_access():
                proceed = messagebox.askyesno(
                    "Full Disk Access Recommended",
                    "Local device scan requires Full Disk Access for OS system logs.\n\n"
                    "Without FDA:\n"
                    "  • 'log show' queries will return 0 results\n"
                    f"  • System-level {product_name()} events won't be captured\n\n"
                    "To grant Full Disk Access:\n"
                    "  1. Open System Settings → Privacy & Security\n"
                    "  2. Click 'Full Disk Access' in the left sidebar\n"
                    "  3. Click '+' and add this application\n"
                    "     (or Terminal.app if running from terminal)\n"
                    "  4. Restart the application after granting access\n\n"
                    "Continue without Full Disk Access?",
                )
                if not proceed:
                    return
            _output_folder = f"{product_name()}Analysis"
            output_dir = os.path.join(
                os.path.expanduser("~"), "Desktop", _output_folder
            )

        # ── Multi-bundle modes (compare / trend / fix_verify / config_diff /
        #    evidence_diff) ──────────────────────────────────────────────────
        elif mode in ("compare", "trend", "fix_verify", "config_diff", "evidence_diff"):
            raw = self.dir_var.get().strip()
            if not raw or raw == "No folder selected":
                messagebox.showwarning(
                    f"No bundles for {mode}",
                    "Use Browse… to add bundle .zip files (or unpacked directories).")
                return
            paths = [p.strip() for p in raw.split(";") if p.strip()]
            # compare/trend = 2+ bundles. The 3 diff modes = exactly 2.
            requires_exactly_two = mode in ("fix_verify", "config_diff", "evidence_diff")
            if requires_exactly_two and len(paths) != 2:
                messagebox.showwarning(
                    f"{mode} needs exactly 2 bundles",
                    f"{mode} mode takes exactly two bundles. You picked {len(paths)}.\n\n"
                    + ("Pick BEFORE-fix first, then AFTER-fix." if mode == "fix_verify"
                       else "Pick the two bundles to compare."))
                return
            if not requires_exactly_two and len(paths) < 2:
                messagebox.showwarning(
                    f"Need 2+ bundles for {mode}",
                    f"{mode.title()} mode requires at least two bundles.\n\n"
                    f"You picked {len(paths)}. Click Browse… and add more.")
                return
            missing = [p for p in paths if not (
                os.path.isdir(p) or
                (os.path.isfile(p) and p.lower().endswith(".zip"))
            )]
            if missing:
                messagebox.showwarning(
                    "Bundles Not Found",
                    "These bundle paths weren't found, or aren't .zip / directory:\n\n"
                    + "\n".join(f"  • {m}" for m in missing[:5]))
                return
            log_dir = ";".join(paths)  # _build_cmd expands this back to a list
            source_label = f"{len(paths)} bundle(s) ({mode})"
            # Output next to the FIRST bundle (its directory). This is also
            # where the user is most likely to look for the result.
            first = paths[0]
            base_dir = os.path.dirname(first) if os.path.isfile(first) else first
            output_dir = os.path.join(base_dir, "analysis_output")

        # ── Folder analysis (single bundle) ──
        else:
            if not self.selected_dir or not os.path.isdir(self.selected_dir):
                messagebox.showwarning("No Folder", "Select a diagnostic bundle folder first.")
                return
            log_dir = self.selected_dir
            source_label = log_dir
            output_dir = os.path.join(log_dir, "analysis_output")

        # Build output path
        if is_trace_only:
            bundle_name = "trace"
        elif is_local:
            bundle_name = os.path.basename(log_dir.rstrip("/\\")) or "local"
        elif mode in ("compare", "trend", "fix_verify", "config_diff", "evidence_diff"):
            # `log_dir` is a `;`-joined list of bundle paths — name the
            # output by mode + bundle count rather than a meaningless basename.
            n = len([p for p in log_dir.split(";") if p.strip()])
            bundle_name = f"{mode}_{n}bundles"
        else:
            bundle_name = os.path.basename(log_dir.rstrip("/\\")) or "folder"
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        try:
            os.makedirs(output_dir, exist_ok=True)
        except PermissionError:
            # Fallback to Desktop if we can't write to the target directory
            _output_folder = f"{product_name()}Analysis"
            output_dir = os.path.join(
                os.path.expanduser("~"), "Desktop", _output_folder
            )
            try:
                os.makedirs(output_dir, exist_ok=True)
            except Exception as e:
                messagebox.showerror("Permission Error",
                    f"Cannot create output directory:\n{output_dir}\n\n{e}")
                return
        self.output_path = os.path.join(output_dir, f"report_{bundle_name}_{ts}.html")

        if is_trace_only:
            cmd = self._build_trace_only_cmd(trace_paths, self.output_path)
        else:
            cmd = self._build_cmd(log_dir, self.output_path)

        # UI state
        self.running = True
        self.analyze_btn.configure(state="disabled", text="⏳  Analyzing…")
        self.stop_btn.configure(state="normal")
        self.open_report_btn.configure(state="disabled")
        self.open_folder_btn.configure(state="disabled")
        self.progress.start(12)

        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        # Reset bounded-widget bookkeeping + drain any stale queue
        # entries from a previous run so old chatter doesn't appear.
        self._log_lines_in_widget = 0
        self._log_dropped = 0
        try:
            while True:
                self._log_queue.get_nowait()
        except queue.Empty:
            pass
        self.log_text.configure(state="disabled")

        self._gui_log("Starting analysis…\n", "accent")
        self._gui_log(f"  Source:     {source_label}\n", "info")
        self._gui_log(f"  Output:     {self.output_path}\n", "info")
        self._gui_log(f"  Command:    {' '.join(cmd[:4])}…\n", "debug")
        self._gui_log("─" * 64 + "\n", "info")
        self.status_var.set("Running…")

        # Activate the GUI-process tracer if the user ticked the
        # "Memory/perf trace" checkbox. The analyzer subprocess gets its
        # own --diagnostic flag from _build_cmd; this covers the GUI
        # process so we can also see Tk-side memory pressure (Text widget
        # growth, after-queue closures, etc.). Artifacts go to a sibling
        # folder so they don't collide with the analyzer's diagnostic dir.
        if getattr(self, "diagnostic_var", None) and self.diagnostic_var.get():
            gui_diag_dir = self.output_path.replace(".html", "_diagnostic_gui")
            actual = _gui_diag_activate(gui_diag_dir)
            if actual:
                self._gui_log(
                    f"  GUI trace:  {actual}\n", "info")
                _gui_diag_note(f"analysis run started: {self.output_path}")
            else:
                self._gui_log(
                    "  ⚠  GUI trace requested but could not be activated "
                    "(diagnostic module unavailable).\n", "warning")

        _gui_phase("analysis_start")

        # Launch subprocess
        threading.Thread(target=self._worker, args=(cmd,), daemon=True).start()

    def _worker(self, cmd: List[str]):
        """Run analyzer as a subprocess and stream output to GUI."""
        import re  # used for the DEBUG-line filter below
        try:
            popen_kwargs = dict(
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
                encoding="utf-8", errors="replace",
                env={**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"},
            )
            # Create process group on Unix so we can kill the whole tree
            if platform.system() != "Windows":
                popen_kwargs["preexec_fn"] = os.setsid

            self.proc = subprocess.Popen(cmd, **popen_kwargs)
            # Worker thread streams the analyzer's stdout into a bounded
            # Queue. The Tk main thread drains it on a periodic timer
            # (see _drain_log_queue). DO NOT call self.after(0, ...)
            # per line — that's the leak we're fixing: a 30 MB flood of
            # verbose log lines turned into a 21 GB Tk after() queue
            # because each closure pinned a string in memory.
            #
            # Worker-level filter: drop high-volume diagnostic lines
            # BEFORE they hit the bounded queue. The full transcript is
            # always preserved on disk in *_debug.log; this filter only
            # trims what reaches the live Text widget.
            #
            # What gets dropped:
            #   [DEBUG]      — verbose-mode pattern-hit trace (tens of
            #                  thousands of lines on a real run)
            #   [dsl] / [detector]
            #                — per-detection result lines from the scan
            #                  phase. Even one per detection × 200
            #                  detections = enough Tk btree churn to
            #                  trigger the macOS C-side leak.
            #   [GUI]        — diagnostic noise from the GUI itself
            #
            # Also: when the queue is >50% full we drop EVERYTHING for
            # the rest of this tick to give the Text widget a chance to
            # drain instead of accumulating churn.
            _suppress_re = re.compile(r"\[(?:DEBUG|dsl|detector|GUI)\]")
            _queue_max = self._log_queue.maxsize or 10000
            _high_water = _queue_max // 2
            for line in self.proc.stdout:
                line = line.rstrip("\n\r")
                if _suppress_re.search(line):
                    # Skip — these live in the on-disk debug log only.
                    continue
                # Backpressure: if the queue is more than half full,
                # the Tk drain is falling behind. Drop further lines
                # until it catches up.
                if self._log_queue.qsize() > _high_water:
                    self._log_dropped += 1
                    continue
                tag = self._colorize(line)
                try:
                    self._log_queue.put_nowait((line + "\n", tag))
                except queue.Full:
                    # Queue is at maxsize → drop this line. The
                    # main-thread drain will surface a single notice.
                    self._log_dropped += 1
            self.proc.wait()
            exit_code = self.proc.returncode
        except Exception as e:
            try:
                self._log_queue.put_nowait((f"\nException: {e}\n", "critical"))
            except queue.Full:
                self._log_dropped += 1
            exit_code = 2
        finally:
            self.proc = None

        self.after(0, self._done, exit_code)

    # ── Stop analysis (kills subprocess) ────────────────────────────────
    def _stop_analysis(self):
        _gui_phase("analysis_cancelled")
        if self.proc:
            try:
                if platform.system() == "Windows":
                    self.proc.terminate()
                else:
                    # Kill the entire process group on Unix
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                pass
            try:
                self.proc.kill()
            except (ProcessLookupError, OSError):
                pass
        # Reset UI immediately — don't wait for thread
        self._reset_ui()
        self.status_var.set("⏹ Cancelled")
        self._gui_log("\n⏹ Analysis cancelled.\n", "warning")

    # ── Done callback ───────────────────────────────────────────────────
    def _done(self, exit_code: int):
        _gui_phase("analysis_done")
        if not self.running:
            # Already cancelled via stop button
            return
        self._reset_ui()

        if exit_code in (0, 1) and self.output_path and os.path.isfile(self.output_path):
            self.status_var.set("✓ Complete")
            self.open_report_btn.configure(state="normal")
            self.open_folder_btn.configure(state="normal")
            self._gui_log("\n" + "─" * 64 + "\n", "info")
            self._gui_log("✓ Analysis complete. Report ready.\n", "success")
            if exit_code == 1:
                self._gui_log("  ⚠ Critical findings detected — review report.\n", "critical")
            # Timeline is now built into the unified report — no separate file
            if self.auto_open_var.get():
                self._open_report()
        elif exit_code == -15 or exit_code == -9:
            # Killed by signal — already handled by _stop_analysis
            pass
        else:
            self.status_var.set("✗ Failed")
            self._gui_log(f"\n✗ Analysis failed (exit code {exit_code}).\n", "critical")

    def _reset_ui(self):
        self.running = False
        self.progress.stop()
        self.analyze_btn.configure(state="normal", text="▶  Analyze")
        self.stop_btn.configure(state="disabled")

    # ── Open report / folder ────────────────────────────────────────────
    def _open_report(self):
        if self.output_path and os.path.isfile(self.output_path):
            _os_open(self.output_path)

    def _open_folder(self):
        if self.output_path:
            _os_open(os.path.dirname(self.output_path))


def _os_open(path: str):
    if platform.system() == "Darwin":
        subprocess.Popen(["open", path])
    elif platform.system() == "Windows":
        os.startfile(path)
    else:
        subprocess.Popen(["xdg-open", path])


# ---------------------------------------------------------------------------
# TTK style
# ---------------------------------------------------------------------------
def _configure_ttk_style():
    s = ttk.Style(); s.theme_use("default")
    s.configure("TProgressbar", background=Theme.ACCENT,
                troughcolor=Theme.BG_INPUT, borderwidth=0, thickness=4)
    s.configure("TCombobox", fieldbackground=Theme.BG_INPUT,
                background=Theme.BG_CARD, foreground=Theme.FG,
                arrowcolor=Theme.FG, borderwidth=1)
    s.map("TCombobox", fieldbackground=[("readonly", Theme.BG_INPUT)],
          foreground=[("readonly", Theme.FG)])


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
# Backward-compatible alias (legacy class name)
ZscalerAnalyzerApp = SiftApp


def _parse_gui_smoke_args(argv: List[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Parse optional ``--gui-smoke-test <bundle_dir> [--smoke-output <report.html>] [--product <name>]``."""
    smoke_bundle: Optional[str] = None
    smoke_output: Optional[str] = None
    smoke_product: Optional[str] = None
    i = 0
    while i < len(argv):
        if argv[i] == "--gui-smoke-test" and i + 1 < len(argv):
            smoke_bundle = argv[i + 1]
            i += 2
            continue
        if argv[i].startswith("--gui-smoke-test="):
            smoke_bundle = argv[i].split("=", 1)[1]
            i += 1
            continue
        if argv[i] == "--smoke-output" and i + 1 < len(argv):
            smoke_output = argv[i + 1]
            i += 2
            continue
        if argv[i].startswith("--smoke-output="):
            smoke_output = argv[i].split("=", 1)[1]
            i += 1
            continue
        if argv[i] in ("--product", "--product-dir") and i + 1 < len(argv):
            smoke_product = argv[i + 1]
            i += 2
            continue
        if argv[i].startswith("--product=") or argv[i].startswith("--product-dir="):
            smoke_product = argv[i].split("=", 1)[1]
            i += 1
            continue
        i += 1
    return smoke_bundle, smoke_output, smoke_product


def main():
    smoke_bundle, smoke_output, smoke_product = _parse_gui_smoke_args(sys.argv[1:])
    app = SiftApp()
    _configure_ttk_style()

    # Flush the diagnostic tracer on window close so summary.txt +
    # rss_timeline.html are written before the process exits. Idempotent
    # — finish() is also called from the try/finally below in case the
    # window is closed via Cmd-Q / programmatic destroy() that bypasses
    # WM_DELETE_WINDOW.
    def _on_close():
        _gui_phase("gui_exit")
        _gui_diag_finish()
        app.destroy()
    app.protocol("WM_DELETE_WINDOW", _on_close)

    smoke_rc = [0]
    if smoke_bundle is not None:
        import shutil as _shutil
        import time as _time

        bundle_abs = os.path.abspath(os.path.expanduser(smoke_bundle))
        if not os.path.isdir(bundle_abs):
            print(f"[GUI SMOKE] ERROR: bundle directory not found: {bundle_abs}", file=sys.stderr)
            app.destroy()
            sys.exit(2)

        def _start_smoke():
            try:
                app.update_idletasks()
                det_dir = _get_bundled_detections_dir()
                if not os.path.isdir(det_dir):
                    raise RuntimeError(f"Bundled detections dir missing: {det_dir}")
                from zscaler_analyzer.loaders import ISSUE_DEFINITIONS
                if len(ISSUE_DEFINITIONS) < 10:
                    raise RuntimeError(f"Too few detections loaded in GUI: {len(ISSUE_DEFINITIONS)}")

                # Exercise tab switching (Analyze -> Detection Editor -> Analyze)
                if hasattr(app, "_switch_main_tab"):
                    for tab_key in list(getattr(app, "_main_tab_frames", {}).keys()):
                        app._switch_main_tab(tab_key)
                        app.update_idletasks()
                    if "analyze" in getattr(app, "_main_tab_frames", {}):
                        app._switch_main_tab("analyze")
                        app.update_idletasks()

                app.auto_open_var.set(False)
                if smoke_product and hasattr(app, "product_pack_var"):
                    app.product_pack_var.set(smoke_product)
                app.mode_var.set("folder")
                app._on_mode_change()
                app.selected_dir = bundle_abs
                app.dir_var.set(bundle_abs)
                app._run_analysis()
                if not app.running:
                    raise RuntimeError("GUI _run_analysis() did not transition to running state")
                started = _time.monotonic()

                def _poll_smoke():
                    if app.running:
                        if _time.monotonic() - started > 90.0:
                            smoke_rc[0] = 1
                            print("[GUI SMOKE] ERROR: timed out waiting for GUI subprocess", file=sys.stderr)
                            app._stop_analysis()
                            _on_close()
                            return
                        app.after(120, _poll_smoke)
                        return
                    try:
                        if not app.output_path or not os.path.isfile(app.output_path):
                            raise RuntimeError(f"Report not generated: {app.output_path!r} (status={app.status_var.get()!r})")
                        sz = os.path.getsize(app.output_path)
                        if sz < 4096:
                            raise RuntimeError(f"Generated report unexpectedly small ({sz} bytes): {app.output_path}")
                        log_snapshot = app.log_text.get("1.0", "end")
                        if "Analysis complete" not in log_snapshot:
                            raise RuntimeError(f"GUI log widget missing completion banner: {log_snapshot[-400:]!r}")
                        if smoke_output:
                            out_abs = os.path.abspath(os.path.expanduser(smoke_output))
                            os.makedirs(os.path.dirname(out_abs) or ".", exist_ok=True)
                            _shutil.copy2(app.output_path, out_abs)
                        print(
                            f"[GUI SMOKE] PASS ({platform.system()}) — "
                            f"loaded {len(ISSUE_DEFINITIONS)} rules, report={app.output_path} ({sz:,} bytes)"
                        )
                    except Exception as exc:
                        smoke_rc[0] = 1
                        print(f"[GUI SMOKE] FAIL: {exc}", file=sys.stderr)
                    finally:
                        _on_close()

                app.after(120, _poll_smoke)
            except Exception as exc:
                smoke_rc[0] = 1
                print(f"[GUI SMOKE] FAIL during setup: {exc}", file=sys.stderr)
                _on_close()

        app.after(100, _start_smoke)

    _gui_phase("mainloop_start")
    try:
        app.mainloop()
    finally:
        _gui_diag_finish()
    if smoke_bundle is not None and smoke_rc[0] != 0:
        sys.exit(smoke_rc[0])


if __name__ == "__main__":
    # --cli is handled at the top of the file (before tkinter import)
    main()
