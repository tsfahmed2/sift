# ──────────────────────────────────────────────────────────────────────────────
#  cli.py  —  three changes needed to wire in --timeline
# ──────────────────────────────────────────────────────────────────────────────
#
#  1. Add the import at the top of cli.py (alongside the other .reporters imports):
#
#       from .timeline_report import build_unified_timeline, render_timeline_html
#
#
#  2. Add the argument to _build_parser() after the --json-output argument:
#
#       parser.add_argument(
#           "--timeline", action="store_true",
#           help=(
#               "Write a standalone chronological timeline HTML report. "
#               "Aggregates all matched events sorted by timestamp — no AI, "
#               "all local processing."
#           ),
#       )
#
#
#  3. Add the output block after the main HTML report is written.
#     Search for the line that writes the HTML report (approximately):
#
#       with open(output_path, "w", encoding="utf-8") as fh:
#           fh.write(html_report)
#       _log(f"  HTML report: {output_path}")
#
#     Immediately after that block, add:
#
#       # ── Standalone timeline report ──────────────────────────────────────
#       if args.timeline:
#           _log("Building unified timeline...")
#           tl       = build_unified_timeline(findings, collector)
#           tl_path  = _auto_report_path(
#               args.report_dir or os.path.dirname(output_path) or ".",
#               "_timeline.html",
#           )
#           with open(tl_path, "w", encoding="utf-8") as fh:
#               fh.write(render_timeline_html(tl, sysinfo=sysinfo, hours=args.hours))
#           _log(f"  Timeline report: {tl_path}")
#           if args.auto_open:
#               import webbrowser
#               webbrowser.open(f"file://{os.path.abspath(tl_path)}")
#
# ──────────────────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────────────────
#  build.sh  —  one line to add to PYINSTALLER_ARGS array
#  (add anywhere in the existing --hidden-import block)
# ──────────────────────────────────────────────────────────────────────────────
#
#       --hidden-import=zscaler_analyzer.timeline_report \
#
#
# ──────────────────────────────────────────────────────────────────────────────
#  build.bat  —  same, add to the PI_CMD line:
# ──────────────────────────────────────────────────────────────────────────────
#
#       --hidden-import=zscaler_analyzer.timeline_report ^
#
# ──────────────────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────────────────
#  zscaler_analyzer.spec  (PyInstaller)  — add to hiddenimports list:
# ──────────────────────────────────────────────────────────────────────────────
#
#       'zscaler_analyzer.timeline_report',
#
# ──────────────────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────────────────
#  Usage once integrated
# ──────────────────────────────────────────────────────────────────────────────
#
#  Basic (last 24 h):
#       python -m zscaler_analyzer --timeline
#
#  With full options:
#       python -m zscaler_analyzer --hours 48 --timeline --auto-open
#
#  Offline bundle + timeline:
#       python -m zscaler_analyzer --analyze-dir /tmp/bundle --timeline --text
#
#  Include unmatched lines (slower, more complete):
#       # Pass include_unmatched=True to build_unified_timeline() in cli.py
#       tl = build_unified_timeline(findings, collector, include_unmatched=True)
#
# ──────────────────────────────────────────────────────────────────────────────
