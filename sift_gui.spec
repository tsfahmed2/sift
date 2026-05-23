# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for Sift — GUI.

Build:
  pip install jinja2   # required dependency
  pyinstaller sift_gui.spec
"""

import os

block_cipher = None

# Dynamically collect all YAML + MD files from detections/
detections_dir = os.path.join(os.path.dirname(os.path.abspath(SPECPATH)), 'detections')
detection_files = []
if os.path.isdir(detections_dir):
    for fname in os.listdir(detections_dir):
        if fname.endswith('.yaml') or fname.endswith('.md'):
            src = os.path.join(detections_dir, fname)
            detection_files.append((src, 'detections'))

# Jinja2 HTML templates
templates_dir = os.path.join('zscaler_analyzer', 'templates')
template_data = [(templates_dir, os.path.join('zscaler_analyzer', 'templates'))] if os.path.isdir(templates_dir) else []

a = Analysis(
    ['sift_gui.py'],
    pathex=[],
    binaries=[],
    datas=detection_files + template_data,
    hiddenimports=[
        'yaml', 'sqlite3', 'tkinter', 'jinja2', 'certifi',
        'zscaler_analyzer',
        'zscaler_analyzer.cli',
        'zscaler_analyzer.collectors',
        'zscaler_analyzer.analysis',
        'zscaler_analyzer.findings',
        'zscaler_analyzer.reporters',
        'zscaler_analyzer.reporters_svg',
        'zscaler_analyzer.reporters_bypass_intel',
        'zscaler_analyzer.reporters_trace',
        'zscaler_analyzer.template_renderer',
        'zscaler_analyzer.detection_dsl',
        'zscaler_analyzer.detection_dsl.engine',
        'zscaler_analyzer.detection_dsl.schema',
        'zscaler_analyzer.detection_dsl.expression',
        'zscaler_analyzer.diagnostic',
        'zscaler_analyzer.client_os_parsers',
        'zscaler_analyzer.master_timeline',
        'zscaler_analyzer.timeline',
        'zscaler_analyzer.constants',
        'zscaler_analyzer.utils',
        'zscaler_analyzer.loaders',
        'zscaler_analyzer.enterprise_config',
        'zscaler_analyzer.paths',
        'zscaler_analyzer.decoders',
        'zscaler_analyzer.trace_parsers',
        'zscaler_analyzer.deep_analysis',
        'zscaler_analyzer.timeline_report',
        'zscaler_analyzer.timeline_events',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='sift_gui',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
