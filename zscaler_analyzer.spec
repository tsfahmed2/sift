# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for Zscaler ZSA Fleet Diagnostic Analyzer — CLI.

Build commands:
  Windows (.exe):   pyinstaller zscaler_analyzer.spec
  macOS / Linux:    pyinstaller zscaler_analyzer.spec

Both produce a single-folder distribution by default.
For a single-file executable, change the EXE/COLLECT blocks below.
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

# Entry point: the package's __main__.py
a = Analysis(
    [os.path.join('zscaler_analyzer', '__main__.py')],
    pathex=[],
    binaries=[],
    datas=detection_files + [
        (os.path.join('zscaler_analyzer', 'templates'), os.path.join('zscaler_analyzer', 'templates')),
    ],
    hiddenimports=[
        'yaml', 'sqlite3', 'jinja2', 'certifi',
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
        'zscaler_analyzer.extractor_registry',
        'zscaler_analyzer.extractors',
        'zscaler_analyzer.extractors.vpn',
        'zscaler_analyzer.extractors.windows',
        'zscaler_analyzer.extractors.zia',
        'zscaler_analyzer.extractors.pac',
        'zscaler_analyzer.extractors.storm',
        'zscaler_analyzer.extractors.mdm',
        'zscaler_analyzer.extractors.network',
        'zscaler_analyzer.timeline',
        'zscaler_analyzer.constants',
        'zscaler_analyzer.utils',
        'zscaler_analyzer.loaders',
        'zscaler_analyzer.inline_definitions',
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
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

# OPTION 1: Single-folder distribution (faster startup, easier to update YAMLs)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='zscaler_analyzer',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    icon=None,  # Set to 'icon.ico' (Windows) or 'icon.icns' (macOS) if you have one
)
coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='zscaler_analyzer',
)

# Uncomment below for macOS .app bundle (instead of bare executable)
# app = BUNDLE(
#     coll,
#     name='ZscalerAnalyzer.app',
#     icon=None,  # Set to 'icon.icns' if you have one
#     bundle_identifier='com.example.zscaler-analyzer',
#     info_plist={
#         'CFBundleShortVersionString': '1.0.0',
#         'NSHighResolutionCapable': True,
#     },
# )
