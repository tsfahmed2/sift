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
from PyInstaller.utils.hooks import collect_submodules

block_cipher = None
_spec_abs = os.path.abspath(SPECPATH)
repo_root = _spec_abs if os.path.isdir(_spec_abs) else os.path.dirname(_spec_abs)

# Dynamically collect all YAML + MD files from detections/
detections_dir = os.path.join(repo_root, 'detections')
detection_files = []
if os.path.isdir(detections_dir):
    for fname in os.listdir(detections_dir):
        if fname.endswith('.yaml') or fname.endswith('.md'):
            src = os.path.join(detections_dir, fname)
            detection_files.append((src, 'detections'))

root_yamls = [
    (os.path.join(repo_root, fn), '.')
    for fn in ('product.yaml', 'timeline.yaml', 'gap_exclusions.yaml')
    if os.path.isfile(os.path.join(repo_root, fn))
]

example_pack_data = []
examples_dir = os.path.join(repo_root, 'examples')
if os.path.isdir(examples_dir):
    for pack in sorted(os.listdir(examples_dir)):
        pack_src = os.path.join(examples_dir, pack)
        if pack.endswith('_product') and os.path.isfile(os.path.join(pack_src, 'product.yaml')):
            example_pack_data.append((pack_src, os.path.join('examples', pack)))

templates_dir = os.path.join(repo_root, 'zscaler_analyzer', 'templates')
template_data = [(templates_dir, os.path.join('zscaler_analyzer', 'templates'))] if os.path.isdir(templates_dir) else []

assert detection_files, f"No detection YAML files found in {detections_dir}"
assert root_yamls, f"No root YAML config files found in {repo_root}"
assert template_data, f"No HTML templates found in {templates_dir}"

# Entry point: the package's __main__.py
a = Analysis(
    [os.path.join('zscaler_analyzer', '__main__.py')],
    pathex=[repo_root],
    binaries=[],
    datas=detection_files + root_yamls + template_data + example_pack_data,
    hiddenimports=[
        'yaml', 'sqlite3', 'jinja2', 'certifi',
    ] + collect_submodules('zscaler_analyzer') + collect_submodules('sift'),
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
#     bundle_identifier='com.example.sift',
#     info_plist={
#         'CFBundleShortVersionString': '1.0.0',
#         'NSHighResolutionCapable': True,
#     },
# )
