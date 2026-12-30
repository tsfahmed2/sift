# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for Sift — GUI.

Build:
  pip install jinja2   # required dependency
  pyinstaller --noconfirm sift_gui.spec
"""

import os
import sys
from PyInstaller.utils.hooks import collect_submodules

block_cipher = None
_spec_abs = os.path.abspath(SPECPATH)
repo_root = _spec_abs if os.path.isdir(_spec_abs) else os.path.dirname(_spec_abs)

# Dynamically collect all YAML + MD files from detections/
detections_dir = os.path.join(repo_root, 'detections')
detection_files = []
if os.path.isdir(detections_dir):
    for fname in sorted(os.listdir(detections_dir)):
        if fname.endswith('.yaml') or fname.endswith('.md'):
            src = os.path.join(detections_dir, fname)
            detection_files.append((src, 'detections'))

# Root product/timeline YAML config files
root_yamls = [
    (os.path.join(repo_root, fn), '.')
    for fn in ('product.yaml', 'timeline.yaml', 'gap_exclusions.yaml')
    if os.path.isfile(os.path.join(repo_root, fn))
]

# Built-in secondary product packs (e.g. Palo Alto GlobalProtect, Linux/OTLP, Edge IoT)
example_pack_data = []
examples_dir = os.path.join(repo_root, 'examples')
if os.path.isdir(examples_dir):
    for pack in sorted(os.listdir(examples_dir)):
        pack_src = os.path.join(examples_dir, pack)
        if pack.endswith('_product') and os.path.isfile(os.path.join(pack_src, 'product.yaml')):
            example_pack_data.append((pack_src, os.path.join('examples', pack)))

# Jinja2 HTML templates
templates_dir = os.path.join(repo_root, 'zscaler_analyzer', 'templates')
template_data = [(templates_dir, os.path.join('zscaler_analyzer', 'templates'))] if os.path.isdir(templates_dir) else []

assert detection_files, f"No detection YAML files found in {detections_dir}"
assert root_yamls, f"No root YAML config files found in {repo_root}"
assert template_data, f"No HTML templates found in {templates_dir}"

a = Analysis(
    ['sift_gui.py'],
    pathex=[repo_root],
    binaries=[],
    datas=detection_files + root_yamls + template_data + example_pack_data,
    hiddenimports=[
        'yaml', 'sqlite3', 'tkinter', 'jinja2', 'certifi',
    ] + collect_submodules('zscaler_analyzer') + collect_submodules('sift'),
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

if sys.platform == 'darwin':
    app = BUNDLE(
        exe,
        name='Sift.app',
        icon=None,
        bundle_identifier='io.github.tsfahmed2.sift',
        info_plist={
            'CFBundleName': 'Sift',
            'CFBundleDisplayName': 'Sift',
            'CFBundleShortVersionString': '3.9.0',
            'NSHighResolutionCapable': True,
        },
    )
