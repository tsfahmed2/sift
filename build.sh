#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
#  Sift — Build Script (macOS / Linux)
#
#  Usage:
#    ./build.sh                  # CLI only, auto-detect compiler (prefers Nuitka)
#    ./build.sh --gui            # GUI app (includes CLI via --cli flag)
#    ./build.sh --nuitka         # force Nuitka
#    ./build.sh --pyinstaller    # force PyInstaller
#    ./build.sh --onedir         # folder distribution (editable YAMLs)
#    ./build.sh --app            # macOS .app bundle (Nuitka only)
#    ./build.sh --gui --app      # GUI as macOS .app bundle
#
#  Defaults: Nuitka --onefile if available, else PyInstaller --onefile
# ──────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ── Defaults ──────────────────────────────────────────────────────────────────
COMPILER=""
MODE="onefile"
APP_BUNDLE=false
BUILD_GUI=false

# ── Parse args ────────────────────────────────────────────────────────────────
for arg in "$@"; do
    case "$arg" in
        --nuitka)       COMPILER="nuitka" ;;
        --pyinstaller)  COMPILER="pyinstaller" ;;
        --onedir)       MODE="onedir" ;;
        --onefile)      MODE="onefile" ;;
        --app)          APP_BUNDLE=true ;;
        --gui)          BUILD_GUI=true ;;
        --help|-h)
            echo "Usage: ./build.sh [--gui] [--nuitka|--pyinstaller] [--onefile|--onedir] [--app]"
            echo ""
            echo "  --gui           Build the GUI app (includes analyzer as --cli mode)"
            echo "  --nuitka        Force Nuitka compiler"
            echo "  --pyinstaller   Force PyInstaller compiler"
            echo "  --onefile       Single executable (default)"
            echo "  --onedir        Folder distribution (YAMLs editable in-place)"
            echo "  --app           macOS .app bundle (Nuitka only)"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg (try --help)"
            exit 1
            ;;
    esac
done

# ── Determine entry point and output name ─────────────────────────────────────
# APP_NAME is read from product.yaml (analyzer_name), falling back to "Sift".
# This keeps the built .app/.exe branded with whatever the user configured.
APP_NAME="$(awk -F'"' '/^analyzer_name:/ {print $2; exit}' product.yaml 2>/dev/null || true)"
if [ -z "${APP_NAME:-}" ]; then APP_NAME="Sift"; fi

if [ "$BUILD_GUI" = true ]; then
    ENTRY_POINT="sift_gui.py"
    OUTPUT_NAME="sift_gui"
else
    # CLI builds use the package __main__.py entry point
    ENTRY_POINT="zscaler_analyzer/__main__.py"
    OUTPUT_NAME="sift"
fi

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[+]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
fail()  { echo -e "${RED}[x]${NC} $1"; exit 1; }

# ── Check Python ──────────────────────────────────────────────────────────────
PYTHON=""
for cmd in python3 python; do
    if command -v "$cmd" &>/dev/null; then
        PYTHON="$cmd"
        break
    fi
done
[ -z "$PYTHON" ] && fail "Python not found. Install Python 3.10+ first."

PY_VERSION=$("$PYTHON" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
"$PYTHON" -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" || fail "Python 3.10+ is required (found $PY_VERSION)."
info "Python $PY_VERSION ($PYTHON)"

# ── Check PyYAML ──────────────────────────────────────────────────────────────
if ! "$PYTHON" -c "import yaml" 2>/dev/null; then
    warn "PyYAML not installed. Installing..."
    "$PYTHON" -m pip install pyyaml --quiet || fail "Failed to install pyyaml"
fi
info "PyYAML OK"

# ── Check Jinja2 ─────────────────────────────────────────────────────────────
if ! "$PYTHON" -c "import jinja2" 2>/dev/null; then
    warn "Jinja2 not installed. Installing..."
    "$PYTHON" -m pip install jinja2 --quiet || fail "Failed to install jinja2"
fi
info "Jinja2 OK"

# ── Check tkinter for GUI builds ─────────────────────────────────────────────
if [ "$BUILD_GUI" = true ]; then
    if ! "$PYTHON" -c "import tkinter" 2>/dev/null; then
        fail "tkinter not found. Install it:\n  macOS:  brew install python-tk\n  Ubuntu: sudo apt install python3-tk"
    fi
    info "tkinter OK"
fi

# ── Check detections/ ────────────────────────────────────────────────────────
YAML_COUNT=$(find "$SCRIPT_DIR/detections" -name '*.yaml' 2>/dev/null | wc -l | tr -d ' ')
[ "$YAML_COUNT" -eq 0 ] && fail "No YAML files found in detections/"
info "Found $YAML_COUNT YAML detection files"

# ── Validate detections before building ──────────────────────────────────────
info "Validating detections..."
"$PYTHON" -m zscaler_analyzer --validate-detections || fail "Detection validation failed — fix errors before building"

# ── Auto-detect compiler ─────────────────────────────────────────────────────
if [ -z "$COMPILER" ]; then
    if "$PYTHON" -m nuitka --version &>/dev/null 2>&1; then
        COMPILER="nuitka"
    elif "$PYTHON" -m PyInstaller --version &>/dev/null 2>&1 || command -v pyinstaller &>/dev/null; then
        COMPILER="pyinstaller"
    else
        fail "Neither Nuitka nor PyInstaller found.\n  Install one:\n    pip install nuitka\n    pip install pyinstaller"
    fi
fi

if [ "$BUILD_GUI" = true ]; then
    info "Building: GUI ($ENTRY_POINT) — Compiler: $COMPILER ($MODE)"
else
    info "Building: CLI ($ENTRY_POINT) — Compiler: $COMPILER ($MODE)"
fi

# ── Build ─────────────────────────────────────────────────────────────────────
if [ "$COMPILER" = "nuitka" ]; then
    "$PYTHON" -m nuitka --version &>/dev/null 2>&1 || {
        warn "Nuitka not installed. Installing..."
        "$PYTHON" -m pip install nuitka --quiet || fail "Failed to install nuitka"
    }

    NUITKA_ARGS=(
        --include-data-dir=detections=detections
        --include-data-dir=zscaler_analyzer/templates=zscaler_analyzer/templates
        --include-data-dir=examples/palo_alto_gp_product=examples/palo_alto_gp_product
        --include-data-dir=examples/linux_systemd_product=examples/linux_systemd_product
        --include-data-dir=examples/iot_gateway_product=examples/iot_gateway_product
        --include-package=zscaler_analyzer
        --include-package=sift
        --include-module=yaml
        --include-module=sqlite3
        --include-module=jinja2
        --include-data-files=product.yaml=product.yaml
        --include-data-files=timeline.yaml=timeline.yaml
        --include-data-files=gap_exclusions.yaml=gap_exclusions.yaml
        --remove-output
        --assume-yes-for-downloads
    )

    # macOS .app bundle — must be checked BEFORE --onefile is added
    # because --onefile and --macos-create-app-bundle are mutually exclusive
    if [ "$APP_BUNDLE" = true ]; then
        if [[ "$(uname)" != "Darwin" ]]; then
            fail "--app flag only works on macOS"
        fi
        # .app bundle is always --standalone (never --onefile)
        # --output-filename is not used — the binary name comes from --macos-app-name
        NUITKA_ARGS+=(
            --standalone
            --macos-create-app-bundle
            --macos-app-name="$APP_NAME"
        )
    else
        # Non-.app builds: use --output-filename and respect --onefile / --onedir
        NUITKA_ARGS+=(--output-filename="$OUTPUT_NAME")
        if [ "$MODE" = "onefile" ]; then
            NUITKA_ARGS+=(--standalone --onefile)
        else
            NUITKA_ARGS+=(--standalone)
        fi
    fi

    # GUI-specific flags
    if [ "$BUILD_GUI" = true ]; then
        NUITKA_ARGS+=(
            --enable-plugin=tk-inter
            --include-package=zscaler_analyzer
        --include-package=sift
        )
        # Hide console window (not needed for .app — it's automatic)
        if [ "$APP_BUNDLE" = false ]; then
            NUITKA_ARGS+=(--disable-console)
        fi
    fi

    info "Building with Nuitka..."
    "$PYTHON" -m nuitka "${NUITKA_ARGS[@]}" "$ENTRY_POINT"

elif [ "$COMPILER" = "pyinstaller" ]; then
    "$PYTHON" -m PyInstaller --version &>/dev/null 2>&1 || {
        warn "PyInstaller not installed. Installing..."
        "$PYTHON" -m pip install pyinstaller --quiet || fail "Failed to install pyinstaller"
    }

    PYINSTALLER_ARGS=(
        --noconfirm
        --specpath "$SCRIPT_DIR/build"
        --name "$OUTPUT_NAME"
        --hidden-import=yaml
        --hidden-import=sqlite3
    )

    # Add YAML data files (separator is : on macOS/Linux; use absolute paths for --specpath)
    for f in detections/*.yaml detections/*.md; do
        [ -f "$f" ] && PYINSTALLER_ARGS+=(--add-data "$SCRIPT_DIR/$f:detections")
    done

    # Bundle built-in secondary product packs (e.g. Palo Alto GlobalProtect, Linux/OTLP, Edge IoT)
    for pdir in examples/*_product; do
        if [ -f "$pdir/product.yaml" ]; then
            PYINSTALLER_ARGS+=(--add-data "$SCRIPT_DIR/$pdir/product.yaml:$pdir")
            for gf in "$pdir"/detections/*.yaml; do
                [ -f "$gf" ] && PYINSTALLER_ARGS+=(--add-data "$SCRIPT_DIR/$gf:$pdir/detections")
            done
        fi
    done

    # Include all package submodules dynamically for PyInstaller
    PYINSTALLER_ARGS+=(
        --collect-submodules=zscaler_analyzer
        --collect-submodules=sift
        --hidden-import=jinja2
    )

    # Include Jinja2 template files
    if [ -d "zscaler_analyzer/templates" ]; then
        for f in zscaler_analyzer/templates/*.html; do
            [ -f "$f" ] && PYINSTALLER_ARGS+=(--add-data "$SCRIPT_DIR/$f:zscaler_analyzer/templates")
        done
    fi

    # Include product.yaml, timeline.yaml, and gap_exclusions.yaml at the bundle root
    [ -f "product.yaml" ]        && PYINSTALLER_ARGS+=(--add-data "$SCRIPT_DIR/product.yaml:.")
    [ -f "timeline.yaml" ]       && PYINSTALLER_ARGS+=(--add-data "$SCRIPT_DIR/timeline.yaml:.")
    [ -f "gap_exclusions.yaml" ] && PYINSTALLER_ARGS+=(--add-data "$SCRIPT_DIR/gap_exclusions.yaml:.")

    if [ "$BUILD_GUI" = true ]; then
        PYINSTALLER_ARGS+=(
            --windowed
            --hidden-import=tkinter
        )
    else
        PYINSTALLER_ARGS+=(--console)
    fi

    if [ "$MODE" = "onefile" ]; then
        PYINSTALLER_ARGS+=(--onefile)
        info "Building with PyInstaller (--onefile)..."
    else
        info "Building with PyInstaller (--onedir)..."
    fi

    "$PYTHON" -m PyInstaller "${PYINSTALLER_ARGS[@]}" "$SCRIPT_DIR/$ENTRY_POINT"
fi

# ── Locate output ─────────────────────────────────────────────────────────────
echo ""
info "Build complete!"

if [ "$COMPILER" = "nuitka" ]; then
    if [ "$APP_BUNDLE" = true ]; then
        if [ -d "./$APP_NAME.app" ]; then
            info "Output: ./$APP_NAME.app"
        elif [ -d "./${ENTRY_POINT%.py}.app" ]; then
            info "Output: ./${ENTRY_POINT%.py}.app"
        else
            info "Output: ./$APP_NAME.app"
        fi
    elif [ "$MODE" = "onefile" ]; then
        info "Output: ./$OUTPUT_NAME"
    else
        info "Output: ./${OUTPUT_NAME}.dist/"
    fi
else
    if [ "$MODE" = "onefile" ]; then
        info "Output: ./dist/$OUTPUT_NAME"
    else
        info "Output: ./dist/$OUTPUT_NAME/"
    fi
fi

echo ""
if [ "$BUILD_GUI" = true ]; then
    info "Test with: ./$OUTPUT_NAME --cli --validate-detections"
else
    info "Test with: ./$OUTPUT_NAME --validate-detections"
fi
