@echo off
REM ----------------------------------------------------------------------------
REM  Sift -- Build Script (Windows)
REM
REM  Usage:
REM    build.bat                     CLI only, auto-detect compiler
REM    build.bat --gui               GUI app (includes CLI via --cli flag)
REM    build.bat --nuitka            Force Nuitka
REM    build.bat --pyinstaller       Force PyInstaller
REM    build.bat --onedir            Folder distribution (editable YAMLs)
REM    build.bat --gui --nuitka      GUI + force Nuitka
REM
REM  Defaults: Nuitka --onefile if available, else PyInstaller --onefile
REM ----------------------------------------------------------------------------
setlocal enabledelayedexpansion

cd /d "%~dp0"

set COMPILER=
set MODE=onefile
set BUILD_GUI=false
set OUTPUT_NAME=sift
set ENTRY_POINT=zscaler_analyzer\__main__.py

REM -- Parse args --------------------------------------------------------------
:parse_args
if "%~1"=="" goto args_done
if "%~1"=="--nuitka"       ( set COMPILER=nuitka&      shift& goto parse_args )
if "%~1"=="--pyinstaller"  ( set COMPILER=pyinstaller&  shift& goto parse_args )
if "%~1"=="--onefile"      ( set MODE=onefile&          shift& goto parse_args )
if "%~1"=="--onedir"       ( set MODE=onedir&           shift& goto parse_args )
if "%~1"=="--gui"          ( set BUILD_GUI=true&        shift& goto parse_args )
if "%~1"=="--help"         goto show_help
if "%~1"=="-h"             goto show_help
echo [x] Unknown argument: %~1 (try --help)
exit /b 1

:show_help
echo Usage: build.bat [--gui] [--nuitka^|--pyinstaller] [--onefile^|--onedir]
echo.
echo   --gui           Build the GUI app (includes analyzer as --cli mode)
echo   --nuitka        Force Nuitka compiler
echo   --pyinstaller   Force PyInstaller compiler
echo   --onefile       Single executable (default)
echo   --onedir        Folder distribution (YAMLs editable in-place)
exit /b 0

:args_done

REM -- Set entry point based on --gui ------------------------------------------
if "%BUILD_GUI%"=="true" (
    set ENTRY_POINT=sift_gui.py
    set OUTPUT_NAME=sift_gui
) else (
    set ENTRY_POINT=zscaler_analyzer\__main__.py
)

REM -- Check Python (skip WindowsApps Store execution-alias stubs) ----------
set "PYTHON="
python -c "import sys" >nul 2>&1 && set "PYTHON=python"
if "%PYTHON%"=="" (
    python3 -c "import sys" >nul 2>&1 && set "PYTHON=python3"
)
if "%PYTHON%"=="" (
    py -3 -c "import sys" >nul 2>&1 && set "PYTHON=py -3"
)
if "%PYTHON%"=="" (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%~fD\python.exe" set "PYTHON="%%~fD\python.exe""
    )
)
if "%PYTHON%"=="" (
    echo [x] Python not found. Install Python 3.10+ first.
    exit /b 1
)
%PYTHON% -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" > "%TEMP%\sift_pyver.tmp"
set /p PY_VERSION=<"%TEMP%\sift_pyver.tmp"
del /q "%TEMP%\sift_pyver.tmp" >nul 2>&1
%PYTHON% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 (
    echo [x] Python 3.10+ is required ^(found %PY_VERSION%^).
    exit /b 1
)
echo [+] Python %PY_VERSION% (%PYTHON%)

REM -- Check PyYAML ------------------------------------------------------------
%PYTHON% -c "import yaml" >nul 2>&1
if errorlevel 1 (
    echo [!] PyYAML not installed. Installing...
    %PYTHON% -m pip install pyyaml --quiet
    if errorlevel 1 (
        echo [x] Failed to install pyyaml
        exit /b 1
    )
)
echo [+] PyYAML OK

REM -- Check Jinja2 -----------------------------------------------------------
%PYTHON% -c "import jinja2" >nul 2>&1
if errorlevel 1 (
    echo [!] Jinja2 not installed. Installing...
    %PYTHON% -m pip install jinja2 --quiet
    if errorlevel 1 (
        echo [x] Failed to install jinja2
        exit /b 1
    )
)
echo [+] Jinja2 OK

REM -- Check tkinter for GUI builds --------------------------------------------
if "%BUILD_GUI%"=="true" (
    %PYTHON% -c "import tkinter" >nul 2>&1
    if errorlevel 1 (
        echo [x] tkinter not found. It should be included with Python on Windows.
        echo     Reinstall Python and check "tcl/tk and IDLE" in the installer.
        exit /b 1
    )
    echo [+] tkinter OK
)

REM -- Check detections/ -------------------------------------------------------
set YAML_COUNT=0
for %%f in (detections\*.yaml) do set /a YAML_COUNT+=1
if %YAML_COUNT%==0 (
    echo [x] No YAML files found in detections\
    exit /b 1
)
echo [+] Found %YAML_COUNT% YAML detection files

REM -- Validate detections -----------------------------------------------------
echo [+] Validating detections...
%PYTHON% -m zscaler_analyzer --validate-detections
if errorlevel 1 (
    echo [x] Detection validation failed -- fix errors before building
    exit /b 1
)

REM -- Auto-detect compiler ----------------------------------------------------
if "%COMPILER%"=="" (
    %PYTHON% -m nuitka --version >nul 2>&1
    if not errorlevel 1 (
        set COMPILER=nuitka
    ) else (
        %PYTHON% -m PyInstaller --version >nul 2>&1
        if not errorlevel 1 (
            set COMPILER=pyinstaller
        ) else (
            where pyinstaller >nul 2>&1
            if not errorlevel 1 (
                set COMPILER=pyinstaller
            ) else (
                echo [x] Neither Nuitka nor PyInstaller found.
                echo     Install one:
                echo       pip install nuitka
                echo       pip install pyinstaller
                exit /b 1
            )
        )
    )
)

if "%BUILD_GUI%"=="true" (
    echo [+] Building: GUI ^(%ENTRY_POINT%^) -- Compiler: %COMPILER% ^(%MODE%^)
) else (
    echo [+] Building: CLI ^(%ENTRY_POINT%^) -- Compiler: %COMPILER% ^(%MODE%^)
)

REM -- Build with Nuitka -------------------------------------------------------
if "%COMPILER%"=="nuitka" (
    %PYTHON% -m nuitka --version >nul 2>&1
    if errorlevel 1 (
        echo [!] Nuitka not installed. Installing...
        %PYTHON% -m pip install nuitka --quiet
        if errorlevel 1 (
            echo [x] Failed to install nuitka
            exit /b 1
        )
    )

    set NUITKA_CMD=%PYTHON% -m nuitka --include-data-dir=detections=detections --include-data-dir=zscaler_analyzer\templates=zscaler_analyzer\templates --include-data-dir=examples\palo_alto_gp_product=examples\palo_alto_gp_product --include-data-dir=examples\linux_systemd_product=examples\linux_systemd_product --include-data-dir=examples\iot_gateway_product=examples\iot_gateway_product --include-data-files=product.yaml=product.yaml --include-data-files=timeline.yaml=timeline.yaml --include-data-files=gap_exclusions.yaml=gap_exclusions.yaml --include-package=zscaler_analyzer --include-package=sift --include-module=yaml --include-module=sqlite3 --include-module=jinja2 --output-filename=%OUTPUT_NAME%.exe --remove-output --assume-yes-for-downloads

    if "%MODE%"=="onefile" (
        set NUITKA_CMD=!NUITKA_CMD! --standalone --onefile
    ) else (
        set NUITKA_CMD=!NUITKA_CMD! --standalone
    )

    if "%BUILD_GUI%"=="true" (
        set NUITKA_CMD=!NUITKA_CMD! --enable-plugin=tk-inter --include-package=zscaler_analyzer --include-package=sift --disable-console
    )

    echo [+] Building with Nuitka...
    !NUITKA_CMD! %ENTRY_POINT%
    if errorlevel 1 (
        echo [x] Nuitka build failed
        exit /b 1
    )
    goto build_done
)

REM -- Build with PyInstaller --------------------------------------------------
if "%COMPILER%"=="pyinstaller" (
    %PYTHON% -m PyInstaller --version >nul 2>&1
    if errorlevel 1 (
        echo [!] PyInstaller not installed. Installing...
        %PYTHON% -m pip install pyinstaller --quiet
        if errorlevel 1 (
            echo [x] Failed to install pyinstaller
            exit /b 1
        )
    )

    set "ADDDATA="
    for %%f in (detections\*.yaml detections\*.md) do (
        set "ADDDATA=!ADDDATA! --add-data "%%~ff;detections""
    )
    for /d %%P in (examples\*_product) do (
        if exist "%%~fP\product.yaml" (
            set "ADDDATA=!ADDDATA! --add-data "%%~fP\product.yaml;examples\%%~nxP""
            for %%g in ("%%~fP\detections\*.yaml") do (
                set "ADDDATA=!ADDDATA! --add-data "%%~fg;examples\%%~nxP\detections""
            )
        )
    )

    set PI_CMD=%PYTHON% -m PyInstaller --noconfirm --specpath build --name %OUTPUT_NAME% --hidden-import=yaml --hidden-import=sqlite3 --collect-submodules=zscaler_analyzer --collect-submodules=sift !ADDDATA!

    set PI_CMD=!PI_CMD! --hidden-import=jinja2 --add-data "%CD%\zscaler_analyzer\templates;zscaler_analyzer\templates" --add-data "%CD%\product.yaml;." --add-data "%CD%\timeline.yaml;." --add-data "%CD%\gap_exclusions.yaml;."

    if "%BUILD_GUI%"=="true" (
        set PI_CMD=!PI_CMD! --windowed --hidden-import=tkinter
    ) else (
        set PI_CMD=!PI_CMD! --console
    )

    if "%MODE%"=="onefile" (
        set PI_CMD=!PI_CMD! --onefile
        echo [+] Building with PyInstaller (--onefile^)...
    ) else (
        echo [+] Building with PyInstaller (--onedir^)...
    )

    !PI_CMD! "%CD%\%ENTRY_POINT%"
    if errorlevel 1 (
        echo [x] PyInstaller build failed
        exit /b 1
    )
    goto build_done
)

:build_done
echo.
echo [+] Build complete!

if "%COMPILER%"=="nuitka" (
    if "%MODE%"=="onefile" (
        echo [+] Output: .\%OUTPUT_NAME%.exe
    ) else (
        echo [+] Output: .\%OUTPUT_NAME%.dist\
    )
) else (
    if "%MODE%"=="onefile" (
        echo [+] Output: .\dist\%OUTPUT_NAME%.exe
    ) else (
        echo [+] Output: .\dist\%OUTPUT_NAME%\
    )
)

echo.
if "%BUILD_GUI%"=="true" (
    echo [+] Test with: %OUTPUT_NAME%.exe --cli --validate-detections
) else (
    echo [+] Test with: %OUTPUT_NAME%.exe --validate-detections
)
