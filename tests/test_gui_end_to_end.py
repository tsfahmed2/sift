"""End-to-end tests for sift_gui.py, frozen path resolution, and build specs."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
NO_BYTECODE_ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


def _can_open_tk_display() -> bool:
    """Return True when tkinter is installed and a GUI display is reachable."""
    code = (
        "import sys\n"
        "try:\n"
        "    import tkinter as tk\n"
        "    r = tk.Tk()\n"
        "    r.withdraw()\n"
        "    r.update_idletasks()\n"
        "    r.destroy()\n"
        "except Exception:\n"
        "    sys.exit(1)\n"
        "sys.exit(0)\n"
    )
    res = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        env=NO_BYTECODE_ENV,
        timeout=20,
    )
    return res.returncode == 0


class TestGuiAndFrozenBuilds(unittest.TestCase):
    def test_pyinstaller_specs_bundle_required_assets(self) -> None:
        """Verify sift_gui.spec and zscaler_analyzer.spec resolve repo_root and assets."""
        for spec_name in ("sift_gui.spec", "zscaler_analyzer.spec"):
            spec_path = REPO_ROOT / spec_name
            self.assertTrue(spec_path.is_file(), f"Missing {spec_name}")
            txt = spec_path.read_text(encoding="utf-8")
            self.assertIn("os.path.isdir(_spec_abs)", txt)

        detections_dir = REPO_ROOT / "detections"
        det_files = [
            f for f in os.listdir(detections_dir)
            if f.endswith(".yaml") or f.endswith(".md")
        ]
        self.assertGreaterEqual(len(det_files), 20)
        for root_yaml in ("product.yaml", "timeline.yaml", "gap_exclusions.yaml"):
            self.assertTrue((REPO_ROOT / root_yaml).is_file(), f"Missing {root_yaml}")
        self.assertTrue((REPO_ROOT / "zscaler_analyzer" / "templates" / "report.html").is_file())

    def test_frozen_nuitka_and_macos_app_path_resolution(self) -> None:
        """Simulate Nuitka __compiled__ (including macOS Contents/Resources) and PyInstaller _MEIPASS."""
        from zscaler_analyzer import paths as zp
        from zscaler_analyzer import template_renderer as ztr

        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            macos_dir = tmp_path / "Sift.app" / "Contents" / "MacOS" / "zscaler_analyzer"
            res_det = tmp_path / "Sift.app" / "Contents" / "Resources" / "detections"
            res_tpl = tmp_path / "Sift.app" / "Contents" / "Resources" / "zscaler_analyzer" / "templates"
            macos_dir.mkdir(parents=True)
            res_det.mkdir(parents=True)
            res_tpl.mkdir(parents=True)
            (res_det / "sample.yaml").write_text("detections: []\n", encoding="utf-8")
            (res_tpl / "report.html").write_text("<html></html>\n", encoding="utf-8")

            with mock.patch.dict(zp.__dict__, {"__compiled__": True, "__file__": str(macos_dir / "paths.py")}):
                self.assertEqual(Path(zp._get_base_dir()), tmp_path / "Sift.app" / "Contents" / "Resources")

            with mock.patch.dict(
                ztr.__dict__,
                {"__compiled__": True, "__file__": str(macos_dir / "template_renderer.py")},
            ):
                self.assertEqual(Path(ztr._get_bundled_templates_dir()), res_tpl)

            meipass = tmp_path / "_MEI12345"
            (meipass / "detections").mkdir(parents=True)
            (meipass / "zscaler_analyzer" / "templates").mkdir(parents=True)
            with (
                mock.patch.object(sys, "frozen", True, create=True),
                mock.patch.object(sys, "_MEIPASS", str(meipass), create=True),
            ):
                zp.__dict__.pop("__compiled__", None)
                ztr.__dict__.pop("__compiled__", None)
                self.assertEqual(Path(zp._get_base_dir()), meipass)
                self.assertEqual(
                    Path(ztr._get_bundled_templates_dir()),
                    meipass / "zscaler_analyzer" / "templates",
                )

    def test_sift_gui_cli_passthrough_modes(self) -> None:
        """Verify sift_gui.py --cli supports validation and research subcommands."""
        gui_script = str(REPO_ROOT / "sift_gui.py")
        r_val = subprocess.run(
            [sys.executable, "-B", gui_script, "--cli", "--validate-detections"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=NO_BYTECODE_ENV,
            timeout=60,
        )
        self.assertEqual(r_val.returncode, 0, r_val.stdout + "\n" + r_val.stderr)

        r_eval = subprocess.run(
            [
                sys.executable,
                "-B",
                gui_script,
                "--cli",
                "evaluate",
                str(REPO_ROOT / "regression" / "synthetic_benchmark_corpus.yaml"),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=NO_BYTECODE_ENV,
            timeout=90,
        )
        self.assertEqual(r_eval.returncode, 0, r_eval.stdout + "\n" + r_eval.stderr)
        self.assertTrue("F1=1.000" in r_eval.stdout or "1.00" in r_eval.stdout)

    @unittest.skipUnless(_can_open_tk_display(), "Tkinter or GUI display unavailable")
    def test_sift_gui_window_end_to_end_smoke(self) -> None:
        """Launch real Tkinter SiftApp window, switch tabs, run analysis subprocess, and verify HTML report."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            src_bundle = REPO_ROOT / "examples" / "sase_darkwake_bundle"
            work_bundle = tmp_path / "sase_darkwake_bundle"
            shutil.copytree(src_bundle, work_bundle)
            report_out = tmp_path / "gui_smoke_report.html"

            res = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "sift_gui.py"),
                    "--gui-smoke-test",
                    str(work_bundle),
                    "--smoke-output",
                    str(report_out),
                ],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=NO_BYTECODE_ENV,
                timeout=120,
            )
            self.assertEqual(res.returncode, 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            self.assertIn("[GUI SMOKE] PASS", res.stdout)
            self.assertTrue(report_out.is_file())
            html_text = report_out.read_text(encoding="utf-8", errors="replace")
            self.assertGreater(len(html_text), 10_000)
            self.assertIn("ZIA-010", html_text)

            # Also verify GUI product-pack switching (--product palo_alto_gp)
            gp_bundle = tmp_path / "palo_alto_gp_bundle"
            shutil.copytree(REPO_ROOT / "examples" / "palo_alto_gp_bundle", gp_bundle)
            gp_report = tmp_path / "gp_gui_smoke_report.html"
            res_gp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "sift_gui.py"),
                    "--gui-smoke-test",
                    str(gp_bundle),
                    "--product",
                    "palo_alto_gp",
                    "--smoke-output",
                    str(gp_report),
                ],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=NO_BYTECODE_ENV,
                timeout=120,
            )
            self.assertEqual(res_gp.returncode, 0, f"STDOUT:\n{res_gp.stdout}\nSTDERR:\n{res_gp.stderr}")
            self.assertTrue(gp_report.is_file())
            gp_html = gp_report.read_text(encoding="utf-8", errors="replace")
            self.assertIn("PAN-GP-010", gp_html)


if __name__ == "__main__":
    unittest.main()
