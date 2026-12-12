"""Qt interactions with public fixture metadata only. No USB or keys needed."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from desktop import QApplication, Signer

ROOT = Path(__file__).resolve().parent
BRAND = json.loads((ROOT.parent / "vendor/ky-ui/brand-build.json").read_text())
TITLE = BRAND["products"]["kyverify"]["title"]
ENVELOPE = json.loads((ROOT / "testdata/interop/envelope.json").read_text())
MANIFEST = ENVELOPE["manifest"]
REVIEW = {
    "manifest": MANIFEST,
    "digest": hashlib.sha256(json.dumps(MANIFEST, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
}


class DesktopTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyle("Fusion")

    def setUp(self):
        self.ui = Signer("signer", TITLE)
        self.ui.show()
        self.addCleanup(self.ui.close)

    @patch("desktop.subprocess.run")
    def test_public_comparison_only(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, json.dumps(REVIEW), "")
        ui = self.ui
        self.assertFalse(ui.action.isEnabled())
        ui.transfer.setText("/transfer")
        ui.action.click()
        for expected in [REVIEW["digest"], MANIFEST["source"]["commit"], "Minimum 39",
                         MANIFEST["csp"], *MANIFEST["files"], *MANIFEST["documents"]]:
            self.assertIn(expected, ui.details.toPlainText())
        ui.action.click()
        for call in run.call_args_list:
            self.assertEqual(call.args[0], ["signer", "gui", "review", "/transfer"])
        ui.transfer.setText("/another")
        self.assertNotIn(REVIEW["digest"], ui.details.toPlainText())

    @patch("desktop.subprocess.run")
    def test_failure_clears_comparison(self, run):
        run.side_effect = [subprocess.CompletedProcess([], 0, json.dumps(REVIEW), ""),
                           subprocess.CompletedProcess([], 1, "", "release changed")]
        ui = self.ui
        ui.transfer.setText("/transfer")
        ui.action.click()
        ui.action.click()
        self.assertNotIn(REVIEW["digest"], ui.details.toPlainText())
        self.assertIn("release changed", ui.message.text())

    def test_real_go_comparison(self):
        ui = self.ui
        ui.executable = str(ROOT / "kyverify-release")
        with tempfile.TemporaryDirectory() as folder:
            for name in ("ci-manifest.json", "rebuilt-manifest.json"):
                (Path(folder) / name).write_text(json.dumps(MANIFEST))
            ui.transfer.setText(folder)
            ui.action.click()
            self.assertIn(REVIEW["digest"], ui.details.toPlainText(), ui.message.text())
            (Path(folder) / "rebuilt-manifest.json").write_text("{}")
            ui.action.click()
            self.assertIn("differs", ui.message.text())
            self.assertEqual(len(list(Path(folder).iterdir())), 2)


if __name__ == "__main__":
    unittest.main()
