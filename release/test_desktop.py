"""Qt interactions with public fixture metadata only. No USB or keys needed."""
import hashlib
import json
from pathlib import Path
import subprocess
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
    "id": ENVELOPE["signatures"][0]["key_id"],
    "prefix": "kydrive-web-stable-42",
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
    def test_writes_require_confirmation(self, run):
        ui = self.ui
        self.assertFalse(ui.action.isEnabled())
        ui.primary.setText("/key-a")
        ui.backup.setText("/key-b")
        with patch.object(ui, "confirm", return_value=False) as confirm:
            ui.action.click()
            ui.recover.click()
            ui.tabs.button(1).click()
            self.assertTrue(ui.backup.isHidden())
            self.assertFalse(ui.action.isEnabled())
            ui.transfer.setText("/transfer")
            ui.action.click()
            self.assertEqual([c.args[0] for c in confirm.call_args_list], ["create", "backup", "export"])
        run.assert_not_called()

    @patch("desktop.subprocess.run")
    def test_review_binding(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, json.dumps(REVIEW), "")
        ui = self.ui
        ui.tabs.button(2).click()
        ui.primary.setText("/key-a")
        ui.transfer.setText("/transfer")
        ui.action.click()
        for expected in [REVIEW["id"], REVIEW["digest"], MANIFEST["source"]["commit"], "Minimum 39"]:
            self.assertIn(expected, ui.details.toPlainText())
        self.assertFalse(ui.action.isEnabled())
        ui.ack.click()
        self.assertTrue(ui.action.isEnabled())
        ui.primary.setText("/key-b")
        self.assertIsNone(ui.review)
        self.assertFalse(ui.ack.isChecked())
        ui.action.click()
        ui.ack.click()
        with patch.object(ui, "confirm", return_value=True):
            ui.action.click()
        self.assertEqual(run.call_args.args[0], ["signer", "gui", "sign", "/key-b", "/transfer",
                                               REVIEW["id"], REVIEW["digest"]])
        self.assertIn(REVIEW["prefix"] + ".req", ui.details.toPlainText())
        self.assertFalse(ui.action.isEnabled())

    @patch("desktop.subprocess.run")
    def test_failure_clears_approval(self, run):
        run.side_effect = [subprocess.CompletedProcess([], 0, json.dumps(REVIEW), ""),
                           subprocess.CompletedProcess([], 1, "", "release changed")]
        ui = self.ui
        ui.switch(2)
        ui.primary.setText("/key-a")
        ui.transfer.setText("/transfer")
        ui.action.click()
        ui.ack.click()
        with patch.object(ui, "confirm", return_value=True):
            ui.action.click()
        self.assertIsNone(ui.review)
        self.assertIn("release changed", ui.message.text())
        self.assertEqual(ui.action.text(), "Review release")


if __name__ == "__main__":
    unittest.main()
