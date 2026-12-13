"""Embedded Linux desktop front end. No key, PIN or passphrase enters Qt."""
import json
import subprocess
import sys

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QApplication, QFileDialog, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget,
)

STYLE = """
QWidget { background: #f8f6f0; color: #282822; font: 15px "Noto Sans"; }
QLabel { background: transparent; }
QLabel#title { font-size: 25px; font-weight: 700; }
QLabel#heading { font-size: 21px; font-weight: 650; }
QLabel#muted { color: #625e56; }
QLabel#badge { background: #eae6db; border-radius: 5px; padding: 5px 9px;
               font-size: 12px; font-weight: 650; letter-spacing: 1px; }
QLabel#caption { font-weight: 600; font-size: 14px; }
QLabel#message { color: #a22e13; font-weight: 550; }
QFrame#panel { background: #fffefa; border: 1px solid #dcd8ce; border-radius: 12px; }
QLineEdit, QPlainTextEdit { border: 1px solid #d2cec4; border-radius: 6px;
    background: #fffefa; padding: 8px; font: 14px "DejaVu Sans Mono"; }
QPushButton { background: #fffefa; padding: 9px 16px; border: 1px solid #cfcabe;
              border-radius: 7px; font-weight: 600; }
QPushButton:hover { background: #f2ebdf; }
QPushButton#action { background: #be430b; color: white; border-color: #be430b; }
QPushButton#action:hover { background: #a03603; }
QPushButton#action:disabled { background: #e5e1d8; border-color: #e5e1d8; color: #716d64; }
QPushButton:focus, QLineEdit:focus, QPlainTextEdit:focus { border: 2px solid #da622c; }
"""


def label(text="", name="muted"):
    item = QLabel(text)
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setObjectName(name)
    item.setWordWrap(True)
    return item


def button(text, action):
    item = QPushButton(text)
    item.clicked.connect(action)
    return item


class Folder(QLineEdit):
    def __init__(self, caption, panel, changed):
        super().__init__()
        self.setReadOnly(True)
        self.setPlaceholderText("No folder selected")
        self.setAccessibleName(caption)
        self.textChanged.connect(changed)
        self.caption = label(caption, "caption")
        panel.addWidget(self.caption)
        row = QHBoxLayout()
        row.addWidget(self, 1)
        self.browse = button("Choose…", self.choose)
        row.addWidget(self.browse)
        panel.addLayout(row)

    def choose(self):
        path = QFileDialog.getExistingDirectory(self, self.accessibleName(), "/",
            QFileDialog.Option.ShowDirsOnly | QFileDialog.Option.DontUseNativeDialog)
        if path:
            self.setText(path)


class Signer(QWidget):
    def __init__(self, executable, title):
        super().__init__()
        self.executable = executable
        self.setWindowTitle(title + " · Release review")
        self.setStyleSheet(STYLE)
        self.resize(912, 742)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 26, 32, 24)
        layout.setSpacing(15)
        head = QHBoxLayout()
        head.addWidget(label(title, "title"), 1)
        head.addWidget(label("PUBLIC REVIEW", "badge"))
        layout.addLayout(head)
        card = QFrame()
        card.setObjectName("panel")
        panel = QVBoxLayout(card)
        panel.setContentsMargins(22, 20, 22, 22)
        panel.setSpacing(10)
        self.heading = label("", "heading")
        self.hint = label()
        panel.addWidget(self.heading)
        panel.addWidget(self.hint)
        self.transfer = Folder("TRANSFER  ·  public files only", panel, self.reset)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setAccessibleName("Release review and results")
        self.details.setMinimumHeight(180)
        self.details.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        panel.addWidget(self.details, 1)
        layout.addWidget(card, 1)
        self.message = label("", "message")
        layout.addWidget(self.message)
        footer = QHBoxLayout()
        footer.addWidget(label("Keep key drives disconnected. Only the offline Linux console can approve a release."), 1)
        self.action = button("Compare builds", self.compare)
        self.action.setObjectName("action")
        footer.addWidget(self.action)
        layout.addLayout(footer)
        self.reset()

    def reset(self):
        self.heading.setText("Compare two builds")
        self.hint.setText("Choose the folder containing ci-manifest.json and rebuilt-manifest.json.")
        self.details.setPlainText(
            "1. Collect the CI manifest and a manifest from an independent rebuild.\n\n"
            "2. Compare the release details with the reviewed tag and rollback policy.\n\n"
            "3. Check the digest again on the offline console before signing.")
        self.message.clear()
        self.message.hide()
        self.action.setEnabled(bool(self.transfer.text()))

    def compare(self):
        self.reset()
        cmd = [self.executable, "gui", "review", self.transfer.text()]
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if result.returncode:
                self.message.setText(result.stderr.removeprefix("kyverify-release gui: ").strip()
                                     or "The comparison failed. Check both manifest files.")
                self.message.show()
                return
            info = json.loads(result.stdout)
            m = info["manifest"]
            heading = f"{m['app']}  ·  {m['version']}  ·  {m['channel']}"
            hint = f"Canonical manifests match. Documents: {len(m['documents'])}    Files: {len(m['files'])}"
            details = (
                f"Sequence {m['sequence']}      Minimum {m['min_sequence']}      Created {m['created']}\n\n"
                f"Source    {m['source']['repo']}\nCommit    {m['source']['commit']}\n\n"
                f"Manifest SHA-256\n{info['digest']}\n\n"
                f"Content Security Policy\n{m['csp']}\n")
            for section in ("documents", "files"):
                details += "\n" + section.title() + "\n"
                details += "".join(f"{path}\n  {digest}\n" for path, digest in sorted(m[section].items()))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self.message.setText("No usable result from the comparison.")
            self.message.show()
            return
        finally:
            QApplication.restoreOverrideCursor()
        self.heading.setText(heading)
        self.hint.setText(hint)
        self.details.setPlainText(details)


if __name__ == "__main__":
    app = QApplication([sys.argv[2]])
    app.setStyle("Fusion")
    window = Signer(sys.argv[1], sys.argv[2])
    window.show()
    sys.exit(app.exec())
