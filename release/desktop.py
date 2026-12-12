"""Embedded Linux desktop front end. No key, PIN or passphrase enters Qt."""
import json
import subprocess
import sys

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QApplication, QButtonGroup, QCheckBox, QFileDialog, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget,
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
QPushButton:checked { background: #302e29; color: white; border-color: #302e29; }
QPushButton#action { background: #be430b; color: white; border-color: #be430b; }
QPushButton#action:hover { background: #a03603; }
QPushButton#action:disabled { background: #e5e1d8; border-color: #e5e1d8; color: #716d64; }
QPushButton:focus, QLineEdit:focus, QPlainTextEdit:focus { border: 2px solid #da622c; }
QCheckBox { spacing: 9px; }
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

    def show_row(self, visible):
        for item in (self.caption, self, self.browse):
            item.setVisible(visible)

    def choose(self):
        path = QFileDialog.getExistingDirectory(self, self.accessibleName(), "/",
            QFileDialog.Option.ShowDirsOnly | QFileDialog.Option.DontUseNativeDialog)
        if path:
            self.setText(path)


class Signer(QWidget):
    def __init__(self, executable, title):
        super().__init__()
        self.executable = executable
        self.setWindowTitle(title + " · Offline signer")
        self.setStyleSheet(STYLE)
        self.resize(912, 742)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 26, 32, 24)
        layout.setSpacing(15)
        head = QHBoxLayout()
        head.addWidget(label(title, "title"), 1)
        head.addWidget(label("OFFLINE SIGNER", "badge"))
        layout.addLayout(head)
        nav = QHBoxLayout()
        self.tabs = QButtonGroup(self)
        for i, name in enumerate(("Set up drives", "Export public key", "Sign release")):
            tab = QPushButton(name)
            tab.setCheckable(True)
            self.tabs.addButton(tab, i)
            nav.addWidget(tab)
        nav.addStretch()
        self.tabs.idClicked.connect(self.switch)
        layout.addLayout(nav)
        card = QFrame()
        card.setObjectName("panel")
        panel = QVBoxLayout(card)
        panel.setContentsMargins(22, 20, 22, 22)
        panel.setSpacing(10)
        self.heading = label("", "heading")
        self.hint = label()
        panel.addWidget(self.heading)
        panel.addWidget(self.hint)
        self.primary = Folder("Signing drive  ·  unlocked KEY-A or KEY-B", panel, self.reset)
        self.backup = Folder("Backup drive  ·  unlocked KEY-B", panel, self.reset)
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
        self.ack = QCheckBox()
        layout.addWidget(self.ack)
        self.ack.toggled.connect(self.ready)
        footer = QHBoxLayout()
        self.recover = button("Back up existing key", lambda: self.perform("backup"))
        footer.addWidget(self.recover)
        footer.addStretch()
        self.action = button("", self.proceed)
        self.action.setObjectName("action")
        footer.addWidget(self.action)
        layout.addLayout(footer)
        self.switch(0)

    def switch(self, page):
        self.page = page
        self.tabs.button(page).setChecked(True)
        self.heading.setText(("Create one key and a verified backup", "Copy the public key",
                              "Compare the two builds")[page])
        self.hint.setText((
            "Unlock two separate LUKS2 USB drives. Select KEY-A first and KEY-B second. "
            "Both folders must be writable and use ext4.",
            "Use either signing drive. Only release.pub goes to the separate transfer drive.",
            "",
        )[page])
        self.primary.caption.setText("Signing drive  ·  unlocked KEY-A" if page == 0
                                     else "Signing drive  ·  unlocked KEY-A or KEY-B")
        self.backup.show_row(page == 0)
        self.transfer.show_row(page != 0)
        self.recover.setVisible(page == 0)
        self.reset()

    def reset(self):
        self.review = None
        if self.page == 2:
            self.heading.setText("Compare the two builds")
            self.hint.setText("Choose the TRANSFER folder containing ci-manifest.json and rebuilt-manifest.json.")
        self.message.clear()
        self.message.hide()
        self.ack.setChecked(False)
        self.ack.hide()
        self.action.setText(("Create key and backup", "Export release.pub", "Review release")[self.page])
        self.details.setPlainText((
            "Before you start\n\n1. Boot the trusted offline system. Disable networking and disk swap.\n"
            "2. Enroll and test the Yubico keys in Linux before creating a key.\n"
            "3. Keep the recovery passphrases separate from the drives.\n\n"
            "Already have a signing key? Use Back up existing key.",
            "Record the key ID on paper. Compare it again before pinning the public key.\n\n"
            "The private key stays on the encrypted drives.",
            "Review will show the app, channel, version, sequence, rollback floor, source commit, "
            "manifest digest and signing key ID.\n\nSigning does not submit or publish a release.",
        )[self.page])
        self.ready()

    def ready(self):
        second = self.backup if self.page == 0 else self.transfer
        chosen = bool(self.primary.text() and second.text())
        self.action.setEnabled(chosen and (not self.review or self.ack.isChecked()))
        self.recover.setEnabled(chosen)

    def proceed(self):
        self.perform(("create", "export", "sign" if self.review else "review")[self.page])

    def confirm(self, action):
        question = {
            "create": "Create a new private signing key on KEY-A and copy it to KEY-B?",
            "backup": "Copy the existing private signing key from KEY-A to KEY-B?",
            "export": "Write only the public key to TRANSFER?",
            "sign": "Sign this release and save the envelope and Sigsum request?",
        }[action]
        prompt = QMessageBox(self)
        prompt.setWindowTitle("Confirm operation")
        prompt.setTextFormat(Qt.TextFormat.PlainText)
        prompt.setText(question)
        prompt.setInformativeText(self.primary.text() + "\n→ " +
                                  (self.backup if self.page == 0 else self.transfer).text())
        prompt.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        prompt.setDefaultButton(QMessageBox.StandardButton.Cancel)
        return prompt.exec() == QMessageBox.StandardButton.Yes

    def perform(self, action):
        if action == "sign" and not (self.review and self.ack.isChecked()):
            return
        if action != "review" and not self.confirm(action):
            return
        other = self.backup if self.page == 0 else self.transfer
        cmd = [self.executable, "gui", action, self.primary.text(), other.text()]
        if action == "sign":
            cmd.extend([self.review["id"], self.review["digest"]])
        self.reset()
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if result.returncode:
                self.message.show()
                self.message.setText(result.stderr.removeprefix("kyverify-release gui: ").strip()
                                     or "The signer stopped. Inspect the drives before retrying.")
                return
            info = json.loads(result.stdout)
        except (OSError, ValueError):
            self.message.show()
            self.message.setText("No result from the signer. Inspect the drives before retrying.")
            return
        finally:
            QApplication.restoreOverrideCursor()
        key = "Key ID    " + info["id"]
        if action == "review":
            m = info["manifest"]
            self.heading.setText(f"Review {m['app']}  ·  {m['version']}  ·  {m['channel']}")
            self.hint.setText(f"Canonical manifests match. Documents: {len(m['documents'])}    Files: {len(m['files'])}")
            self.details.setPlainText(
                f"Sequence {m['sequence']}      Minimum {m['min_sequence']}      Created {m['created']}\n\n"
                f"Source    {m['source']['repo']}\nCommit    {m['source']['commit']}\n\n"
                f"Manifest SHA-256\n{info['digest']}\n\nSigning key ID\n{info['id']}")
            self.review = info
            self.ack.setText("I checked the release, minimum sequence, commit and key ID against my records.")
            self.ack.show()
            self.action.setText("Sign release")
            self.ready()
            return
        if action == "sign":
            self.heading.setText("Release signed")
            self.hint.setText("Both public files are ready on TRANSFER.")
            prefix = info["prefix"]
            summary = (f"Signed and ready for transfer\n\n{prefix}.signed.json\n{prefix}.req\n\n"
                       "Lock the key drive. Submit, verify and publish separately online.")
        elif action == "export":
            summary = "Saved release.pub on TRANSFER. Compare this ID before pinning."
        else:
            summary = ("Both key copies verified. Record these identifiers before continuing.\n"
                       f"Sigsum    {info['sigsum']}\nKey hash  {info['hash']}\n\n"
                       "Lock both drives. Reopen KEY-B to export and check the public key.")
        self.details.setPlainText(summary + "\n\n" + key)
        self.action.setEnabled(False)
        self.recover.setEnabled(False)


if __name__ == "__main__":
    app = QApplication([sys.argv[2]])
    app.setStyle("Fusion")
    window = Signer(sys.argv[1], sys.argv[2])
    window.show()
    sys.exit(app.exec())
