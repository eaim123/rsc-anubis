import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QIcon

from rsc_cracklab.gui.workspace import AnubisWorkspace
from rsc_cracklab.gui.hash_analyzer_view import create_hash_analyzer_view

app = QApplication(sys.argv)
app.setStyle("Fusion")

base = Path(__file__).resolve().parent / "rsc_cracklab"

app.setStyleSheet(
    (base / "gui/themes/anubis.qss").read_text()
)

window = AnubisWorkspace(create_hash_analyzer_view())
window.setWindowTitle("RSC Anubis")
window.setWindowIcon(QIcon(str(base / "assets/anubis.png")))
window.resize(1150, 740)
window.show()

sys.exit(app.exec())
