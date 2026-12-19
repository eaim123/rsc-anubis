import os
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QWidget, QFrame, QLabel,
    QVBoxLayout, QGridLayout, QProgressBar
)

from rsc_cracklab.version import __version__


def label(text, name=None):
    widget = QLabel(text)
    if name:
        widget.setObjectName(name)
    return widget

def metric(title, value, description):
    frame = QFrame()
    frame.setObjectName("metric")

    layout = QVBoxLayout(frame)
    frame.setFixedHeight(78)
    layout.setContentsMargins(12, 6, 12, 6)
    layout.setSpacing(3)
    layout.addWidget(label(title, "muted"))
    value_label = label(value, "metricValue")
    value_label.setMinimumHeight(26)
    layout.addWidget(value_label)
    layout.addWidget(label(description, "muted"))

    return frame

class DashboardWidget(QWidget):
    def __init__(self):
        super().__init__()
        self.previous_cpu = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.dashboard())
        self.resource_timer = QTimer(self)
        self.resource_timer.timeout.connect(self.update_resources)
        self.resource_timer.start(2000)
        self.update_resources()


    def update_resources(self):
        try:
            fields = Path("/proc/stat").read_text().splitlines()[0]
            values = list(map(int, fields.split()[1:9]))
            total = sum(values)
            idle = values[3] + values[4]

            if self.previous_cpu is not None:
                old_total, old_idle = self.previous_cpu
                delta = total - old_total

                if delta > 0:
                    usage = 100 * (1 - (idle - old_idle) / delta)
                    self.cpu_bar.setValue(max(0, min(100, int(usage))))

            self.previous_cpu = (total, idle)

            mem = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                key, value = line.split(":", 1)
                mem[key] = int(value.split()[0])

            total_ram = mem["MemTotal"]
            available = mem["MemAvailable"]
            used = total_ram - available

            self.ram_bar.setValue(int(100 * used / total_ram))

            self.ram_info.setText(
                f"{used / 1048576:.2f} / "
                f"{total_ram / 1048576:.2f} GB"
            )

        except (OSError, ValueError, KeyError, IndexError):
            self.setToolTip(
                "Monitor de recursos no disponible"
            )

    def resource_panel(self):
        frame = QFrame()
        frame.setObjectName("metric")

        layout = QVBoxLayout(frame)
        layout.setContentsMargins(14, 8, 14, 8)

        layout.addWidget(label("SYSTEM RESOURCES", "muted"))

        layout.addWidget(label("CPU"))
        self.cpu_bar = QProgressBar()
        self.cpu_bar.setRange(0, 100)
        layout.addWidget(self.cpu_bar)

        layout.addWidget(label("RAM"))
        self.ram_bar = QProgressBar()
        self.ram_bar.setRange(0, 100)
        layout.addWidget(self.ram_bar)

        self.ram_info = label("Calculando...", "muted")
        layout.addWidget(self.ram_info)

        return frame

    def dashboard(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 18, 24, 18)
        layout.setSpacing(8)

        layout.addWidget(label("Dashboard", "pageTitle"))
        layout.addWidget(
            label("Bienvenido a RSC Anubis", "muted")
        )

        grid = QGridLayout()
        grid.setSpacing(8)

        grid.addWidget(
            metric("Sistema", "LISTO", "Interfaz local"), 0, 0
        )
        grid.addWidget(
            metric("CPU", str(os.cpu_count() or 1),
                   "Procesadores"), 0, 1
        )
        grid.addWidget(
            metric("Sesiones", "0", "Registradas"), 0, 2
        )
        grid.addWidget(
            metric("Versión", __version__, "Development"), 0, 3
        )

        layout.addLayout(grid)
        layout.addWidget(self.resource_panel())

        welcome = QFrame()
        welcome.setObjectName("metric")
        welcome_layout = QVBoxLayout(welcome)
        welcome_layout.setContentsMargins(12, 8, 12, 8)
        welcome_layout.setSpacing(5)

        title = label("ANUBIS", "brand")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)

        subtitle = label(
            "COMPARA · VERIFICA · REVELA", "muted"
        )
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)

        # Espacio optimizado para el banner
        image_path = (
            Path(__file__).resolve().parents[1]
            / "assets" / "anubis.png"
        )

        if image_path.exists():
            pixmap = QPixmap(str(image_path))

            if not pixmap.isNull():
                artwork = QLabel()
                artwork.setAlignment(Qt.AlignmentFlag.AlignCenter)
                artwork.setPixmap(
                    pixmap.scaled(
                        850, 240,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation
                    )
                )
                artwork.setMinimumHeight(
                    artwork.pixmap().height()
                )
                welcome_layout.addWidget(artwork)
            else:
                welcome_layout.addWidget(title)
        else:
            welcome_layout.addWidget(title)
        welcome_layout.addWidget(subtitle)
        # Espacio optimizado para el banner

        layout.addSpacing(35)
        layout.addWidget(welcome)
        layout.addStretch()

        return page
