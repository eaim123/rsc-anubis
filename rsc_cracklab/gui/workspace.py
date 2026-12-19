from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QWidget, QFrame, QLabel, QPushButton,
    QVBoxLayout, QHBoxLayout, QStackedWidget,
    QButtonGroup, QStyle, QScrollArea
)

from rsc_cracklab.gui.dashboard import DashboardWidget
from rsc_cracklab.version import __version__


class AnubisWorkspace(QWidget):

    def __init__(self, existing_page):
        super().__init__()

        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(210)

        navigation = QVBoxLayout(sidebar)
        navigation.setContentsMargins(12, 20, 12, 15)
        navigation.setSpacing(6)

        brand = QLabel("RSC ANUBIS")
        brand.setObjectName("brand")
        navigation.addWidget(brand)

        motto = QLabel("COMPARA · VERIFICA · REVELA")
        motto.setObjectName("motto")
        navigation.addWidget(motto)

        navigation.addSpacing(20)

        self.pages = QStackedWidget()
        self.buttons = QButtonGroup(self)
        self.buttons.setExclusive(True)

        dashboard_scroll = QScrollArea()
        dashboard_scroll.setWidgetResizable(True)
        dashboard_scroll.setWidget(DashboardWidget())

        self.pages.addWidget(dashboard_scroll)
        self.pages.addWidget(existing_page)

        modules = [
            ("Dashboard", "SP_ComputerIcon"),
            ("Hash Analyzer", "SP_FileDialogContentsView"),
        ]

        for index, (name, icon) in enumerate(modules):
            button = QPushButton(name)
            button.setCheckable(True)

            standard_icon = getattr(
                QStyle.StandardPixmap, icon
            )

            button.setIcon(
                self.style().standardIcon(standard_icon)
            )

            self.buttons.addButton(button, index)
            navigation.addWidget(button)

            if index == 0:
                button.setChecked(True)

        self.buttons.idClicked.connect(
            self.pages.setCurrentIndex
        )

        navigation.addStretch()

        suite = QLabel("RSC PANTHEON")
        suite.setObjectName("motto")
        navigation.addWidget(suite)

        version = QLabel(f"Version {__version__}")
        version.setObjectName("muted")
        navigation.addWidget(version)

        root.addWidget(sidebar)

        workspace = QWidget()
        content = QVBoxLayout(workspace)
        content.setContentsMargins(0, 0, 0, 0)
        content.setSpacing(0)

        header = QFrame()
        header.setObjectName("header")
        header.setFixedHeight(48)

        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(20, 0, 20, 0)

        header_layout.addWidget(
            QLabel("Cryptographic Analysis Workspace")
        )

        header_layout.addStretch()

        status = QLabel("LOCAL | OFFLINE")
        status.setObjectName("muted")
        header_layout.addWidget(status)

        content.addWidget(header)
        content.addWidget(self.pages, 1)

        footer = QLabel(
            "Routing · Switching · Cyber  |  "
            "Desarrollado por Eddy Infante M."
        )

        footer.setObjectName("footer")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setFixedHeight(32)

        content.addWidget(footer)
        root.addWidget(workspace, 1)



    # ANUBIS_CENTER_WINDOW

    def showEvent(self, event):
        super().showEvent(event)

        if self.isWindow():
            QTimer.singleShot(0, self.center_window)

    def center_window(self):
        screen = self.screen()
        if screen is None:
            return

        area = screen.availableGeometry()
        geometry = self.frameGeometry()
        geometry.moveCenter(area.center())
        self.move(geometry.topLeft())
