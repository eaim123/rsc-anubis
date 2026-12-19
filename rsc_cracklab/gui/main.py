from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import QSettings, QThread, QTimer, Qt
from PySide6.QtGui import QIcon, QPixmap

from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QPlainTextEdit,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from rsc_cracklab.core.hash_detector import detect_hash
from rsc_cracklab.core.hash_input import (
    HashInputError,
    load_hash_file,
    normalize_hashes,
)
from rsc_cracklab.core.hash_search import (
    HashSearchWorker,
    algorithm_from_detection,
    format_seconds,
)
from rsc_cracklab.core.archive_search_worker import (
    ArchiveSearchWorker,
)
from rsc_cracklab.core.wordlists import (
    WordlistError,
    prepare_rockyou,
)
from rsc_cracklab.targets.zip_archive import (
    ZipAnalysisError,
    analyze_zip,
)
from rsc_cracklab.gui.archive_dialog import (
    ArchiveDialog,
)
from rsc_cracklab.gui.pdf_dialog import (
    PdfDialog,
)
from rsc_cracklab.gui.office_dialog import (
    OfficeDialog,
)
from rsc_cracklab.version import __version__


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle(f"RSC Anubis v{__version__}")

        # Icono oficial de RSC CrackLab.
        icon_path = (
            Path(__file__).resolve().parent.parent
            / "assets"
            / "anubis.png"
        )

        if icon_path.is_file():
            self.setWindowIcon(
                QIcon(str(icon_path))
            )
        self.resize(1150, 740)

        # ANUBIS_THEME_V1
        theme_path = (
            Path(__file__).resolve().parent
            / "themes"
            / "anubis.qss"
        )

        if theme_path.is_file():
            self.setStyleSheet(
                theme_path.read_text(encoding="utf-8")
            )


        self.hash_file: Path | None = None
        self.wordlist_path: Path | None = None

        # Archivo protegido seleccionado.
        self.archive_path: Path | None = None
        self.archive_analysis = None

        # Preferencias persistentes de RSC CrackLab.
        self.settings = QSettings(
            "RSC",
            "CrackLab",
        )

        self.search_thread: QThread | None = None
        self.search_worker: HashSearchWorker | None = None

        # Búsqueda de archivos ZIP protegidos.
        self.archive_search_thread: QThread | None = None
        self.archive_search_worker: ArchiveSearchWorker | None = None
        self.archive_search_active = False

        # Estado lógico de la búsqueda.
        # No depende de si QThread todavía está cerrándose.
        self.search_active = False

        self.build_ui()
        self.prepare_default_wordlist()

    # ANUBIS_CENTER_WINDOW

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, self.center_window)

    def center_window(self):
        screen = self.screen()

        if screen is None:
            return

        area = screen.availableGeometry()
        geometry = self.frameGeometry()
        geometry.moveCenter(area.center())
        self.move(geometry.topLeft())

    def build_ui(self):

        # =====================================================
        # SCROLL PRINCIPAL
        # Mismo patrón utilizado por RSC WordForge.
        # =====================================================

        scroll = QScrollArea()

        # El contenido tendrá su tamaño vertical REAL.
        # Evitamos que QScrollArea lo comprima al tamaño
        # del viewport.
        scroll.setWidgetResizable(
            True
        )

        scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )

        scroll.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )

        scroll.setFrameShape(
            QFrame.Shape.NoFrame
        )

        content = QWidget()

        self.scroll_content = content

        scroll.setWidget(
            content
        )

        container = QWidget()
        container_layout = QVBoxLayout(container)
        container_layout.setContentsMargins(0, 0, 0, 0)
        container_layout.setSpacing(0)
        container_layout.addWidget(scroll, 1)

        self.setCentralWidget(container)

        # Guardamos referencia por si después la necesitamos.
        self.scroll = scroll


        root = QVBoxLayout(
            content
        )

        self.scroll_layout = root

        root.setContentsMargins(
            20,
            16,
            20,
            16,
        )

        root.setSpacing(
            8
        )


        title = QLabel("Hash Analyzer")
        title.setObjectName("pageTitle")

        subtitle = QLabel(
            "Análisis e identificación de hashes"
        )
        subtitle.setObjectName("muted")

        header = QGridLayout()
        header.setSpacing(0)

        heading = QVBoxLayout()
        heading.setSpacing(4)
        heading.addWidget(title)
        heading.addWidget(subtitle)

        header.addLayout(
            heading, 0, 0,
            Qt.AlignmentFlag.AlignVCenter
        )

        artwork = QLabel()
        artwork.setFixedSize(280, 110)
        artwork.setAlignment(Qt.AlignmentFlag.AlignCenter)

        image_path = (
            Path(__file__).resolve().parent.parent
            / "assets" / "anubis.png"
        )

        pixmap = QPixmap(str(image_path))

        if not pixmap.isNull():
            artwork.setPixmap(
                pixmap.scaled(
                    280, 110,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation
                )
            )

        header.addWidget(
            artwork, 0, 1,
            Qt.AlignmentFlag.AlignCenter
        )

        side_width = heading.sizeHint().width()

        header.setColumnMinimumWidth(0, side_width)
        header.setColumnMinimumWidth(2, side_width)

        header.setColumnStretch(0, 1)
        header.setColumnStretch(1, 0)
        header.setColumnStretch(2, 1)

        root.addLayout(header)

        #
        # ARCHIVO DE HASHES
        #
        section = QLabel("HASH INPUT")
        section.setObjectName("sectionTitle")
        root.addWidget(section)
        root.addWidget(QLabel("Archivo de hashes"))

        file_row = QHBoxLayout()

        self.file_edit = QLineEdit()
        self.file_edit.setReadOnly(True)
        self.file_edit.setPlaceholderText(
            "Seleccione un archivo de hashes..."
        )

        file_button = QPushButton(
            "Seleccionar archivo"
        )
        file_button.clicked.connect(
            self.select_hash_file
        )

        file_row.addWidget(self.file_edit, 1)
        file_row.addWidget(file_button)

        root.addLayout(file_row)

        #
        # HASH MANUAL
        #
        root.addWidget(
            QLabel("O escriba o pegue hashes")
        )

        self.hash_text = QPlainTextEdit()
        self.hash_text.setPlaceholderText(
            "Un hash por línea..."
        )
        self.hash_text.setMaximumHeight(75)

        root.addWidget(self.hash_text)

        #
        # BOTONES PRINCIPALES
        #
        buttons_row = QHBoxLayout()

        self.detect_button = QPushButton(
            "Analizar hashes"
        )
        self.detect_button.clicked.connect(
            self.analyze_hashes
        )

        self.search_button = QPushButton(
            "Buscar palabra"
        )
        self.search_button.clicked.connect(
            self.start_hash_search
        )

        self.stop_button = QPushButton(
            "Detener búsqueda"
        )
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(
            self.stop_hash_search
        )

        clear_button = QPushButton(
            "Limpiar todo"
        )
        clear_button.clicked.connect(
            self.clear_all
        )

        archive_button = QPushButton(
            "Archivos comprimidos"
        )
        archive_button.clicked.connect(
            self.open_archive_dialog
        )

        pdf_button = QPushButton(
            "Documentos protegidos"
        )
        pdf_button.clicked.connect(
            self.open_pdf_dialog
        )

        office_button = QPushButton(
            "Microsoft Office"
        )
        office_button.clicked.connect(
            self.open_office_dialog
        )

        about_button = QPushButton(
            "Acerca de"
        )
        about_button.clicked.connect(
            self.show_about
        )

        buttons_row.addWidget(
            self.detect_button
        )
        buttons_row.addWidget(
            self.search_button
        )
        buttons_row.addWidget(
            self.stop_button
        )
        buttons_row.addWidget(
            clear_button
        )

        buttons_row.addStretch()
        root.addLayout(buttons_row)

        tools_row = QHBoxLayout()
        tools_row.addWidget(archive_button)
        tools_row.addWidget(pdf_button)
        tools_row.addWidget(office_button)
        tools_row.addStretch()
        about_button.hide()

        root.addLayout(tools_row)

        #
        # TABLA DE RESULTADOS
        #
        section = QLabel("ANALYSIS RESULTS")
        section.setObjectName("sectionTitle")
        root.addWidget(section)

        self.table = QTableWidget()
        self.table.setObjectName("analysisTable")
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(28)
        self.table.setMinimumHeight(100)
        self.table.setMaximumHeight(120)
        self.table.setColumnCount(5)

        self.table.setHorizontalHeaderLabels(
            [
                "Hash",
                "Tipo",
                "Confianza",
                "Estado",
                "Detalles",
            ]
        )

        self.table.horizontalHeader().setStretchLastSection(
            True
        )

        root.addWidget(self.table)

        #
        # WORDLIST
        #
        section = QLabel("CONFIGURATION")
        section.setObjectName("sectionTitle")
        root.addWidget(section)
        root.addWidget(QLabel("Wordlist"))

        wordlist_row = QHBoxLayout()

        self.wordlist_edit = QLineEdit()
        self.wordlist_edit.setReadOnly(True)

        wordlist_button = QPushButton(
            "Cambiar wordlist"
        )
        wordlist_button.clicked.connect(
            self.select_wordlist
        )

        wordlist_row.addWidget(
            self.wordlist_edit,
            1,
        )

        wordlist_row.addWidget(
            wordlist_button
        )

        root.addLayout(wordlist_row)

        #
        # PERFIL DE RENDIMIENTO
        #
        performance_row = QHBoxLayout()

        performance_row.addWidget(
            QLabel("Perfil de rendimiento")
        )

        self.performance_combo = QComboBox()

        self.performance_combo.addItem(
            "Eco",
            "eco",
        )

        self.performance_combo.addItem(
            "Balanceado",
            "balanced",
        )

        self.performance_combo.addItem(
            "Máximo",
            "maximum",
        )

        # Recuperar el último perfil utilizado.
        saved_profile = self.settings.value(
            "performance_profile",
            "balanced",
        )

        saved_index = self.performance_combo.findData(
            saved_profile
        )

        if saved_index < 0:
            saved_index = 1

        self.performance_combo.setCurrentIndex(
            saved_index
        )

        self.performance_combo.currentIndexChanged.connect(
            self.save_performance_profile
        )

        self.performance_combo.setToolTip(
            "Eco: menor consumo de recursos.\n"
            "Balanceado: deja recursos disponibles "
            "para Kali y la interfaz.\n"
            "Máximo: utiliza todos los CPU disponibles."
        )

        performance_row.addWidget(
            self.performance_combo
        )

        performance_row.addStretch()

        root.addLayout(
            performance_row
        )

        #
        # PROGRESO
        #
        root.addWidget(
            QLabel("Progreso de búsqueda")
        )

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 10000)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat(
            "0.00 %"
        )

        root.addWidget(
            self.progress_bar
        )

        stats_layout = QGridLayout()

        #
        # Información del objetivo
        #
        stats_layout.addWidget(
            QLabel("Hash objetivo:"),
            0,
            0,
        )

        self.target_hash_label = QLabel(
            "-"
        )
        self.target_hash_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.target_hash_label.setStyleSheet(
            "font-family: monospace;"
        )

        stats_layout.addWidget(
            self.target_hash_label,
            0,
            1,
            1,
            3,
        )

        stats_layout.addWidget(
            QLabel("Algoritmo:"),
            1,
            0,
        )

        self.algorithm_label = QLabel(
            "-"
        )

        self.algorithm_label.setStyleSheet(
            "font-weight: bold;"
        )

        stats_layout.addWidget(
            self.algorithm_label,
            1,
            1,
        )

        stats_layout.addWidget(
            QLabel("Workers CPU:"),
            1,
            2,
        )

        self.workers_label = QLabel(
            "-"
        )

        self.workers_label.setStyleSheet(
            "font-weight: bold;"
        )

        stats_layout.addWidget(
            self.workers_label,
            1,
            3,
        )

        stats_layout.addWidget(
            QLabel("CPU disponibles:"),
            2,
            0,
        )

        self.cpu_total_label = QLabel(
            "-"
        )

        stats_layout.addWidget(
            self.cpu_total_label,
            2,
            1,
        )

        stats_layout.addWidget(
            QLabel("Lote:"),
            2,
            2,
        )

        self.batch_size_label = QLabel(
            "-"
        )

        stats_layout.addWidget(
            self.batch_size_label,
            2,
            3,
        )

        stats_layout.addWidget(
            QLabel("Estado:"),
            3,
            0,
        )

        self.search_status_label = QLabel(
            "Listo"
        )

        stats_layout.addWidget(
            self.search_status_label,
            3,
            1,
        )

        stats_layout.addWidget(
            QLabel("Candidato actual:"),
            4,
            0,
        )

        self.current_candidate_label = QLabel(
            "-"
        )

        stats_layout.addWidget(
            self.current_candidate_label,
            4,
            1,
        )

        stats_layout.addWidget(
            QLabel("Revisados:"),
            5,
            0,
        )

        self.checked_label = QLabel(
            "0"
        )

        stats_layout.addWidget(
            self.checked_label,
            5,
            1,
        )

        stats_layout.addWidget(
            QLabel("Total:"),
            6,
            0,
        )

        self.total_label = QLabel(
            "-"
        )

        stats_layout.addWidget(
            self.total_label,
            6,
            1,
        )

        stats_layout.addWidget(
            QLabel("Velocidad:"),
            3,
            2,
        )

        self.speed_label = QLabel(
            "0 hashes/s"
        )

        stats_layout.addWidget(
            self.speed_label,
            3,
            3,
        )

        stats_layout.addWidget(
            QLabel("Tiempo transcurrido:"),
            4,
            2,
        )

        self.elapsed_label = QLabel(
            "00:00:00"
        )

        stats_layout.addWidget(
            self.elapsed_label,
            4,
            3,
        )

        stats_layout.addWidget(
            QLabel("Tiempo restante:"),
            5,
            2,
        )

        self.eta_label = QLabel(
            "--:--:--"
        )

        stats_layout.addWidget(
            self.eta_label,
            5,
            3,
        )

        stats_layout.addWidget(
            QLabel("Resultado:"),
            6,
            2,
        )

        self.result_label = QLabel(
            "-"
        )

        self.result_label.setStyleSheet(
            "font-weight: bold;"
        )

        stats_layout.addWidget(
            self.result_label,
            6,
            3,
        )

        root.addLayout(
            stats_layout
        )

        #
        # ESTADO / LOG
        #
        root.addWidget(
            QLabel("Registro")
        )

        self.status_box = QPlainTextEdit()
        self.status_box.setReadOnly(True)
        self.status_box.setMaximumHeight(100)

        root.addWidget(
            self.status_box
        )

        #
        # -------------------------------------------------
        # FOOTER
        # Mismo patrón utilizado por RSC WordForge.
        # -------------------------------------------------

        self.footer = QLabel(
            "Routing • Switching • Cyber    |    "
            "Desarrollado por Eddy Infante M"
        )

        footer = self.footer

        footer.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        footer.setObjectName(
            "footer"
        )

        footer.setFixedHeight(
            46
        )

        footer.setStyleSheet(
            """
            QLabel#footer {
                color: #8495a8;
                background-color: #101925;
                border-top: 1px solid #263345;
                font-size: 12px;
                font-weight: 500;
                padding-left: 12px;
                padding-right: 12px;
            }
            """
        )

        footer.setFixedHeight(32)
        container_layout.addWidget(footer)

        # El tamaño final del contenido se recalcula cuando
        # Qt ya terminó de construir todos los widgets.
        QTimer.singleShot(
            0,
            self.update_scroll_range,
        )



    def update_scroll_range(self):
        if not hasattr(self, "scroll_content"):
            return

        if not hasattr(self, "scroll_layout"):
            return

        if not hasattr(self, "scroll"):
            return

        #
        # Qt ya nos confirmó que sizeHint() contiene
        # la altura REAL necesaria para todos los widgets.
        #
        self.scroll_layout.invalidate()
        self.scroll_layout.activate()

        required_height = (
            self.scroll_layout.sizeHint().height()
        )

        #
        # Añadimos un pequeño margen inferior para que el
        # footer no quede pegado al borde de la ventana.
        #
        # Margen de seguridad inferior adicional.
        # El footer debe poder desplazarse por completo
        # dentro de la zona visible.
        required_height += 40

        #
        # IMPORTANTE:
        # QScrollArea puede ensanchar el contenido, pero NO
        # debe comprimirlo por debajo de la altura real
        # solicitada por el layout.
        #
        self.scroll_content.setMinimumHeight(
            required_height
        )

        self.scroll_content.updateGeometry()

        self.scroll.widget().updateGeometry()

    def resizeEvent(self, event):
        super().resizeEvent(event)

        QTimer.singleShot(
            50,
            self.update_scroll_range,
        )

    def open_archive_dialog(self):
        dialog = ArchiveDialog(
            self,
            wordlist_path=self.wordlist_path,
            performance_profile=(
                self.performance_combo.currentData()
            ),
        )

        dialog.exec()

    def open_pdf_dialog(self):
        dialog = PdfDialog(
            self,
            wordlist_path=self.wordlist_path,
            performance_profile=(
                self.performance_combo.currentData()
            ),
        )

        dialog.exec()

    def open_office_dialog(self):
        dialog = OfficeDialog(
            self,
            wordlist_path=self.wordlist_path,
            performance_profile=(
                self.performance_combo.currentData()
            ),
        )

        dialog.exec()

    def show_about(self):
        QMessageBox.about(
            self,
            "Acerca de RSC CrackLab",
            (
                f"<h2>RSC CrackLab</h2>"
                f"<p><b>Versión {__version__}</b></p>"
                "<p>"
                "Herramienta educativa para auditoría local "
                "de hashes mediante wordlists."
                "</p>"
                "<p>"
                "<b>Routing • Switching • Cyber</b><br>"
                "Y mucho más!!"
                "</p>"
                "<p>"
                "Desarrollado por Eddy Infante M"
                "</p>"
                "<hr>"
                "<p>"
                "RSC CrackLab está diseñado para prácticas "
                "controladas, laboratorios de ciberseguridad "
                "y aprendizaje."
                "</p>"
            ),
        )

    def save_performance_profile(self):
        if not hasattr(self, "performance_combo"):
            return

        profile = self.performance_combo.currentData()

        if profile:
            self.settings.setValue(
                "performance_profile",
                profile,
            )

            self.settings.sync()

    def log(self, message: str):
        self.status_box.appendPlainText(
            message
        )

    def prepare_default_wordlist(self):
        try:
            self.wordlist_path = prepare_rockyou(
                self.log
            )

            self.wordlist_edit.setText(
                str(self.wordlist_path)
            )

        except WordlistError as exc:
            self.log(str(exc))

            QMessageBox.warning(
                self,
                "Wordlist no disponible",
                str(exc),
            )

    def select_hash_file(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar archivo de hashes",
            str(Path.home()),
            "Archivos de texto (*.txt);;"
            "Todos los archivos (*)",
        )

        if filename:
            self.hash_file = Path(
                filename
            )

            self.file_edit.setText(
                filename
            )

            self.log(
                f"Archivo seleccionado: "
                f"{filename}"
            )

    def select_wordlist(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar wordlist",
            str(Path.home()),
            "Archivos de texto (*.txt);;"
            "Todos los archivos (*)",
        )

        if filename:
            self.wordlist_path = Path(
                filename
            )

            self.wordlist_edit.setText(
                filename
            )

            self.log(
                f"Wordlist seleccionada: "
                f"{filename}"
            )

    def get_hashes(self) -> list[str]:
        hashes = normalize_hashes(
            self.hash_text.toPlainText()
        )

        if self.hash_file:
            hashes.extend(
                load_hash_file(
                    self.hash_file
                )
            )

        return list(
            dict.fromkeys(hashes)
        )

    def clear_search_stats(self):
        self.target_hash_label.setText(
            "-"
        )

        self.algorithm_label.setText(
            "-"
        )

        self.workers_label.setText(
            "-"
        )

        self.cpu_total_label.setText(
            "-"
        )

        self.batch_size_label.setText(
            "-"
        )

        self.progress_bar.setValue(0)
        self.progress_bar.setFormat(
            "0.00 %"
        )

        self.search_status_label.setText(
            "Listo"
        )

        self.current_candidate_label.setText(
            "-"
        )

        self.checked_label.setText(
            "0"
        )

        self.total_label.setText(
            "-"
        )

        self.speed_label.setText(
            "0 hashes/s"
        )

        self.elapsed_label.setText(
            "00:00:00"
        )

        self.eta_label.setText(
            "--:--:--"
        )

        self.result_label.setText(
            "-"
        )

    def select_archive_file(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar archivo ZIP",
            str(Path.home()),
            "Archivos ZIP (*.zip);;Todos los archivos (*)",
        )

        if not filename:
            return

        self.archive_path = Path(
            filename
        )

        self.archive_analysis = None

        self.archive_edit.setText(
            str(self.archive_path)
        )

        self.archive_format_label.setText(
            "ZIP"
        )

        self.archive_encryption_label.setText(
            "Sin analizar"
        )

        self.archive_entries_label.setText(
            "-"
        )

        self.archive_encrypted_entries_label.setText(
            "-"
        )

        self.archive_search_button.setEnabled(
            False
        )

        self.log(
            f"Archivo ZIP seleccionado: "
            f"{self.archive_path}"
        )

    def analyze_archive(self):
        if not self.archive_path:
            QMessageBox.warning(
                self,
                "Sin archivo",
                "Debe seleccionar un archivo ZIP.",
            )
            return

        try:
            analysis = analyze_zip(
                self.archive_path
            )

        except ZipAnalysisError as exc:
            self.archive_analysis = None

            self.archive_search_button.setEnabled(
                False
            )

            QMessageBox.critical(
                self,
                "Error analizando ZIP",
                str(exc),
            )
            return

        self.archive_analysis = analysis

        self.archive_format_label.setText(
            "ZIP"
        )

        self.archive_encryption_label.setText(
            analysis.encryption_type
        )

        self.archive_entries_label.setText(
            str(
                analysis.entry_count
            )
        )

        self.archive_encrypted_entries_label.setText(
            str(
                analysis.encrypted_entry_count
            )
        )

        supported = (
            analysis.encrypted
            and analysis.encryption_type
            == "ZipCrypto probable"
        )

        self.archive_search_button.setEnabled(
            supported
        )

        self.log(
            "--------------------------------"
        )

        self.log(
            f"ZIP analizado: "
            f"{self.archive_path}"
        )

        self.log(
            f"Cifrado: "
            f"{analysis.encryption_type}"
        )

        self.log(
            f"Entradas: "
            f"{analysis.entry_count}"
        )

        self.log(
            f"Entradas cifradas: "
            f"{analysis.encrypted_entry_count}"
        )

        if not analysis.encrypted:
            self.log(
                "El archivo ZIP no está cifrado."
            )

            QMessageBox.information(
                self,
                "ZIP sin contraseña",
                "El archivo ZIP no contiene "
                "entradas cifradas.",
            )

        elif not supported:
            self.log(
                "El cifrado fue detectado, pero "
                "todavía no está soportado por "
                "el motor de búsqueda."
            )

            QMessageBox.information(
                self,
                "Cifrado no soportado",
                "RSC CrackLab detectó:\n\n"
                f"{analysis.encryption_type}\n\n"
                "Esta versión permite búsqueda "
                "sobre ZIP con ZipCrypto.",
            )

        else:
            self.log(
                "ZIP compatible con el motor "
                "actual de CrackLab."
            )

            QMessageBox.information(
                self,
                "ZIP analizado",
                "Archivo ZIP compatible.\n\n"
                f"Cifrado: "
                f"{analysis.encryption_type}\n"
                f"Entradas: "
                f"{analysis.entry_count}\n"
                f"Entradas cifradas: "
                f"{analysis.encrypted_entry_count}",
            )

    def start_archive_search(self):
        if self.archive_search_active:
            QMessageBox.warning(
                self,
                "Búsqueda activa",
                "Ya existe una búsqueda ZIP en ejecución.",
            )
            return

        if self.search_active:
            QMessageBox.warning(
                self,
                "Búsqueda activa",
                "Hay una búsqueda de hash en ejecución.",
            )
            return

        if (
            self.archive_search_thread
            and self.archive_search_thread.isRunning()
        ):
            QMessageBox.warning(
                self,
                "Búsqueda activa",
                "El hilo de búsqueda ZIP todavía está finalizando.",
            )
            return

        if not self.archive_path:
            QMessageBox.warning(
                self,
                "Sin archivo ZIP",
                "Debe seleccionar un archivo ZIP.",
            )
            return

        if not self.archive_analysis:
            QMessageBox.warning(
                self,
                "ZIP sin analizar",
                "Debe analizar el archivo antes de buscar.",
            )
            return

        if not self.archive_analysis.encrypted:
            QMessageBox.information(
                self,
                "ZIP sin contraseña",
                "El archivo ZIP no contiene entradas cifradas.",
            )
            return

        if (
            self.archive_analysis.encryption_type
            != "ZipCrypto probable"
        ):
            QMessageBox.warning(
                self,
                "Cifrado no soportado",
                "Esta versión permite búsqueda sobre "
                "archivos ZIP con ZipCrypto.",
            )
            return

        if not self.wordlist_path:
            QMessageBox.warning(
                self,
                "Sin wordlist",
                "Debe seleccionar una wordlist.",
            )
            return

        if not self.wordlist_path.is_file():
            QMessageBox.warning(
                self,
                "Wordlist no encontrada",
                "La wordlist seleccionada no existe.",
            )
            return

        self.clear_search_stats()

        self.archive_search_active = True

        self.target_hash_label.setText(
            str(self.archive_path)
        )

        self.algorithm_label.setText(
            "ZIP / ZipCrypto"
        )

        self.search_status_label.setText(
            "Preparando búsqueda ZIP..."
        )

        self.result_label.setText(
            "Buscando..."
        )

        self.current_candidate_label.setText(
            "-"
        )

        self.archive_search_button.setEnabled(
            False
        )

        self.archive_analyze_button.setEnabled(
            False
        )

        self.archive_select_button.setEnabled(
            False
        )

        self.search_button.setEnabled(
            False
        )

        self.detect_button.setEnabled(
            False
        )

        self.stop_button.setEnabled(
            True
        )

        self.log(
            "--------------------------------"
        )

        self.log(
            f"Búsqueda ZIP: {self.archive_path}"
        )

        self.log(
            f"Cifrado: "
            f"{self.archive_analysis.encryption_type}"
        )

        self.log(
            f"Wordlist: {self.wordlist_path}"
        )

        self.archive_search_thread = QThread()

        self.archive_search_worker = ArchiveSearchWorker(
            archive_path=self.archive_path,
            wordlist_path=self.wordlist_path,
            performance_profile=(
                self.performance_combo.currentData()
            ),
        )

        self.archive_search_worker.moveToThread(
            self.archive_search_thread
        )

        self.archive_search_thread.started.connect(
            self.archive_search_worker.run
        )

        self.archive_search_worker.status.connect(
            self.update_search_status
        )

        self.archive_search_worker.progress.connect(
            self.update_archive_search_progress
        )

        self.archive_search_worker.finished.connect(
            self.archive_search_finished
        )

        self.archive_search_worker.error.connect(
            self.archive_search_error
        )

        self.archive_search_worker.finished.connect(
            self.archive_search_thread.quit
        )

        self.archive_search_worker.error.connect(
            self.archive_search_thread.quit
        )

        self.archive_search_thread.finished.connect(
            self.archive_search_thread_finished
        )

        self.archive_search_thread.finished.connect(
            self.archive_search_thread.deleteLater
        )

        self.archive_search_thread.start()

    def update_archive_search_progress(
        self,
        data: dict,
    ):
        checked = int(
            data.get(
                "checked",
                0,
            )
        )

        total = int(
            data.get(
                "total",
                0,
            )
        )

        percent = float(
            data.get(
                "percent",
                0.0,
            )
        )

        speed = float(
            data.get(
                "speed",
                0.0,
            )
        )

        elapsed = float(
            data.get(
                "elapsed",
                0.0,
            )
        )

        eta = data.get(
            "eta"
        )

        candidate = str(
            data.get(
                "candidate",
                "",
            )
        )

        self.progress_bar.setValue(
            int(percent * 100)
        )

        self.progress_bar.setFormat(
            f"{percent:.2f} %"
        )

        self.checked_label.setText(
            f"{checked:,}"
        )

        self.total_label.setText(
            f"{total:,}"
        )

        self.speed_label.setText(
            f"{speed:,.0f} cand/s"
        )

        self.elapsed_label.setText(
            format_seconds(
                elapsed
            )
        )

        self.eta_label.setText(
            format_seconds(
                eta
            )
        )

        self.current_candidate_label.setText(
            candidate
        )

    def archive_search_finished(
        self,
        data: dict,
    ):
        self.archive_search_active = False

        status = data.get(
            "status"
        )

        checked = int(
            data.get(
                "checked",
                0,
            )
        )

        total = int(
            data.get(
                "total",
                0,
            )
        )

        elapsed = float(
            data.get(
                "elapsed",
                0.0,
            )
        )

        speed = float(
            data.get(
                "speed",
                0.0,
            )
        )

        self.checked_label.setText(
            f"{checked:,}"
        )

        self.total_label.setText(
            f"{total:,}"
        )

        self.elapsed_label.setText(
            format_seconds(
                elapsed
            )
        )

        self.speed_label.setText(
            f"{speed:,.0f} cand/s"
        )

        self.eta_label.setText(
            "00:00:00"
        )

        if status == "found":
            word = str(
                data.get(
                    "word",
                    ""
                )
            )

            percent = (
                checked / total * 100
                if total
                else 100.0
            )

            self.progress_bar.setValue(
                int(percent * 100)
            )

            self.progress_bar.setFormat(
                f"{percent:.2f} %"
            )

            self.search_status_label.setText(
                "Contraseña ZIP encontrada"
            )

            self.current_candidate_label.setText(
                word
            )

            self.result_label.setText(
                f"✓ {word}"
            )

            self.result_label.setStyleSheet(
                "font-weight: bold; "
                "font-size: 16px; "
                "color: #00c853;"
            )

            self.log(
                "CONTRASEÑA ZIP ENCONTRADA"
            )

            self.log(
                f"Contraseña: {word}"
            )

            self.log(
                f"Revisados: {checked:,}"
            )

            self.log(
                f"Tiempo: {elapsed:.3f} segundos"
            )

            QMessageBox.information(
                self,
                "Contraseña encontrada",
                "Contraseña ZIP encontrada:\n\n"
                f"{word}\n\n"
                f"Candidatos revisados: {checked:,}\n"
                f"Tiempo: {elapsed:.3f} segundos",
            )

        elif status == "stopped":
            self.search_status_label.setText(
                "Búsqueda ZIP detenida"
            )

            self.result_label.setText(
                "Detenida"
            )

            self.log(
                "Búsqueda ZIP detenida."
            )

        else:
            self.progress_bar.setValue(
                10000
            )

            self.progress_bar.setFormat(
                "100.00 %"
            )

            self.search_status_label.setText(
                "Sin coincidencia"
            )

            self.result_label.setText(
                "No encontrada"
            )

            self.log(
                "Wordlist completada."
            )

            self.log(
                "No se encontró la contraseña ZIP."
            )

        self.finish_search_ui()

        self.archive_analyze_button.setEnabled(
            True
        )

        self.archive_select_button.setEnabled(
            True
        )

        if (
            self.archive_analysis
            and self.archive_analysis.encrypted
            and self.archive_analysis.encryption_type
            == "ZipCrypto probable"
        ):
            self.archive_search_button.setEnabled(
                True
            )

    def archive_search_error(
        self,
        message: str,
    ):
        self.archive_search_active = False

        self.search_status_label.setText(
            "Error ZIP"
        )

        self.result_label.setText(
            "Error"
        )

        self.log(
            f"ERROR ZIP: {message}"
        )

        self.finish_search_ui()

        self.archive_analyze_button.setEnabled(
            True
        )

        self.archive_select_button.setEnabled(
            True
        )

        if self.archive_analysis:
            self.archive_search_button.setEnabled(
                True
            )

        QMessageBox.critical(
            self,
            "Error de búsqueda ZIP",
            message,
        )

    def archive_search_thread_finished(self):
        self.archive_search_worker = None
        self.archive_search_thread = None

    def clear_all(self):
        if self.archive_search_active:
            QMessageBox.warning(
                self,
                "Búsqueda activa",
                "Detenga la búsqueda ZIP antes de limpiar.",
            )
            return

        if self.search_active:
            QMessageBox.warning(
                self,
                "Búsqueda activa",
                "Detenga la búsqueda antes "
                "de limpiar.",
            )
            return

        self.hash_file = None

        self.file_edit.clear()
        self.hash_text.clear()

        self.table.clearContents()
        self.table.setRowCount(0)

        self.status_box.clear()

        self.clear_search_stats()

        if self.wordlist_path:
            self.log(
                f"Wordlist lista: "
                f"{self.wordlist_path}"
            )

        self.hash_text.setFocus()

    def analyze_hashes(self):
        try:
            hashes = self.get_hashes()

        except HashInputError as exc:
            QMessageBox.critical(
                self,
                "Error",
                str(exc),
            )
            return

        if not hashes:
            QMessageBox.warning(
                self,
                "Sin hashes",
                "Debe escribir hashes o "
                "seleccionar un archivo.",
            )
            return

        self.table.setRowCount(0)

        for value in hashes:
            detection = detect_hash(
                value
            )

            row = self.table.rowCount()
            self.table.insertRow(row)

            self.table.setItem(
                row,
                0,
                QTableWidgetItem(
                    detection.original
                ),
            )

            self.table.setItem(
                row,
                1,
                QTableWidgetItem(
                    detection.hash_type
                ),
            )

            self.table.setItem(
                row,
                2,
                QTableWidgetItem(
                    detection.confidence
                ),
            )

            self.table.setItem(
                row,
                3,
                QTableWidgetItem(
                    detection.status
                ),
            )

            self.table.setItem(
                row,
                4,
                QTableWidgetItem(
                    detection.details
                ),
            )

        self.table.resizeColumnsToContents()

        self.log(
            f"Hashes analizados: "
            f"{len(hashes)}"
        )

    def start_hash_search(self):
        if self.search_active:
            QMessageBox.warning(
                self,
                "Búsqueda activa",
                "Ya existe una búsqueda "
                "en ejecución.",
            )
            return

        try:
            hashes = self.get_hashes()

        except HashInputError as exc:
            QMessageBox.critical(
                self,
                "Error",
                str(exc),
            )
            return

        if not hashes:
            QMessageBox.warning(
                self,
                "Sin hash",
                "Debe introducir un hash.",
            )
            return

        if len(hashes) != 1:
            QMessageBox.warning(
                self,
                "Un hash por búsqueda",
                "Por ahora la búsqueda "
                "individual trabaja con "
                "un solo hash.",
            )
            return

        if not self.wordlist_path:
            QMessageBox.warning(
                self,
                "Sin wordlist",
                "Debe seleccionar una "
                "wordlist.",
            )
            return

        if not self.wordlist_path.is_file():
            QMessageBox.warning(
                self,
                "Wordlist no encontrada",
                "La wordlist seleccionada "
                "no existe.",
            )
            return

        target_hash = hashes[0]

        detection = detect_hash(
            target_hash
        )

        algorithm = algorithm_from_detection(
            detection.hash_type
        )

        if algorithm is None:
            QMessageBox.warning(
                self,
                "Algoritmo no soportado",
                "La búsqueda actual soporta:\n\n"
                "MD5\n"
                "SHA-1\n"
                "SHA-224\n"
                "SHA-256\n"
                "SHA-384\n"
                "SHA-512\n\n"
                f"Tipo detectado: "
                f"{detection.hash_type}",
            )
            return

        self.clear_search_stats()

        self.target_hash_label.setText(
            target_hash
        )

        self.algorithm_label.setText(
            algorithm.upper()
        )

        self.search_status_label.setText(
            "Preparando..."
        )

        self.result_label.setText(
            "Buscando..."
        )

        self.search_button.setEnabled(
            False
        )

        self.detect_button.setEnabled(
            False
        )

        self.stop_button.setEnabled(
            True
        )

        self.log(
            "--------------------------------"
        )

        self.log(
            f"Hash objetivo: {target_hash}"
        )

        self.log(
            f"Algoritmo: {algorithm.upper()}"
        )

        self.log(
            f"Wordlist: {self.wordlist_path}"
        )

        self.search_active = True

        self.search_thread = QThread()

        self.search_worker = HashSearchWorker(
target_hash=target_hash,
            algorithm=algorithm,
            wordlist_path=self.wordlist_path,
            performance_profile=self.performance_combo.currentData(),
        )

        self.search_worker.moveToThread(
            self.search_thread
        )

        self.search_thread.started.connect(
            self.search_worker.run
        )

        self.search_worker.progress.connect(
            self.update_search_progress
        )

        self.search_worker.status.connect(
            self.update_search_status
        )

        self.search_worker.finished.connect(
            self.search_finished
        )

        self.search_worker.error.connect(
            self.search_error
        )

        self.search_worker.finished.connect(
            self.search_thread.quit
        )

        self.search_worker.error.connect(
            self.search_thread.quit
        )

        self.search_thread.finished.connect(
            self.search_thread_finished
        )

        self.search_thread.finished.connect(
            self.search_thread.deleteLater
        )

        self.search_thread.start()

    def stop_hash_search(self):
        # -------------------------------------------------
        # BÚSQUEDA DE CONTRASEÑA ZIP
        # -------------------------------------------------
        if (
            self.archive_search_active
            and self.archive_search_worker
        ):
            self.search_status_label.setText(
                "Deteniendo..."
            )

            self.log(
                "Solicitud de detención ZIP enviada."
            )

            self.archive_search_worker.stop()

            self.stop_button.setEnabled(
                False
            )

            return

        # -------------------------------------------------
        # BÚSQUEDA NORMAL DE HASH
        # -------------------------------------------------
        if self.search_worker:
            self.search_status_label.setText(
                "Deteniendo..."
            )

            self.log(
                "Solicitud de detención enviada."
            )

            self.search_worker.stop()

            self.stop_button.setEnabled(
                False
            )

    def update_search_status(
        self,
        message: str,
    ):
        self.search_status_label.setText(
            message
        )

        self.log(
            message
        )

    def update_search_progress(
        self,
        data: dict,
    ):
        checked = data.get(
            "checked",
            0,
        )

        total = data.get(
            "total",
            0,
        )

        percent = data.get(
            "percent",
            0.0,
        )

        speed = data.get(
            "speed",
            0.0,
        )

        elapsed = data.get(
            "elapsed",
            0.0,
        )

        eta = data.get(
            "eta"
        )

        candidate = data.get(
            "candidate",
            ""
        )

        workers = data.get(
            "workers",
            "-"
        )

        cpu_total = data.get(
            "cpu_total",
            "-"
        )

        batch_size = data.get(
            "batch_size",
            "-"
        )

        self.workers_label.setText(
            str(workers)
        )

        self.cpu_total_label.setText(
            str(cpu_total)
        )

        if isinstance(batch_size, int):
            self.batch_size_label.setText(
                f"{batch_size:,}"
            )
        else:
            self.batch_size_label.setText(
                str(batch_size)
            )

        progress_value = int(
            percent * 100
        )

        self.progress_bar.setValue(
            progress_value
        )

        self.progress_bar.setFormat(
            f"{percent:.2f} %"
        )

        self.search_status_label.setText(
            "Buscando..."
        )

        self.current_candidate_label.setText(
            candidate
        )

        self.checked_label.setText(
            f"{checked:,}"
        )

        self.total_label.setText(
            f"{total:,}"
        )

        self.speed_label.setText(
            f"{speed:,.0f} hashes/s"
        )

        self.elapsed_label.setText(
            format_seconds(
                elapsed
            )
        )

        self.eta_label.setText(
            format_seconds(
                eta
            )
        )

    def search_finished(
        self,
        data: dict,
    ):
        # El trabajo ya terminó aunque QThread tarde unos
        # milisegundos más en cerrar.
        self.search_active = False

        status = data.get(
            "status"
        )

        checked = data.get(
            "checked",
            0,
        )

        total = data.get(
            "total",
            0,
        )

        elapsed = data.get(
            "elapsed",
            0.0,
        )

        speed = data.get(
            "speed",
            0.0,
        )

        workers = data.get(
            "workers",
            "-"
        )

        cpu_total = data.get(
            "cpu_total",
            "-"
        )

        batch_size = data.get(
            "batch_size",
            "-"
        )

        self.workers_label.setText(
            str(workers)
        )

        self.cpu_total_label.setText(
            str(cpu_total)
        )

        if isinstance(batch_size, int):
            self.batch_size_label.setText(
                f"{batch_size:,}"
            )
        else:
            self.batch_size_label.setText(
                str(batch_size)
            )

        self.checked_label.setText(
            f"{checked:,}"
        )

        if total:
            self.total_label.setText(
                f"{total:,}"
            )

        self.elapsed_label.setText(
            format_seconds(
                elapsed
            )
        )

        self.speed_label.setText(
            f"{speed:,.0f} hashes/s"
        )

        self.eta_label.setText(
            "00:00:00"
        )

        if status == "found":
            word = data.get(
                "word",
                ""
            )

            percent = (
                checked / total * 100
                if total
                else 100.0
            )

            self.progress_bar.setValue(
                int(percent * 100)
            )

            self.progress_bar.setFormat(
                f"{percent:.2f} %"
            )

            self.search_status_label.setText(
                "Coincidencia encontrada"
            )

            self.current_candidate_label.setText(
                word
            )

            self.result_label.setText(
                f"✓ {word}"
            )

            self.result_label.setStyleSheet(
                "font-weight: bold; "
                "font-size: 16px; "
                "color: #00c853;"
            )

            self.log(
                "COINCIDENCIA ENCONTRADA"
            )

            self.log(
                f"Palabra: {word}"
            )

            self.log(
                f"Revisados: {checked:,}"
            )

            self.log(
                f"Tiempo: "
                f"{elapsed:.3f} segundos"
            )

            QMessageBox.information(
                self,
                "Coincidencia encontrada",
                f"Palabra encontrada:\n\n"
                f"{word}\n\n"
                f"Candidatos revisados: "
                f"{checked:,}\n"
                f"Tiempo: "
                f"{elapsed:.3f} segundos",
            )

        elif status == "stopped":
            self.search_status_label.setText(
                "Búsqueda detenida"
            )

            self.result_label.setText(
                "Detenida"
            )

            self.result_label.setStyleSheet(
                "font-weight: bold;"
            )

            self.log(
                "Búsqueda detenida por "
                "el usuario."
            )

        else:
            self.progress_bar.setValue(
                10000
            )

            self.progress_bar.setFormat(
                "100.00 %"
            )

            self.search_status_label.setText(
                "Finalizada"
            )

            self.result_label.setText(
                "Sin coincidencia"
            )

            self.result_label.setStyleSheet(
                "font-weight: bold;"
            )

            self.log(
                "Wordlist completada."
            )

            self.log(
                "No se encontró una "
                "coincidencia."
            )

        self.finish_search_ui()

    def search_error(
        self,
        message: str,
    ):
        self.search_active = False

        self.search_status_label.setText(
            "Error"
        )

        self.result_label.setText(
            "Error"
        )

        self.log(
            f"ERROR: {message}"
        )

        QMessageBox.critical(
            self,
            "Error de búsqueda",
            message,
        )

        self.finish_search_ui()

    def finish_search_ui(self):
        self.search_button.setEnabled(
            True
        )

        self.detect_button.setEnabled(
            True
        )

        self.stop_button.setEnabled(
            False
        )

    def search_thread_finished(self):
        # Limpieza final de referencias cuando Qt confirma
        # que el hilo ya terminó.
        self.search_worker = None
        self.search_thread = None

    def closeEvent(
        self,
        event,
    ):
        if (
            self.archive_search_thread
            and self.archive_search_thread.isRunning()
        ):
            if self.archive_search_worker:
                self.archive_search_worker.stop()

            self.archive_search_thread.quit()
            self.archive_search_thread.wait(
                3000
            )

        if (
            self.search_thread
            and self.search_thread.isRunning()
        ):
            if self.search_worker:
                self.search_worker.stop()

            self.search_thread.quit()
            self.search_thread.wait(
                3000
            )

        event.accept()


def main():
    app = QApplication(
        sys.argv
    )

    app.setStyle(
        "Fusion"
    )

    window = MainWindow()
    window.show()

    sys.exit(
        app.exec()
    )


if __name__ == "__main__":
    main()
