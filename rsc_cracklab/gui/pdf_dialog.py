from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThread
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
)

from rsc_cracklab.core.hash_search import (
    format_seconds,
)
from rsc_cracklab.core.pdf_search_worker import (
    PdfSearchWorker,
)
from rsc_cracklab.targets.pdf_document import (
    PdfAnalysisError,
    analyze_pdf,
)


class PdfDialog(QDialog):
    def __init__(
        self,
        parent=None,
        wordlist_path: Path | None = None,
        performance_profile: str = "balanced",
    ):
        super().__init__(parent)

        self.setWindowTitle(
            "RSC CrackLab - Documentos protegidos"
        )

        self.resize(
            850,
            680,
        )

        self.setModal(
            True
        )

        self.pdf_path: Path | None = None
        self.pdf_analysis = None

        self.wordlist_path = (
            Path(wordlist_path)
            if wordlist_path
            else None
        )

        self.search_thread: QThread | None = None
        self.search_worker: PdfSearchWorker | None = None
        self.search_active = False

        self.build_ui(
            performance_profile
        )

    def build_ui(
        self,
        performance_profile: str,
    ):
        root = QVBoxLayout(
            self
        )

        root.setContentsMargins(
            24,
            24,
            24,
            24,
        )

        root.setSpacing(
            14
        )

        title = QLabel(
            "Documentos protegidos"
        )

        title.setStyleSheet(
            "font-size: 24px; "
            "font-weight: bold;"
        )

        subtitle = QLabel(
            "Análisis y búsqueda de contraseñas "
            "en documentos PDF protegidos"
        )

        root.addWidget(
            title
        )

        root.addWidget(
            subtitle
        )

        #
        # PDF
        #
        root.addWidget(
            QLabel("Documento PDF")
        )

        file_row = QHBoxLayout()

        self.pdf_edit = QLineEdit()
        self.pdf_edit.setReadOnly(
            True
        )

        self.pdf_edit.setPlaceholderText(
            "Seleccione un archivo PDF..."
        )

        select_button = QPushButton(
            "Seleccionar archivo"
        )

        select_button.clicked.connect(
            self.select_pdf
        )

        file_row.addWidget(
            self.pdf_edit,
            1,
        )

        file_row.addWidget(
            select_button
        )

        root.addLayout(
            file_row
        )

        #
        # INFORMACIÓN
        #
        info = QGridLayout()

        info.addWidget(
            QLabel("Formato:"),
            0,
            0,
        )

        self.format_label = QLabel(
            "-"
        )

        info.addWidget(
            self.format_label,
            0,
            1,
        )

        info.addWidget(
            QLabel("Versión:"),
            0,
            2,
        )

        self.version_label = QLabel(
            "-"
        )

        info.addWidget(
            self.version_label,
            0,
            3,
        )

        info.addWidget(
            QLabel("Cifrado:"),
            1,
            0,
        )

        self.encryption_label = QLabel(
            "-"
        )

        info.addWidget(
            self.encryption_label,
            1,
            1,
        )

        info.addWidget(
            QLabel("Security Handler:"),
            1,
            2,
        )

        self.handler_label = QLabel(
            "-"
        )

        info.addWidget(
            self.handler_label,
            1,
            3,
        )

        info.addWidget(
            QLabel("Revisión:"),
            2,
            0,
        )

        self.revision_label = QLabel(
            "-"
        )

        info.addWidget(
            self.revision_label,
            2,
            1,
        )

        info.addWidget(
            QLabel("Clave:"),
            2,
            2,
        )

        self.key_length_label = QLabel(
            "-"
        )

        info.addWidget(
            self.key_length_label,
            2,
            3,
        )

        root.addLayout(
            info
        )

        #
        # WORDLIST
        #
        root.addWidget(
            QLabel("Wordlist")
        )

        wordlist_row = QHBoxLayout()

        self.wordlist_edit = QLineEdit()
        self.wordlist_edit.setReadOnly(
            True
        )

        if self.wordlist_path:
            self.wordlist_edit.setText(
                str(self.wordlist_path)
            )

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

        root.addLayout(
            wordlist_row
        )

        #
        # PERFIL
        #
        profile_row = QHBoxLayout()

        profile_row.addWidget(
            QLabel("Perfil de rendimiento")
        )

        self.profile_combo = QComboBox()

        self.profile_combo.addItem(
            "Eco",
            "eco",
        )

        self.profile_combo.addItem(
            "Balanceado",
            "balanced",
        )

        self.profile_combo.addItem(
            "Máximo",
            "maximum",
        )

        index = self.profile_combo.findData(
            performance_profile
        )

        if index < 0:
            index = 1

        self.profile_combo.setCurrentIndex(
            index
        )

        profile_row.addWidget(
            self.profile_combo
        )

        profile_row.addStretch()

        root.addLayout(
            profile_row
        )

        #
        # BOTONES
        #
        buttons = QHBoxLayout()

        self.analyze_button = QPushButton(
            "Analizar documento"
        )

        self.analyze_button.clicked.connect(
            self.analyze_document
        )

        self.search_button = QPushButton(
            "Buscar contraseña"
        )

        self.search_button.setEnabled(
            False
        )

        self.search_button.clicked.connect(
            self.start_search
        )

        self.stop_button = QPushButton(
            "Detener"
        )

        self.stop_button.setEnabled(
            False
        )

        self.stop_button.clicked.connect(
            self.stop_search
        )

        close_button = QPushButton(
            "Cerrar"
        )

        close_button.clicked.connect(
            self.close
        )

        buttons.addWidget(
            self.analyze_button
        )

        buttons.addWidget(
            self.search_button
        )

        buttons.addWidget(
            self.stop_button
        )

        buttons.addStretch()

        buttons.addWidget(
            close_button
        )

        root.addLayout(
            buttons
        )

        #
        # PROGRESO
        #
        root.addWidget(
            QLabel("Progreso")
        )

        self.progress_bar = QProgressBar()

        self.progress_bar.setRange(
            0,
            10000,
        )

        self.progress_bar.setValue(
            0
        )

        self.progress_bar.setFormat(
            "0.00 %"
        )

        root.addWidget(
            self.progress_bar
        )

        stats = QGridLayout()

        stats.addWidget(
            QLabel("Estado:"),
            0,
            0,
        )

        self.status_label = QLabel(
            "Listo"
        )

        stats.addWidget(
            self.status_label,
            0,
            1,
        )

        stats.addWidget(
            QLabel("Candidato actual:"),
            1,
            0,
        )

        self.candidate_label = QLabel(
            "-"
        )

        stats.addWidget(
            self.candidate_label,
            1,
            1,
        )

        stats.addWidget(
            QLabel("Revisados:"),
            2,
            0,
        )

        self.checked_label = QLabel(
            "0"
        )

        stats.addWidget(
            self.checked_label,
            2,
            1,
        )

        stats.addWidget(
            QLabel("Total:"),
            3,
            0,
        )

        self.total_label = QLabel(
            "-"
        )

        stats.addWidget(
            self.total_label,
            3,
            1,
        )

        stats.addWidget(
            QLabel("Velocidad:"),
            0,
            2,
        )

        self.speed_label = QLabel(
            "0 cand/s"
        )

        stats.addWidget(
            self.speed_label,
            0,
            3,
        )

        stats.addWidget(
            QLabel("Tiempo transcurrido:"),
            1,
            2,
        )

        self.elapsed_label = QLabel(
            "00:00:00"
        )

        stats.addWidget(
            self.elapsed_label,
            1,
            3,
        )

        stats.addWidget(
            QLabel("Resultado:"),
            2,
            2,
        )

        self.result_label = QLabel(
            "-"
        )

        self.result_label.setStyleSheet(
            "font-weight: bold;"
        )

        stats.addWidget(
            self.result_label,
            2,
            3,
        )

        root.addLayout(
            stats
        )

        #
        # REGISTRO
        #
        root.addWidget(
            QLabel("Registro")
        )

        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(
            True
        )

        root.addWidget(
            self.log_box,
            1,
        )

    def log(
        self,
        message: str,
    ):
        self.log_box.appendPlainText(
            message
        )

    def select_pdf(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar documento PDF",
            str(Path.home()),
            "Documentos PDF (*.pdf);;"
            "Todos los archivos (*)",
        )

        if not filename:
            return

        self.pdf_path = Path(
            filename
        )

        self.pdf_analysis = None

        self.pdf_edit.setText(
            filename
        )

        self.search_button.setEnabled(
            False
        )

        self.format_label.setText(
            "PDF"
        )

        self.version_label.setText(
            "-"
        )

        self.encryption_label.setText(
            "Sin analizar"
        )

        self.handler_label.setText(
            "-"
        )

        self.revision_label.setText(
            "-"
        )

        self.key_length_label.setText(
            "-"
        )

        self.log(
            f"Archivo seleccionado: {filename}"
        )

    def select_wordlist(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar wordlist",
            str(Path.home()),
            "Archivos de texto (*.txt);;"
            "Todos los archivos (*)",
        )

        if not filename:
            return

        self.wordlist_path = Path(
            filename
        )

        self.wordlist_edit.setText(
            filename
        )

        self.log(
            f"Wordlist: {filename}"
        )

    def analyze_document(self):
        if not self.pdf_path:
            QMessageBox.warning(
                self,
                "Sin documento",
                "Debe seleccionar un documento PDF.",
            )
            return

        try:
            analysis = analyze_pdf(
                self.pdf_path
            )

        except (
            PdfAnalysisError,
            FileNotFoundError,
        ) as exc:
            QMessageBox.critical(
                self,
                "Error PDF",
                str(exc),
            )
            return

        self.pdf_analysis = analysis

        self.format_label.setText(
            "PDF"
        )

        self.version_label.setText(
            analysis.pdf_version
        )

        self.encryption_label.setText(
            analysis.encryption_type
        )

        self.handler_label.setText(
            analysis.security_handler
            or "-"
        )

        self.revision_label.setText(
            (
                f"R{analysis.r_value}"
                if analysis.r_value is not None
                else "-"
            )
        )

        self.key_length_label.setText(
            (
                f"{analysis.key_length} bits"
                if analysis.key_length
                else "-"
            )
        )

        supported = (
            analysis.encrypted
            and analysis.security_handler == "Standard"
            and analysis.r_value in (2, 3, 4, 5, 6)
            and analysis.owner_value is not None
            and analysis.user_value is not None
            and analysis.permissions is not None
            and analysis.file_id is not None
            and (
                analysis.r_value != 4
                or (
                    analysis.v_value == 4
                    and analysis.crypt_filter_method == "AESV2"
                )
            )
            and (
                analysis.r_value not in (5, 6)
                or (
                    analysis.v_value == 5
                    and analysis.crypt_filter_method == "AESV3"
                    and len(analysis.user_value) == 48
                )
            )
        )

        self.search_button.setEnabled(
            supported
        )

        self.log(
            f"PDF analizado: {self.pdf_path}"
        )

        self.log(
            f"Versión: PDF {analysis.pdf_version}"
        )

        self.log(
            f"Cifrado: {analysis.encryption_type}"
        )

        self.log(
            f"Security Handler: "
            f"{analysis.security_handler}"
        )

        self.log(
            f"Revisión: R{analysis.r_value}"
        )

        if supported:
            if analysis.r_value == 2:
                self.log(
                    "PDF R2 compatible con búsqueda."
                )
                self.log(
                    "Motor: PDF R2 RC4-40."
                )

            elif analysis.r_value == 3:
                self.log(
                    "PDF R3 compatible con búsqueda."
                )
                self.log(
                    "Motor: PDF R3 RC4-128."
                )

            elif analysis.r_value == 4:
                self.log(
                    "PDF R4 compatible con búsqueda."
                )
                self.log(
                    "Crypt Filter: "
                    f"{analysis.crypt_filter_method}."
                )
                self.log(
                    "Motor: PDF R4 AES-128."
                )

            elif analysis.r_value == 5:
                self.log(
                    "PDF R5 compatible con búsqueda."
                )
                self.log(
                    "Crypt Filter: "
                    f"{analysis.crypt_filter_method}."
                )
                self.log(
                    "Motor: PDF R5 AES-256."
                )

            else:
                self.log(
                    "PDF R6 compatible con búsqueda."
                )
                self.log(
                    "Crypt Filter: "
                    f"{analysis.crypt_filter_method}."
                )
                self.log(
                    "Motor: PDF R6 AES-256."
                )
        else:
            self.log(
                "PDF detectado, pero esta variante "
                "todavía no es compatible con búsqueda."
            )

    def start_search(self):
        if self.search_active:
            return

        if not self.pdf_path:
            return

        if not self.pdf_analysis:
            QMessageBox.warning(
                self,
                "PDF sin analizar",
                "Debe analizar el PDF primero.",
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

        self.search_active = True

        self.search_button.setEnabled(
            False
        )

        self.analyze_button.setEnabled(
            False
        )

        self.stop_button.setEnabled(
            True
        )

        self.status_label.setText(
            "Buscando..."
        )

        self.result_label.setText(
            "Buscando..."
        )

        self.progress_bar.setValue(
            0
        )

        self.progress_bar.setFormat(
            "0.00 %"
        )

        self.search_thread = QThread()

        self.search_worker = PdfSearchWorker(
            pdf_path=self.pdf_path,
            wordlist_path=self.wordlist_path,
            performance_profile=(
                self.profile_combo.currentData()
            ),
        )

        self.search_worker.moveToThread(
            self.search_thread
        )

        self.search_thread.started.connect(
            self.search_worker.run
        )

        self.search_worker.status.connect(
            self.update_status
        )

        self.search_worker.progress.connect(
            self.update_progress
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
            self.thread_finished
        )

        self.search_thread.start()

    def update_status(
        self,
        message: str,
    ):
        self.status_label.setText(
            message
        )

        self.log(
            message
        )

    def update_progress(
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

        percent = (
            checked / total * 100
            if total > 0
            else 0.0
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

        speed = float(
            data.get(
                "speed",
                0.0,
            )
        )

        self.speed_label.setText(
            f"{speed:,.0f} cand/s"
        )

        elapsed = (
            checked / speed
            if speed > 0
            else 0.0
        )

        self.elapsed_label.setText(
            format_seconds(
                elapsed
            )
        )

        self.candidate_label.setText(
            str(
                data.get(
                    "last_candidate",
                    "",
                )
            )
        )

    def search_finished(
        self,
        data: dict,
    ):
        self.search_active = False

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

        if data.get(
            "found"
        ):
            word = str(
                data.get(
                    "word",
                    "",
                )
            )

            self.status_label.setText(
                "Contraseña encontrada"
            )

            self.candidate_label.setText(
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
                "CONTRASEÑA ENCONTRADA"
            )

            self.log(
                f"Contraseña: {word}"
            )

            QMessageBox.information(
                self,
                "Contraseña encontrada",
                "Contraseña encontrada:\n\n"
                f"{word}",
            )

        elif data.get(
            "status"
        ) == "stopped":
            self.status_label.setText(
                "Búsqueda detenida"
            )

            self.result_label.setText(
                "Detenida"
            )

            self.log(
                "Búsqueda detenida."
            )

        else:
            self.status_label.setText(
                "Sin coincidencia"
            )

            self.result_label.setText(
                "No encontrada"
            )

            self.log(
                "No se encontró una contraseña."
            )

        self.analyze_button.setEnabled(
            True
        )

        self.stop_button.setEnabled(
            False
        )

        if self.pdf_analysis:
            self.search_button.setEnabled(
                True
            )

    def search_error(
        self,
        message: str,
    ):
        self.search_active = False

        self.status_label.setText(
            "Error"
        )

        self.result_label.setText(
            "Error"
        )

        self.log(
            f"ERROR: {message}"
        )

        self.analyze_button.setEnabled(
            True
        )

        self.stop_button.setEnabled(
            False
        )

        QMessageBox.critical(
            self,
            "Error",
            message,
        )

    def stop_search(self):
        if self.search_worker:
            self.status_label.setText(
                "Deteniendo..."
            )

            self.log(
                "Solicitud de detención enviada."
            )

            self.search_worker.stop()

            self.stop_button.setEnabled(
                False
            )

    def thread_finished(self):
        self.search_worker = None
        self.search_thread = None

    def closeEvent(
        self,
        event,
    ):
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
