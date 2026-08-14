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
from rsc_cracklab.core.office_search_worker import (
    OfficeSearchWorker,
)
from rsc_cracklab.targets.office_document import (
    OfficeAnalysisError,
    analyze_office_document,
)


class OfficeDialog(QDialog):
    def __init__(
        self,
        parent=None,
        wordlist_path: Path | None = None,
        performance_profile: str = "balanced",
    ):
        super().__init__(parent)

        self.setWindowTitle(
            "RSC CrackLab - Microsoft Office protegido"
        )

        self.resize(
            850,
            680,
        )

        self.setModal(
            True
        )

        self.office_path: Path | None = None
        self.office_analysis = None
        self.office_supported = False

        self.wordlist_path = (
            Path(wordlist_path)
            if wordlist_path
            else None
        )

        self.search_thread: QThread | None = None
        self.search_worker: OfficeSearchWorker | None = None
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
            "Microsoft Office protegido"
        )

        title.setStyleSheet(
            "font-size: 24px; "
            "font-weight: bold;"
        )

        subtitle = QLabel(
            "Análisis y búsqueda de contraseñas "
            "en documentos DOCX, XLSX y PPTX protegidos"
        )

        root.addWidget(
            title
        )

        root.addWidget(
            subtitle
        )

        #
        # OFFICE
        #
        root.addWidget(
            QLabel("Documento Office")
        )

        file_row = QHBoxLayout()

        self.office_edit = QLineEdit()
        self.office_edit.setReadOnly(
            True
        )

        self.office_edit.setPlaceholderText(
            "Seleccione un archivo DOCX, XLSX o PPTX..."
        )

        select_button = QPushButton(
            "Seleccionar archivo"
        )

        select_button.clicked.connect(
            self.select_office
        )

        file_row.addWidget(
            self.office_edit,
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

    def select_office(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar documento Microsoft Office",
            str(Path.home()),
            "Documentos Office (*.docx *.xlsx *.pptx);;"
            "Word (*.docx);;"
            "Excel (*.xlsx);;"
            "PowerPoint (*.pptx);;"
            "Todos los archivos (*)",
        )

        if not filename:
            return

        self.office_path = Path(
            filename
        )

        self.office_analysis = None
        self.office_supported = False

        self.office_edit.setText(
            filename
        )

        self.search_button.setEnabled(
            False
        )

        self.format_label.setText(
            "Office"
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
        if not self.office_path:
            QMessageBox.warning(
                self,
                "Sin documento",
                (
                    "Debe seleccionar un documento "
                    "Microsoft Office."
                ),
            )
            return

        try:
            analysis = analyze_office_document(
                self.office_path
            )

        except (
            OfficeAnalysisError,
            FileNotFoundError,
        ) as exc:
            QMessageBox.critical(
                self,
                "Error Office",
                str(exc),
            )
            return

        self.office_analysis = analysis

        suffix = (
            self.office_path
            .suffix
            .lower()
        )

        format_names = {
            ".docx": "DOCX",
            ".xlsx": "XLSX",
            ".pptx": "PPTX",
        }

        document_format = format_names.get(
            suffix,
            "Office",
        )

        self.format_label.setText(
            document_format
        )

        if (
            analysis.encryption_info_major
            is not None
            and analysis.encryption_info_minor
            is not None
        ):
            version_text = (
                f"{analysis.encryption_info_major}."
                f"{analysis.encryption_info_minor}"
            )
        else:
            version_text = "-"

        self.version_label.setText(
            version_text
        )

        self.encryption_label.setText(
            analysis.encryption_type
            or "Sin cifrado"
        )

        if analysis.encrypted:
            crypto_text = (
                f"{analysis.cipher_algorithm or '-'} / "
                f"{analysis.hash_algorithm or '-'}"
            )
        else:
            crypto_text = "-"

        self.handler_label.setText(
            crypto_text
        )

        if analysis.spin_count is not None:
            self.revision_label.setText(
                f"{analysis.spin_count:,}"
            )
        else:
            self.revision_label.setText(
                "-"
            )

        if analysis.key_bits:
            self.key_length_label.setText(
                f"{analysis.key_bits} bits"
            )
        else:
            self.key_length_label.setText(
                "-"
            )

        agile_supported = (
            analysis.encrypted
            and analysis.encryption_type
            == "Agile Encryption"
            and analysis.cipher_algorithm == "AES"
            and analysis.cipher_chaining
            == "ChainingModeCBC"
            and analysis.hash_algorithm
            in (
                "SHA1",
                "SHA256",
                "SHA384",
                "SHA512",
            )
            and analysis.key_bits
            in (
                128,
                192,
                256,
            )
            and analysis.password_salt
            is not None
            and analysis.spin_count
            is not None
            and analysis.block_size
            is not None
            and analysis.encrypted_verifier_hash_input
            is not None
            and analysis.encrypted_verifier_hash_value
            is not None
        )

        standard_supported = (
            analysis.encrypted
            and analysis.encryption_type
            == "Standard Encryption"
            and analysis.cipher_algorithm == "AES"
            and analysis.hash_algorithm == "SHA1"
            and analysis.key_bits == 128
            and analysis.standard_salt
            is not None
            and analysis.standard_encrypted_verifier
            is not None
            and analysis.standard_encrypted_verifier_hash
            is not None
            and analysis.standard_verifier_hash_size
            == 20
            and analysis.standard_alg_id
            == 0x0000660E
            and analysis.standard_hash_alg_id
            == 0x00008004
            and analysis.standard_provider_type
            == 24
        )

        supported = (
            agile_supported
            or standard_supported
        )

        self.office_supported = supported

        self.search_button.setEnabled(
            supported
        )

        self.log(
            f"Documento analizado: {self.office_path}"
        )

        self.log(
            f"Formato: {document_format}"
        )

        self.log(
            f"Contenedor: {analysis.container_type}"
        )

        self.log(
            f"Cifrado: {analysis.encryption_type}"
        )

        if analysis.encrypted:
            self.log(
                "EncryptionInfo: "
                f"{analysis.encryption_info_major}."
                f"{analysis.encryption_info_minor}"
            )

            self.log(
                f"Cipher: {analysis.cipher_algorithm} "
                f"{analysis.key_bits}-bit."
            )

            self.log(
                f"Chaining: {analysis.cipher_chaining}."
            )

            self.log(
                f"Hash: {analysis.hash_algorithm}."
            )

            self.log(
                f"Spin count: "
                f"{analysis.spin_count:,}."
            )

        if agile_supported:
            self.log(
                "Office Agile compatible con búsqueda."
            )

            self.log(
                "Motor: Office Agile "
                f"{analysis.cipher_algorithm}-"
                f"{analysis.key_bits} "
                f"{analysis.hash_algorithm}."
            )

        elif standard_supported:
            self.log(
                "Office Standard compatible con búsqueda."
            )

            self.log(
                "Motor: Office Standard "
                f"{analysis.cipher_algorithm}-"
                f"{analysis.key_bits} "
                f"{analysis.hash_algorithm}."
            )

        elif not analysis.encrypted:
            self.log(
                "El documento Office no está cifrado."
            )

        else:
            self.log(
                "Documento Office cifrado detectado, "
                "pero esta variante todavía no es "
                "compatible con búsqueda."
            )

    def start_search(self):
        if self.search_active:
            return

        if not self.office_path:
            return

        if not self.office_analysis:
            QMessageBox.warning(
                self,
                "Documento sin analizar",
                "Debe analizar el documento Office primero.",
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

        self.search_worker = OfficeSearchWorker(
            office_path=self.office_path,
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

        elapsed = float(
            data.get(
                "elapsed",
                0.0,
            )
        )

        self.elapsed_label.setText(
            format_seconds(
                elapsed
            )
        )

        self.candidate_label.setText(
            str(
                data.get(
                    "candidate",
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

        self.search_button.setEnabled(
            self.office_supported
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
