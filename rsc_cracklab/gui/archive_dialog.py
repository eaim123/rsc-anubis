from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThread, Qt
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

from rsc_cracklab.core.archive_search_worker import (
    ArchiveSearchWorker,
)
from rsc_cracklab.core.hash_search import (
    format_seconds,
)
from rsc_cracklab.targets.zip_archive import (
    ZipAnalysisError,
    analyze_zip,
)
from rsc_cracklab.targets.rar_archive import (
    RarAnalysisError,
    analyze_rar,
)
from rsc_cracklab.targets.sevenzip_archive import (
    SevenZipAnalysisError,
    analyze_7z,
)


class ArchiveDialog(QDialog):
    def __init__(
        self,
        parent=None,
        wordlist_path: Path | None = None,
        performance_profile: str = "balanced",
    ):
        super().__init__(parent)

        self.setWindowTitle(
            "RSC CrackLab - Archivos comprimidos"
        )

        self.resize(
            850,
            680,
        )

        self.setModal(
            True
        )

        self.archive_path: Path | None = None
        self.archive_analysis = None

        self.wordlist_path = (
            Path(wordlist_path)
            if wordlist_path
            else None
        )

        self.search_thread: QThread | None = None
        self.search_worker: ArchiveSearchWorker | None = None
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
            "Archivos comprimidos"
        )

        title.setStyleSheet(
            "font-size: 24px; "
            "font-weight: bold;"
        )

        subtitle = QLabel(
            "Análisis y búsqueda de contraseñas "
            "en archivos ZIP y RAR protegidos"
        )

        root.addWidget(
            title
        )

        root.addWidget(
            subtitle
        )

        #
        # ARCHIVO
        #
        root.addWidget(
            QLabel("Archivo comprimido")
        )

        file_row = QHBoxLayout()

        self.archive_edit = QLineEdit()
        self.archive_edit.setReadOnly(
            True
        )

        self.archive_edit.setPlaceholderText(
            "Seleccione un archivo ZIP o RAR..."
        )

        select_button = QPushButton(
            "Seleccionar archivo"
        )

        select_button.clicked.connect(
            self.select_archive
        )

        file_row.addWidget(
            self.archive_edit,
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
            QLabel("Cifrado:"),
            0,
            2,
        )

        self.encryption_label = QLabel(
            "-"
        )

        info.addWidget(
            self.encryption_label,
            0,
            3,
        )

        info.addWidget(
            QLabel("Entradas:"),
            1,
            0,
        )

        self.entries_label = QLabel(
            "-"
        )

        info.addWidget(
            self.entries_label,
            1,
            1,
        )

        info.addWidget(
            QLabel("Entradas cifradas:"),
            1,
            2,
        )

        self.encrypted_entries_label = QLabel(
            "-"
        )

        info.addWidget(
            self.encrypted_entries_label,
            1,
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
            "Analizar archivo"
        )

        self.analyze_button.clicked.connect(
            self.analyze_archive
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

        close_button = QPushButton(
            "Cerrar"
        )

        close_button.clicked.connect(
            self.close
        )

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
            QLabel("Tiempo restante:"),
            2,
            2,
        )

        self.eta_label = QLabel(
            "--:--:--"
        )

        stats.addWidget(
            self.eta_label,
            2,
            3,
        )

        stats.addWidget(
            QLabel("Resultado:"),
            3,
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
            3,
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

    def select_archive(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar archivo comprimido",
            str(Path.home()),
            "Archivos comprimidos (*.zip *.rar *.7z);;"
            "ZIP (*.zip);;"
            "RAR (*.rar);;"
            "7Z (*.7z);;"
            "Todos los archivos (*)",
        )

        if not filename:
            return

        self.archive_path = Path(
            filename
        )

        self.archive_analysis = None

        self.archive_edit.setText(
            filename
        )

        self.format_label.setText(
            "-"
        )

        self.encryption_label.setText(
            "Sin analizar"
        )

        self.entries_label.setText(
            "-"
        )

        self.encrypted_entries_label.setText(
            "-"
        )

        self.search_button.setEnabled(
            False
        )

        self.log(
            f"Archivo seleccionado: "
            f"{self.archive_path}"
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

    def analyze_archive(self):
        if not self.archive_path:
            QMessageBox.warning(
                self,
                "Sin archivo",
                "Debe seleccionar un archivo comprimido.",
            )
            return

        suffix = (
            self.archive_path
            .suffix
            .lower()
        )

        self.archive_analysis = None
        self.search_button.setEnabled(
            False
        )

        #
        # -------------------------------------------------
        # ZIP
        # -------------------------------------------------
        #
        if suffix == ".zip":
            try:
                analysis = analyze_zip(
                    self.archive_path
                )

            except ZipAnalysisError as exc:
                QMessageBox.critical(
                    self,
                    "Error ZIP",
                    str(exc),
                )
                return

            self.archive_analysis = analysis

            self.format_label.setText(
                "ZIP"
            )

            self.encryption_label.setText(
                analysis.encryption_type
            )

            self.entries_label.setText(
                str(
                    analysis.entry_count
                )
            )

            self.encrypted_entries_label.setText(
                str(
                    analysis.encrypted_entry_count
                )
            )

            supported = (
                analysis.encrypted
                and analysis.encryption_type
                in (
                    "ZipCrypto probable",
                    "ZIP AES",
                )
            )

            self.search_button.setEnabled(
                supported
            )

            self.log(
                f"ZIP analizado: {self.archive_path}"
            )

            self.log(
                f"Cifrado: {analysis.encryption_type}"
            )

            self.log(
                f"Entradas: {analysis.entry_count}"
            )

            self.log(
                "Entradas cifradas: "
                f"{analysis.encrypted_entry_count}"
            )

            if supported:
                self.log(
                    "ZIP compatible con búsqueda."
                )

                if (
                    analysis.encryption_type
                    == "ZIP AES"
                ):
                    self.log(
                        "Motor: ZIP AES / "
                        "PBKDF2-HMAC-SHA1."
                    )

            return

        #
        # -------------------------------------------------
        # 7Z
        # -------------------------------------------------
        #
        if suffix == ".7z":
            try:
                analysis = analyze_7z(
                    self.archive_path
                )

            except SevenZipAnalysisError as exc:
                QMessageBox.critical(
                    self,
                    "Error 7Z",
                    str(exc),
                )
                return

            self.archive_analysis = analysis

            self.format_label.setText(
                "7Z"
            )

            self.encryption_label.setText(
                analysis.encryption_type
            )

            if analysis.files_count is None:
                self.entries_label.setText(
                    "-"
                )
            else:
                self.entries_label.setText(
                    str(
                        analysis.files_count
                    )
                )

            #
            # En 7Z mostramos si la cabecera
            # también está cifrada.
            #
            self.encrypted_entries_label.setText(
                (
                    "Cabecera cifrada"
                    if analysis.header_encrypted
                    else "Contenido cifrado"
                )
            )

            supported = (
                analysis.encrypted
                and analysis.encryption_type
                == "7zAES"
            )

            self.search_button.setEnabled(
                supported
            )

            self.log(
                f"7Z analizado: {self.archive_path}"
            )

            self.log(
                f"Cifrado: {analysis.encryption_type}"
            )

            self.log(
                "Cabecera cifrada: "
                f"{'Sí' if analysis.header_encrypted else 'No'}"
            )

            if analysis.method:
                self.log(
                    f"Método: {analysis.method}"
                )

            if analysis.physical_size is not None:
                self.log(
                    "Tamaño físico: "
                    f"{analysis.physical_size:,} bytes"
                )

            if analysis.headers_size is not None:
                self.log(
                    "Tamaño cabeceras: "
                    f"{analysis.headers_size:,} bytes"
                )

            if analysis.blocks is not None:
                self.log(
                    f"Bloques: {analysis.blocks}"
                )

            if analysis.files_count is not None:
                self.log(
                    f"Archivos: {analysis.files_count}"
                )

            self.log(
                "Backend: "
                f"{analysis.backend}"
            )

            if supported:
                self.log(
                    "7Z AES compatible con búsqueda."
                )
                self.log(
                    "Motor: 7zAES / 7-Zip backend."
                )

            return

        #
        # -------------------------------------------------
        # RAR
        # -------------------------------------------------
        #
        if suffix == ".rar":
            try:
                analysis = analyze_rar(
                    self.archive_path
                )

            except RarAnalysisError as exc:
                QMessageBox.critical(
                    self,
                    "Error RAR",
                    str(exc),
                )
                return

            self.archive_analysis = analysis

            self.format_label.setText(
                analysis.rar_version
            )

            self.encryption_label.setText(
                analysis.encryption_type
            )

            #
            # Para RAR mostramos archivos cifrados.
            #
            self.entries_label.setText(
                "-"
            )

            self.encrypted_entries_label.setText(
                str(
                    analysis.encrypted_file_count
                )
            )

            #
            # Compatibilidad de búsqueda RAR.
            #
            # RAR5:
            #   requiere Password Check.
            #
            # RAR3/RAR4:
            #   0x30       -> motor RSC nativo.
            #   0x31-0x35  -> libunrar in-process.
            #
            rar5_supported = (
                analysis.rar_version == "RAR5"
                and analysis.supported_for_search
            )

            rar4_entry = None

            if (
                analysis.rar_version == "RAR4"
                and analysis.rar4_encrypted_files
            ):
                rar4_entry = (
                    analysis.rar4_encrypted_files[0]
                )

            rar4_stored_supported = (
                rar4_entry is not None
                and rar4_entry.method == 0x30
            )

            rar4_compressed_supported = (
                rar4_entry is not None
                and 0x31 <= rar4_entry.method <= 0x35
            )

            supported = (
                rar5_supported
                or rar4_stored_supported
                or rar4_compressed_supported
            )

            self.search_button.setEnabled(
                supported
            )

            self.log(
                f"RAR analizado: {self.archive_path}"
            )

            self.log(
                f"Versión: {analysis.rar_version}"
            )

            self.log(
                f"Cifrado: {analysis.encryption_type}"
            )

            self.log(
                "Archivos cifrados: "
                f"{analysis.encrypted_file_count}"
            )

            if analysis.rar_version == "RAR5":
                self.log(
                    "Password Check: "
                    f"{analysis.password_check_available}"
                )

                if rar5_supported:
                    self.log(
                        "RAR5 compatible con búsqueda."
                    )
                else:
                    self.log(
                        "RAR5 detectado, pero esta variante "
                        "todavía no es compatible con búsqueda."
                    )

            elif analysis.rar_version == "RAR4":
                if rar4_entry is not None:
                    self.log(
                        "Archivo cifrado: "
                        f"{rar4_entry.name}"
                    )

                    self.log(
                        "Método RAR3/RAR4: "
                        f"0x{rar4_entry.method:02x}"
                    )

                if rar4_stored_supported:
                    self.log(
                        "RAR3/RAR4 Stored (0x30) "
                        "compatible con búsqueda."
                    )
                    self.log(
                        "Backend: motor RSC nativo."
                    )

                elif rar4_compressed_supported:
                    self.log(
                        "RAR3/RAR4 comprimido "
                        f"(0x{rar4_entry.method:02x}) "
                        "compatible con búsqueda."
                    )
                    self.log(
                        "Backend: libunrar in-process."
                    )

                elif rar4_entry is not None:
                    self.log(
                        "RAR3/RAR4 detectado, pero el método "
                        f"0x{rar4_entry.method:02x} "
                        "todavía no es compatible con búsqueda."
                    )

                else:
                    self.log(
                        "RAR4 detectado, pero no se encontró "
                        "una entrada cifrada compatible."
                    )

            else:
                self.log(
                    "RAR detectado, pero esta variante "
                    "todavía no es compatible con búsqueda."
                )

            return

        QMessageBox.warning(
            self,
            "Formato no soportado",
            "Actualmente RSC CrackLab admite "
            "archivos ZIP y RAR.",
        )

    def start_search(self):
        if self.search_active:
            return

        if not self.archive_path:
            return

        if not self.archive_analysis:
            QMessageBox.warning(
                self,
                "Archivo sin analizar",
                "Debe analizar el archivo primero.",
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

        self.search_worker = ArchiveSearchWorker(
            archive_path=self.archive_path,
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
        percent = float(
            data.get(
                "percent",
                0.0,
            )
        )

        self.progress_bar.setValue(
            int(percent * 100)
        )

        self.progress_bar.setFormat(
            f"{percent:.2f} %"
        )

        self.checked_label.setText(
            f"{int(data.get('checked', 0)):,}"
        )

        self.total_label.setText(
            f"{int(data.get('total', 0)):,}"
        )

        self.speed_label.setText(
            f"{float(data.get('speed', 0)):,.0f} cand/s"
        )

        self.elapsed_label.setText(
            format_seconds(
                data.get(
                    "elapsed",
                    0.0,
                )
            )
        )

        self.eta_label.setText(
            format_seconds(
                data.get(
                    "eta"
                )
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

        self.eta_label.setText(
            "00:00:00"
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

        if self.archive_analysis:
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
