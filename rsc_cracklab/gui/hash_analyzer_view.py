from PySide6.QtWidgets import QHeaderView, QAbstractItemView
from rsc_cracklab.core.hash_detector import detect_hash
from PySide6.QtWidgets import QTableWidgetItem
from pathlib import Path
from PySide6.QtWidgets import (
    QWidget, QLabel, QFrame,
    QVBoxLayout, QHBoxLayout, QLineEdit,
    QPlainTextEdit, QPushButton,
    QTableWidget, QScrollArea, QFileDialog
)


def create_hash_analyzer_view():
    page = QWidget()
    layout = QVBoxLayout(page)
    layout.setContentsMargins(24, 18, 24, 18)
    layout.setSpacing(8)

    title = QLabel("Hash Analyzer")
    title.setObjectName("pageTitle")
    layout.addWidget(title)

    subtitle = QLabel("Análisis e identificación de hashes")
    subtitle.setObjectName("muted")
    layout.addWidget(subtitle)

    def panel(name):
        frame = QFrame()
        frame.setObjectName("metric")

        body = QVBoxLayout(frame)
        body.setContentsMargins(12, 8, 12, 8)
        body.setSpacing(6)

        heading = QLabel(name)
        heading.setObjectName("sectionTitle")
        body.addWidget(heading)

        layout.addWidget(frame)
        return body

    # HASH INPUT
    body = panel("HASH INPUT")

    row = QHBoxLayout()
    file_edit = QLineEdit()
    file_edit.setPlaceholderText("Seleccione un archivo...")
    row.addWidget(file_edit)
    browse = QPushButton("Examinar")
    row.addWidget(browse)
    body.addLayout(row)

    hash_text = QPlainTextEdit()
    hash_text.setPlaceholderText("Un hash por línea...")
    hash_text.setFixedHeight(65)
    body.addWidget(hash_text)

    row = QHBoxLayout()
    analyze = QPushButton("Analizar hashes")
    row.addWidget(analyze)
    clear = QPushButton("Limpiar")
    row.addWidget(clear)
    row.addStretch()
    body.addLayout(row)

    # ANALYSIS RESULTS
    body = panel("ANALYSIS RESULTS")

    table = QTableWidget(0, 5)
    table.setObjectName("analysisTable")
    table.setHorizontalHeaderLabels([
        "Hash", "Tipo", "Confianza",
        "Estado", "Detalles"
    ])
    table.horizontalHeader().setStretchLastSection(True)
    table.verticalHeader().hide()
    table.setShowGrid(False)
    table.setMinimumHeight(140)
    table.setAlternatingRowColors(True)

    table.setEditTriggers(
        QAbstractItemView.EditTrigger.NoEditTriggers
    )

    table.setSelectionBehavior(
        QAbstractItemView.SelectionBehavior.SelectRows
    )

    header = table.horizontalHeader()

    header.setSectionResizeMode(
        0, QHeaderView.ResizeMode.Stretch
    )

    for column in (1, 2, 3):
        header.setSectionResizeMode(
            column, QHeaderView.ResizeMode.ResizeToContents
        )

    header.setSectionResizeMode(
        4, QHeaderView.ResizeMode.Stretch
    )
    body.addWidget(table)

    # ACTIVITY LOG
    body = panel("ACTIVITY LOG")

    log = QPlainTextEdit()
    log.setReadOnly(True)
    log.setFixedHeight(65)
    body.addWidget(log)

    layout.addStretch()

    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setWidget(page)
    def browse_file():
        filename, _ = QFileDialog.getOpenFileName(
            page, "Seleccionar archivo de hashes",
            "", "Archivos de texto (*.txt);;Todos (*)"
        )

        if filename:
            try:
                content = Path(filename).read_text(
                    encoding="utf-8", errors="replace"
                )
                file_edit.setText(filename)
                hash_text.setPlainText(content)
                log.appendPlainText("Archivo cargado correctamente")
            except OSError as exc:
                log.appendPlainText(str(exc))

    def clear_all():
        file_edit.clear()
        hash_text.clear()
        table.setRowCount(0)
        log.clear()

    def analyze_hashes():
        values = [
            line.strip()
            for line in hash_text.toPlainText().splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

        table.setRowCount(0)

        if not values:
            log.appendPlainText("Ingrese al menos un hash.")
            return

        table.setRowCount(len(values))

        for index, value in enumerate(values):
            result = detect_hash(value)

            fields = [
                result.original,
                result.hash_type,
                result.confidence,
                result.status,
                result.details,
            ]

            for column, field in enumerate(fields):
                table.setItem(
                    index, column,
                    QTableWidgetItem(str(field))
                )

        log.appendPlainText(
            f"Analisis completado: {len(values)} hash(es)."
        )

    analyze.clicked.connect(analyze_hashes)
    browse.clicked.connect(browse_file)
    clear.clicked.connect(clear_all)

    return scroll
