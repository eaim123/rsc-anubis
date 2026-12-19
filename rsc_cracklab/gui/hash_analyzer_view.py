from PySide6.QtWidgets import (
    QWidget, QLabel, QFrame,
    QVBoxLayout, QHBoxLayout, QLineEdit,
    QPlainTextEdit, QPushButton,
    QTableWidget, QScrollArea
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
    row.addWidget(QPushButton("Examinar"))
    body.addLayout(row)

    hash_text = QPlainTextEdit()
    hash_text.setPlaceholderText("Un hash por línea...")
    hash_text.setFixedHeight(65)
    body.addWidget(hash_text)

    row = QHBoxLayout()
    row.addWidget(QPushButton("Analizar hashes"))
    row.addWidget(QPushButton("Limpiar"))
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
    table.setFixedHeight(105)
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
    return scroll
