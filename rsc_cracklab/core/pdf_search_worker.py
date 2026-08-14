from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, Signal, Slot

from rsc_cracklab.core.pdf_search_engine import (
    search_pdf_password,
)


class PdfSearchWorker(QObject):
    progress = Signal(dict)
    status = Signal(str)
    finished = Signal(dict)
    error = Signal(str)

    def __init__(
        self,
        pdf_path: Path,
        wordlist_path: Path,
        performance_profile: str,
    ):
        super().__init__()

        self.pdf_path = Path(
            pdf_path
        )

        self.wordlist_path = Path(
            wordlist_path
        )

        self.performance_profile = (
            performance_profile
        )

        self._stop_requested = False

    def stop(self):
        self._stop_requested = True

    def _status_callback(
        self,
        message: str,
    ):
        self.status.emit(
            message
        )

    def _progress_callback(
        self,
        data: dict,
    ):
        self.progress.emit(
            data
        )

    def _stop_callback(self) -> bool:
        return self._stop_requested

    @Slot()
    def run(self):
        try:
            result = search_pdf_password(
                pdf_path=self.pdf_path,
                wordlist_path=self.wordlist_path,
                profile=self.performance_profile,
                progress_callback=self._progress_callback,
                status_callback=self._status_callback,
                stop_callback=self._stop_callback,
            )

            self.finished.emit(
                result
            )

        except Exception as exc:
            self.error.emit(
                str(exc)
            )
