from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import (
    QObject,
    Signal,
    Slot,
)

from rsc_cracklab.core.office_search_engine import (
    search_office_password,
)


class OfficeSearchWorker(QObject):
    status = Signal(str)
    progress = Signal(dict)
    finished = Signal(dict)
    error = Signal(str)

    def __init__(
        self,
        office_path: str | Path,
        wordlist_path: str | Path,
        performance_profile: str = "balanced",
    ):
        super().__init__()

        self.office_path = Path(
            office_path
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

    def _should_stop(self) -> bool:
        return self._stop_requested

    @Slot()
    def run(self):
        try:
            result = search_office_password(
                office_path=self.office_path,
                wordlist_path=self.wordlist_path,
                profile=self.performance_profile,
                status_callback=self.status.emit,
                progress_callback=self.progress.emit,
                stop_callback=self._should_stop,
            )

            self.finished.emit(
                result
            )

        except Exception as exc:
            self.error.emit(
                str(exc)
            )
