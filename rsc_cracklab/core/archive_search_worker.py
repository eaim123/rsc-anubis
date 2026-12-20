from __future__ import annotations

from pathlib import Path
from threading import Event

from PySide6.QtCore import QObject, Signal, Slot

from rsc_cracklab.core.archive_search_engine import (
    search_7z_password,
    search_rar_password,
    search_zip_password,
)


class ArchiveSearchWorker(QObject):
    progress = Signal(dict)
    status = Signal(str)
    finished = Signal(dict)
    error = Signal(str)

    def __init__(
        self,
        archive_path: Path,
        wordlist_path: Path,
        performance_profile: str,
    ):
        super().__init__()

        self.archive_path = Path(
            archive_path
        )

        self.wordlist_path = Path(
            wordlist_path
        )

        self.performance_profile = (
            performance_profile
        )

        self._stop_requested = Event()

    def stop(self):
        self._stop_requested.set()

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
        return self._stop_requested.is_set()

    @Slot()
    def run(self):
        try:
            suffix = (
                self.archive_path
                .suffix
                .lower()
            )

            if suffix == ".zip":
                search_function = (
                    search_zip_password
                )

            elif suffix == ".rar":
                search_function = (
                    search_rar_password
                )

            elif suffix == ".7z":
                search_function = (
                    search_7z_password
                )

            else:
                raise ValueError(
                    "Formato no soportado. "
                    "Actualmente se admite ZIP, RAR y 7Z."
                )

            self.status.emit(
                "Motor seleccionado: "
                f"{suffix[1:].upper()}."
            )

            result = search_function(
                archive_path=self.archive_path,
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
