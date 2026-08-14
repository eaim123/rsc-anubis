from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, Signal, Slot

from rsc_cracklab.core.search_engine import (
    DEFAULT_PERFORMANCE_PROFILE,
    PERFORMANCE_PROFILES,
    ROCKYOU_PATH,
    ROCKYOU_TOTAL_CANDIDATES,
    algorithm_from_detection,
    calculate_workers,
    format_seconds,
    get_batch_size,
    search_hash,
)


class HashSearchWorker(QObject):
    """
    Adaptador Qt para el motor puro de RSC CrackLab.

    La lógica real de búsqueda vive en:

        rsc_cracklab.core.search_engine

    Esta clase solamente convierte callbacks del motor en
    señales PySide6 para la interfaz gráfica.
    """

    progress = Signal(dict)
    status = Signal(str)
    finished = Signal(dict)
    error = Signal(str)

    def __init__(
        self,
        target_hash: str,
        algorithm: str,
        wordlist_path: Path,
        workers: int | None = None,
        performance_profile: str = DEFAULT_PERFORMANCE_PROFILE,
    ):
        super().__init__()

        self.target_hash = (
            target_hash
            .strip()
            .lower()
        )

        self.algorithm = (
            algorithm
            .strip()
            .lower()
        )

        self.wordlist_path = Path(
            wordlist_path
        )

        profile = (
            performance_profile
            .strip()
            .lower()
        )

        if profile not in PERFORMANCE_PROFILES:
            profile = DEFAULT_PERFORMANCE_PROFILE

        self.performance_profile = profile

        #
        # Estos valores se mantienen como atributos porque
        # la GUI ya los utiliza y queremos conservar la API.
        #
        import os

        self.cpu_total = (
            os.cpu_count()
            or 1
        )

        if workers is None:
            self.workers = calculate_workers(
                self.performance_profile,
                self.cpu_total,
            )
        else:
            self.workers = max(
                1,
                min(
                    int(workers),
                    self.cpu_total,
                ),
            )

        self.batch_size = get_batch_size(
            self.performance_profile
        )

        self._stop_requested = False

    def stop(self):
        """
        Solicita una detención limpia.

        El motor consulta esta bandera durante la búsqueda.
        """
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
        #
        # El motor puro ya devuelve exactamente las métricas
        # que necesita la GUI.
        #
        self.progress.emit(
            data
        )

    def _stop_callback(self) -> bool:
        return self._stop_requested

    @Slot()
    def run(self):
        try:
            result = search_hash(
                target_hash=self.target_hash,
                algorithm=self.algorithm,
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
