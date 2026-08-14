from __future__ import annotations

import multiprocessing
import os
import time
from concurrent.futures import (
    FIRST_COMPLETED,
    ProcessPoolExecutor,
    wait,
)
from pathlib import Path
from typing import Callable

from rsc_cracklab.core.pdf_crypto import (
    verify_pdf_r2_password,
    verify_pdf_r3_password,
    verify_pdf_r5_password,
    verify_pdf_r6_password,
)
from rsc_cracklab.core.search_engine import (
    DEFAULT_PERFORMANCE_PROFILE,
    PERFORMANCE_PROFILES,
    calculate_workers,
)
from rsc_cracklab.targets.pdf_document import (
    PdfAnalysisError,
    analyze_pdf,
)


PDF_BATCH_SIZES = {
    "eco": 64,
    "balanced": 128,
    "maximum": 256,
}

PDF_R6_BATCH_SIZES = {
    "eco": 1,
    "balanced": 2,
    "maximum": 4,
}


def count_candidates(
    wordlist_path: Path,
) -> int:
    total = 0

    with wordlist_path.open("rb") as file:
        for _ in file:
            total += 1

    return total


def _iter_pdf_batches(
    wordlist_path: Path,
    batch_size: int,
):
    batch: list[bytes] = []

    with wordlist_path.open("rb") as file:
        for raw_line in file:
            candidate = raw_line.rstrip(
                b"\r\n"
            )

            batch.append(candidate)

            if len(batch) >= batch_size:
                yield batch
                batch = []

        if batch:
            yield batch


def _check_pdf_r2_batch(
    owner_value: bytes,
    user_value: bytes,
    permissions: int,
    file_id: bytes,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote de candidatos contra
    PDF Standard Security Handler R2.
    """

    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        candidate = candidate_bytes.decode(
            "latin-1",
            errors="replace",
        )

        if verify_pdf_r2_password(
            password=candidate,
            owner_value=owner_value,
            user_value=user_value,
            permissions=permissions,
            file_id=file_id,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": last_candidate,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def _check_pdf_r6_batch(
    user_value: bytes,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote contra PDF R6 / AES-256.
    """

    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        candidate = candidate_bytes.decode(
            "utf-8",
            errors="replace",
        )

        if verify_pdf_r6_password(
            password=candidate,
            user_value=user_value,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": last_candidate,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def _check_pdf_r5_batch(
    user_value: bytes,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote contra PDF R5 / AES-256.
    """

    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        candidate = candidate_bytes.decode(
            "utf-8",
            errors="replace",
        )

        if verify_pdf_r5_password(
            password=candidate,
            user_value=user_value,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": last_candidate,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def _check_pdf_r3_batch(
    owner_value: bytes,
    user_value: bytes,
    permissions: int,
    file_id: bytes,
    key_length: int,
    encrypt_metadata: bool,
    batch: list[bytes],
) -> dict:
    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        candidate = candidate_bytes.decode(
            "latin-1",
            errors="replace",
        )

        if verify_pdf_r3_password(
            password=candidate,
            owner_value=owner_value,
            user_value=user_value,
            permissions=permissions,
            file_id=file_id,
            key_length=key_length,
            encrypt_metadata=encrypt_metadata,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": last_candidate,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def search_pdf_password(
    pdf_path: str | Path,
    wordlist_path: str | Path,
    profile: str = DEFAULT_PERFORMANCE_PROFILE,
    progress_callback: Callable[[dict], None] | None = None,
    status_callback: Callable[[str], None] | None = None,
    stop_callback: Callable[[], bool] | None = None,
) -> dict:

    pdf_path = Path(
        pdf_path
    ).expanduser()

    wordlist_path = Path(
        wordlist_path
    ).expanduser()

    if not pdf_path.is_file():
        raise FileNotFoundError(
            f"No existe el PDF: {pdf_path}"
        )

    if not wordlist_path.is_file():
        raise FileNotFoundError(
            f"No existe la wordlist: {wordlist_path}"
        )

    analysis = analyze_pdf(
        pdf_path
    )

    if not analysis.encrypted:
        raise PdfAnalysisError(
            "El PDF no está cifrado."
        )

    if analysis.security_handler != "Standard":
        raise PdfAnalysisError(
            "El PDF no utiliza el Security Handler Standard."
        )

    if analysis.r_value not in (2, 3, 4, 5, 6):
        raise PdfAnalysisError(
            "Esta versión del motor soporta "
            "PDF Standard Security Handler "
            "R2, R3, R4, R5 y R6."
        )

    if not analysis.owner_value:
        raise PdfAnalysisError(
            "No se encontró /O."
        )

    if not analysis.user_value:
        raise PdfAnalysisError(
            "No se encontró /U."
        )

    if analysis.permissions is None:
        raise PdfAnalysisError(
            "No se encontró /P."
        )

    if not analysis.file_id:
        raise PdfAnalysisError(
            "No se encontró /ID."
        )

    if analysis.r_value == 2:
        check_function = _check_pdf_r2_batch

        check_args = (
            analysis.owner_value,
            analysis.user_value,
            analysis.permissions,
            analysis.file_id,
        )

        engine_name = "PDF R2 RC4-40"

    elif analysis.r_value == 3:
        key_length = (
            analysis.key_length
            or 128
        )

        check_function = _check_pdf_r3_batch

        check_args = (
            analysis.owner_value,
            analysis.user_value,
            analysis.permissions,
            analysis.file_id,
            key_length,
            analysis.encrypt_metadata,
        )

        engine_name = (
            f"PDF R3 RC4-{key_length}"
        )

    elif analysis.r_value == 4:
        #
        # R4 utiliza el algoritmo de validación
        # de contraseña R3/R4. AESV2 protege
        # streams y strings del documento, pero
        # la validación de /U reutiliza este flujo.
        #
        if (
            analysis.v_value != 4
            or analysis.crypt_filter_method != "AESV2"
        ):
            raise PdfAnalysisError(
                "PDF R4 detectado, pero el Crypt Filter "
                "no es AESV2 compatible."
            )

        key_length = (
            analysis.key_length
            or 128
        )

        check_function = _check_pdf_r3_batch

        check_args = (
            analysis.owner_value,
            analysis.user_value,
            analysis.permissions,
            analysis.file_id,
            key_length,
            analysis.encrypt_metadata,
        )

        engine_name = "PDF R4 AES-128"

    elif analysis.r_value == 5:
        #
        # R5 / AES-256.
        #
        if (
            analysis.v_value != 5
            or analysis.crypt_filter_method != "AESV3"
        ):
            raise PdfAnalysisError(
                "PDF R5 detectado, pero el Crypt Filter "
                "no es AESV3 compatible."
            )

        if len(
            analysis.user_value
            or b""
        ) != 48:
            raise PdfAnalysisError(
                "El campo /U de PDF R5 no contiene "
                "48 bytes."
            )

        check_function = _check_pdf_r5_batch

        check_args = (
            analysis.user_value,
        )

        engine_name = "PDF R5 AES-256"

    else:
        #
        # R6 / AES-256.
        #
        if (
            analysis.v_value != 5
            or analysis.crypt_filter_method != "AESV3"
        ):
            raise PdfAnalysisError(
                "PDF R6 detectado, pero el Crypt Filter "
                "no es AESV3 compatible."
            )

        if len(
            analysis.user_value
            or b""
        ) != 48:
            raise PdfAnalysisError(
                "El campo /U de PDF R6 no contiene "
                "48 bytes."
            )

        check_function = _check_pdf_r6_batch

        check_args = (
            analysis.user_value,
        )

        engine_name = "PDF R6 AES-256"

    profile = (
        profile.strip().lower()
    )

    if profile not in PERFORMANCE_PROFILES:
        profile = DEFAULT_PERFORMANCE_PROFILE

    cpu_total = (
        os.cpu_count()
        or 1
    )

    workers = calculate_workers(
        profile,
        cpu_total,
    )

    if analysis.r_value == 6:
        batch_size = PDF_R6_BATCH_SIZES[
            profile
        ]
    else:
        batch_size = PDF_BATCH_SIZES[
            profile
        ]

    if status_callback:
        status_callback(
            "Analizando documento PDF..."
        )
        status_callback(
            f"Versión detectada: PDF "
            f"{analysis.pdf_version}."
        )
        status_callback(
            f"Cifrado detectado: "
            f"{analysis.encryption_type}."
        )
        status_callback(
            f"Security Handler: "
            f"{analysis.security_handler}."
        )
        status_callback(
            f"Revisión: R{analysis.r_value}."
        )
        status_callback(
            f"CPU disponibles: {cpu_total} | "
            f"Workers PDF: {workers} | "
            f"Lote: {batch_size}."
        )
        status_callback(
            "Contando candidatos de la wordlist..."
        )

    total_candidates = count_candidates(
        wordlist_path
    )

    if total_candidates == 0:
        raise ValueError(
            "La wordlist está vacía."
        )

    if status_callback:
        status_callback(
            f"Iniciando búsqueda sobre "
            f"{total_candidates:,} candidatos..."
        )

    started_at = time.perf_counter()

    checked = 0
    max_inflight = max(
        workers,
        workers * 2,
    )

    context = multiprocessing.get_context(
        "spawn"
    )

    executor = ProcessPoolExecutor(
        max_workers=workers,
        mp_context=context,
    )

    batches = iter(
        _iter_pdf_batches(
            wordlist_path,
            batch_size,
        )
    )

    pending = {}
    next_candidate_index = 0

    try:
        for _ in range(max_inflight):
            try:
                batch = next(batches)
            except StopIteration:
                break

            batch_start = next_candidate_index
            next_candidate_index += len(batch)

            future = executor.submit(
                check_function,
                *check_args,
                batch,
            )

            pending[future] = (
                batch_start,
                len(batch),
            )

        found_word = None
        found_index = None

        while pending:
            if (
                stop_callback
                and stop_callback()
            ):
                elapsed = (
                    time.perf_counter()
                    - started_at
                )

                return {
                    "status": "stopped",
                    "found": False,
                    "word": None,
                    "checked": checked,
                    "total": total_candidates,
                    "workers": workers,
                    "batch_size": batch_size,
                    "elapsed": elapsed,
                    "speed": (
                        checked / elapsed
                        if elapsed > 0
                        else 0.0
                    ),
                    "engine": engine_name,
                }

            done, _ = wait(
                pending,
                return_when=FIRST_COMPLETED,
            )

            for future in done:
                batch_start, batch_length = (
                    pending.pop(future)
                )

                result = future.result()

                checked += result["checked"]

                if result["found"]:
                    candidate_index = (
                        batch_start
                        + result["checked"]
                        - 1
                    )

                    if (
                        found_index is None
                        or candidate_index < found_index
                    ):
                        found_index = candidate_index
                        found_word = result["word"]

                if progress_callback:
                    elapsed = (
                        time.perf_counter()
                        - started_at
                    )

                    progress_callback(
                        {
                            "checked": checked,
                            "total": total_candidates,
                            "speed": (
                                checked / elapsed
                                if elapsed > 0
                                else 0.0
                            ),
                            "last_candidate": (
                                result[
                                    "last_candidate"
                                ].decode(
                                    "latin-1",
                                    errors="replace",
                                )
                                if result[
                                    "last_candidate"
                                ]
                                else ""
                            ),
                        }
                    )

                if found_word is None:
                    try:
                        batch = next(batches)
                    except StopIteration:
                        batch = None

                    if batch is not None:
                        batch_start = (
                            next_candidate_index
                        )

                        next_candidate_index += len(
                            batch
                        )

                        new_future = executor.submit(
                            check_function,
                            *check_args,
                            batch,
                        )

                        pending[new_future] = (
                            batch_start,
                            len(batch),
                        )

            if found_word is not None:
                #
                # No necesitamos iniciar más lotes.
                # Los que ya estaban en vuelo pueden terminar.
                #
                for future in pending:
                    future.cancel()

                break

    finally:
        executor.shutdown(
            wait=True,
            cancel_futures=True,
        )

    elapsed = (
        time.perf_counter()
        - started_at
    )

    if found_word is not None:
        #
        # Posición lógica dentro de la wordlist.
        #
        logical_checked = (
            found_index + 1
            if found_index is not None
            else checked
        )

        return {
            "status": "found",
            "found": True,
            "word": found_word,
            "checked": logical_checked,
            "total": total_candidates,
            "workers": workers,
            "batch_size": batch_size,
            "elapsed": elapsed,
            "speed": (
                checked / elapsed
                if elapsed > 0
                else 0.0
            ),
            "engine": engine_name,
        }

    return {
        "status": "not_found",
        "found": False,
        "word": None,
        "checked": total_candidates,
        "total": total_candidates,
        "workers": workers,
        "batch_size": batch_size,
        "elapsed": elapsed,
        "speed": (
            checked / elapsed
            if elapsed > 0
            else 0.0
        ),
        "engine": engine_name,
    }
