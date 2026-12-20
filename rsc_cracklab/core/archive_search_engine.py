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

from rsc_cracklab.core.search_engine import (
    DEFAULT_PERFORMANCE_PROFILE,
    PERFORMANCE_PROFILES,
    calculate_workers,
)
from rsc_cracklab.core.zip_aes import (
    ZipAesError,
    analyze_zip_aes,
    verify_zip_aes_password,
)

from rsc_cracklab.targets.zip_archive import (
    ZipAnalysisError,
    analyze_zip,
    verify_password,
)
from rsc_cracklab.targets.rar_archive import (
    RarAnalysisError,
    analyze_rar,
)
from rsc_cracklab.targets.sevenzip_archive import (
    SevenZipAnalysisError,
    analyze_7z,
    verify_7z_password,
)
from rsc_cracklab.core.rar5_crypto import (
    verify_rar5_password,
)
from rsc_cracklab.core.rar3_crypto import (
    rar3_method_supported,
    verify_rar3_stored_password,
)


def count_candidates(
    wordlist_path: Path,
) -> int:
    total = 0

    with wordlist_path.open(
        "rb"
    ) as file:
        for _ in file:
            total += 1

    return total


ZIP_CRYPTO_BATCH_SIZES = {
    "eco": 2_000,
    "balanced": 5_000,
    "maximum": 10_000,
}

ZIP_AES_BATCH_SIZES = {
    "eco": 8,
    "balanced": 16,
    "maximum": 32,
}


def _check_zip_crypto_batch(
    archive_path: str,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote ZipCrypto dentro de un proceso independiente.
    """

    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        if verify_password(
            archive_path,
            candidate_bytes,
        ):
            return {
                "found": True,
                "word": candidate_bytes.decode(
                    "utf-8",
                    errors="replace",
                ),
                "checked": checked,
                "last_candidate": candidate_bytes,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def _check_zip_aes_batch(
    zip_aes_info: "ZipAesInfo",
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote ZIP AES dentro de un proceso independiente.
    """

    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        if verify_zip_aes_password(
            zip_aes_info,
            candidate_bytes,
        ):
            return {
                "found": True,
                "word": candidate_bytes.decode(
                    "utf-8",
                    errors="replace",
                ),
                "checked": checked,
                "last_candidate": candidate_bytes,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def search_zip_password(
    archive_path: str | Path,
    wordlist_path: str | Path,
    profile: str = DEFAULT_PERFORMANCE_PROFILE,
    progress_callback: Callable[[dict], None] | None = None,
    status_callback: Callable[[str], None] | None = None,
    stop_callback: Callable[[], bool] | None = None,
) -> dict:

    archive_path = Path(
        archive_path
    ).expanduser()

    wordlist_path = Path(
        wordlist_path
    ).expanduser()

    if not archive_path.is_file():
        raise FileNotFoundError(
            f"No existe el ZIP: {archive_path}"
        )

    if not wordlist_path.is_file():
        raise FileNotFoundError(
            f"No existe la wordlist: {wordlist_path}"
        )

    analysis = analyze_zip(
        archive_path
    )

    if not analysis.encrypted:
        raise ZipAnalysisError(
            "El ZIP no está protegido con contraseña."
        )

    zip_aes_info = None

    if analysis.encryption_type == "ZipCrypto probable":

        check_function = _check_zip_crypto_batch

        check_args = (
            str(archive_path),
        )

        batch_size_table = ZIP_CRYPTO_BATCH_SIZES

        engine_name = "ZipCrypto"

    elif analysis.encryption_type == "ZIP AES":

        try:
            zip_aes_info = analyze_zip_aes(
                archive_path
            )

        except ZipAesError as exc:
            raise ZipAnalysisError(
                str(exc)
            ) from exc

        check_function = _check_zip_aes_batch

        check_args = (
            zip_aes_info,
        )

        batch_size_table = ZIP_AES_BATCH_SIZES

        engine_name = (
            f"ZIP AES-"
            f"{zip_aes_info.key_size * 8} "
            f"AE-{zip_aes_info.vendor_version}"
        )

    else:
        raise ZipAnalysisError(
            "Cifrado ZIP todavía no soportado: "
            f"{analysis.encryption_type}"
        )

    profile = (
        profile
        .strip()
        .lower()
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

    batch_size = batch_size_table[
        profile
    ]

    if status_callback:
        status_callback(
            "Analizando archivo ZIP..."
        )

        status_callback(
            f"Cifrado detectado: "
            f"{analysis.encryption_type}."
        )

        status_callback(
            f"Motor seleccionado: {engine_name}."
        )

        status_callback(
            f"CPU disponibles: {cpu_total} | "
            f"Workers: {workers} | "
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
    last_update = started_at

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
        _iter_rar_batches(
            wordlist_path,
            batch_size,
        )
    )

    pending = {}

    next_candidate_index = 0

    try:
        for _ in range(
            max_inflight
        ):
            try:
                batch = next(
                    batches
                )

            except StopIteration:
                break

            batch_start = (
                next_candidate_index
            )

            next_candidate_index += len(
                batch
            )

            future = executor.submit(
                check_function,
                *check_args,
                batch,
            )

            pending[future] = {
                "size": len(batch),
                "start": batch_start,
            }

        while pending:

            if (
                stop_callback
                and stop_callback()
            ):
                elapsed = (
                    time.perf_counter()
                    - started_at
                )

                speed = (
                    checked / elapsed
                    if elapsed > 0
                    else 0.0
                )

                for future in pending:
                    future.cancel()

                return {
                    "status": "stopped",
                    "found": False,
                    "checked": checked,
                    "total": total_candidates,
                    "elapsed": elapsed,
                    "speed": speed,
                    "workers": workers,
                    "cpu_total": cpu_total,
                    "batch_size": batch_size,
                    "profile": profile,
                    "encryption_type": (
                        analysis.encryption_type
                    ),
                }

            done, _ = wait(
                pending,
                timeout=0.10,
                return_when=FIRST_COMPLETED,
            )

            if not done:
                continue

            for future in done:

                batch_meta = pending.pop(
                    future,
                    None,
                )

                if batch_meta is None:
                    continue

                result = future.result()

                checked += int(
                    result.get(
                        "checked",
                        0,
                    )
                )

                raw_candidate = result.get(
                    "last_candidate",
                    b"",
                )

                candidate_text = (
                    raw_candidate.decode(
                        "utf-8",
                        errors="replace",
                    )
                )

                if result.get(
                    "found"
                ):
                    elapsed = (
                        time.perf_counter()
                        - started_at
                    )

                    logical_checked = (
                        int(
                            batch_meta[
                                "start"
                            ]
                        )
                        + int(
                            result.get(
                                "checked",
                                0,
                            )
                        )
                    )

                    speed = (
                        logical_checked
                        / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    for other in pending:
                        other.cancel()

                    return {
                        "status": "found",
                        "found": True,
                        "word": result.get(
                            "word"
                        ),
                        "checked": logical_checked,
                        "total": total_candidates,
                        "elapsed": elapsed,
                        "speed": speed,
                        "workers": workers,
                        "cpu_total": cpu_total,
                        "batch_size": batch_size,
                        "profile": profile,
                        "encryption_type": (
                            analysis.encryption_type
                        ),
                    }

                try:
                    next_batch = next(
                        batches
                    )

                    batch_start = (
                        next_candidate_index
                    )

                    next_candidate_index += len(
                        next_batch
                    )

                    new_future = executor.submit(
                        check_function,
                        *check_args,
                        next_batch,
                    )

                    pending[new_future] = {
                        "size": len(
                            next_batch
                        ),
                        "start": batch_start,
                    }

                except StopIteration:
                    pass

                now = time.perf_counter()

                if (
                    progress_callback
                    and now - last_update >= 0.10
                ):
                    elapsed = (
                        now - started_at
                    )

                    speed = (
                        checked / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    remaining = max(
                        0,
                        total_candidates
                        - checked,
                    )

                    eta = (
                        remaining / speed
                        if speed > 0
                        else None
                    )

                    percent = (
                        checked
                        / total_candidates
                        * 100
                    )

                    progress_callback(
                        {
                            "checked": checked,
                            "total": total_candidates,
                            "percent": min(
                                percent,
                                100.0,
                            ),
                            "speed": speed,
                            "elapsed": elapsed,
                            "eta": eta,
                            "candidate": candidate_text,
                            "workers": workers,
                            "cpu_total": cpu_total,
                            "batch_size": batch_size,
                            "profile": profile,
                        }
                    )

                    last_update = now

        elapsed = (
            time.perf_counter()
            - started_at
        )

        speed = (
            checked / elapsed
            if elapsed > 0
            else 0.0
        )

        return {
            "status": "completed",
            "found": False,
            "checked": checked,
            "total": total_candidates,
            "elapsed": elapsed,
            "speed": speed,
            "workers": workers,
            "cpu_total": cpu_total,
            "batch_size": batch_size,
            "profile": profile,
            "encryption_type": (
                analysis.encryption_type
            ),
        }

    finally:
        executor.shutdown(
            wait=True,
            cancel_futures=True,
        )


RAR_BATCH_SIZES = {
    "eco": 8,
    "balanced": 16,
    "maximum": 32,
}

RAR4_BATCH_SIZES = {
    "eco": 2,
    "balanced": 4,
    "maximum": 8,
}

RAR4_COMPRESSED_BATCH_SIZES = {
    "eco": 8,
    "balanced": 16,
    "maximum": 32,
}


def _check_rar5_batch(
    salt: bytes,
    kdf_count: int,
    check_value: bytes,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote RAR5 dentro de un proceso independiente.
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

        if verify_rar5_password(
            password=candidate,
            salt=salt,
            kdf_count=kdf_count,
            check_value=check_value,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": candidate_bytes,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def _check_rar4_stored_batch(
    salt: bytes,
    encrypted_data: bytes,
    expected_crc: bytes,
    unpacked_size: int,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote de candidatos contra un
    RAR3/RAR4 Stored (método 0x30).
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

        if verify_rar3_stored_password(
            password=candidate,
            salt=salt,
            encrypted_data=encrypted_data,
            expected_crc=expected_crc,
            unpacked_size=unpacked_size,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": candidate_bytes,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def _check_rar4_unrar_batch(
    archive_path: str,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote de candidatos contra un archivo
    RAR3/RAR4 comprimido utilizando libunrar in-process.

    La importación es local para que ZIP, RAR5 y RAR4 Stored
    puedan seguir cargando aunque libunrar no esté disponible.
    """

    from rsc_cracklab.core.unrar_backend import (
        test_rar_password,
    )

    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        candidate = candidate_bytes.decode(
            "utf-8",
            errors="replace",
        )

        if test_rar_password(
            archive_path=archive_path,
            password=candidate,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": candidate_bytes,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def _iter_rar_batches(
    wordlist_path: Path,
    batch_size: int,
):
    batch: list[bytes] = []

    with wordlist_path.open(
        "rb"
    ) as file:
        for raw_line in file:
            candidate = raw_line.rstrip(
                b"\r\n"
            )

            batch.append(
                candidate
            )

            if len(batch) >= batch_size:
                yield batch
                batch = []

        if batch:
            yield batch


SEVENZIP_BATCH_SIZES = {
    "eco": 2,
    "balanced": 4,
    "maximum": 8,
}


def _check_7z_batch(
    archive_path: str,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote 7z dentro de un proceso independiente.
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

        if verify_7z_password(
            archive_path,
            candidate,
        ):
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": candidate_bytes,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def search_7z_password(
    archive_path: str | Path,
    wordlist_path: str | Path,
    profile: str = DEFAULT_PERFORMANCE_PROFILE,
    progress_callback: Callable[[dict], None] | None = None,
    status_callback: Callable[[str], None] | None = None,
    stop_callback: Callable[[], bool] | None = None,
) -> dict:

    archive_path = Path(
        archive_path
    ).expanduser()

    wordlist_path = Path(
        wordlist_path
    ).expanduser()

    if not archive_path.is_file():
        raise FileNotFoundError(
            f"No existe el archivo 7z: {archive_path}"
        )

    if not wordlist_path.is_file():
        raise FileNotFoundError(
            f"No existe la wordlist: {wordlist_path}"
        )

    analysis = analyze_7z(
        archive_path
    )

    if not analysis.encrypted:
        raise SevenZipAnalysisError(
            "El archivo 7z no está protegido "
            "con contraseña."
        )

    if analysis.encryption_type != "7zAES":
        raise SevenZipAnalysisError(
            "Esta versión del motor soporta "
            "archivos 7z cifrados con 7zAES."
        )

    profile = (
        profile
        .strip()
        .lower()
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

    check_function = _check_7z_batch

    check_args = (
        str(archive_path),
    )

    batch_size = SEVENZIP_BATCH_SIZES[
        profile
    ]

    if status_callback:
        status_callback(
            "Analizando archivo 7z..."
        )
        status_callback(
            f"Cifrado detectado: "
            f"{analysis.encryption_type}."
        )
        status_callback(
            "Cabecera cifrada: "
            f"{'Sí' if analysis.header_encrypted else 'No'}."
        )
        status_callback(
            "Backend 7z: "
            f"{analysis.backend}."
        )
        status_callback(
            f"CPU disponibles: {cpu_total} | "
            f"Workers: {workers} | "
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
    last_update = started_at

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
        _iter_rar_batches(
            wordlist_path,
            batch_size,
        )
    )

    pending = {}

    next_candidate_index = 0

    try:
        for _ in range(
            max_inflight
        ):
            try:
                batch = next(
                    batches
                )

            except StopIteration:
                break

            batch_start = (
                next_candidate_index
            )

            next_candidate_index += len(
                batch
            )

            future = executor.submit(
                check_function,
                *check_args,
                batch,
            )

            pending[future] = {
                "size": len(batch),
                "start": batch_start,
            }

        while pending:

            if (
                stop_callback
                and stop_callback()
            ):
                elapsed = (
                    time.perf_counter()
                    - started_at
                )

                speed = (
                    checked / elapsed
                    if elapsed > 0
                    else 0.0
                )

                for future in pending:
                    future.cancel()

                return {
                    "status": "stopped",
                    "found": False,
                    "word": None,
                    "checked": checked,
                    "total": total_candidates,
                    "elapsed": elapsed,
                    "speed": speed,
                    "workers": workers,
                    "cpu_total": cpu_total,
                    "batch_size": batch_size,
                    "profile": profile,
                    "encryption_type": (
                        analysis.encryption_type
                    ),
                    "header_encrypted": (
                        analysis.header_encrypted
                    ),
                    "engine": "7zAES / 7-Zip backend",
                }

            done, _ = wait(
                pending,
                timeout=0.10,
                return_when=FIRST_COMPLETED,
            )

            if not done:
                continue

            for future in done:

                batch_meta = pending.pop(
                    future,
                    None,
                )

                if batch_meta is None:
                    continue

                result = future.result()

                checked += int(
                    result.get(
                        "checked",
                        0,
                    )
                )

                raw_candidate = result.get(
                    "last_candidate",
                    b"",
                )

                candidate_text = (
                    raw_candidate.decode(
                        "utf-8",
                        errors="replace",
                    )
                )

                if result.get(
                    "found"
                ):
                    elapsed = (
                        time.perf_counter()
                        - started_at
                    )

                    logical_checked = (
                        int(
                            batch_meta[
                                "start"
                            ]
                        )
                        + int(
                            result.get(
                                "checked",
                                0,
                            )
                        )
                    )

                    speed = (
                        logical_checked
                        / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    for other in pending:
                        other.cancel()

                    return {
                        "status": "found",
                        "found": True,
                        "word": result.get(
                            "word"
                        ),
                        "checked": logical_checked,
                        "total": total_candidates,
                        "elapsed": elapsed,
                        "speed": speed,
                        "workers": workers,
                        "cpu_total": cpu_total,
                        "batch_size": batch_size,
                        "profile": profile,
                        "encryption_type": (
                            analysis.encryption_type
                        ),
                        "header_encrypted": (
                            analysis.header_encrypted
                        ),
                        "engine": "7zAES / 7-Zip backend",
                    }

                try:
                    next_batch = next(
                        batches
                    )

                    batch_start = (
                        next_candidate_index
                    )

                    next_candidate_index += len(
                        next_batch
                    )

                    new_future = executor.submit(
                        check_function,
                        *check_args,
                        next_batch,
                    )

                    pending[new_future] = {
                        "size": len(
                            next_batch
                        ),
                        "start": batch_start,
                    }

                except StopIteration:
                    pass

                now = time.perf_counter()

                if (
                    progress_callback
                    and now - last_update >= 0.10
                ):
                    elapsed = (
                        now - started_at
                    )

                    speed = (
                        checked / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    remaining = max(
                        0,
                        total_candidates - checked,
                    )

                    eta = (
                        remaining / speed
                        if speed > 0
                        else None
                    )

                    percent = (
                        checked
                        / total_candidates
                        * 100
                    )

                    progress_callback(
                        {
                            "checked": checked,
                            "total": total_candidates,
                            "percent": min(
                                percent,
                                100.0,
                            ),
                            "speed": speed,
                            "elapsed": elapsed,
                            "eta": eta,
                            "candidate": candidate_text,
                            "workers": workers,
                            "cpu_total": cpu_total,
                            "batch_size": batch_size,
                            "profile": profile,
                        }
                    )

                    last_update = now

        elapsed = (
            time.perf_counter()
            - started_at
        )

        speed = (
            checked / elapsed
            if elapsed > 0
            else 0.0
        )

        return {
            "status": "not_found",
            "found": False,
            "word": None,
            "checked": checked,
            "total": total_candidates,
            "elapsed": elapsed,
            "speed": speed,
            "workers": workers,
            "cpu_total": cpu_total,
            "batch_size": batch_size,
            "profile": profile,
            "encryption_type": (
                analysis.encryption_type
            ),
            "header_encrypted": (
                analysis.header_encrypted
            ),
            "engine": "7zAES / 7-Zip backend",
        }

    finally:
        executor.shutdown(
            wait=True,
            cancel_futures=True,
        )


def search_rar_password(
    archive_path: str | Path,
    wordlist_path: str | Path,
    profile: str = DEFAULT_PERFORMANCE_PROFILE,
    progress_callback: Callable[[dict], None] | None = None,
    status_callback: Callable[[str], None] | None = None,
    stop_callback: Callable[[], bool] | None = None,
) -> dict:

    archive_path = Path(
        archive_path
    ).expanduser()

    wordlist_path = Path(
        wordlist_path
    ).expanduser()

    if not archive_path.is_file():
        raise FileNotFoundError(
            f"No existe el RAR: {archive_path}"
        )

    if not wordlist_path.is_file():
        raise FileNotFoundError(
            f"No existe la wordlist: {wordlist_path}"
        )

    analysis = analyze_rar(
        archive_path
    )

    profile = (
        profile
        .strip()
        .lower()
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

    #
    # ========================================================
    # SELECCIÓN DEL MOTOR RAR
    # ========================================================
    #

    if analysis.rar_version == "RAR5":

        if analysis.encrypted_headers:

            if not analysis.password_check_available:
                raise RarAnalysisError(
                    "El RAR5 con cabeceras cifradas no contiene "
                    "Password Check utilizable."
                )

            if (
                analysis.header_kdf_count is None
                or analysis.header_salt is None
                or analysis.header_check_value is None
            ):
                raise RarAnalysisError(
                    "El RAR5 con cabeceras cifradas no contiene "
                    "los parámetros necesarios para búsqueda."
                )

            check_function = _check_rar5_batch

            check_args = (
                analysis.header_salt,
                analysis.header_kdf_count,
                analysis.header_check_value,
            )

            entry_kdf_count = (
                analysis.header_kdf_count
            )

            engine_name = (
                "RAR5 Header Encryption"
            )

        else:

            if not analysis.encrypted_files:
                raise RarAnalysisError(
                    "No se encontraron archivos RAR5 cifrados."
                )

            entry = analysis.encrypted_files[0]

            if not entry.password_check_available:
                raise RarAnalysisError(
                    "El RAR5 no contiene Password Check utilizable."
                )

            if not entry.check_value:
                raise RarAnalysisError(
                    "El RAR5 no contiene Check Value."
                )

            check_function = _check_rar5_batch

            check_args = (
                entry.salt,
                entry.kdf_count,
                entry.check_value,
            )

            entry_kdf_count = (
                entry.kdf_count
            )

            engine_name = "RAR5"

        batch_size = RAR_BATCH_SIZES[
            profile
        ]

        if status_callback:
            status_callback(
                "Analizando archivo RAR..."
            )

            status_callback(
                "Versión detectada: RAR5."
            )

            status_callback(
                f"Cifrado detectado: "
                f"{analysis.encryption_type}."
            )

            status_callback(
                f"KDF count: "
                f"{entry_kdf_count} "
                f"({1 << entry_kdf_count:,} iteraciones)."
            )

    elif analysis.rar_version == "RAR4":

        if not analysis.rar4_encrypted_files:
            raise RarAnalysisError(
                "No se encontraron archivos "
                "RAR3/RAR4 cifrados."
            )

        entry = analysis.rar4_encrypted_files[0]

        #
        # ----------------------------------------------------
        # RAR3/RAR4 STORED - 0x30
        # ----------------------------------------------------
        #
        if entry.method == 0x30:

            check_function = (
                _check_rar4_stored_batch
            )

            check_args = (
                entry.salt,
                entry.encrypted_data,
                entry.crc,
                entry.unpacked_size,
            )

            batch_size = RAR4_BATCH_SIZES[
                profile
            ]

            engine_name = (
                "RAR3/RAR4 Stored"
            )

            if status_callback:
                status_callback(
                    "Analizando archivo RAR..."
                )

                status_callback(
                    "Versión detectada: RAR4."
                )

                status_callback(
                    f"Cifrado detectado: "
                    f"{analysis.encryption_type}."
                )

                status_callback(
                    "Método: 0x30 (Stored)."
                )

                status_callback(
                    "Backend: motor RSC nativo."
                )

                status_callback(
                    "KDF RAR3/RAR4: "
                    "262,144 rondas SHA-1."
                )

        #
        # ----------------------------------------------------
        # RAR3/RAR4 COMPRIMIDO - 0x31 .. 0x35
        # ----------------------------------------------------
        #
        elif 0x31 <= entry.method <= 0x35:

            check_function = (
                _check_rar4_unrar_batch
            )

            check_args = (
                str(archive_path),
            )

            batch_size = (
                RAR4_COMPRESSED_BATCH_SIZES[
                    profile
                ]
            )

            engine_name = (
                "RAR3/RAR4 comprimido"
            )

            if status_callback:
                status_callback(
                    "Analizando archivo RAR..."
                )

                status_callback(
                    "Versión detectada: RAR4."
                )

                status_callback(
                    f"Cifrado detectado: "
                    f"{analysis.encryption_type}."
                )

                status_callback(
                    f"Método: "
                    f"0x{entry.method:02x} "
                    "(comprimido)."
                )

                status_callback(
                    "Backend: libunrar in-process."
                )

        else:
            raise RarAnalysisError(
                "RAR3/RAR4 detectado, pero el método "
                f"0x{entry.method:02x} todavía no es "
                "compatible con búsqueda."
            )

    else:
        raise RarAnalysisError(
            f"Versión RAR no soportada: "
            f"{analysis.rar_version}"
        )

    if status_callback:
        status_callback(
            f"CPU disponibles: {cpu_total} | "
            f"Workers {engine_name}: {workers} | "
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
    last_update = started_at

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
        _iter_rar_batches(
            wordlist_path,
            batch_size,
        )
    )

    pending = {}

    next_candidate_index = 0

    try:
        #
        # Primera carga.
        #
        for _ in range(
            max_inflight
        ):
            try:
                batch = next(
                    batches
                )

            except StopIteration:
                break

            batch_start = (
                next_candidate_index
            )

            next_candidate_index += len(
                batch
            )

            future = executor.submit(
                check_function,
                *check_args,
                batch,
            )

            pending[future] = {
                "size": len(batch),
                "start": batch_start,
            }

        while pending:

            if (
                stop_callback
                and stop_callback()
            ):
                elapsed = (
                    time.perf_counter()
                    - started_at
                )

                speed = (
                    checked / elapsed
                    if elapsed > 0
                    else 0.0
                )

                for future in pending:
                    future.cancel()

                executor.shutdown(
                    wait=False,
                    cancel_futures=True,
                )

                executor = None

                return {
                    "status": "stopped",
                    "found": False,
                    "checked": checked,
                    "total": total_candidates,
                    "elapsed": elapsed,
                    "speed": speed,
                    "workers": workers,
                    "cpu_total": cpu_total,
                    "batch_size": batch_size,
                    "profile": profile,
                    "archive_type": "RAR",
                    "rar_version": analysis.rar_version,
                    "encryption_type": analysis.encryption_type,
                    "engine": engine_name,
                }

            done, _ = wait(
                pending,
                timeout=0.10,
                return_when=FIRST_COMPLETED,
            )

            if not done:
                continue

            for future in done:

                batch_meta = pending.pop(
                    future,
                    None,
                )

                if batch_meta is None:
                    continue

                result = future.result()

                checked += int(
                    result.get(
                        "checked",
                        0,
                    )
                )

                raw_candidate = result.get(
                    "last_candidate",
                    b"",
                )

                candidate_text = (
                    raw_candidate.decode(
                        "utf-8",
                        errors="replace",
                    )
                )

                #
                # COINCIDENCIA
                #
                if result.get(
                    "found"
                ):
                    elapsed = (
                        time.perf_counter()
                        - started_at
                    )

                    logical_checked = (
                        int(
                            batch_meta[
                                "start"
                            ]
                        )
                        + int(
                            result.get(
                                "checked",
                                0,
                            )
                        )
                    )

                    speed = (
                        logical_checked
                        / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    for other in pending:
                        other.cancel()

                    return {
                        "status": "found",
                        "found": True,
                        "word": result.get(
                            "word"
                        ),
                        "checked": logical_checked,
                        "total": total_candidates,
                        "elapsed": elapsed,
                        "speed": speed,
                        "workers": workers,
                        "cpu_total": cpu_total,
                        "batch_size": batch_size,
                        "profile": profile,
                        "archive_type": "RAR",
                        "rar_version": analysis.rar_version,
                        "encryption_type": analysis.encryption_type,
                        "engine": engine_name,
                    }

                #
                # Reponer un lote.
                #
                try:
                    next_batch = next(
                        batches
                    )

                    batch_start = (
                        next_candidate_index
                    )

                    next_candidate_index += len(
                        next_batch
                    )

                    new_future = executor.submit(
                        check_function,
                        *check_args,
                        next_batch,
                    )

                    pending[new_future] = {
                        "size": len(
                            next_batch
                        ),
                        "start": batch_start,
                    }

                except StopIteration:
                    pass

                now = time.perf_counter()

                if (
                    progress_callback
                    and now - last_update >= 0.20
                ):
                    elapsed = (
                        now - started_at
                    )

                    speed = (
                        checked / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    remaining = max(
                        0,
                        total_candidates
                        - checked,
                    )

                    eta = (
                        remaining / speed
                        if speed > 0
                        else None
                    )

                    percent = (
                        checked
                        / total_candidates
                        * 100
                    )

                    progress_callback(
                        {
                            "checked": checked,
                            "total": total_candidates,
                            "percent": min(
                                percent,
                                100.0,
                            ),
                            "speed": speed,
                            "elapsed": elapsed,
                            "eta": eta,
                            "candidate": candidate_text,
                            "workers": workers,
                            "cpu_total": cpu_total,
                            "batch_size": batch_size,
                            "profile": profile,
                            "engine": engine_name,
                        }
                    )

                    last_update = now

        elapsed = (
            time.perf_counter()
            - started_at
        )

        speed = (
            checked / elapsed
            if elapsed > 0
            else 0.0
        )

        return {
            "status": "completed",
            "found": False,
            "checked": checked,
            "total": total_candidates,
            "elapsed": elapsed,
            "speed": speed,
            "workers": workers,
            "cpu_total": cpu_total,
            "batch_size": batch_size,
            "profile": profile,
            "archive_type": "RAR",
            "rar_version": analysis.rar_version,
            "encryption_type": analysis.encryption_type,
            "engine": engine_name,
        }

    finally:
        if executor is not None:
            executor.shutdown(
                wait=True,
                cancel_futures=True,
            )
