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

from rsc_cracklab.core.office_crypto import (
    verify_office_agile_password,
    verify_office_standard_password,
)
from rsc_cracklab.core.search_engine import (
    DEFAULT_PERFORMANCE_PROFILE,
    PERFORMANCE_PROFILES,
    calculate_workers,
)
from rsc_cracklab.targets.office_document import (
    OfficeAnalysisError,
    analyze_office_document,
)


OFFICE_BATCH_SIZES = {
    "eco": 2,
    "balanced": 4,
    "maximum": 8,
}

OFFICE_STANDARD_BATCH_SIZES = {
    "eco": 8,
    "balanced": 16,
    "maximum": 32,
}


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


def _iter_office_batches(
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


def _check_office_standard_batch(
    salt: bytes,
    encrypted_verifier: bytes,
    encrypted_verifier_hash: bytes,
    verifier_hash_size: int,
    key_bits: int,
    alg_id: int,
    hash_alg_id: int,
    provider_type: int,
    batch: list[bytes],
) -> dict:
    """
    Comprueba un lote contra Office
    Standard Encryption AES/SHA-1.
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

        if verify_office_standard_password(
            password=candidate,
            salt=salt,
            encrypted_verifier=encrypted_verifier,
            encrypted_verifier_hash=(
                encrypted_verifier_hash
            ),
            verifier_hash_size=(
                verifier_hash_size
            ),
            key_bits=key_bits,
            alg_id=alg_id,
            hash_alg_id=hash_alg_id,
            provider_type=provider_type,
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


def _check_office_agile_batch(
    password_salt: bytes,
    spin_count: int,
    hash_algorithm: str,
    key_bits: int,
    block_size: int,
    encrypted_verifier_hash_input: bytes,
    encrypted_verifier_hash_value: bytes,
    batch: list[bytes],
) -> dict:
    checked = 0
    last_candidate = b""

    for candidate_bytes in batch:
        checked += 1
        last_candidate = candidate_bytes

        candidate = candidate_bytes.decode(
            "utf-8",
            errors="replace",
        )

        if verify_office_agile_password(
            password=candidate,
            password_salt=password_salt,
            spin_count=spin_count,
            hash_algorithm=hash_algorithm,
            key_bits=key_bits,
            block_size=block_size,
            encrypted_verifier_hash_input=(
                encrypted_verifier_hash_input
            ),
            encrypted_verifier_hash_value=(
                encrypted_verifier_hash_value
            ),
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


def search_office_password(
    office_path: str | Path,
    wordlist_path: str | Path,
    profile: str = DEFAULT_PERFORMANCE_PROFILE,
    progress_callback: Callable[[dict], None] | None = None,
    status_callback: Callable[[str], None] | None = None,
    stop_callback: Callable[[], bool] | None = None,
) -> dict:

    office_path = Path(
        office_path
    ).expanduser()

    wordlist_path = Path(
        wordlist_path
    ).expanduser()

    if not office_path.is_file():
        raise FileNotFoundError(
            f"No existe el documento Office: {office_path}"
        )

    if not wordlist_path.is_file():
        raise FileNotFoundError(
            f"No existe la wordlist: {wordlist_path}"
        )

    analysis = analyze_office_document(
        office_path
    )

    if not analysis.encrypted:
        raise OfficeAnalysisError(
            "El documento Office no está cifrado."
        )

    if analysis.encryption_type not in (
        "Agile Encryption",
        "Standard Encryption",
    ):
        raise OfficeAnalysisError(
            "Esta versión del motor soporta "
            "Office Agile y Standard Encryption."
        )

    if analysis.encryption_type == "Agile Encryption":
        required = (
            analysis.password_salt,
            analysis.spin_count,
            analysis.hash_algorithm,
            analysis.key_bits,
            analysis.block_size,
            analysis.encrypted_verifier_hash_input,
            analysis.encrypted_verifier_hash_value,
        )

        if any(
            value is None
            for value in required
        ):
            raise OfficeAnalysisError(
                "Faltan parámetros Agile necesarios "
                "para comprobar contraseñas."
            )

    else:
        required = (
            analysis.standard_salt,
            analysis.standard_encrypted_verifier,
            analysis.standard_encrypted_verifier_hash,
            analysis.standard_verifier_hash_size,
            analysis.standard_key_bits,
            analysis.standard_alg_id,
            analysis.standard_hash_alg_id,
            analysis.standard_provider_type,
        )

        if any(
            value is None
            for value in required
        ):
            raise OfficeAnalysisError(
                "Faltan parámetros Standard necesarios "
                "para comprobar contraseñas."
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

    if analysis.encryption_type == "Agile Encryption":
        batch_size = OFFICE_BATCH_SIZES[
            profile
        ]

        check_function = (
            _check_office_agile_batch
        )

        check_args = (
            analysis.password_salt,
            analysis.spin_count,
            analysis.hash_algorithm,
            analysis.key_bits,
            analysis.block_size,
            analysis.encrypted_verifier_hash_input,
            analysis.encrypted_verifier_hash_value,
        )

        engine_name = (
            "Office Agile "
            f"{analysis.cipher_algorithm}-"
            f"{analysis.key_bits} "
            f"{analysis.hash_algorithm}"
        )

    else:
        batch_size = OFFICE_STANDARD_BATCH_SIZES[
            profile
        ]

        check_function = (
            _check_office_standard_batch
        )

        check_args = (
            analysis.standard_salt,
            analysis.standard_encrypted_verifier,
            analysis.standard_encrypted_verifier_hash,
            analysis.standard_verifier_hash_size,
            analysis.standard_key_bits,
            analysis.standard_alg_id,
            analysis.standard_hash_alg_id,
            analysis.standard_provider_type,
        )

        engine_name = (
            "Office Standard "
            f"{analysis.cipher_algorithm}-"
            f"{analysis.key_bits} "
            f"{analysis.hash_algorithm}"
        )

    if status_callback:
        status_callback(
            "Analizando documento Office..."
        )
        status_callback(
            f"Cifrado detectado: "
            f"{analysis.encryption_type}."
        )
        status_callback(
            f"Cipher: {analysis.cipher_algorithm} "
            f"{analysis.key_bits}-bit."
        )

        if analysis.encryption_type == "Agile Encryption":
            status_callback(
                f"Hash: {analysis.hash_algorithm} | "
                f"Spin count: {analysis.spin_count:,}."
            )
        else:
            status_callback(
                f"Hash: {analysis.hash_algorithm} | "
                "Standard Encryption."
            )
        status_callback(
            f"CPU disponibles: {cpu_total} | "
            f"Workers Office: {workers} | "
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
        _iter_office_batches(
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

                speed = (
                    checked / elapsed
                    if elapsed > 0
                    else 0.0
                )

                return {
                    "status": "stopped",
                    "found": False,
                    "word": None,
                    "checked": checked,
                    "total": total_candidates,
                    "elapsed": elapsed,
                    "speed": speed,
                    "workers": workers,
                    "batch_size": batch_size,
                    "engine": engine_name,
                }

            done, _ = wait(
                pending,
                return_when=FIRST_COMPLETED,
                timeout=0.1,
            )

            if not done:
                continue

            for future in done:
                batch_start, batch_length = (
                    pending.pop(
                        future
                    )
                )

                result = future.result()

                if result["found"]:
                    candidate_index = (
                        batch_start
                        + result["checked"]
                        - 1
                    )

                    if (
                        found_index is None
                        or candidate_index
                        < found_index
                    ):
                        found_index = (
                            candidate_index
                        )

                        found_word = (
                            result["word"]
                        )

                checked += result[
                    "checked"
                ]

                now = time.perf_counter()
                elapsed = (
                    now
                    - started_at
                )

                speed = (
                    checked / elapsed
                    if elapsed > 0
                    else 0.0
                )

                if (
                    progress_callback
                    and (
                        now - last_update >= 0.1
                        or result["found"]
                    )
                ):
                    remaining = max(
                        total_candidates
                        - checked,
                        0,
                    )

                    eta = (
                        remaining / speed
                        if speed > 0
                        else None
                    )

                    progress_callback(
                        {
                            "checked": checked,
                            "total": total_candidates,
                            "percent": (
                                checked
                                / total_candidates
                                * 100.0
                            ),
                            "speed": speed,
                            "elapsed": elapsed,
                            "eta": eta,
                            "candidate": (
                                result[
                                    "last_candidate"
                                ].decode(
                                    "utf-8",
                                    errors="replace",
                                )
                            ),
                        }
                    )

                    last_update = now

                if found_word is not None:
                    for item in pending:
                        item.cancel()

                    elapsed = (
                        time.perf_counter()
                        - started_at
                    )

                    speed = (
                        (
                            found_index + 1
                        )
                        / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    return {
                        "status": "found",
                        "found": True,
                        "word": found_word,
                        "checked": (
                            found_index + 1
                        ),
                        "total": total_candidates,
                        "elapsed": elapsed,
                        "speed": speed,
                        "workers": workers,
                        "batch_size": batch_size,
                        "engine": engine_name,
                    }

                try:
                    batch = next(
                        batches
                    )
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
            "batch_size": batch_size,
            "engine": engine_name,
        }

    finally:
        executor.shutdown(
            wait=False,
            cancel_futures=True,
        )
