from __future__ import annotations

import hashlib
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


ROCKYOU_PATH = Path(
    "/usr/share/wordlists/rockyou.txt"
)

ROCKYOU_TOTAL_CANDIDATES = 14_344_392

PERFORMANCE_PROFILES = {
    "eco": {
        "batch_size": 10_000,
    },
    "balanced": {
        "batch_size": 50_000,
    },
    "maximum": {
        "batch_size": 100_000,
    },
}

DEFAULT_PERFORMANCE_PROFILE = "balanced"

SUPPORTED_ALGORITHMS = {
    "MD5 probable": "md5",
    "SHA-1 probable": "sha1",
    "SHA-224 probable": "sha224",
    "SHA-256 probable": "sha256",
    "SHA-384 probable": "sha384",
    "SHA-512 probable": "sha512",
}


def algorithm_from_detection(
    hash_type: str,
) -> str | None:
    return SUPPORTED_ALGORITHMS.get(
        hash_type
    )


def format_seconds(
    seconds: float | None,
) -> str:
    if seconds is None or seconds < 0:
        return "--:--:--"

    seconds = int(seconds)

    hours, remainder = divmod(
        seconds,
        3600,
    )

    minutes, seconds = divmod(
        remainder,
        60,
    )

    return (
        f"{hours:02d}:"
        f"{minutes:02d}:"
        f"{seconds:02d}"
    )


MAX_WORKERS = 8
INFLIGHT_MULTIPLIER = 2


def calculate_workers(
    profile: str,
    cpu_total: int | None = None,
) -> int:

    if cpu_total is None:
        cpu_total = os.cpu_count() or 1

    cpu_total = max(
        1,
        int(cpu_total),
    )

    if profile == "eco":
        workers = max(
            1,
            cpu_total // 2,
        )

    elif profile == "maximum":
        workers = cpu_total

    else:
        workers = max(
            1,
            cpu_total - 1,
        )

    return min(
        workers,
        MAX_WORKERS,
    )


def get_batch_size(
    profile: str,
) -> int:

    config = PERFORMANCE_PROFILES.get(
        profile,
        PERFORMANCE_PROFILES[
            DEFAULT_PERFORMANCE_PROFILE
        ],
    )

    return int(
        config["batch_size"]
    )


def _check_batch(
    algorithm: str,
    target_hash: str,
    batch: list[bytes],
) -> dict:

    target_hash = target_hash.lower()

    checked = 0
    last_candidate = b""

    for candidate in batch:

        checked += 1
        last_candidate = candidate

        digest = hashlib.new(
            algorithm,
            candidate,
        ).hexdigest()

        if digest == target_hash:
            return {
                "found": True,
                "word": candidate,
                "checked": checked,
                "last_candidate": candidate,
            }

    return {
        "found": False,
        "word": None,
        "checked": checked,
        "last_candidate": last_candidate,
    }


def count_candidates(
    wordlist_path: Path,
) -> int:

    try:
        if (
            wordlist_path.resolve()
            == ROCKYOU_PATH.resolve()
        ):
            return ROCKYOU_TOTAL_CANDIDATES

    except OSError:
        pass

    total = 0

    with wordlist_path.open("rb") as file:
        for _ in file:
            total += 1

    return total


def iter_batches(
    wordlist_path: Path,
    batch_size: int,
):

    batch: list[bytes] = []

    with wordlist_path.open("rb") as file:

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


def search_hash(
    target_hash: str,
    algorithm: str,
    wordlist_path: Path,
    profile: str = DEFAULT_PERFORMANCE_PROFILE,
    progress_callback: Callable[[dict], None] | None = None,
    status_callback: Callable[[str], None] | None = None,
    stop_callback: Callable[[], bool] | None = None,
) -> dict:

    wordlist_path = Path(
        wordlist_path
    )

    if not wordlist_path.is_file():
        raise FileNotFoundError(
            f"No existe la wordlist: {wordlist_path}"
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

    batch_size = get_batch_size(
        profile
    )

    if status_callback:
        try:
            if (
                wordlist_path.resolve()
                == ROCKYOU_PATH.resolve()
            ):
                status_callback(
                    "rockyou.txt detectada: "
                    f"{ROCKYOU_TOTAL_CANDIDATES:,} "
                    "candidatos."
                )
            else:
                status_callback(
                    "Contando candidatos "
                    "de la wordlist..."
                )
        except OSError:
            status_callback(
                "Contando candidatos "
                "de la wordlist..."
            )

    total_candidates = count_candidates(
        wordlist_path
    )

    if total_candidates == 0:
        raise ValueError(
            "La wordlist está vacía."
        )

    profile_names = {
        "eco": "Eco",
        "balanced": "Balanceado",
        "maximum": "Máximo",
    }

    if status_callback:
        status_callback(
            "Perfil de rendimiento: "
            f"{profile_names[profile]}."
        )

        status_callback(
            "CPU disponibles: "
            f"{cpu_total} | "
            "Workers: "
            f"{workers} | "
            "Lote: "
            f"{batch_size:,}."
        )

        status_callback(
            "Iniciando búsqueda sobre "
            f"{total_candidates:,} "
            "candidatos..."
        )

    started_at = time.perf_counter()

    checked = 0

    # ========================================================
    # LISTAS PEQUEÑAS
    # ========================================================
    # Para listas que caben en un solo lote no tiene sentido
    # iniciar multiprocessing. Se procesan directamente en el
    # proceso principal.
    #
    # Esto también hace que las pruebas pequeñas del CLI sean
    # inmediatas y evita overhead innecesario.
    # ========================================================

    if total_candidates <= batch_size:

        with wordlist_path.open("rb") as file:

            for raw_line in file:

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
                        "checked": checked,
                        "total": total_candidates,
                        "elapsed": elapsed,
                        "speed": speed,
                        "workers": 1,
                        "cpu_total": cpu_total,
                        "batch_size": batch_size,
                        "profile": profile,
                    }

                candidate = raw_line.rstrip(
                    b"\r\n"
                )

                checked += 1

                digest = hashlib.new(
                    algorithm,
                    candidate,
                ).hexdigest()

                if digest == target_hash.lower():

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
                        "status": "found",
                        "found": True,
                        "word": candidate.decode(
                            "utf-8",
                            errors="replace",
                        ),
                        "checked": checked,
                        "total": total_candidates,
                        "elapsed": elapsed,
                        "speed": speed,
                        "workers": 1,
                        "cpu_total": cpu_total,
                        "batch_size": batch_size,
                        "profile": profile,
                    }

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
            "workers": 1,
            "cpu_total": cpu_total,
            "batch_size": batch_size,
            "profile": profile,
        }

    max_inflight = max(
        workers,
        workers * INFLIGHT_MULTIPLIER,
    )

    context = multiprocessing.get_context(
        "spawn"
    )

    executor = ProcessPoolExecutor(
        max_workers=workers,
        mp_context=context,
    )

    try:
        batches = iter(
            iter_batches(
                wordlist_path,
                batch_size,
            )
        )

        pending = {}

        for _ in range(max_inflight):

            try:
                batch = next(
                    batches
                )

            except StopIteration:
                break

            future = executor.submit(
                _check_batch,
                algorithm,
                target_hash,
                batch,
            )

            pending[future] = len(
                batch
            )

        last_update = (
            time.perf_counter()
        )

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
                }

            done, _ = wait(
                pending,
                timeout=0.10,
                return_when=FIRST_COMPLETED,
            )

            if not done:
                continue

            for future in done:

                pending.pop(
                    future,
                    None,
                )

                result = future.result()

                checked += int(
                    result["checked"]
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

                if result["found"]:

                    elapsed = (
                        time.perf_counter()
                        - started_at
                    )

                    word = result[
                        "word"
                    ].decode(
                        "utf-8",
                        errors="replace",
                    )

                    speed = (
                        checked / elapsed
                        if elapsed > 0
                        else 0.0
                    )

                    for other in pending:
                        other.cancel()

                    return {
                        "status": "found",
                        "found": True,
                        "word": word,
                        "checked": checked,
                        "total": total_candidates,
                        "elapsed": elapsed,
                        "speed": speed,
                        "workers": workers,
                        "cpu_total": cpu_total,
                        "batch_size": batch_size,
                        "profile": profile,
                    }

                try:
                    next_batch = next(
                        batches
                    )

                    new_future = executor.submit(
                        _check_batch,
                        algorithm,
                        target_hash,
                        next_batch,
                    )

                    pending[new_future] = len(
                        next_batch
                    )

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
        }

    finally:
        executor.shutdown(
            wait=True,
            cancel_futures=True,
        )
