from __future__ import annotations

from pathlib import Path


class HashInputError(ValueError):
    pass


def normalize_hashes(text: str) -> list[str]:
    hashes = []

    for line in text.splitlines():
        value = line.strip()

        if not value:
            continue

        if value.startswith("#"):
            continue

        hashes.append(value)

    return hashes


def load_hash_file(path: str | Path) -> list[str]:
    file_path = Path(path).expanduser()

    if not file_path.is_file():
        raise HashInputError(f"El archivo no existe: {file_path}")

    try:
        content = file_path.read_text(
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise HashInputError(
            f"No fue posible leer el archivo: {exc}"
        ) from exc

    hashes = normalize_hashes(content)

    if not hashes:
        raise HashInputError(
            "El archivo no contiene hashes utilizables."
        )

    return hashes
