from __future__ import annotations

import gzip
import shutil
from pathlib import Path
from typing import Callable


SYSTEM_ROCKYOU = Path("/usr/share/wordlists/rockyou.txt")
SYSTEM_ROCKYOU_GZ = Path("/usr/share/wordlists/rockyou.txt.gz")

USER_DATA_DIR = Path.home() / ".local" / "share" / "rsc-cracklab"
USER_ROCKYOU = USER_DATA_DIR / "rockyou.txt"


class WordlistError(RuntimeError):
    pass


def _message(
    callback: Callable[[str], None] | None,
    text: str,
) -> None:
    if callback:
        callback(text)


def _decompress(
    source: Path,
    destination: Path,
    callback: Callable[[str], None] | None = None,
) -> Path:
    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    _message(
        callback,
        f"Descomprimiendo {source.name}...",
    )

    with gzip.open(source, "rb") as source_file:
        with destination.open("wb") as destination_file:
            shutil.copyfileobj(
                source_file,
                destination_file,
            )

    if not destination.is_file():
        raise WordlistError(
            f"No se pudo crear {destination}"
        )

    if destination.stat().st_size == 0:
        raise WordlistError(
            f"La wordlist creada está vacía: {destination}"
        )

    _message(
        callback,
        f"rockyou.txt lista: {destination}",
    )

    return destination


def prepare_rockyou(
    callback: Callable[[str], None] | None = None,
) -> Path:
    if SYSTEM_ROCKYOU.is_file():
        _message(
            callback,
            f"rockyou.txt disponible: {SYSTEM_ROCKYOU}",
        )
        return SYSTEM_ROCKYOU

    if USER_ROCKYOU.is_file():
        _message(
            callback,
            f"rockyou.txt disponible: {USER_ROCKYOU}",
        )
        return USER_ROCKYOU

    if not SYSTEM_ROCKYOU_GZ.is_file():
        raise WordlistError(
            "No se encontró rockyou.txt ni rockyou.txt.gz "
            "en /usr/share/wordlists/."
        )

    _message(
        callback,
        "rockyou.txt está comprimida. La voy a descomprimir...",
    )

    try:
        return _decompress(
            SYSTEM_ROCKYOU_GZ,
            SYSTEM_ROCKYOU,
            callback,
        )

    except PermissionError:
        _message(
            callback,
            "No hay permisos para escribir en "
            "/usr/share/wordlists/. "
            "La descomprimiré en el perfil del usuario.",
        )

        return _decompress(
            SYSTEM_ROCKYOU_GZ,
            USER_ROCKYOU,
            callback,
        )
