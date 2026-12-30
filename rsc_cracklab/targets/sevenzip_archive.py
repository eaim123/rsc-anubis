from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import os
import re
import shutil
import subprocess


SEVENZIP_SIGNATURE = (
    b"\x37\x7a\xbc\xaf\x27\x1c"
)


class SevenZipAnalysisError(Exception):
    """Error analizando un archivo 7z."""


@dataclass(frozen=True)
class SevenZipAnalysis:
    path: Path
    format_name: str
    encrypted: bool
    header_encrypted: bool
    encryption_type: str
    method: str | None
    physical_size: int | None
    headers_size: int | None
    blocks: int | None
    files_count: int | None
    listing_available: bool
    backend: str


def _find_7z_binary() -> str:
    for command in (
        "7z",
        "7za",
        "7zr",
    ):
        found = shutil.which(
            command
        )

        if found:
            return found

    raise SevenZipAnalysisError(
        "No se encontró un binario 7-Zip "
        "compatible."
    )


def _read_signature(
    archive_path: Path,
) -> bytes:
    try:
        with archive_path.open(
            "rb"
        ) as file:
            return file.read(
                len(SEVENZIP_SIGNATURE)
            )

    except OSError as exc:
        raise SevenZipAnalysisError(
            f"No se pudo leer el archivo 7z: {exc}"
        ) from exc


def _parse_integer(
    text: str,
    name: str,
) -> int | None:
    match = re.search(
        rf"(?m)^{re.escape(name)}\s*=\s*(\d+)\s*$",
        text,
    )

    if not match:
        return None

    return int(
        match.group(1)
    )


def _parse_text(
    text: str,
    name: str,
) -> str | None:
    match = re.search(
        rf"(?m)^{re.escape(name)}\s*=\s*(.*?)\s*$",
        text,
    )

    if not match:
        return None

    return (
        match.group(1)
        .strip()
    )


def _count_file_entries(
    text: str,
) -> int:
    count = 0

    sections = re.split(
        r"\n-{5,}\n",
        text,
    )

    for section in sections[1:]:
        if re.search(
            r"(?m)^Path\s*=\s*.+$",
            section,
        ):
            count += 1

    return count


def analyze_7z(
    archive_path: str | Path,
) -> SevenZipAnalysis:
    archive_path = Path(
        archive_path
    ).expanduser()

    if not archive_path.is_file():
        raise FileNotFoundError(
            f"No existe el archivo 7z: {archive_path}"
        )

    signature = _read_signature(
        archive_path
    )

    if signature != SEVENZIP_SIGNATURE:
        raise SevenZipAnalysisError(
            "El archivo no contiene una "
            "firma 7z válida."
        )

    backend = _find_7z_binary()

    command = [
        backend,
        "l",
        "-slt",
        "-p",
        "-y",
        str(archive_path),
    ]

    try:
        result = subprocess.run(
            command,
            env={
                key: value
                for key, value in os.environ.items()
                if key != "LD_LIBRARY_PATH"
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )

    except subprocess.TimeoutExpired as exc:
        raise SevenZipAnalysisError(
            "7-Zip excedió el tiempo máximo "
            "durante el análisis."
        ) from exc

    output = result.stdout or ""

    lower_output = output.lower()

    #
    # Cuando -mhe=on está activo, una contraseña
    # es necesaria incluso para leer el listado.
    #
    header_encrypted_markers = (
        "wrong password",
        "headers error",
        "encrypted archive",
        "can't open as archive",
        "can not open encrypted archive",
    )

    header_encrypted = (
        result.returncode != 0
        and any(
            marker in lower_output
            for marker in header_encrypted_markers
        )
    )

    if header_encrypted:
        return SevenZipAnalysis(
            path=archive_path,
            format_name="7z",
            encrypted=True,
            header_encrypted=True,
            encryption_type="7zAES",
            method=None,
            physical_size=(
                archive_path.stat().st_size
            ),
            headers_size=None,
            blocks=None,
            files_count=None,
            listing_available=False,
            backend=backend,
        )

    if result.returncode != 0:
        raise SevenZipAnalysisError(
            "7-Zip no pudo analizar el archivo.\n"
            + output.strip()
        )

    archive_type = _parse_text(
        output,
        "Type",
    )

    if archive_type != "7z":
        raise SevenZipAnalysisError(
            "El archivo no fue reconocido como 7z."
        )

    method = _parse_text(
        output,
        "Method",
    )

    encrypted_entries = (
        re.findall(
            r"(?m)^Encrypted\s*=\s*\+\s*$",
            output,
        )
    )

    encrypted = bool(
        encrypted_entries
    )

    if (
        method
        and "7zAES" in method
    ):
        encrypted = True

    encryption_type = (
        "7zAES"
        if encrypted
        else "Sin cifrado"
    )

    return SevenZipAnalysis(
        path=archive_path,
        format_name="7z",
        encrypted=encrypted,
        header_encrypted=False,
        encryption_type=encryption_type,
        method=method,
        physical_size=_parse_integer(
            output,
            "Physical Size",
        ),
        headers_size=_parse_integer(
            output,
            "Headers Size",
        ),
        blocks=_parse_integer(
            output,
            "Blocks",
        ),
        files_count=_count_file_entries(
            output
        ),
        listing_available=True,
        backend=backend,
    )


def verify_7z_password(
    archive_path: str | Path,
    password: str,
    timeout_seconds: int = 10,
) -> bool:
    """
    Comprueba una contraseña 7z utilizando
    el backend nativo 7-Zip.

    No extrae archivos.
    """

    archive_path = Path(
        archive_path
    ).expanduser()

    if not archive_path.is_file():
        raise FileNotFoundError(
            f"No existe el archivo 7z: {archive_path}"
        )

    if _read_signature(
        archive_path
    ) != SEVENZIP_SIGNATURE:
        raise SevenZipAnalysisError(
            "El archivo no contiene una "
            "firma 7z válida."
        )

    backend = _find_7z_binary()

    command = [
        backend,
        "t",
        f"-p{password}",
        "-y",
        str(archive_path),
    ]

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds,
            check=False,
        )

    except subprocess.TimeoutExpired:
        return False

    return (
        result.returncode == 0
    )
