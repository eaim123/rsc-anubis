from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import zipfile
import zlib


class ZipAnalysisError(Exception):
    """Error analizando un archivo ZIP."""


@dataclass
class ZipEntryInfo:
    filename: str
    encrypted: bool
    compression_method: int
    compression_name: str
    compressed_size: int
    uncompressed_size: int


@dataclass
class ZipAnalysis:
    path: Path
    valid_zip: bool
    encrypted: bool
    entry_count: int
    encrypted_entry_count: int
    encryption_type: str
    entries: list[ZipEntryInfo] = field(
        default_factory=list
    )


COMPRESSION_NAMES = {
    zipfile.ZIP_STORED: "Stored",
    zipfile.ZIP_DEFLATED: "Deflate",
    zipfile.ZIP_BZIP2: "BZIP2",
    zipfile.ZIP_LZMA: "LZMA",
}


def _compression_name(
    method: int,
) -> str:
    return COMPRESSION_NAMES.get(
        method,
        f"Método {method}",
    )


def analyze_zip(
    path: str | Path,
) -> ZipAnalysis:
    """
    Analiza un ZIP sin intentar recuperar ninguna contraseña.

    Detecta:
      - si es un ZIP válido
      - cantidad de entradas
      - cuáles están cifradas
      - métodos de compresión
      - posible presencia de ZIP AES
    """

    path = Path(path).expanduser()

    if not path.is_file():
        raise ZipAnalysisError(
            f"No existe el archivo: {path}"
        )

    if not zipfile.is_zipfile(path):
        raise ZipAnalysisError(
            "El archivo no es un ZIP válido."
        )

    entries: list[ZipEntryInfo] = []

    encrypted_count = 0
    aes_detected = False

    try:
        with zipfile.ZipFile(
            path,
            "r",
        ) as archive:

            infos = archive.infolist()

            for info in infos:
                encrypted = bool(
                    info.flag_bits & 0x1
                )

                if encrypted:
                    encrypted_count += 1

                #
                # Método 99 es utilizado por WinZip AES.
                #
                if info.compress_type == 99:
                    aes_detected = True

                entries.append(
                    ZipEntryInfo(
                        filename=info.filename,
                        encrypted=encrypted,
                        compression_method=(
                            info.compress_type
                        ),
                        compression_name=(
                            _compression_name(
                                info.compress_type
                            )
                        ),
                        compressed_size=(
                            info.compress_size
                        ),
                        uncompressed_size=(
                            info.file_size
                        ),
                    )
                )

    except (
        OSError,
        zipfile.BadZipFile,
        RuntimeError,
    ) as exc:
        raise ZipAnalysisError(
            f"No se pudo analizar el ZIP: {exc}"
        ) from exc

    if encrypted_count == 0:
        encryption_type = "Sin cifrado"

    elif aes_detected:
        encryption_type = "ZIP AES"

    else:
        encryption_type = "ZipCrypto probable"

    return ZipAnalysis(
        path=path,
        valid_zip=True,
        encrypted=(
            encrypted_count > 0
        ),
        entry_count=len(entries),
        encrypted_entry_count=(
            encrypted_count
        ),
        encryption_type=(
            encryption_type
        ),
        entries=entries,
    )


def verify_password(
    path: str | Path,
    password: str | bytes,
) -> bool:
    """
    Comprueba una contraseña candidata contra un ZIP cifrado.

    Retorna:
        True  -> la contraseña permite descifrar una entrada.
        False -> la contraseña es incorrecta.

    Esta implementación utiliza únicamente la biblioteca estándar
    de Python. No depende de John the Ripper.
    """

    path = Path(path).expanduser()

    if not path.is_file():
        raise ZipAnalysisError(
            f"No existe el archivo: {path}"
        )

    if isinstance(password, str):
        password_bytes = password.encode(
            "utf-8"
        )
    else:
        password_bytes = password

    try:
        with zipfile.ZipFile(
            path,
            "r",
        ) as archive:

            encrypted_entries = [
                info
                for info in archive.infolist()
                if info.flag_bits & 0x1
            ]

            if not encrypted_entries:
                raise ZipAnalysisError(
                    "El ZIP no contiene entradas cifradas."
                )

            #
            # Una entrada cifrada es suficiente para comprobar
            # la contraseña. Evitamos extraer archivos al disco.
            #
            target = encrypted_entries[0]

            try:
                with archive.open(
                    target,
                    "r",
                    pwd=password_bytes,
                ) as source:

                    #
                    # Leer completamente fuerza a zipfile a
                    # comprobar descifrado e integridad/CRC.
                    #
                    while source.read(
                        64 * 1024
                    ):
                        pass

                return True

            except (
                RuntimeError,
                zipfile.BadZipFile,
                ValueError,
                zlib.error,
            ):
                return False

    except ZipAnalysisError:
        raise

    except (
        OSError,
        zipfile.BadZipFile,
    ) as exc:
        raise ZipAnalysisError(
            f"No se pudo comprobar el ZIP: {exc}"
        ) from exc
