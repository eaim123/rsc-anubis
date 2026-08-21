from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from pathlib import Path
import struct
import zipfile


class ZipAesError(Exception):
    """Error analizando o verificando ZIP AES."""


@dataclass
class ZipAesInfo:
    path: Path
    filename: str

    vendor_version: int
    vendor_id: str
    strength: int

    key_size: int
    salt_size: int

    compression_method: int

    salt: bytes
    password_verifier: bytes
    encrypted_data: bytes
    authentication_code: bytes


_STRENGTHS = {
    1: (16, 8),
    2: (24, 12),
    3: (32, 16),
}


def _iter_extra_fields(
    extra: bytes,
):
    offset = 0

    while offset + 4 <= len(extra):
        field_id, field_size = struct.unpack_from(
            "<HH",
            extra,
            offset,
        )

        offset += 4

        end = (
            offset
            + field_size
        )

        if end > len(extra):
            break

        yield (
            field_id,
            extra[offset:end],
        )

        offset = end


def _parse_aes_extra(
    extra: bytes,
) -> tuple[
    int,
    str,
    int,
    int,
]:
    for field_id, data in _iter_extra_fields(
        extra
    ):
        if field_id != 0x9901:
            continue

        if len(data) < 7:
            raise ZipAesError(
                "Campo ZIP AES 0x9901 incompleto."
            )

        vendor_version = int.from_bytes(
            data[0:2],
            "little",
        )

        vendor_id = data[2:4].decode(
            "ascii",
            errors="replace",
        )

        strength = data[4]

        compression_method = int.from_bytes(
            data[5:7],
            "little",
        )

        return (
            vendor_version,
            vendor_id,
            strength,
            compression_method,
        )

    raise ZipAesError(
        "No se encontró el campo ZIP AES 0x9901."
    )


def analyze_zip_aes(
    path: str | Path,
) -> ZipAesInfo:
    path = Path(
        path
    ).expanduser()

    if not path.is_file():
        raise ZipAesError(
            f"No existe el ZIP: {path}"
        )

    try:
        with zipfile.ZipFile(
            path,
            "r",
        ) as archive:

            target = None

            for info in archive.infolist():

                if (
                    info.flag_bits & 0x1
                    and info.compress_type == 99
                ):
                    target = info
                    break

            if target is None:
                raise ZipAesError(
                    "No se encontró una entrada ZIP AES."
                )

            (
                vendor_version,
                vendor_id,
                strength,
                compression_method,
            ) = _parse_aes_extra(
                target.extra
            )

    except (
        OSError,
        zipfile.BadZipFile,
    ) as exc:
        raise ZipAesError(
            f"No se pudo analizar ZIP AES: {exc}"
        ) from exc

    if vendor_id != "AE":
        raise ZipAesError(
            f"Vendor ZIP AES no soportado: {vendor_id}"
        )

    if vendor_version not in (
        1,
        2,
    ):
        raise ZipAesError(
            "Versión ZIP AES no soportada: "
            f"{vendor_version}"
        )

    if strength not in _STRENGTHS:
        raise ZipAesError(
            "Strength ZIP AES no soportado: "
            f"{strength}"
        )

    (
        key_size,
        salt_size,
    ) = _STRENGTHS[
        strength
    ]

    data = path.read_bytes()

    offset = target.header_offset

    if (
        offset + 30
        > len(data)
    ):
        raise ZipAesError(
            "Local header ZIP incompleto."
        )

    (
        signature,
        _version,
        _flags,
        method,
        _mtime,
        _mdate,
        _crc,
        compressed_size,
        _uncompressed_size,
        name_len,
        extra_len,
    ) = struct.unpack_from(
        "<IHHHHHIIIHH",
        data,
        offset,
    )

    if signature != 0x04034B50:
        raise ZipAesError(
            "Firma de local header ZIP inválida."
        )

    if method != 99:
        raise ZipAesError(
            "La entrada no utiliza método ZIP AES 99."
        )

    data_offset = (
        offset
        + 30
        + name_len
        + extra_len
    )

    stored_size = target.compress_size

    stored_end = (
        data_offset
        + stored_size
    )

    if stored_end > len(data):
        raise ZipAesError(
            "Datos ZIP AES truncados."
        )

    stored = data[
        data_offset:
        stored_end
    ]

    overhead = (
        salt_size
        + 2
        + 10
    )

    if len(stored) < overhead:
        raise ZipAesError(
            "Entrada ZIP AES demasiado corta."
        )

    salt = stored[
        :salt_size
    ]

    verifier_start = salt_size

    password_verifier = stored[
        verifier_start:
        verifier_start + 2
    ]

    encrypted_data = stored[
        verifier_start + 2:
        -10
    ]

    authentication_code = stored[
        -10:
    ]

    return ZipAesInfo(
        path=path,
        filename=target.filename,
        vendor_version=vendor_version,
        vendor_id=vendor_id,
        strength=strength,
        key_size=key_size,
        salt_size=salt_size,
        compression_method=compression_method,
        salt=salt,
        password_verifier=password_verifier,
        encrypted_data=encrypted_data,
        authentication_code=authentication_code,
    )


def verify_zip_aes_password(
    info: ZipAesInfo,
    password: str | bytes,
) -> bool:

    if isinstance(
        password,
        str,
    ):
        password_bytes = password.encode(
            "utf-8"
        )
    else:
        password_bytes = bytes(
            password
        )

    derived_size = (
        info.key_size
        * 2
        + 2
    )

    derived = hashlib.pbkdf2_hmac(
        "sha1",
        password_bytes,
        info.salt,
        1000,
        dklen=derived_size,
    )

    authentication_key = derived[
        info.key_size:
        info.key_size * 2
    ]

    calculated_verifier = derived[
        info.key_size * 2:
        info.key_size * 2 + 2
    ]

    if not hmac.compare_digest(
        calculated_verifier,
        info.password_verifier,
    ):
        return False

    calculated_auth = hmac.new(
        authentication_key,
        info.encrypted_data,
        hashlib.sha1,
    ).digest()[:10]

    return hmac.compare_digest(
        calculated_auth,
        info.authentication_code,
    )
