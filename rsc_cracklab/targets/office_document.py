from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import base64
import struct
import zipfile
import xml.etree.ElementTree as ET

import olefile


class OfficeAnalysisError(Exception):
    """Error analizando documento Microsoft Office."""


@dataclass(frozen=True)
class OfficeAnalysis:
    path: Path
    container_type: str
    encrypted: bool
    encryption_type: str | None
    encryption_info_major: int | None
    encryption_info_minor: int | None
    encryption_info_size: int
    encrypted_package_size: int
    has_encryption_info: bool
    has_encrypted_package: bool

    cipher_algorithm: str | None = None
    cipher_chaining: str | None = None
    hash_algorithm: str | None = None

    key_bits: int | None = None
    block_size: int | None = None
    hash_size: int | None = None

    spin_count: int | None = None

    key_data_salt: bytes | None = None
    password_salt: bytes | None = None

    encrypted_verifier_hash_input: bytes | None = None
    encrypted_verifier_hash_value: bytes | None = None
    encrypted_key_value: bytes | None = None

    encrypted_hmac_key: bytes | None = None
    encrypted_hmac_value: bytes | None = None

    standard_flags: int | None = None
    standard_alg_id: int | None = None
    standard_hash_alg_id: int | None = None
    standard_key_bits: int | None = None
    standard_provider_type: int | None = None
    standard_provider_name: str | None = None

    standard_salt: bytes | None = None
    standard_encrypted_verifier: bytes | None = None
    standard_verifier_hash_size: int | None = None
    standard_encrypted_verifier_hash: bytes | None = None


def _is_ooxml_zip(
    path: Path,
) -> bool:
    if not zipfile.is_zipfile(
        path
    ):
        return False

    try:
        with zipfile.ZipFile(
            path,
            "r",
        ) as archive:
            names = set(
                archive.namelist()
            )

    except (
        OSError,
        zipfile.BadZipFile,
    ):
        return False

    return (
        "[Content_Types].xml" in names
    )


def _detect_encryption_type(
    major: int | None,
    minor: int | None,
    data: bytes,
) -> str:
    if (
        major == 4
        and minor == 4
    ):
        return "Agile Encryption"

    if (
        major in (3, 4)
        and minor == 2
    ):
        return "Standard Encryption"

    #
    # Agile normalmente contiene XML
    # inmediatamente después de la cabecera.
    #
    if b"<encryption" in data.lower():
        return "Agile Encryption"

    return (
        f"EncryptionInfo {major}.{minor}"
        if major is not None
        and minor is not None
        else "Cifrado Office no determinado"
    )


def _decode_b64_attribute(
    element,
    name: str,
) -> bytes | None:
    value = element.attrib.get(
        name
    )

    if not value:
        return None

    try:
        return base64.b64decode(
            value,
            validate=True,
        )

    except Exception as exc:
        raise OfficeAnalysisError(
            f"Base64 inválido en {name}."
        ) from exc


def _parse_standard_encryption_info(
    encryption_info: bytes,
) -> dict:
    """
    Analiza EncryptionInfo Standard 2.x/3.x/4.x.

    Estructura:

        Version             4 bytes
        Flags               4 bytes
        EncryptionHeaderSize
        EncryptionHeader
        EncryptionVerifier
    """

    if len(encryption_info) < 12:
        raise OfficeAnalysisError(
            "EncryptionInfo Standard demasiado pequeño."
        )

    flags = struct.unpack_from(
        "<I",
        encryption_info,
        4,
    )[0]

    header_size = struct.unpack_from(
        "<I",
        encryption_info,
        8,
    )[0]

    header_start = 12
    header_end = (
        header_start
        + header_size
    )

    if (
        header_size < 32
        or header_end > len(encryption_info)
    ):
        raise OfficeAnalysisError(
            "EncryptionHeader Standard inválido."
        )

    header = encryption_info[
        header_start:header_end
    ]

    (
        header_flags,
        size_extra,
        alg_id,
        alg_id_hash,
        key_bits,
        provider_type,
        reserved1,
        reserved2,
    ) = struct.unpack_from(
        "<IIIIIIII",
        header,
        0,
    )

    provider_raw = header[
        32:
    ]

    try:
        provider_name = (
            provider_raw
            .decode(
                "utf-16le",
                errors="replace",
            )
            .split(
                "\x00",
                1,
            )[0]
        )

    except Exception:
        provider_name = ""

    verifier = encryption_info[
        header_end:
    ]

    if len(verifier) < 40:
        raise OfficeAnalysisError(
            "EncryptionVerifier Standard incompleto."
        )

    salt_size = struct.unpack_from(
        "<I",
        verifier,
        0,
    )[0]

    if salt_size != 16:
        raise OfficeAnalysisError(
            f"SaltSize Standard no soportado: {salt_size}."
        )

    cursor = 4

    salt = verifier[
        cursor:
        cursor + salt_size
    ]

    cursor += salt_size

    encrypted_verifier = verifier[
        cursor:
        cursor + 16
    ]

    cursor += 16

    if len(encrypted_verifier) != 16:
        raise OfficeAnalysisError(
            "EncryptedVerifier Standard inválido."
        )

    if cursor + 4 > len(verifier):
        raise OfficeAnalysisError(
            "Falta VerifierHashSize."
        )

    verifier_hash_size = struct.unpack_from(
        "<I",
        verifier,
        cursor,
    )[0]

    cursor += 4

    encrypted_verifier_hash = verifier[
        cursor:
    ]

    alg_names = {
        0x0000660E: (
            "AES",
            128,
        ),
        0x0000660F: (
            "AES",
            192,
        ),
        0x00006610: (
            "AES",
            256,
        ),
    }

    hash_names = {
        0x00008004: "SHA1",
    }

    cipher_algorithm = None
    detected_key_bits = key_bits

    if alg_id in alg_names:
        (
            cipher_algorithm,
            detected_key_bits,
        ) = alg_names[
            alg_id
        ]

    hash_algorithm = hash_names.get(
        alg_id_hash
    )

    if cipher_algorithm == "AES":
        expected_hash_cipher_size = 32

        if (
            len(encrypted_verifier_hash)
            != expected_hash_cipher_size
        ):
            raise OfficeAnalysisError(
                "EncryptedVerifierHash AES Standard "
                "debe contener 32 bytes."
            )

    return {
        "standard_flags": flags,
        "standard_header_flags": header_flags,
        "standard_size_extra": size_extra,
        "standard_alg_id": alg_id,
        "standard_hash_alg_id": alg_id_hash,
        "standard_key_bits": detected_key_bits,
        "standard_provider_type": provider_type,
        "standard_provider_name": provider_name,
        "standard_reserved1": reserved1,
        "standard_reserved2": reserved2,

        "standard_salt": salt,
        "standard_encrypted_verifier": (
            encrypted_verifier
        ),
        "standard_verifier_hash_size": (
            verifier_hash_size
        ),
        "standard_encrypted_verifier_hash": (
            encrypted_verifier_hash
        ),

        "cipher_algorithm": cipher_algorithm,
        "hash_algorithm": hash_algorithm,
        "key_bits": detected_key_bits,
        "block_size": (
            16
            if cipher_algorithm == "AES"
            else None
        ),
    }


def _parse_agile_encryption_info(
    encryption_info: bytes,
) -> dict:
    """
    Analiza el XML Agile contenido después
    de los primeros 8 bytes de EncryptionInfo.
    """

    if len(encryption_info) < 9:
        raise OfficeAnalysisError(
            "EncryptionInfo Agile inválido."
        )

    xml_data = encryption_info[
        8:
    ]

    try:
        root = ET.fromstring(
            xml_data
        )

    except ET.ParseError as exc:
        raise OfficeAnalysisError(
            f"XML Agile inválido: {exc}"
        ) from exc

    ns = {
        "e": (
            "http://schemas.microsoft.com/"
            "office/2006/encryption"
        ),
        "p": (
            "http://schemas.microsoft.com/"
            "office/2006/keyEncryptor/password"
        ),
    }

    key_data = root.find(
        "e:keyData",
        ns,
    )

    if key_data is None:
        raise OfficeAnalysisError(
            "Agile Encryption no contiene keyData."
        )

    encrypted_key = root.find(
        ".//p:encryptedKey",
        ns,
    )

    if encrypted_key is None:
        raise OfficeAnalysisError(
            "Agile Encryption no contiene "
            "PasswordKeyEncryptor."
        )

    data_integrity = root.find(
        "e:dataIntegrity",
        ns,
    )

    try:
        key_bits = int(
            encrypted_key.attrib[
                "keyBits"
            ]
        )

        block_size = int(
            encrypted_key.attrib[
                "blockSize"
            ]
        )

        hash_size = int(
            encrypted_key.attrib[
                "hashSize"
            ]
        )

        spin_count = int(
            encrypted_key.attrib[
                "spinCount"
            ]
        )

    except (
        KeyError,
        ValueError,
    ) as exc:
        raise OfficeAnalysisError(
            "Parámetros numéricos Agile inválidos."
        ) from exc

    result = {
        "cipher_algorithm": (
            encrypted_key.attrib.get(
                "cipherAlgorithm"
            )
        ),
        "cipher_chaining": (
            encrypted_key.attrib.get(
                "cipherChaining"
            )
        ),
        "hash_algorithm": (
            encrypted_key.attrib.get(
                "hashAlgorithm"
            )
        ),
        "key_bits": key_bits,
        "block_size": block_size,
        "hash_size": hash_size,
        "spin_count": spin_count,

        "key_data_salt": (
            _decode_b64_attribute(
                key_data,
                "saltValue",
            )
        ),

        "password_salt": (
            _decode_b64_attribute(
                encrypted_key,
                "saltValue",
            )
        ),

        "encrypted_verifier_hash_input": (
            _decode_b64_attribute(
                encrypted_key,
                "encryptedVerifierHashInput",
            )
        ),

        "encrypted_verifier_hash_value": (
            _decode_b64_attribute(
                encrypted_key,
                "encryptedVerifierHashValue",
            )
        ),

        "encrypted_key_value": (
            _decode_b64_attribute(
                encrypted_key,
                "encryptedKeyValue",
            )
        ),

        "encrypted_hmac_key": None,
        "encrypted_hmac_value": None,
    }

    if data_integrity is not None:
        result[
            "encrypted_hmac_key"
        ] = _decode_b64_attribute(
            data_integrity,
            "encryptedHmacKey",
        )

        result[
            "encrypted_hmac_value"
        ] = _decode_b64_attribute(
            data_integrity,
            "encryptedHmacValue",
        )

    return result


def analyze_office_document(
    office_path: str | Path,
) -> OfficeAnalysis:

    office_path = Path(
        office_path
    ).expanduser()

    if not office_path.is_file():
        raise FileNotFoundError(
            f"No existe el documento: {office_path}"
        )

    #
    # OOXML sin cifrar.
    #
    if _is_ooxml_zip(
        office_path
    ):
        return OfficeAnalysis(
            path=office_path,
            container_type="OOXML ZIP",
            encrypted=False,
            encryption_type=None,
            encryption_info_major=None,
            encryption_info_minor=None,
            encryption_info_size=0,
            encrypted_package_size=0,
            has_encryption_info=False,
            has_encrypted_package=False,
        )

    #
    # Documento Office cifrado:
    # normalmente CDFV2/OLE Compound File.
    #
    if not olefile.isOleFile(
        str(office_path)
    ):
        raise OfficeAnalysisError(
            "El archivo no es OOXML ni un contenedor "
            "OLE/CDFV2 reconocido."
        )

    try:
        ole = olefile.OleFileIO(
            str(office_path)
        )

    except Exception as exc:
        raise OfficeAnalysisError(
            f"No se pudo abrir el contenedor OLE: {exc}"
        ) from exc

    try:
        has_encryption_info = ole.exists(
            "EncryptionInfo"
        )

        has_encrypted_package = ole.exists(
            "EncryptedPackage"
        )

        if not has_encryption_info:
            raise OfficeAnalysisError(
                "El contenedor OLE no contiene "
                "EncryptionInfo."
            )

        encryption_info = ole.openstream(
            "EncryptionInfo"
        ).read()

        encrypted_package_size = 0

        if has_encrypted_package:
            encrypted_package_size = ole.get_size(
                "EncryptedPackage"
            )

    finally:
        ole.close()

    if len(encryption_info) < 4:
        raise OfficeAnalysisError(
            "EncryptionInfo es demasiado pequeño."
        )

    major, minor = struct.unpack_from(
        "<HH",
        encryption_info,
        0,
    )

    encryption_type = (
        _detect_encryption_type(
            major,
            minor,
            encryption_info,
        )
    )

    agile = {}
    standard = {}

    if encryption_type == "Agile Encryption":
        agile = _parse_agile_encryption_info(
            encryption_info
        )

    elif encryption_type == "Standard Encryption":
        standard = _parse_standard_encryption_info(
            encryption_info
        )

    return OfficeAnalysis(
        path=office_path,
        container_type="OLE/CDFV2",
        encrypted=True,
        encryption_type=encryption_type,
        encryption_info_major=major,
        encryption_info_minor=minor,
        encryption_info_size=len(
            encryption_info
        ),
        encrypted_package_size=(
            encrypted_package_size
        ),
        has_encryption_info=(
            has_encryption_info
        ),
        has_encrypted_package=(
            has_encrypted_package
        ),

        cipher_algorithm=(
            agile.get("cipher_algorithm")
            or standard.get("cipher_algorithm")
        ),
        cipher_chaining=agile.get(
            "cipher_chaining"
        ),
        hash_algorithm=(
            agile.get("hash_algorithm")
            or standard.get("hash_algorithm")
        ),

        key_bits=(
            agile.get("key_bits")
            or standard.get("key_bits")
        ),
        block_size=(
            agile.get("block_size")
            or standard.get("block_size")
        ),
        hash_size=agile.get(
            "hash_size"
        ),

        spin_count=agile.get(
            "spin_count"
        ),

        key_data_salt=agile.get(
            "key_data_salt"
        ),
        password_salt=agile.get(
            "password_salt"
        ),

        encrypted_verifier_hash_input=agile.get(
            "encrypted_verifier_hash_input"
        ),
        encrypted_verifier_hash_value=agile.get(
            "encrypted_verifier_hash_value"
        ),
        encrypted_key_value=agile.get(
            "encrypted_key_value"
        ),

        encrypted_hmac_key=agile.get(
            "encrypted_hmac_key"
        ),
        encrypted_hmac_value=agile.get(
            "encrypted_hmac_value"
        ),

        standard_flags=standard.get(
            "standard_flags"
        ),
        standard_alg_id=standard.get(
            "standard_alg_id"
        ),
        standard_hash_alg_id=standard.get(
            "standard_hash_alg_id"
        ),
        standard_key_bits=standard.get(
            "standard_key_bits"
        ),
        standard_provider_type=standard.get(
            "standard_provider_type"
        ),
        standard_provider_name=standard.get(
            "standard_provider_name"
        ),

        standard_salt=standard.get(
            "standard_salt"
        ),
        standard_encrypted_verifier=standard.get(
            "standard_encrypted_verifier"
        ),
        standard_verifier_hash_size=standard.get(
            "standard_verifier_hash_size"
        ),
        standard_encrypted_verifier_hash=standard.get(
            "standard_encrypted_verifier_hash"
        ),
    )
