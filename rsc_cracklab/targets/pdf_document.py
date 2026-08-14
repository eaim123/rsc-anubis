from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re


class PdfAnalysisError(Exception):
    """Error analizando un documento PDF."""


@dataclass(frozen=True)
class PdfAnalysis:
    path: Path
    pdf_version: str
    encrypted: bool
    security_handler: str | None
    v_value: int | None
    r_value: int | None
    key_length: int | None
    encryption_type: str
    owner_value: bytes | None = None
    user_value: bytes | None = None
    permissions: int | None = None
    file_id: bytes | None = None
    crypt_filter_method: str | None = None
    stream_filter: str | None = None
    string_filter: str | None = None
    encrypt_metadata: bool = True
    owner_encryption_value: bytes | None = None
    user_encryption_value: bytes | None = None
    perms_value: bytes | None = None


def _find_integer(
    data: bytes,
    name: bytes,
) -> int | None:
    pattern = (
        rb"/"
        + re.escape(name)
        + rb"\s+(\d+)"
    )

    match = re.search(
        pattern,
        data,
    )

    if not match:
        return None

    return int(
        match.group(1)
    )


def _find_top_level_integer(
    data: bytes,
    name: bytes,
) -> int | None:
    """
    Busca un entero /Name N únicamente en el
    nivel principal de un diccionario PDF.

    Ignora diccionarios anidados como:

        /CF <<
            /StdCF <<
                /Length 16
            >>
        >>

    permitiendo obtener después:

        /Length 128
    """

    target = (
        b"/"
        + name
    )

    index = 0
    depth = 0

    while index < len(data):
        #
        # Cadena literal PDF.
        #
        if data[index] == 0x28:
            try:
                _, index = _decode_pdf_literal_string(
                    data,
                    index,
                )
            except PdfAnalysisError:
                index += 1

            continue

        #
        # Inicio de diccionario.
        #
        if data[
            index:index + 2
        ] == b"<<":
            depth += 1
            index += 2
            continue

        #
        # Fin de diccionario.
        #
        if data[
            index:index + 2
        ] == b">>":
            depth = max(
                0,
                depth - 1,
            )
            index += 2
            continue

        #
        # El diccionario raíz está en depth == 1.
        #
        if (
            depth == 1
            and data.startswith(
                target,
                index,
            )
        ):
            end_name = (
                index
                + len(target)
            )

            #
            # Evitar coincidencias parciales:
            # /Length no debe coincidir con
            # /LengthExtra.
            #
            if (
                end_name < len(data)
                and (
                    chr(
                        data[end_name]
                    ).isalnum()
                    or data[end_name] in b"_.+-"
                )
            ):
                index += 1
                continue

            cursor = end_name

            while (
                cursor < len(data)
                and data[cursor] in b" \t\r\n"
            ):
                cursor += 1

            number_start = cursor

            while (
                cursor < len(data)
                and 0x30 <= data[cursor] <= 0x39
            ):
                cursor += 1

            if cursor > number_start:
                return int(
                    data[
                        number_start:cursor
                    ]
                )

        index += 1

    return None


def _find_signed_integer(
    data: bytes,
    name: bytes,
) -> int | None:
    pattern = (
        rb"/"
        + re.escape(name)
        + rb"\s+(-?\d+)"
    )

    match = re.search(
        pattern,
        data,
    )

    if not match:
        return None

    return int(
        match.group(1)
    )


def _decode_pdf_literal_string(
    data: bytes,
    start: int,
) -> tuple[bytes, int]:
    """
    Decodifica una cadena literal PDF iniciada por '('.

    Maneja:
      \\n \\r \\t \\b \\f
      \\( \\) \\\\
      escapes octales
      continuaciones de línea
      paréntesis anidados
    """

    if (
        start >= len(data)
        or data[start] != 0x28
    ):
        raise PdfAnalysisError(
            "Cadena literal PDF inválida."
        )

    result = bytearray()
    depth = 1
    index = start + 1

    simple_escapes = {
        ord("n"): 0x0A,
        ord("r"): 0x0D,
        ord("t"): 0x09,
        ord("b"): 0x08,
        ord("f"): 0x0C,
        ord("("): 0x28,
        ord(")"): 0x29,
        ord("\\"): 0x5C,
    }

    while index < len(data):
        byte = data[index]

        if byte == 0x5C:
            index += 1

            if index >= len(data):
                break

            escaped = data[index]

            if escaped in simple_escapes:
                result.append(
                    simple_escapes[escaped]
                )
                index += 1
                continue

            #
            # Continuación de línea.
            #
            if escaped == 0x0D:
                index += 1

                if (
                    index < len(data)
                    and data[index] == 0x0A
                ):
                    index += 1

                continue

            if escaped == 0x0A:
                index += 1
                continue

            #
            # Escape octal: máximo 3 dígitos.
            #
            if 0x30 <= escaped <= 0x37:
                digits = bytearray()

                for _ in range(3):
                    if (
                        index < len(data)
                        and 0x30 <= data[index] <= 0x37
                    ):
                        digits.append(
                            data[index]
                        )
                        index += 1
                    else:
                        break

                result.append(
                    int(
                        digits.decode("ascii"),
                        8,
                    ) & 0xFF
                )
                continue

            #
            # Escape desconocido:
            # PDF conserva el carácter.
            #
            result.append(
                escaped
            )
            index += 1
            continue

        if byte == 0x28:
            depth += 1
            result.append(
                byte
            )
            index += 1
            continue

        if byte == 0x29:
            depth -= 1

            if depth == 0:
                return (
                    bytes(result),
                    index + 1,
                )

            result.append(
                byte
            )
            index += 1
            continue

        result.append(
            byte
        )
        index += 1

    raise PdfAnalysisError(
        "Cadena literal PDF sin cerrar."
    )


def _decode_pdf_hex_string(
    data: bytes,
    start: int,
) -> tuple[bytes, int]:
    """
    Decodifica <0123ABCD>.
    """

    if (
        start >= len(data)
        or data[start] != 0x3C
    ):
        raise PdfAnalysisError(
            "Cadena hexadecimal PDF inválida."
        )

    end = data.find(
        b">",
        start + 1,
    )

    if end < 0:
        raise PdfAnalysisError(
            "Cadena hexadecimal PDF sin cerrar."
        )

    content = re.sub(
        rb"\s+",
        b"",
        data[start + 1:end],
    )

    if len(content) % 2:
        content += b"0"

    try:
        value = bytes.fromhex(
            content.decode("ascii")
        )

    except ValueError as exc:
        raise PdfAnalysisError(
            "Cadena hexadecimal PDF inválida."
        ) from exc

    return (
        value,
        end + 1,
    )


def _find_pdf_bytes_value(
    data: bytes,
    name: bytes,
) -> bytes | None:
    """
    Obtiene /Name (...) o /Name <...>.
    """

    match = re.search(
        rb"/"
        + re.escape(name)
        + rb"\s*",
        data,
    )

    if not match:
        return None

    index = match.end()

    while (
        index < len(data)
        and data[index] in b" \t\r\n"
    ):
        index += 1

    if index >= len(data):
        return None

    if data[index] == 0x28:
        value, _ = _decode_pdf_literal_string(
            data,
            index,
        )
        return value

    if (
        data[index] == 0x3C
        and (
            index + 1 >= len(data)
            or data[index + 1] != 0x3C
        )
    ):
        value, _ = _decode_pdf_hex_string(
            data,
            index,
        )
        return value

    return None


def _find_file_id(
    data: bytes,
) -> bytes | None:
    """
    Obtiene el primer elemento del array /ID.
    """

    match = re.search(
        rb"/ID\s*\[\s*<([0-9A-Fa-f\s]+)>",
        data,
    )

    if not match:
        return None

    content = re.sub(
        rb"\s+",
        b"",
        match.group(1),
    )

    if len(content) % 2:
        content += b"0"

    try:
        return bytes.fromhex(
            content.decode("ascii")
        )

    except ValueError as exc:
        raise PdfAnalysisError(
            "ID hexadecimal PDF inválido."
        ) from exc


def _find_name(
    data: bytes,
    name: bytes,
) -> str | None:
    """
    Extrae un nombre PDF simple:

        /CFM /AESV2
        /StmF /StdCF
        /StrF /StdCF
    """

    pattern = (
        rb"/"
        + re.escape(name)
        + rb"\s*/([A-Za-z0-9_.+-]+)"
    )

    match = re.search(
        pattern,
        data,
    )

    if not match:
        return None

    return match.group(1).decode(
        "ascii",
        errors="replace",
    )


def _find_boolean(
    data: bytes,
    name: bytes,
    default: bool = True,
) -> bool:
    pattern = (
        rb"/"
        + re.escape(name)
        + rb"\s+(true|false)"
    )

    match = re.search(
        pattern,
        data,
        re.IGNORECASE,
    )

    if not match:
        return default

    return (
        match.group(1).lower()
        == b"true"
    )


def _detect_encryption_type(
    v_value: int | None,
    r_value: int | None,
    key_length: int | None,
    crypt_filter_method: str | None = None,
) -> str:
    if r_value is None:
        return "Cifrado PDF no determinado"

    if r_value == 2:
        return "RC4 40-bit"

    if r_value == 3:
        return (
            f"RC4 {key_length or 128}-bit"
        )

    if r_value == 4:
        if v_value == 4:
            if crypt_filter_method == "AESV2":
                return "AES-128"

            if crypt_filter_method == "V2":
                return (
                    f"RC4 {key_length or 128}-bit"
                )

            return "R4 Crypt Filter no determinado"

        return (
            f"RC4 {key_length or 128}-bit"
        )

    if r_value in (
        5,
        6,
    ):
        return "AES-256"

    return (
        f"Security Handler revisión {r_value}"
    )


def analyze_pdf(
    pdf_path: str | Path,
) -> PdfAnalysis:
    """
    Analiza inicialmente la estructura de un PDF.

    Esta primera fase detecta:
      - versión PDF
      - presencia de cifrado
      - Security Handler
      - /V
      - /R
      - /Length
      - tipo probable de cifrado

    No intenta ninguna contraseña.
    """

    pdf_path = Path(
        pdf_path
    ).expanduser()

    if not pdf_path.is_file():
        raise FileNotFoundError(
            f"No existe el PDF: {pdf_path}"
        )

    try:
        data = pdf_path.read_bytes()

    except OSError as exc:
        raise PdfAnalysisError(
            f"No se pudo leer el PDF: {exc}"
        ) from exc

    version_match = re.match(
        rb"%PDF-(\d+\.\d+)",
        data,
    )

    if not version_match:
        raise PdfAnalysisError(
            "El archivo no contiene una "
            "cabecera PDF válida."
        )

    pdf_version = (
        version_match
        .group(1)
        .decode(
            "ascii",
            errors="replace",
        )
    )

    encrypted = (
        b"/Encrypt" in data
    )

    if not encrypted:
        return PdfAnalysis(
            path=pdf_path,
            pdf_version=pdf_version,
            encrypted=False,
            security_handler=None,
            v_value=None,
            r_value=None,
            key_length=None,
            encryption_type="Sin cifrado",
        )

    #
    # Localizar la referencia al diccionario /Encrypt.
    #
    encrypt_reference = re.search(
        rb"/Encrypt\s+(\d+)\s+(\d+)\s+R",
        data,
    )

    if not encrypt_reference:
        raise PdfAnalysisError(
            "El PDF indica cifrado, pero no se pudo "
            "localizar la referencia /Encrypt."
        )

    object_number = int(
        encrypt_reference.group(1)
    )

    generation_number = int(
        encrypt_reference.group(2)
    )

    #
    # Buscar exclusivamente el objeto indicado por /Encrypt.
    #
    object_pattern = (
        rb"(?m)^\s*"
        + str(object_number).encode("ascii")
        + rb"\s+"
        + str(generation_number).encode("ascii")
        + rb"\s+obj\b"
    )

    object_match = re.search(
        object_pattern,
        data,
    )

    if not object_match:
        raise PdfAnalysisError(
            "No se pudo localizar el objeto "
            "referenciado por /Encrypt."
        )

    object_end = data.find(
        b"endobj",
        object_match.end(),
    )

    if object_end < 0:
        raise PdfAnalysisError(
            "El objeto /Encrypt no contiene endobj."
        )

    encrypt_object = data[
        object_match.end():object_end
    ]

    dictionary_start = encrypt_object.find(
        b"<<"
    )

    dictionary_end = encrypt_object.find(
        b">>",
        dictionary_start + 2,
    )

    if (
        dictionary_start < 0
        or dictionary_end < 0
    ):
        raise PdfAnalysisError(
            "No se pudo localizar el diccionario "
            "de cifrado PDF."
        )

    encrypt_dictionary = encrypt_object[
        dictionary_start:
    ]

    security_handler = None

    if re.search(
        rb"/Filter\s*/Standard",
        encrypt_dictionary,
    ):
        security_handler = "Standard"

    v_value = _find_integer(
        encrypt_dictionary,
        b"V",
    )

    r_value = _find_integer(
        encrypt_dictionary,
        b"R",
    )

    key_length = _find_top_level_integer(
        encrypt_dictionary,
        b"Length",
    )

    owner_value = _find_pdf_bytes_value(
        encrypt_dictionary,
        b"O",
    )

    user_value = _find_pdf_bytes_value(
        encrypt_dictionary,
        b"U",
    )

    #
    # PDF AES-256 R5/R6.
    #
    # /OE:
    #   Owner Encryption Key
    #
    # /UE:
    #   User Encryption Key
    #
    # /Perms:
    #   Bloque cifrado de permisos.
    #
    owner_encryption_value = _find_pdf_bytes_value(
        encrypt_dictionary,
        b"OE",
    )

    user_encryption_value = _find_pdf_bytes_value(
        encrypt_dictionary,
        b"UE",
    )

    perms_value = _find_pdf_bytes_value(
        encrypt_dictionary,
        b"Perms",
    )

    permissions = _find_signed_integer(
        encrypt_dictionary,
        b"P",
    )

    file_id = _find_file_id(
        data
    )

    crypt_filter_method = _find_name(
        encrypt_dictionary,
        b"CFM",
    )

    stream_filter = _find_name(
        encrypt_dictionary,
        b"StmF",
    )

    string_filter = _find_name(
        encrypt_dictionary,
        b"StrF",
    )

    encrypt_metadata = _find_boolean(
        encrypt_dictionary,
        b"EncryptMetadata",
        default=True,
    )

    encryption_type = (
        _detect_encryption_type(
            v_value,
            r_value,
            key_length,
            crypt_filter_method,
        )
    )

    return PdfAnalysis(
        path=pdf_path,
        pdf_version=pdf_version,
        encrypted=True,
        security_handler=security_handler,
        v_value=v_value,
        r_value=r_value,
        key_length=key_length,
        encryption_type=encryption_type,
        owner_value=owner_value,
        user_value=user_value,
        permissions=permissions,
        file_id=file_id,
        owner_encryption_value=owner_encryption_value,
        user_encryption_value=user_encryption_value,
        perms_value=perms_value,
        crypt_filter_method=crypt_filter_method,
        stream_filter=stream_filter,
        string_filter=string_filter,
        encrypt_metadata=encrypt_metadata,
    )
