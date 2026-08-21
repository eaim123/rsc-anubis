from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


RAR4_SIGNATURE = (
    b"\x52\x61\x72\x21\x1a\x07\x00"
)

RAR5_SIGNATURE = (
    b"\x52\x61\x72\x21\x1a\x07\x01\x00"
)

MAX_SIGNATURE_SCAN = 1024 * 1024


class RarAnalysisError(Exception):
    """Error analizando un archivo RAR."""


@dataclass
class RarEncryptedFileInfo:
    name: str
    encryption_version: int
    encryption_flags: int
    kdf_count: int
    salt: bytes
    iv: bytes
    password_check_available: bool
    check_value: bytes | None


@dataclass
class Rar4EncryptedFileInfo:
    name: str
    header_flags: int
    packed_size: int
    unpacked_size: int
    crc: bytes
    method: int
    salt: bytes
    data_offset: int
    encrypted_data: bytes


@dataclass
class RarAnalysis:
    path: Path
    valid_rar: bool
    rar_version: str
    signature_offset: int
    encrypted_headers: bool
    encryption_type: str
    password_check_available: bool
    supported_for_search: bool
    header_kdf_count: int | None = None
    header_salt: bytes | None = None
    header_check_value: bytes | None = None
    encrypted_file_count: int = 0
    encrypted_files: list[RarEncryptedFileInfo] = field(
        default_factory=list
    )
    rar4_encrypted_files: list[Rar4EncryptedFileInfo] = field(
        default_factory=list
    )


def _read_vint(
    data: bytes,
    offset: int,
) -> tuple[int, int]:
    value = 0
    shift = 0

    for _ in range(10):
        if offset >= len(data):
            raise RarAnalysisError(
                "VINT incompleto."
            )

        byte = data[offset]
        offset += 1

        value |= (
            byte & 0x7f
        ) << shift

        if not (
            byte & 0x80
        ):
            return value, offset

        shift += 7

    raise RarAnalysisError(
        "VINT inválido."
    )


def _find_signature(
    data: bytes,
) -> tuple[str, int] | None:
    positions = []

    pos5 = data.find(
        RAR5_SIGNATURE
    )

    if pos5 >= 0:
        positions.append(
            (
                pos5,
                "RAR5",
            )
        )

    pos4 = data.find(
        RAR4_SIGNATURE
    )

    if pos4 >= 0:
        positions.append(
            (
                pos4,
                "RAR4",
            )
        )

    if not positions:
        return None

    offset, version = min(
        positions,
        key=lambda item: item[0],
    )

    return version, offset


def _parse_encryption_record(
    record_data: bytes,
) -> tuple[
    int,
    int,
    int,
    bytes,
    bytes,
    bool,
    bytes | None,
]:
    offset = 0

    record_type, offset = _read_vint(
        record_data,
        offset,
    )

    if record_type != 0x01:
        raise RarAnalysisError(
            "Registro no es File Encryption."
        )

    version, offset = _read_vint(
        record_data,
        offset,
    )

    flags, offset = _read_vint(
        record_data,
        offset,
    )

    if offset >= len(record_data):
        raise RarAnalysisError(
            "Registro RAR5 de cifrado incompleto."
        )

    kdf_count = record_data[offset]
    offset += 1

    if offset + 16 > len(record_data):
        raise RarAnalysisError(
            "Salt RAR5 incompleta."
        )

    salt = record_data[
        offset:
        offset + 16
    ]

    offset += 16

    if offset + 16 > len(record_data):
        raise RarAnalysisError(
            "IV RAR5 incompleto."
        )

    iv = record_data[
        offset:
        offset + 16
    ]

    offset += 16

    password_check_available = bool(
        flags & 0x0001
    )

    check_value = None

    if password_check_available:
        if offset + 12 > len(record_data):
            raise RarAnalysisError(
                "Password check RAR5 incompleto."
            )

        check_value = record_data[
            offset:
            offset + 12
        ]

    return (
        version,
        flags,
        kdf_count,
        salt,
        iv,
        password_check_available,
        check_value,
    )


def _scan_extra_area(
    extra_data: bytes,
    filename: str,
) -> list[RarEncryptedFileInfo]:
    encrypted_files = []

    offset = 0

    while offset < len(extra_data):
        record_start = offset

        try:
            record_size, offset = _read_vint(
                extra_data,
                offset,
            )
        except RarAnalysisError:
            break

        if record_size <= 0:
            break

        record_end = (
            offset
            + record_size
        )

        if record_end > len(extra_data):
            break

        record_data = extra_data[
            offset:
            record_end
        ]

        try:
            record_type, _ = _read_vint(
                record_data,
                0,
            )
        except RarAnalysisError:
            offset = record_end
            continue

        if record_type == 0x01:
            (
                version,
                flags,
                kdf_count,
                salt,
                iv,
                password_check_available,
                check_value,
            ) = _parse_encryption_record(
                record_data
            )

            encrypted_files.append(
                RarEncryptedFileInfo(
                    name=filename,
                    encryption_version=version,
                    encryption_flags=flags,
                    kdf_count=kdf_count,
                    salt=salt,
                    iv=iv,
                    password_check_available=(
                        password_check_available
                    ),
                    check_value=check_value,
                )
            )

        offset = record_end

        if offset <= record_start:
            break

    return encrypted_files


def _parse_file_header(
    header_data: bytes,
    offset: int,
    header_flags: int,
    extra_size: int,
) -> tuple[
    str,
    list[RarEncryptedFileInfo],
]:
    file_flags, offset = _read_vint(
        header_data,
        offset,
    )

    _, offset = _read_vint(
        header_data,
        offset,
    )

    _, offset = _read_vint(
        header_data,
        offset,
    )

    if file_flags & 0x0002:
        if offset + 4 > len(header_data):
            raise RarAnalysisError(
                "mtime RAR5 incompleto."
            )

        offset += 4

    if file_flags & 0x0004:
        if offset + 4 > len(header_data):
            raise RarAnalysisError(
                "CRC32 RAR5 incompleto."
            )

        offset += 4

    _, offset = _read_vint(
        header_data,
        offset,
    )

    _, offset = _read_vint(
        header_data,
        offset,
    )

    name_size, offset = _read_vint(
        header_data,
        offset,
    )

    if (
        offset + name_size
        > len(header_data)
    ):
        raise RarAnalysisError(
            "Nombre RAR5 incompleto."
        )

    filename_bytes = header_data[
        offset:
        offset + name_size
    ]

    offset += name_size

    filename = filename_bytes.decode(
        "utf-8",
        errors="replace",
    )

    encrypted_files = []

    if (
        header_flags & 0x0001
        and extra_size > 0
    ):
        extra_start = (
            len(header_data)
            - extra_size
        )

        if extra_start < 0:
            raise RarAnalysisError(
                "Área extra RAR5 inválida."
            )

        extra_data = header_data[
            extra_start:
        ]

        encrypted_files = _scan_extra_area(
            extra_data,
            filename,
        )

    return (
        filename,
        encrypted_files,
    )


def _analyze_rar5(
    path: Path,
    signature_offset: int,
) -> RarAnalysis:
    encrypted_headers = False
    global_password_check = False

    header_kdf_count = None
    header_salt = None
    header_check_value = None

    encrypted_files: list[
        RarEncryptedFileInfo
    ] = []

    with path.open(
        "rb"
    ) as file:
        file.seek(
            signature_offset
            + len(RAR5_SIGNATURE)
        )

        while True:
            block_start = file.tell()

            crc = file.read(
                4
            )

            if not crc:
                break

            if len(crc) != 4:
                break

            #
            # Leer Header size directamente del stream.
            #
            size_bytes = bytearray()

            for _ in range(3):
                byte = file.read(
                    1
                )

                if not byte:
                    raise RarAnalysisError(
                        "Header size RAR5 incompleto."
                    )

                size_bytes += byte

                if not (
                    byte[0] & 0x80
                ):
                    break

            header_size, _ = _read_vint(
                bytes(size_bytes),
                0,
            )

            if header_size <= 0:
                raise RarAnalysisError(
                    "Header size RAR5 inválido."
                )

            header_data = file.read(
                header_size
            )

            if (
                len(header_data)
                != header_size
            ):
                raise RarAnalysisError(
                    "Cabecera RAR5 truncada."
                )

            offset = 0

            header_type, offset = _read_vint(
                header_data,
                offset,
            )

            header_flags, offset = _read_vint(
                header_data,
                offset,
            )

            extra_size = 0
            data_size = 0

            if header_flags & 0x0001:
                extra_size, offset = _read_vint(
                    header_data,
                    offset,
                )

            if header_flags & 0x0002:
                data_size, offset = _read_vint(
                    header_data,
                    offset,
                )

            #
            # Archive encryption header.
            #
            if header_type == 4:
                encrypted_headers = True

                _, offset = _read_vint(
                    header_data,
                    offset,
                )

                encryption_flags, offset = _read_vint(
                    header_data,
                    offset,
                )

                global_password_check = bool(
                    encryption_flags & 0x0001
                )

                if offset >= len(header_data):
                    raise RarAnalysisError(
                        "KDF count RAR5 incompleto."
                    )

                header_kdf_count = header_data[
                    offset
                ]
                offset += 1

                if offset + 16 > len(header_data):
                    raise RarAnalysisError(
                        "Salt RAR5 incompleto."
                    )

                header_salt = bytes(
                    header_data[
                        offset:
                        offset + 16
                    ]
                )
                offset += 16

                if global_password_check:
                    if offset + 12 > len(header_data):
                        raise RarAnalysisError(
                            "Password Check RAR5 incompleto."
                        )

                    header_check_value = bytes(
                        header_data[
                            offset:
                            offset + 12
                        ]
                    )
                    offset += 12

                #
                # Con cabeceras globalmente cifradas no podemos
                # continuar interpretando los siguientes headers
                # sin descifrarlos primero.
                #
                break

            #
            # File header o Service header.
            #
            if header_type in (
                2,
                3,
            ):
                try:
                    _, found = _parse_file_header(
                        header_data,
                        offset,
                        header_flags,
                        extra_size,
                    )

                    encrypted_files.extend(
                        found
                    )

                except RarAnalysisError:
                    #
                    # No abortamos todo el archivo por un
                    # service header que no nos interese.
                    #
                    pass

            #
            # End of archive.
            #
            if header_type == 5:
                break

            #
            # El área de datos no forma parte de Header size.
            #
            if data_size > 0:
                file.seek(
                    data_size,
                    1,
                )

            if file.tell() <= block_start:
                raise RarAnalysisError(
                    "No se pudo avanzar en el RAR5."
                )

    if encrypted_headers:
        return RarAnalysis(
            path=path,
            valid_rar=True,
            rar_version="RAR5",
            signature_offset=signature_offset,
            encrypted_headers=True,
            encryption_type="RAR5 AES-256",
            password_check_available=(
                global_password_check
            ),
            supported_for_search=(
                global_password_check
                and header_kdf_count is not None
                and header_salt is not None
                and header_check_value is not None
            ),
            header_kdf_count=header_kdf_count,
            header_salt=header_salt,
            header_check_value=header_check_value,
            encrypted_file_count=0,
            encrypted_files=[],
        )

    if encrypted_files:
        password_check_available = any(
            entry.password_check_available
            for entry in encrypted_files
        )

        return RarAnalysis(
            path=path,
            valid_rar=True,
            rar_version="RAR5",
            signature_offset=signature_offset,
            encrypted_headers=False,
            encryption_type=(
                "RAR5 AES-256 por archivo"
            ),
            password_check_available=(
                password_check_available
            ),
            supported_for_search=any(
                entry.password_check_available
                and entry.check_value is not None
                for entry in encrypted_files
            ),
            encrypted_file_count=(
                len(encrypted_files)
            ),
            encrypted_files=encrypted_files,
        )

    return RarAnalysis(
        path=path,
        valid_rar=True,
        rar_version="RAR5",
        signature_offset=signature_offset,
        encrypted_headers=False,
        encryption_type=(
            "Sin cifrado detectado"
        ),
        password_check_available=False,
        supported_for_search=False,
        encrypted_file_count=0,
        encrypted_files=[],
    )


def _analyze_rar4(
    path: Path,
    signature_offset: int,
) -> RarAnalysis:
    """
    Analiza archivos de la familia RAR3/RAR4.

    Actualmente buscamos File Headers (0x74) protegidos
    mediante contraseña por archivo (-p).

    No se utiliza rar2john, John ni unrar.
    """

    encrypted_files: list[
        Rar4EncryptedFileInfo
    ] = []

    data = path.read_bytes()

    offset = (
        signature_offset
        + len(RAR4_SIGNATURE)
    )

    while (
        offset + 7
        <= len(data)
    ):
        block_start = offset

        #
        # Cabecera común RAR3/RAR4:
        #
        # HEAD_CRC   2 bytes
        # HEAD_TYPE  1 byte
        # HEAD_FLAGS 2 bytes
        # HEAD_SIZE  2 bytes
        #
        head_type = data[
            block_start + 2
        ]

        head_flags = int.from_bytes(
            data[
                block_start + 3:
                block_start + 5
            ],
            "little",
        )

        head_size = int.from_bytes(
            data[
                block_start + 5:
                block_start + 7
            ],
            "little",
        )

        if head_size < 7:
            break

        header_end = (
            block_start
            + head_size
        )

        if header_end > len(data):
            break

        #
        # File Header.
        #
        if head_type == 0x74:
            header = data[
                block_start:
                header_end
            ]

            if len(header) < 32:
                break

            packed_size = int.from_bytes(
                header[7:11],
                "little",
            )

            unpacked_size = int.from_bytes(
                header[11:15],
                "little",
            )

            crc = bytes(
                header[16:20]
            )

            method = header[25]

            name_size = int.from_bytes(
                header[26:28],
                "little",
            )

            cursor = 32

            #
            # LARGE flag:
            # HIGH_PACK_SIZE + HIGH_UNP_SIZE.
            #
            if head_flags & 0x0100:
                if cursor + 8 > len(header):
                    break

                high_pack = int.from_bytes(
                    header[
                        cursor:
                        cursor + 4
                    ],
                    "little",
                )

                high_unp = int.from_bytes(
                    header[
                        cursor + 4:
                        cursor + 8
                    ],
                    "little",
                )

                packed_size |= (
                    high_pack << 32
                )

                unpacked_size |= (
                    high_unp << 32
                )

                cursor += 8

            if (
                cursor + name_size
                > len(header)
            ):
                break

            filename_bytes = header[
                cursor:
                cursor + name_size
            ]

            cursor += name_size

            #
            # RAR puede usar una codificación especial para
            # nombres Unicode. Para esta primera implementación
            # conservamos el nombre ASCII/UTF-8 visible.
            #
            filename = filename_bytes.decode(
                "utf-8",
                errors="replace",
            )

            #
            # Flag 0x0400 = salt presente.
            #
            salt = b""

            if head_flags & 0x0400:
                if cursor + 8 > len(header):
                    break

                salt = bytes(
                    header[
                        cursor:
                        cursor + 8
                    ]
                )

                cursor += 8

            #
            # Flag 0x0004 = archivo cifrado.
            #
            encrypted = bool(
                head_flags & 0x0004
            )

            data_offset = header_end

            data_end = min(
                len(data),
                data_offset + packed_size,
            )

            encrypted_data = bytes(
                data[
                    data_offset:
                    data_end
                ]
            )

            if encrypted:
                encrypted_files.append(
                    Rar4EncryptedFileInfo(
                        name=filename,
                        header_flags=head_flags,
                        packed_size=packed_size,
                        unpacked_size=unpacked_size,
                        crc=crc,
                        method=method,
                        salt=salt,
                        data_offset=data_offset,
                        encrypted_data=encrypted_data,
                    )
                )

            #
            # El siguiente bloque comienza después de los
            # datos comprimidos/cifrados.
            #
            offset = (
                data_offset
                + packed_size
            )

            continue

        #
        # Para bloques con LONG_BLOCK (0x8000),
        # hay ADD_SIZE después de la cabecera común.
        #
        add_size = 0

        if (
            head_flags & 0x8000
            and head_size >= 11
        ):
            add_size = int.from_bytes(
                data[
                    block_start + 7:
                    block_start + 11
                ],
                "little",
            )

        offset = (
            header_end
            + add_size
        )

        if offset <= block_start:
            break

    if encrypted_files:
        return RarAnalysis(
            path=path,
            valid_rar=True,
            rar_version="RAR4",
            signature_offset=signature_offset,
            encrypted_headers=False,
            encryption_type=(
                "RAR3/RAR4 AES por archivo"
            ),
            password_check_available=False,
            supported_for_search=False,
            encrypted_file_count=len(
                encrypted_files
            ),
            encrypted_files=[],
            rar4_encrypted_files=(
                encrypted_files
            ),
        )

    return RarAnalysis(
        path=path,
        valid_rar=True,
        rar_version="RAR4",
        signature_offset=signature_offset,
        encrypted_headers=False,
        encryption_type=(
            "RAR4 sin archivo cifrado compatible detectado"
        ),
        password_check_available=False,
        supported_for_search=False,
        encrypted_file_count=0,
        encrypted_files=[],
        rar4_encrypted_files=[],
    )


def analyze_rar(
    path: str | Path,
) -> RarAnalysis:
    path = Path(
        path
    ).expanduser()

    if not path.is_file():
        raise RarAnalysisError(
            f"No existe el archivo: {path}"
        )

    try:
        with path.open(
            "rb"
        ) as file:
            data = file.read(
                MAX_SIGNATURE_SCAN
            )

    except OSError as exc:
        raise RarAnalysisError(
            f"No se pudo leer el archivo: {exc}"
        ) from exc

    signature = _find_signature(
        data
    )

    if signature is None:
        raise RarAnalysisError(
            "El archivo no contiene "
            "una firma RAR válida."
        )

    version, offset = signature

    if version == "RAR5":
        return _analyze_rar5(
            path,
            offset,
        )

    return _analyze_rar4(
        path,
        offset,
    )
