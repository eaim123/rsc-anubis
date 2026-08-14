from __future__ import annotations

import ctypes
import ctypes.util
from pathlib import Path


RAR_OM_EXTRACT = 1

RAR_SKIP = 0
RAR_TEST = 1
RAR_EXTRACT = 2

ERAR_SUCCESS = 0
ERAR_END_ARCHIVE = 10
ERAR_BAD_DATA = 12
ERAR_BAD_ARCHIVE = 13
ERAR_UNKNOWN_FORMAT = 14
ERAR_EOPEN = 15
ERAR_EREAD = 18
ERAR_MISSING_PASSWORD = 22
ERAR_BAD_PASSWORD = 24


class UnrarBackendError(Exception):
    """Error utilizando libunrar."""


class RAROpenArchiveDataEx(ctypes.Structure):
    _fields_ = [
        ("ArcName", ctypes.c_char_p),
        ("ArcNameW", ctypes.c_wchar_p),
        ("OpenMode", ctypes.c_uint),
        ("OpenResult", ctypes.c_uint),
        ("CmtBuf", ctypes.c_char_p),
        ("CmtBufSize", ctypes.c_uint),
        ("CmtSize", ctypes.c_uint),
        ("CmtState", ctypes.c_uint),
        ("Flags", ctypes.c_uint),
        ("Callback", ctypes.c_void_p),
        ("UserData", ctypes.c_ssize_t),
        ("OpFlags", ctypes.c_uint),
        ("CmtBufW", ctypes.c_wchar_p),
        ("MarkOfTheWeb", ctypes.c_wchar_p),
        ("Reserved", ctypes.c_uint * 23),
    ]


class RARHeaderDataEx(ctypes.Structure):
    _fields_ = [
        ("ArcName", ctypes.c_char * 1024),
        ("ArcNameW", ctypes.c_wchar * 1024),
        ("FileName", ctypes.c_char * 1024),
        ("FileNameW", ctypes.c_wchar * 1024),
        ("Flags", ctypes.c_uint),
        ("PackSize", ctypes.c_uint),
        ("PackSizeHigh", ctypes.c_uint),
        ("UnpSize", ctypes.c_uint),
        ("UnpSizeHigh", ctypes.c_uint),
        ("HostOS", ctypes.c_uint),
        ("FileCRC", ctypes.c_uint),
        ("FileTime", ctypes.c_uint),
        ("UnpVer", ctypes.c_uint),
        ("Method", ctypes.c_uint),
        ("FileAttr", ctypes.c_uint),
        ("CmtBuf", ctypes.c_char_p),
        ("CmtBufSize", ctypes.c_uint),
        ("CmtSize", ctypes.c_uint),
        ("CmtState", ctypes.c_uint),
        ("DictSize", ctypes.c_uint),
        ("HashType", ctypes.c_uint),
        ("Hash", ctypes.c_char * 32),
        ("RedirType", ctypes.c_uint),
        ("RedirName", ctypes.c_wchar_p),
        ("RedirNameSize", ctypes.c_uint),
        ("DirTarget", ctypes.c_uint),
        ("MtimeLow", ctypes.c_uint),
        ("MtimeHigh", ctypes.c_uint),
        ("CtimeLow", ctypes.c_uint),
        ("CtimeHigh", ctypes.c_uint),
        ("AtimeLow", ctypes.c_uint),
        ("AtimeHigh", ctypes.c_uint),
        ("ArcNameEx", ctypes.c_wchar_p),
        ("ArcNameExSize", ctypes.c_uint),
        ("FileNameEx", ctypes.c_wchar_p),
        ("FileNameExSize", ctypes.c_uint),
        ("Reserved", ctypes.c_uint * 982),
    ]


_LIB_NAME = ctypes.util.find_library(
    "unrar"
)

if not _LIB_NAME:
    raise UnrarBackendError(
        "No se encontró libunrar.so."
    )

_LIB = ctypes.CDLL(
    _LIB_NAME
)


_LIB.RAROpenArchiveEx.argtypes = [
    ctypes.POINTER(
        RAROpenArchiveDataEx
    )
]
_LIB.RAROpenArchiveEx.restype = (
    ctypes.c_void_p
)

_LIB.RARCloseArchive.argtypes = [
    ctypes.c_void_p
]
_LIB.RARCloseArchive.restype = (
    ctypes.c_int
)

_LIB.RARReadHeaderEx.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(
        RARHeaderDataEx
    ),
]
_LIB.RARReadHeaderEx.restype = (
    ctypes.c_int
)

_LIB.RARProcessFile.argtypes = [
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_char_p,
]
_LIB.RARProcessFile.restype = (
    ctypes.c_int
)

_LIB.RARSetPassword.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
]
_LIB.RARSetPassword.restype = None


def _decode_name(
    header: RARHeaderDataEx,
) -> str:
    raw = bytes(
        header.FileName
    )

    raw = raw.split(
        b"\x00",
        1,
    )[0]

    return raw.decode(
        "utf-8",
        errors="replace",
    )


def test_rar_password(
    archive_path: str | Path,
    password: str | bytes,
) -> bool:
    """
    Comprueba una contraseña mediante libunrar
    usando RAR_TEST.

    No ejecuta procesos externos.
    """

    archive_path = Path(
        archive_path
    ).expanduser()

    if not archive_path.is_file():
        raise FileNotFoundError(
            f"No existe el RAR: {archive_path}"
        )

    if isinstance(password, str):
        password_bytes = password.encode(
            "utf-8"
        )
    else:
        password_bytes = bytes(
            password
        )

    archive_name = str(
        archive_path
    ).encode(
        "utf-8"
    )

    open_data = (
        RAROpenArchiveDataEx()
    )

    open_data.ArcName = archive_name
    open_data.OpenMode = RAR_OM_EXTRACT

    handle = _LIB.RAROpenArchiveEx(
        ctypes.byref(
            open_data
        )
    )

    if not handle:
        raise UnrarBackendError(
            "RAROpenArchiveEx falló. "
            f"Código: {open_data.OpenResult}"
        )

    try:
        _LIB.RARSetPassword(
            handle,
            password_bytes,
        )

        tested_files = 0

        while True:
            header = (
                RARHeaderDataEx()
            )

            result = _LIB.RARReadHeaderEx(
                handle,
                ctypes.byref(
                    header
                ),
            )

            if result == ERAR_END_ARCHIVE:
                break

            if result != ERAR_SUCCESS:
                if result in (
                    ERAR_BAD_PASSWORD,
                    ERAR_MISSING_PASSWORD,
                    ERAR_BAD_DATA,
                ):
                    return False

                raise UnrarBackendError(
                    "RARReadHeaderEx falló. "
                    f"Código: {result}"
                )

            tested_files += 1

            result = _LIB.RARProcessFile(
                handle,
                RAR_TEST,
                None,
                None,
            )

            if result == ERAR_SUCCESS:
                continue

            if result in (
                ERAR_BAD_PASSWORD,
                ERAR_MISSING_PASSWORD,
                ERAR_BAD_DATA,
            ):
                return False

            raise UnrarBackendError(
                "RARProcessFile falló para "
                f"{_decode_name(header)}. "
                f"Código: {result}"
            )

        return tested_files > 0

    finally:
        _LIB.RARCloseArchive(
            handle
        )
