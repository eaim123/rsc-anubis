from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import zlib
from dataclasses import dataclass
from struct import pack, unpack


RAR3_ROUNDS = 0x40000


class Rar3CryptoError(Exception):
    """Error procesando criptografía RAR3/RAR4."""


@dataclass(frozen=True)
class Rar3DerivedKeys:
    encryption_key: bytes
    iv: bytes


def _password_to_rar3_bytes(
    password: str | bytes,
) -> bytes:
    """
    RAR3 utiliza la contraseña en UTF-16LE.
    """

    if isinstance(password, bytes):
        try:
            password = password.decode(
                "utf-8"
            )
        except UnicodeDecodeError:
            password = password.decode(
                "latin-1"
            )

    return password.encode(
        "utf-16le"
    )


def derive_rar3_key_iv(
    password: str | bytes,
    salt: bytes,
) -> Rar3DerivedKeys:
    """
    Deriva Key AES-128 e IV para RAR3/RAR4.
    """

    if len(salt) != 8:
        raise Rar3CryptoError(
            "El salt RAR3/RAR4 debe contener 8 bytes."
        )

    password_bytes = (
        _password_to_rar3_bytes(
            password
        )
    )

    seed = (
        password_bytes
        + salt
    )

    hash_context = hashlib.sha1()

    iv = bytearray()

    step = (
        RAR3_ROUNDS // 16
    )

    for index in range(
        RAR3_ROUNDS
    ):
        counter = pack(
            "<I",
            index,
        )[:3]

        hash_context.update(
            seed
        )

        hash_context.update(
            counter
        )

        if index % step == 0:
            digest = (
                hash_context
                .copy()
                .digest()
            )

            iv.append(
                digest[19]
            )

    digest = (
        hash_context.digest()
    )

    key = pack(
        "<LLLL",
        *unpack(
            ">LLLL",
            digest[:16],
        ),
    )

    if len(key) != 16:
        raise Rar3CryptoError(
            "Key RAR3 inválida."
        )

    if len(iv) != 16:
        raise Rar3CryptoError(
            "IV RAR3 inválido."
        )

    return Rar3DerivedKeys(
        encryption_key=key,
        iv=bytes(iv),
    )



# ============================================================
# OPENSSL / LIBCRYPTO
# ============================================================

_LIBCRYPTO_NAME = ctypes.util.find_library(
    "crypto"
)

if not _LIBCRYPTO_NAME:
    raise Rar3CryptoError(
        "No se encontró libcrypto/OpenSSL."
    )

_LIBCRYPTO = ctypes.CDLL(
    _LIBCRYPTO_NAME
)


#
# Prototipos EVP.
#
_LIBCRYPTO.EVP_CIPHER_CTX_new.argtypes = []
_LIBCRYPTO.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p

_LIBCRYPTO.EVP_CIPHER_CTX_free.argtypes = [
    ctypes.c_void_p,
]
_LIBCRYPTO.EVP_CIPHER_CTX_free.restype = None

_LIBCRYPTO.EVP_aes_128_cbc.argtypes = []
_LIBCRYPTO.EVP_aes_128_cbc.restype = ctypes.c_void_p

_LIBCRYPTO.EVP_DecryptInit_ex.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
_LIBCRYPTO.EVP_DecryptInit_ex.restype = ctypes.c_int

_LIBCRYPTO.EVP_CIPHER_CTX_set_padding.argtypes = [
    ctypes.c_void_p,
    ctypes.c_int,
]
_LIBCRYPTO.EVP_CIPHER_CTX_set_padding.restype = ctypes.c_int

_LIBCRYPTO.EVP_DecryptUpdate.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_int),
    ctypes.c_void_p,
    ctypes.c_int,
]
_LIBCRYPTO.EVP_DecryptUpdate.restype = ctypes.c_int

_LIBCRYPTO.EVP_DecryptFinal_ex.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_int),
]
_LIBCRYPTO.EVP_DecryptFinal_ex.restype = ctypes.c_int


def decrypt_rar3_aes(
    encrypted_data: bytes,
    key: bytes,
    iv: bytes,
) -> bytes:
    """
    Descifra datos RAR3/RAR4 mediante AES-128-CBC.

    Utiliza libcrypto/OpenSSL directamente mediante ctypes.
    No inicia procesos externos y desactiva el padding EVP.
    """

    encrypted_data = bytes(
        encrypted_data
    )

    key = bytes(
        key
    )

    iv = bytes(
        iv
    )

    if len(key) != 16:
        raise Rar3CryptoError(
            "La clave AES RAR3 debe contener 16 bytes."
        )

    if len(iv) != 16:
        raise Rar3CryptoError(
            "El IV RAR3 debe contener 16 bytes."
        )

    if not encrypted_data:
        return b""

    if len(encrypted_data) % 16 != 0:
        raise Rar3CryptoError(
            "El ciphertext RAR3 debe estar alineado "
            "a bloques AES de 16 bytes."
        )

    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()

    if not ctx:
        raise Rar3CryptoError(
            "OpenSSL no pudo crear EVP_CIPHER_CTX."
        )

    try:
        cipher = (
            _LIBCRYPTO.EVP_aes_128_cbc()
        )

        if not cipher:
            raise Rar3CryptoError(
                "OpenSSL no pudo obtener AES-128-CBC."
            )

        key_buffer = (
            ctypes.create_string_buffer(
                key,
                len(key),
            )
        )

        iv_buffer = (
            ctypes.create_string_buffer(
                iv,
                len(iv),
            )
        )

        input_buffer = (
            ctypes.create_string_buffer(
                encrypted_data,
                len(encrypted_data),
            )
        )

        #
        # Dejamos espacio adicional para EVP.
        #
        output_buffer = (
            ctypes.create_string_buffer(
                len(encrypted_data) + 16
            )
        )

        result = _LIBCRYPTO.EVP_DecryptInit_ex(
            ctx,
            cipher,
            None,
            ctypes.cast(
                key_buffer,
                ctypes.c_void_p,
            ),
            ctypes.cast(
                iv_buffer,
                ctypes.c_void_p,
            ),
        )

        if result != 1:
            raise Rar3CryptoError(
                "EVP_DecryptInit_ex falló."
            )

        #
        # El bloque cifrado RAR ya está alineado.
        # No queremos PKCS#7.
        #
        result = (
            _LIBCRYPTO.EVP_CIPHER_CTX_set_padding(
                ctx,
                0,
            )
        )

        if result != 1:
            raise Rar3CryptoError(
                "No se pudo desactivar padding EVP."
            )

        update_length = ctypes.c_int(
            0
        )

        result = _LIBCRYPTO.EVP_DecryptUpdate(
            ctx,
            ctypes.cast(
                output_buffer,
                ctypes.c_void_p,
            ),
            ctypes.byref(
                update_length
            ),
            ctypes.cast(
                input_buffer,
                ctypes.c_void_p,
            ),
            len(encrypted_data),
        )

        if result != 1:
            raise Rar3CryptoError(
                "EVP_DecryptUpdate falló."
            )

        final_length = ctypes.c_int(
            0
        )

        final_pointer = ctypes.cast(
            ctypes.byref(
                output_buffer,
                update_length.value,
            ),
            ctypes.c_void_p,
        )

        result = _LIBCRYPTO.EVP_DecryptFinal_ex(
            ctx,
            final_pointer,
            ctypes.byref(
                final_length
            ),
        )

        if result != 1:
            raise Rar3CryptoError(
                "EVP_DecryptFinal_ex falló."
            )

        total_length = (
            update_length.value
            + final_length.value
        )

        return bytes(
            output_buffer.raw[
                :total_length
            ]
        )

    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(
            ctx
        )



def verify_rar3_stored_password(
    password: str | bytes,
    salt: bytes,
    encrypted_data: bytes,
    expected_crc: bytes,
    unpacked_size: int,
) -> bool:
    """
    Verifica una contraseña para un archivo RAR3/RAR4
    almacenado sin compresión (método 0x30).

    Flujo:

        contraseña
            -> KDF RAR3
            -> AES-128-CBC
            -> contenido original
            -> CRC32

    No utiliza John, rar2john, unrar ni subprocess.
    """

    if len(expected_crc) != 4:
        raise Rar3CryptoError(
            "El CRC RAR3/RAR4 debe contener 4 bytes."
        )

    if unpacked_size < 0:
        raise Rar3CryptoError(
            "Tamaño original RAR inválido."
        )

    derived = derive_rar3_key_iv(
        password=password,
        salt=salt,
    )

    decrypted = decrypt_rar3_aes(
        encrypted_data=encrypted_data,
        key=derived.encryption_key,
        iv=derived.iv,
    )

    if unpacked_size > len(decrypted):
        return False

    #
    # RAR cifra bloques AES completos, de modo que pueden
    # existir bytes de relleno al final.
    #
    plaintext = decrypted[
        :unpacked_size
    ]

    calculated_crc = (
        zlib.crc32(
            plaintext
        )
        & 0xffffffff
    )

    calculated_crc_le = (
        calculated_crc.to_bytes(
            4,
            "little",
        )
    )

    return hmac.compare_digest(
        calculated_crc_le,
        expected_crc,
    )


def rar3_method_supported(
    method: int,
) -> bool:
    """
    Por ahora la búsqueda RAR3/RAR4 nativa y exacta
    soporta únicamente Stored (0x30).

    Los métodos 0x31-0x35 requieren interpretar el
    stream comprimido antes de comprobar CRC.
    """

    return int(method) == 0x30
