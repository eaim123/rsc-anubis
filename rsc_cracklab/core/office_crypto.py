from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import struct


class OfficeCryptoError(Exception):
    """Error procesando criptografía Office."""


BLOCK_KEY_VERIFIER_INPUT = bytes.fromhex(
    "fea7d2763b4b9e79"
)

BLOCK_KEY_VERIFIER_HASH = bytes.fromhex(
    "d7aa0f6d3061344e"
)

BLOCK_KEY_ENCRYPTED_KEY = bytes.fromhex(
    "146e0be7abacd0d6"
)


def _get_hash_function(
    algorithm: str,
):
    normalized = (
        algorithm
        .replace("-", "")
        .lower()
    )

    mapping = {
        "sha1": hashlib.sha1,
        "sha256": hashlib.sha256,
        "sha384": hashlib.sha384,
        "sha512": hashlib.sha512,
    }

    try:
        return mapping[
            normalized
        ]
    except KeyError as exc:
        raise OfficeCryptoError(
            f"Hash Office no soportado: {algorithm}"
        ) from exc


def _password_bytes(
    password: str | bytes,
) -> bytes:
    """
    Agile Encryption trabaja con la contraseña
    Unicode codificada en UTF-16LE.
    """

    if isinstance(
        password,
        bytes,
    ):
        return bytes(
            password
        )

    return password.encode(
        "utf-16le"
    )


def derive_agile_base_hash(
    password: str | bytes,
    salt: bytes,
    spin_count: int,
    hash_algorithm: str,
) -> bytes:
    """
    H0 = H(salt + password)

    Hn = H(iterator + Hn-1)

    iterator es uint32 little-endian.
    """

    if spin_count < 0:
        raise OfficeCryptoError(
            "spinCount inválido."
        )

    hash_fn = _get_hash_function(
        hash_algorithm
    )

    password_data = _password_bytes(
        password
    )

    value = hash_fn(
        bytes(salt)
        + password_data
    ).digest()

    for index in range(
        spin_count
    ):
        value = hash_fn(
            struct.pack(
                "<I",
                index,
            )
            + value
        ).digest()

    return value


def derive_agile_key(
    base_hash: bytes,
    block_key: bytes,
    key_bits: int,
    hash_algorithm: str,
) -> bytes:
    """
    Hfinal = H(base_hash + blockKey)

    La salida se trunca o rellena con 0x36
    hasta keyBits.
    """

    if (
        key_bits <= 0
        or key_bits % 8 != 0
    ):
        raise OfficeCryptoError(
            "keyBits inválido."
        )

    hash_fn = _get_hash_function(
        hash_algorithm
    )

    key_bytes = (
        key_bits // 8
    )

    value = hash_fn(
        bytes(base_hash)
        + bytes(block_key)
    ).digest()

    if len(value) < key_bytes:
        value = (
            value
            + (
                b"\x36"
                * (
                    key_bytes
                    - len(value)
                )
            )
        )

    return value[
        :key_bytes
    ]


def derive_agile_iv(
    salt: bytes,
    block_size: int,
    hash_algorithm: str,
    block_key: bytes | None = None,
) -> bytes:
    """
    Generación de IV Agile.

    Con blockKey:
        IV = H(salt + blockKey)

    Sin blockKey:
        IV = salt

    Después se trunca o rellena con 0x36
    hasta blockSize.
    """

    if block_size <= 0:
        raise OfficeCryptoError(
            "blockSize inválido."
        )

    if block_key is None:
        value = bytes(
            salt
        )

    else:
        hash_fn = _get_hash_function(
            hash_algorithm
        )

        value = hash_fn(
            bytes(salt)
            + bytes(block_key)
        ).digest()

    if len(value) < block_size:
        value = (
            value
            + (
                b"\x36"
                * (
                    block_size
                    - len(value)
                )
            )
        )

    return value[
        :block_size
    ]


def _aes_cbc_decrypt_no_padding(
    ciphertext: bytes,
    key: bytes,
    iv: bytes,
) -> bytes:
    """
    AES-CBC mediante OpenSSL/libcrypto.

    No ejecuta subprocess.
    """

    ciphertext = bytes(
        ciphertext
    )

    key = bytes(
        key
    )

    iv = bytes(
        iv
    )

    if len(ciphertext) % 16 != 0:
        raise OfficeCryptoError(
            "Ciphertext AES no está alineado "
            "a bloques de 16 bytes."
        )

    if len(key) not in (
        16,
        24,
        32,
    ):
        raise OfficeCryptoError(
            "Longitud de clave AES inválida."
        )

    if len(iv) != 16:
        raise OfficeCryptoError(
            "El IV AES debe contener 16 bytes."
        )

    lib_name = ctypes.util.find_library(
        "crypto"
    )

    if not lib_name:
        raise OfficeCryptoError(
            "No se encontró libcrypto."
        )

    lib = ctypes.CDLL(
        lib_name
    )

    lib.EVP_CIPHER_CTX_new.restype = (
        ctypes.c_void_p
    )

    lib.EVP_CIPHER_CTX_free.argtypes = [
        ctypes.c_void_p
    ]

    if len(key) == 16:
        cipher_name = (
            "EVP_aes_128_cbc"
        )

    elif len(key) == 24:
        cipher_name = (
            "EVP_aes_192_cbc"
        )

    else:
        cipher_name = (
            "EVP_aes_256_cbc"
        )

    cipher_fn = getattr(
        lib,
        cipher_name,
    )

    cipher_fn.restype = (
        ctypes.c_void_p
    )

    lib.EVP_DecryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]

    lib.EVP_DecryptInit_ex.restype = (
        ctypes.c_int
    )

    lib.EVP_CIPHER_CTX_set_padding.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
    ]

    lib.EVP_CIPHER_CTX_set_padding.restype = (
        ctypes.c_int
    )

    lib.EVP_DecryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(
            ctypes.c_int
        ),
        ctypes.c_void_p,
        ctypes.c_int,
    ]

    lib.EVP_DecryptUpdate.restype = (
        ctypes.c_int
    )

    lib.EVP_DecryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(
            ctypes.c_int
        ),
    ]

    lib.EVP_DecryptFinal_ex.restype = (
        ctypes.c_int
    )

    ctx = lib.EVP_CIPHER_CTX_new()

    if not ctx:
        raise OfficeCryptoError(
            "No se pudo crear EVP_CIPHER_CTX."
        )

    try:
        cipher = cipher_fn()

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
                ciphertext,
                len(ciphertext),
            )
        )

        output_buffer = (
            ctypes.create_string_buffer(
                len(ciphertext) + 16
            )
        )

        result = lib.EVP_DecryptInit_ex(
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
            raise OfficeCryptoError(
                "EVP_DecryptInit_ex falló."
            )

        if (
            lib.EVP_CIPHER_CTX_set_padding(
                ctx,
                0,
            )
            != 1
        ):
            raise OfficeCryptoError(
                "No se pudo desactivar padding."
            )

        out_length = ctypes.c_int(
            0
        )

        result = lib.EVP_DecryptUpdate(
            ctx,
            ctypes.cast(
                output_buffer,
                ctypes.c_void_p,
            ),
            ctypes.byref(
                out_length
            ),
            ctypes.cast(
                input_buffer,
                ctypes.c_void_p,
            ),
            len(ciphertext),
        )

        if result != 1:
            raise OfficeCryptoError(
                "EVP_DecryptUpdate falló."
            )

        final_length = ctypes.c_int(
            0
        )

        final_pointer = ctypes.cast(
            ctypes.byref(
                output_buffer,
                out_length.value,
            ),
            ctypes.c_void_p,
        )

        result = lib.EVP_DecryptFinal_ex(
            ctx,
            final_pointer,
            ctypes.byref(
                final_length
            ),
        )

        if result != 1:
            raise OfficeCryptoError(
                "EVP_DecryptFinal_ex falló."
            )

        total = (
            out_length.value
            + final_length.value
        )

        return bytes(
            output_buffer.raw[:total]
        )

    finally:
        lib.EVP_CIPHER_CTX_free(
            ctx
        )


def verify_office_agile_password(
    password: str | bytes,
    password_salt: bytes,
    spin_count: int,
    hash_algorithm: str,
    key_bits: int,
    block_size: int,
    encrypted_verifier_hash_input: bytes,
    encrypted_verifier_hash_value: bytes,
) -> bool:
    """
    Comprueba contraseña de Office Agile
    mediante VerifierHashInput/VerifierHashValue.
    """

    base_hash = derive_agile_base_hash(
        password=password,
        salt=password_salt,
        spin_count=spin_count,
        hash_algorithm=hash_algorithm,
    )

    verifier_key = derive_agile_key(
        base_hash=base_hash,
        block_key=(
            BLOCK_KEY_VERIFIER_INPUT
        ),
        key_bits=key_bits,
        hash_algorithm=hash_algorithm,
    )

    verifier_iv = derive_agile_iv(
        salt=password_salt,
        block_size=block_size,
        hash_algorithm=hash_algorithm,
        block_key=None,
    )

    verifier_input = (
        _aes_cbc_decrypt_no_padding(
            ciphertext=(
                encrypted_verifier_hash_input
            ),
            key=verifier_key,
            iv=verifier_iv,
        )
    )

    verifier_hash_key = derive_agile_key(
        base_hash=base_hash,
        block_key=(
            BLOCK_KEY_VERIFIER_HASH
        ),
        key_bits=key_bits,
        hash_algorithm=hash_algorithm,
    )

    verifier_hash = (
        _aes_cbc_decrypt_no_padding(
            ciphertext=(
                encrypted_verifier_hash_value
            ),
            key=verifier_hash_key,
            iv=verifier_iv,
        )
    )

    hash_fn = _get_hash_function(
        hash_algorithm
    )

    calculated = hash_fn(
        verifier_input
    ).digest()

    return (
        calculated
        == verifier_hash[
            :len(calculated)
        ]
    )


def _aes_ecb_decrypt_no_padding(
    ciphertext: bytes,
    key: bytes,
) -> bytes:
    """
    AES-ECB mediante OpenSSL/libcrypto.

    Utilizado por Office Standard Encryption.
    """

    import ctypes
    import ctypes.util

    ciphertext = bytes(
        ciphertext
    )

    key = bytes(
        key
    )

    if len(ciphertext) % 16 != 0:
        raise OfficeCryptoError(
            "Ciphertext AES-ECB no está alineado "
            "a bloques de 16 bytes."
        )

    if len(key) not in (
        16,
        24,
        32,
    ):
        raise OfficeCryptoError(
            "Longitud de clave AES inválida."
        )

    lib_name = ctypes.util.find_library(
        "crypto"
    )

    if not lib_name:
        raise OfficeCryptoError(
            "No se encontró libcrypto."
        )

    lib = ctypes.CDLL(
        lib_name
    )

    lib.EVP_CIPHER_CTX_new.argtypes = []
    lib.EVP_CIPHER_CTX_new.restype = (
        ctypes.c_void_p
    )

    lib.EVP_CIPHER_CTX_free.argtypes = [
        ctypes.c_void_p,
    ]
    lib.EVP_CIPHER_CTX_free.restype = None

    if len(key) == 16:
        cipher_name = "EVP_aes_128_ecb"

    elif len(key) == 24:
        cipher_name = "EVP_aes_192_ecb"

    else:
        cipher_name = "EVP_aes_256_ecb"

    cipher_fn = getattr(
        lib,
        cipher_name,
    )

    cipher_fn.argtypes = []
    cipher_fn.restype = (
        ctypes.c_void_p
    )

    lib.EVP_DecryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.EVP_DecryptInit_ex.restype = (
        ctypes.c_int
    )

    lib.EVP_CIPHER_CTX_set_padding.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.EVP_CIPHER_CTX_set_padding.restype = (
        ctypes.c_int
    )

    lib.EVP_DecryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(
            ctypes.c_int
        ),
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.EVP_DecryptUpdate.restype = (
        ctypes.c_int
    )

    lib.EVP_DecryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(
            ctypes.c_int
        ),
    ]
    lib.EVP_DecryptFinal_ex.restype = (
        ctypes.c_int
    )

    ctx = lib.EVP_CIPHER_CTX_new()

    if not ctx:
        raise OfficeCryptoError(
            "No se pudo crear EVP_CIPHER_CTX."
        )

    try:
        cipher = cipher_fn()

        if not cipher:
            raise OfficeCryptoError(
                "OpenSSL no pudo obtener AES-ECB."
            )

        key_buffer = ctypes.create_string_buffer(
            key,
            len(key),
        )

        input_buffer = ctypes.create_string_buffer(
            ciphertext,
            len(ciphertext),
        )

        output_buffer = ctypes.create_string_buffer(
            len(ciphertext) + 16
        )

        result = lib.EVP_DecryptInit_ex(
            ctx,
            cipher,
            None,
            ctypes.cast(
                key_buffer,
                ctypes.c_void_p,
            ),
            None,
        )

        if result != 1:
            raise OfficeCryptoError(
                "EVP_DecryptInit_ex AES-ECB falló."
            )

        result = lib.EVP_CIPHER_CTX_set_padding(
            ctx,
            0,
        )

        if result != 1:
            raise OfficeCryptoError(
                "No se pudo desactivar padding AES."
            )

        update_length = ctypes.c_int(
            0
        )

        result = lib.EVP_DecryptUpdate(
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
            len(ciphertext),
        )

        if result != 1:
            raise OfficeCryptoError(
                "EVP_DecryptUpdate AES-ECB falló."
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

        result = lib.EVP_DecryptFinal_ex(
            ctx,
            final_pointer,
            ctypes.byref(
                final_length
            ),
        )

        if result != 1:
            raise OfficeCryptoError(
                "EVP_DecryptFinal_ex AES-ECB falló."
            )

        total = (
            update_length.value
            + final_length.value
        )

        return bytes(
            output_buffer.raw[:total]
        )

    finally:
        lib.EVP_CIPHER_CTX_free(
            ctx
        )


def derive_office_standard_key(
    password: str,
    salt: bytes,
    key_bits: int,
    alg_id: int,
    hash_alg_id: int,
    provider_type: int,
) -> bytes:
    """
    Deriva la clave intermedia para Office
    ECMA-376 Standard Encryption.

    Implementación inicial compatible con:

        AES-128
        SHA-1
        ProviderType 24
    """

    if alg_id != 0x0000660E:
        raise OfficeCryptoError(
            f"AlgID Standard no soportado: "
            f"0x{alg_id:08x}"
        )

    if hash_alg_id != 0x00008004:
        raise OfficeCryptoError(
            f"AlgIDHash Standard no soportado: "
            f"0x{hash_alg_id:08x}"
        )

    if provider_type != 24:
        raise OfficeCryptoError(
            f"ProviderType Standard no soportado: "
            f"{provider_type}"
        )

    if key_bits != 128:
        raise OfficeCryptoError(
            f"KeySize Standard no soportado: "
            f"{key_bits}"
        )

    if len(salt) != 16:
        raise OfficeCryptoError(
            "El salt Office Standard debe "
            "contener 16 bytes."
        )

    password_bytes = password.encode(
        "utf-16le"
    )

    value = hashlib.sha1(
        salt
        + password_bytes
    ).digest()

    #
    # ECMA-376 Standard:
    # 50.000 iteraciones.
    #
    for index in range(
        50000
    ):
        value = hashlib.sha1(
            struct.pack(
                "<I",
                index,
            )
            + value
        ).digest()

    #
    # Block 0.
    #
    h_final = hashlib.sha1(
        value
        + struct.pack(
            "<I",
            0,
        )
    ).digest()

    #
    # Expansión de clave.
    #
    buffer1 = bytearray(
        b"\x36" * 64
    )

    for index, byte in enumerate(
        h_final
    ):
        buffer1[index] ^= byte

    x1 = hashlib.sha1(
        bytes(buffer1)
    ).digest()

    buffer2 = bytearray(
        b"\x5c" * 64
    )

    for index, byte in enumerate(
        h_final
    ):
        buffer2[index] ^= byte

    x2 = hashlib.sha1(
        bytes(buffer2)
    ).digest()

    key_bytes = (
        key_bits // 8
    )

    return (
        x1
        + x2
    )[:key_bytes]


def verify_office_standard_password(
    password: str,
    salt: bytes,
    encrypted_verifier: bytes,
    encrypted_verifier_hash: bytes,
    verifier_hash_size: int,
    key_bits: int,
    alg_id: int,
    hash_alg_id: int,
    provider_type: int,
) -> bool:
    """
    Comprueba una contraseña para Office
    Standard Encryption AES/SHA-1.
    """

    if len(encrypted_verifier) != 16:
        raise OfficeCryptoError(
            "EncryptedVerifier debe contener "
            "16 bytes."
        )

    if len(encrypted_verifier_hash) % 16 != 0:
        raise OfficeCryptoError(
            "EncryptedVerifierHash AES inválido."
        )

    if verifier_hash_size != 20:
        raise OfficeCryptoError(
            "VerifierHashSize SHA-1 debe ser 20."
        )

    key = derive_office_standard_key(
        password=password,
        salt=salt,
        key_bits=key_bits,
        alg_id=alg_id,
        hash_alg_id=hash_alg_id,
        provider_type=provider_type,
    )

    verifier = (
        _aes_ecb_decrypt_no_padding(
            ciphertext=encrypted_verifier,
            key=key,
        )
    )

    decrypted_hash = (
        _aes_ecb_decrypt_no_padding(
            ciphertext=encrypted_verifier_hash,
            key=key,
        )
    )

    calculated_hash = hashlib.sha1(
        verifier
    ).digest()

    expected_hash = decrypted_hash[
        :verifier_hash_size
    ]

    return (
        calculated_hash
        == expected_hash
    )
