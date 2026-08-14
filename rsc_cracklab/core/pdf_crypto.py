from __future__ import annotations

import hashlib
import struct


PDF_PASSWORD_PADDING = bytes.fromhex(
    "28bf4e5e4e758a4164004e56fffa0108"
    "2e2e00b6d0683e802f0ca9fe6453697a"
)


class PdfCryptoError(Exception):
    """Error procesando criptografía PDF."""


def _pad_password(
    password: str | bytes,
) -> bytes:
    """
    PDF Standard Security Handler R2-R4:
    contraseña truncada o rellenada a 32 bytes.
    """

    if isinstance(password, str):
        password_bytes = password.encode(
            "latin-1",
            errors="replace",
        )
    else:
        password_bytes = bytes(
            password
        )

    password_bytes = password_bytes[:32]

    return (
        password_bytes
        + PDF_PASSWORD_PADDING
    )[:32]


def _rc4(
    key: bytes,
    data: bytes,
) -> bytes:
    """
    Implementación RC4 mínima para PDF.
    """

    if not key:
        raise PdfCryptoError(
            "La clave RC4 no puede estar vacía."
        )

    state = list(
        range(256)
    )

    j = 0

    for i in range(256):
        j = (
            j
            + state[i]
            + key[i % len(key)]
        ) & 0xFF

        state[i], state[j] = (
            state[j],
            state[i],
        )

    output = bytearray(
        len(data)
    )

    i = 0
    j = 0

    for position, value in enumerate(data):
        i = (
            i + 1
        ) & 0xFF

        j = (
            j + state[i]
        ) & 0xFF

        state[i], state[j] = (
            state[j],
            state[i],
        )

        key_byte = state[
            (
                state[i]
                + state[j]
            ) & 0xFF
        ]

        output[position] = (
            value ^ key_byte
        )

    return bytes(
        output
    )


def derive_pdf_r3_file_key(
    password: str | bytes,
    owner_value: bytes,
    permissions: int,
    file_id: bytes,
    key_length: int = 128,
    encrypt_metadata: bool = True,
) -> bytes:
    """
    Deriva la clave del archivo para el Standard
    Security Handler PDF revisión 3/4.
    """

    if len(owner_value) != 32:
        raise PdfCryptoError(
            "/O debe contener 32 bytes."
        )

    if not file_id:
        raise PdfCryptoError(
            "El PDF no contiene un /ID válido."
        )

    if (
        key_length < 40
        or key_length > 128
        or key_length % 8 != 0
    ):
        raise PdfCryptoError(
            "Longitud de clave PDF inválida."
        )

    key_bytes = (
        key_length // 8
    )

    digest = hashlib.md5()

    digest.update(
        _pad_password(
            password
        )
    )

    digest.update(
        owner_value
    )

    digest.update(
        struct.pack(
            "<i",
            permissions,
        )
    )

    digest.update(
        file_id
    )

    if not encrypt_metadata:
        digest.update(
            b"\xff\xff\xff\xff"
        )

    value = digest.digest()

    #
    # R >= 3:
    # repetir MD5 50 veces utilizando únicamente
    # los primeros key_bytes del digest anterior.
    #
    for _ in range(50):
        value = hashlib.md5(
            value[:key_bytes]
        ).digest()

    return value[
        :key_bytes
    ]


def calculate_pdf_r3_user_value(
    file_key: bytes,
    file_id: bytes,
) -> bytes:
    """
    Calcula /U para PDF revisión 3/4.
    """

    digest = hashlib.md5(
        PDF_PASSWORD_PADDING
        + file_id
    ).digest()

    value = _rc4(
        file_key,
        digest,
    )

    for iteration in range(
        1,
        20,
    ):
        iteration_key = bytes(
            byte ^ iteration
            for byte in file_key
        )

        value = _rc4(
            iteration_key,
            value,
        )

    #
    # En R3/R4 los primeros 16 bytes son los
    # utilizados para validar la contraseña.
    #
    return (
        value
        + PDF_PASSWORD_PADDING[:16]
    )


def verify_pdf_r3_password(
    password: str | bytes,
    owner_value: bytes,
    user_value: bytes,
    permissions: int,
    file_id: bytes,
    key_length: int = 128,
    encrypt_metadata: bool = True,
) -> bool:
    """
    Comprueba una contraseña de usuario para PDF
    Standard Security Handler revisión 3/4.
    """

    if len(user_value) != 32:
        raise PdfCryptoError(
            "/U debe contener 32 bytes."
        )

    file_key = derive_pdf_r3_file_key(
        password=password,
        owner_value=owner_value,
        permissions=permissions,
        file_id=file_id,
        key_length=key_length,
        encrypt_metadata=encrypt_metadata,
    )

    calculated = (
        calculate_pdf_r3_user_value(
            file_key=file_key,
            file_id=file_id,
        )
    )

    return (
        calculated[:16]
        == user_value[:16]
    )


def derive_pdf_r2_file_key(
    password: str | bytes,
    owner_value: bytes,
    permissions: int,
    file_id: bytes,
) -> bytes:
    """
    Deriva la clave de archivo para PDF Standard
    Security Handler revisión 2.

    R2 utiliza RC4 con una clave de 40 bits.
    """

    if len(owner_value) != 32:
        raise PdfCryptoError(
            "/O debe contener 32 bytes."
        )

    if not file_id:
        raise PdfCryptoError(
            "El PDF no contiene un /ID válido."
        )

    digest = hashlib.md5()

    digest.update(
        _pad_password(
            password
        )
    )

    digest.update(
        owner_value
    )

    digest.update(
        struct.pack(
            "<i",
            permissions,
        )
    )

    digest.update(
        file_id
    )

    #
    # R2 utiliza únicamente los primeros
    # 5 bytes del MD5 = 40 bits.
    #
    return digest.digest()[:5]


def calculate_pdf_r2_user_value(
    file_key: bytes,
) -> bytes:
    """
    Calcula /U para PDF Standard Security
    Handler revisión 2.

    En R2:
        U = RC4(file_key, PASSWORD_PADDING)
    """

    if len(file_key) != 5:
        raise PdfCryptoError(
            "La clave PDF R2 debe contener "
            "exactamente 5 bytes."
        )

    return _rc4(
        file_key,
        PDF_PASSWORD_PADDING,
    )


def verify_pdf_r2_password(
    password: str | bytes,
    owner_value: bytes,
    user_value: bytes,
    permissions: int,
    file_id: bytes,
) -> bool:
    """
    Comprueba una contraseña de usuario para PDF
    Standard Security Handler revisión 2.
    """

    if len(user_value) != 32:
        raise PdfCryptoError(
            "/U debe contener 32 bytes."
        )

    file_key = derive_pdf_r2_file_key(
        password=password,
        owner_value=owner_value,
        permissions=permissions,
        file_id=file_id,
    )

    calculated = (
        calculate_pdf_r2_user_value(
            file_key=file_key,
        )
    )

    return calculated == user_value


def _pdf_r5_password_bytes(
    password: str | bytes,
) -> bytes:
    """
    Convierte la contraseña R5 a bytes UTF-8
    y limita el resultado a 127 bytes.
    """

    if isinstance(password, str):
        value = password.encode(
            "utf-8"
        )
    else:
        value = bytes(
            password
        )

    return value[:127]


def verify_pdf_r5_password(
    password: str | bytes,
    user_value: bytes,
) -> bool:
    """
    Comprueba una contraseña de usuario para
    PDF Standard Security Handler revisión 5.

    Estructura de /U:

        0..31   SHA-256
        32..39  validation salt
        40..47  key salt
    """

    if len(user_value) != 48:
        raise PdfCryptoError(
            "/U de PDF R5 debe contener 48 bytes."
        )

    password_bytes = (
        _pdf_r5_password_bytes(
            password
        )
    )

    validation_salt = (
        user_value[32:40]
    )

    expected_hash = (
        user_value[:32]
    )

    calculated_hash = hashlib.sha256(
        password_bytes
        + validation_salt
    ).digest()

    return calculated_hash == expected_hash


def _aes_128_cbc_encrypt_no_padding(
    plaintext: bytes,
    key: bytes,
    iv: bytes,
) -> bytes:
    """
    AES-128-CBC mediante OpenSSL/libcrypto.

    Se utiliza internamente por el algoritmo
    endurecido de PDF R6.

    No utiliza subprocess ni procesos externos.
    """

    import ctypes
    import ctypes.util

    plaintext = bytes(
        plaintext
    )
    key = bytes(
        key
    )
    iv = bytes(
        iv
    )

    if len(key) != 16:
        raise PdfCryptoError(
            "La clave AES-128 debe contener 16 bytes."
        )

    if len(iv) != 16:
        raise PdfCryptoError(
            "El IV AES debe contener 16 bytes."
        )

    if len(plaintext) % 16 != 0:
        raise PdfCryptoError(
            "Los datos AES R6 deben estar alineados "
            "a bloques de 16 bytes."
        )

    lib_name = ctypes.util.find_library(
        "crypto"
    )

    if not lib_name:
        raise PdfCryptoError(
            "No se encontró libcrypto/OpenSSL."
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

    lib.EVP_aes_128_cbc.argtypes = []
    lib.EVP_aes_128_cbc.restype = (
        ctypes.c_void_p
    )

    lib.EVP_EncryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.EVP_EncryptInit_ex.restype = (
        ctypes.c_int
    )

    lib.EVP_CIPHER_CTX_set_padding.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.EVP_CIPHER_CTX_set_padding.restype = (
        ctypes.c_int
    )

    lib.EVP_EncryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(
            ctypes.c_int
        ),
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.EVP_EncryptUpdate.restype = (
        ctypes.c_int
    )

    lib.EVP_EncryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(
            ctypes.c_int
        ),
    ]
    lib.EVP_EncryptFinal_ex.restype = (
        ctypes.c_int
    )

    ctx = lib.EVP_CIPHER_CTX_new()

    if not ctx:
        raise PdfCryptoError(
            "OpenSSL no pudo crear EVP_CIPHER_CTX."
        )

    try:
        cipher = lib.EVP_aes_128_cbc()

        if not cipher:
            raise PdfCryptoError(
                "OpenSSL no pudo obtener AES-128-CBC."
            )

        key_buffer = ctypes.create_string_buffer(
            key,
            len(key),
        )

        iv_buffer = ctypes.create_string_buffer(
            iv,
            len(iv),
        )

        input_buffer = ctypes.create_string_buffer(
            plaintext,
            len(plaintext),
        )

        output_buffer = ctypes.create_string_buffer(
            len(plaintext) + 16
        )

        result = lib.EVP_EncryptInit_ex(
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
            raise PdfCryptoError(
                "EVP_EncryptInit_ex falló."
            )

        result = lib.EVP_CIPHER_CTX_set_padding(
            ctx,
            0,
        )

        if result != 1:
            raise PdfCryptoError(
                "No se pudo desactivar padding AES."
            )

        update_length = ctypes.c_int(
            0
        )

        result = lib.EVP_EncryptUpdate(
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
            len(plaintext),
        )

        if result != 1:
            raise PdfCryptoError(
                "EVP_EncryptUpdate falló."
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

        result = lib.EVP_EncryptFinal_ex(
            ctx,
            final_pointer,
            ctypes.byref(
                final_length
            ),
        )

        if result != 1:
            raise PdfCryptoError(
                "EVP_EncryptFinal_ex falló."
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


def _pdf_r6_hash(
    password_bytes: bytes,
    salt: bytes,
    user_key: bytes = b"",
) -> bytes:
    """
    Función de hash endurecida para PDF R6.

    Para validación de contraseña de usuario,
    user_key es vacío.

    Para validación de contraseña de propietario,
    user_key corresponde al campo /U completo.
    """

    if len(salt) != 8:
        raise PdfCryptoError(
            "El salt PDF R6 debe contener 8 bytes."
        )

    password_bytes = bytes(
        password_bytes
    )[:127]

    user_key = bytes(
        user_key
    )

    k_value = hashlib.sha256(
        password_bytes
        + salt
        + user_key
    ).digest()

    round_number = 0
    encrypted = b""

    while (
        round_number < 64
        or encrypted[-1] > (
            round_number - 32
        )
    ):
        block = (
            password_bytes
            + k_value
            + user_key
        ) * 64

        encrypted = (
            _aes_128_cbc_encrypt_no_padding(
                plaintext=block,
                key=k_value[:16],
                iv=k_value[16:32],
            )
        )

        selector = (
            int.from_bytes(
                encrypted[:16],
                "big",
            )
            % 3
        )

        if selector == 0:
            k_value = hashlib.sha256(
                encrypted
            ).digest()

        elif selector == 1:
            k_value = hashlib.sha384(
                encrypted
            ).digest()

        else:
            k_value = hashlib.sha512(
                encrypted
            ).digest()

        round_number += 1

    return k_value[:32]


def verify_pdf_r6_password(
    password: str | bytes,
    user_value: bytes,
) -> bool:
    """
    Comprueba una contraseña de usuario para
    PDF Standard Security Handler revisión 6.

    /U contiene:

        bytes  0..31  hash de validación
        bytes 32..39  validation salt
        bytes 40..47  key salt
    """

    if len(user_value) != 48:
        raise PdfCryptoError(
            "/U de PDF R6 debe contener 48 bytes."
        )

    password_bytes = (
        _pdf_r5_password_bytes(
            password
        )
    )

    expected_hash = (
        user_value[:32]
    )

    validation_salt = (
        user_value[32:40]
    )

    calculated_hash = _pdf_r6_hash(
        password_bytes=password_bytes,
        salt=validation_salt,
        user_key=b"",
    )

    return (
        calculated_hash
        == expected_hash
    )
