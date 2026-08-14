from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass


class Rar5CryptoError(Exception):
    """Error procesando criptografía RAR5."""


@dataclass(frozen=True)
class Rar5DerivedKeys:
    encryption_key: bytes
    hash_key: bytes
    password_check_value: bytes
    password_check: bytes


def _xor_bytes(
    left: bytes,
    right: bytes,
) -> bytes:
    return bytes(
        a ^ b
        for a, b in zip(
            left,
            right,
        )
    )


def _hmac_sha256(
    key: bytes,
    data: bytes,
) -> bytes:
    return hmac.new(
        key,
        data,
        hashlib.sha256,
    ).digest()


def _rar5_pbkdf2(
    password: bytes,
    salt: bytes,
    count: int,
) -> tuple[
    bytes,
    bytes,
    bytes,
]:
    """
    Implementación compatible con el PBKDF2 utilizado
    por RAR5/UnRAR.

    Produce tres valores de 32 bytes:

        Key
            después de `count` iteraciones.

        HashKey
            después de 16 iteraciones adicionales.

        PasswordCheckValue
            después de otras 16 iteraciones adicionales.

    Es importante que las rondas adicionales continúen
    sobre el mismo U y el mismo acumulador XOR.
    """

    if count < 1:
        raise Rar5CryptoError(
            "El número de iteraciones debe ser positivo."
        )

    #
    # RAR5 solo necesita un bloque PBKDF2 SHA-256,
    # por lo que el índice siempre es 1, big endian.
    #
    salt_block = (
        salt
        + b"\x00\x00\x00\x01"
    )

    #
    # U1 = PRF(password, salt || INT_32_BE(1))
    #
    current_u = _hmac_sha256(
        password,
        salt_block,
    )

    function_value = current_u

    outputs: list[bytes] = []

    #
    # UnRAR:
    #
    #   Count - 1
    #   + 16
    #   + 16
    #
    # Las dos fases extra NO empiezan un PBKDF2 nuevo.
    #
    phase_counts = (
        count - 1,
        16,
        16,
    )

    for phase_count in phase_counts:

        for _ in range(
            phase_count
        ):
            current_u = _hmac_sha256(
                password,
                current_u,
            )

            function_value = _xor_bytes(
                function_value,
                current_u,
            )

        outputs.append(
            function_value
        )

    return (
        outputs[0],
        outputs[1],
        outputs[2],
    )


def _fold_password_check(
    value: bytes,
) -> bytes:
    """
    UnRAR reduce los 32 bytes del PasswordCheckValue
    a 8 bytes mediante XOR:

        output[i % 8] ^= value[i]
    """

    if len(value) != 32:
        raise Rar5CryptoError(
            "PasswordCheckValue debe contener 32 bytes."
        )

    result = bytearray(
        8
    )

    for index, byte in enumerate(
        value
    ):
        result[
            index % 8
        ] ^= byte

    return bytes(
        result
    )


def calculate_password_check_checksum(
    password_check: bytes,
) -> bytes:
    """
    Checksum de integridad de 4 bytes almacenado
    después del password check de RAR5.
    """

    if len(password_check) != 8:
        raise Rar5CryptoError(
            "Password check debe contener 8 bytes."
        )

    return hashlib.sha256(
        password_check
    ).digest()[:4]


def derive_rar5_keys(
    password: str | bytes,
    salt: bytes,
    kdf_count: int,
) -> Rar5DerivedKeys:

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

    if len(salt) != 16:
        raise Rar5CryptoError(
            "El salt RAR5 debe contener 16 bytes."
        )

    if not (
        0 <= kdf_count <= 24
    ):
        raise Rar5CryptoError(
            "KDF count RAR5 fuera de rango."
        )

    iterations = (
        1 << kdf_count
    )

    (
        encryption_key,
        hash_key,
        password_check_value,
    ) = _rar5_pbkdf2(
        password=password_bytes,
        salt=salt,
        count=iterations,
    )

    password_check = _fold_password_check(
        password_check_value
    )

    return Rar5DerivedKeys(
        encryption_key=encryption_key,
        hash_key=hash_key,
        password_check_value=(
            password_check_value
        ),
        password_check=password_check,
    )


def verify_check_value_integrity(
    check_value: bytes,
) -> bool:
    """
    Verifica que los 12 bytes almacenados en el RAR
    no estén dañados.

    8 bytes:
        Password check.

    4 bytes:
        SHA-256(password_check) truncado.
    """

    if len(check_value) != 12:
        return False

    stored_check = (
        check_value[:8]
    )

    stored_checksum = (
        check_value[8:12]
    )

    expected_checksum = (
        calculate_password_check_checksum(
            stored_check
        )
    )

    return hmac.compare_digest(
        stored_checksum,
        expected_checksum,
    )


def verify_rar5_password(
    password: str | bytes,
    salt: bytes,
    kdf_count: int,
    check_value: bytes,
) -> bool:
    """
    Verificación rápida del Password Check RAR5.

    La fase costosa PBKDF2 se ejecuta mediante
    hashlib.pbkdf2_hmac(), respaldado por OpenSSL.

    Para verificar una contraseña no necesitamos derivar
    todas las claves RAR5. Solo necesitamos obtener el
    PasswordCheckValue correspondiente a:

        (2 ** kdf_count) + 32

    iteraciones y reducir sus 32 bytes a 8 mediante
    _fold_password_check().
    """

    if len(check_value) != 12:
        raise Rar5CryptoError(
            "Check value RAR5 debe contener 12 bytes."
        )

    if not verify_check_value_integrity(
        check_value
    ):
        raise Rar5CryptoError(
            "El Password Check almacenado "
            "no supera su checksum de integridad."
        )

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

    if len(salt) != 16:
        raise Rar5CryptoError(
            "El salt RAR5 debe contener 16 bytes."
        )

    if not (
        0 <= kdf_count <= 24
    ):
        raise Rar5CryptoError(
            "KDF count RAR5 fuera de rango."
        )

    stored_check = (
        check_value[:8]
    )

    iterations = (
        (1 << kdf_count)
        + 32
    )

    password_check_value = hashlib.pbkdf2_hmac(
        "sha256",
        password_bytes,
        salt,
        iterations,
        dklen=32,
    )

    calculated_check = _fold_password_check(
        password_check_value
    )

    return hmac.compare_digest(
        calculated_check,
        stored_check,
    )

