from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class HashDetection:
    original: str
    hash_type: str
    confidence: str
    status: str
    details: str


HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def detect_hash(value: str) -> HashDetection:
    value = value.strip()

    if not value:
        return HashDetection(
            original=value,
            hash_type="Vacío",
            confidence="N/A",
            status="Inválido",
            details="No contiene datos.",
        )

    # Formatos con identificadores explícitos.
    if value.startswith("$2a$") or value.startswith("$2b$") or value.startswith("$2y$"):
        return HashDetection(
            original=value,
            hash_type="bcrypt",
            confidence="Alta",
            status="Detectado",
            details="El prefijo identifica explícitamente bcrypt.",
        )

    if value.startswith("$1$"):
        return HashDetection(
            original=value,
            hash_type="md5crypt",
            confidence="Alta",
            status="Detectado",
            details="El prefijo $1$ identifica md5crypt.",
        )

    if value.startswith("$5$"):
        return HashDetection(
            original=value,
            hash_type="sha256crypt",
            confidence="Alta",
            status="Detectado",
            details="El prefijo $5$ identifica sha256crypt.",
        )

    if value.startswith("$6$"):
        return HashDetection(
            original=value,
            hash_type="sha512crypt",
            confidence="Alta",
            status="Detectado",
            details="El prefijo $6$ identifica sha512crypt.",
        )

    if value.startswith("$argon2"):
        return HashDetection(
            original=value,
            hash_type="Argon2",
            confidence="Alta",
            status="Detectado",
            details="El prefijo identifica explícitamente Argon2.",
        )

    # Inferencia por formato hexadecimal.
    if HEX_RE.fullmatch(value):
        length = len(value)

        if length == 32:
            return HashDetection(
                original=value,
                hash_type="MD5 probable",
                confidence="Media",
                status="Probable",
                details="32 caracteres hexadecimales.",
            )

        if length == 40:
            return HashDetection(
                original=value,
                hash_type="SHA-1 probable",
                confidence="Media",
                status="Probable",
                details="40 caracteres hexadecimales.",
            )

        if length == 56:
            return HashDetection(
                original=value,
                hash_type="SHA-224 probable",
                confidence="Media",
                status="Probable",
                details="56 caracteres hexadecimales.",
            )

        if length == 64:
            return HashDetection(
                original=value,
                hash_type="SHA-256 probable",
                confidence="Media",
                status="Probable",
                details="64 caracteres hexadecimales.",
            )

        if length == 96:
            return HashDetection(
                original=value,
                hash_type="SHA-384 probable",
                confidence="Media",
                status="Probable",
                details="96 caracteres hexadecimales.",
            )

        if length == 128:
            return HashDetection(
                original=value,
                hash_type="SHA-512 probable",
                confidence="Media",
                status="Probable",
                details="128 caracteres hexadecimales.",
            )

    return HashDetection(
        original=value,
        hash_type="Desconocido",
        confidence="Baja",
        status="No identificado",
        details="El formato no coincide con patrones conocidos.",
    )
