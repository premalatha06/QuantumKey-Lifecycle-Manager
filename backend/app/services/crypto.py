from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
import os
import secrets

from app.core.config import get_settings
from app.models.enums import KeyAlgorithm


def _fernet() -> Fernet:
    return Fernet(get_settings().fernet_key.encode())


def generate_key_material(algorithm: KeyAlgorithm, key_size: int) -> tuple[bytes, str | None]:
    if algorithm == KeyAlgorithm.AES:
        if key_size not in {128, 192, 256}:
            raise ValueError("AES key size must be 128, 192, or 256 bits")
        return AESGCM.generate_key(bit_length=key_size), None
    if algorithm == KeyAlgorithm.HMAC:
        if key_size not in {256, 384, 512}:
            raise ValueError("HMAC key size must be 256, 384, or 512 bits")
        return os.urandom(key_size // 8), None
    if algorithm == KeyAlgorithm.API_KEY:
        if key_size not in {128, 192, 256}:
            raise ValueError("API key size must be 128, 192, or 256 bits")
        value = secrets.token_urlsafe(key_size // 8).encode("utf-8")
        return value, f"api_…{value.decode('utf-8')[-6:]}"
    if algorithm == KeyAlgorithm.IOT_DEVICE_KEY:
        if key_size not in {128, 256}:
            raise ValueError("IoT device key size must be 128 or 256 bits")
        return os.urandom(key_size // 8), None
    if algorithm == KeyAlgorithm.CLOUD_KMS_REFERENCE:
        if key_size != 256:
            raise ValueError("Cloud KMS reference keys use a 256-bit data-key envelope")
        return os.urandom(32), None
    if algorithm == KeyAlgorithm.RSA:
        if key_size not in {2048, 3072, 4096}:
            raise ValueError("RSA key size must be 2048, 3072, or 4096 bits")
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    elif algorithm == KeyAlgorithm.ECC:
        curves = {256: ec.SECP256R1, 384: ec.SECP384R1, 521: ec.SECP521R1}
        if key_size not in curves:
            raise ValueError("ECC key size must be 256, 384, or 521 bits")
        private_key = ec.generate_private_key(curves[key_size]())
    else:
        raise ValueError("Unsupported key algorithm")
    private = private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    public = private_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private, public


def encrypt_key_material(material: bytes) -> bytes:
    return _fernet().encrypt(material)


def decrypt_key_material(encrypted_material: bytes) -> bytes:
    """Decrypt key material only inside a permitted backend operation."""
    return _fernet().decrypt(encrypted_material)
