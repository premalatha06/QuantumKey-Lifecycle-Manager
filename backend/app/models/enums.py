from enum import Enum


class UserRole(str, Enum):
    ADMIN = "admin"
    SECURITY_OFFICER = "security_officer"
    AUDITOR = "auditor"
    VIEWER = "viewer"


class KeyAlgorithm(str, Enum):
    AES = "AES"
    RSA = "RSA"
    ECC = "ECC"
    HMAC = "HMAC"
    API_KEY = "API_KEY"
    IOT_DEVICE_KEY = "IOT_DEVICE_KEY"
    CLOUD_KMS_REFERENCE = "CLOUD_KMS_REFERENCE"


class KeyStatus(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"
    ROTATED = "rotated"
