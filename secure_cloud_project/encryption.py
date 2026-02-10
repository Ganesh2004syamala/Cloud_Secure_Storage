import hashlib
import base64
from cryptography.fernet import Fernet

def derive_fernet_key(user_key: str) -> bytes:
    digest = hashlib.sha256(user_key.encode()).digest()
    return base64.urlsafe_b64encode(digest)

def encrypt_data(data: bytes, key: bytes) -> bytes:
    return Fernet(key).encrypt(data)

def decrypt_data(data: bytes, key: bytes) -> bytes:
    return Fernet(key).decrypt(data)
