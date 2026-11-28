"""All cryptography lives here. Every primitive comes from the `cryptography`
(pyca, OpenSSL-backed) and `argon2-cffi` libraries -- nothing is implemented
from scratch.

  Passwords ............ Argon2id (argon2-cffi PasswordHasher)
  Key-encryption key ... Argon2id raw (separate salt) -> 256-bit KEK
  User key pair ........ RSA-3072, private key stored AES-256-GCM(KEK)
  Document content ..... AES-256-GCM with a fresh random 256-bit DEK per document
  DEK sharing .......... RSA-OAEP(SHA-256) wrap of the DEK per authorised user
  Integrity / origin ... SHA-512 of ciphertext + RSA-PSS(SHA-512) signature
  Audit chain .......... HMAC-SHA-512 with a server key kept outside the DB
"""
import hashlib
import hmac
import os

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError, VerificationError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ph = PasswordHasher()  # Argon2id, library defaults (t=3, m=64 MiB, p=4)

RSA_BITS = 3072
NONCE_LEN = 12  # 96-bit nonce, the recommended size for GCM


class IntegrityError(Exception):
    """Raised when stored data fails a hash, signature or GCM tag check."""


# ---------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


_DUMMY_HASH = _ph.hash("dummy-password-for-timing")


def dummy_verify():
    """Spend the same time as a real verify so unknown usernames are not
    distinguishable by response time."""
    verify_password(_DUMMY_HASH, "not-the-password")


def derive_kek(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(password.encode(), salt, time_cost=3, memory_cost=65536,
                           parallelism=4, hash_len=32, type=Type.ID)


# ------------------------------------------------------------ user key pair
def generate_user_keypair(password: str):
    """Returns (public_pem, enc_private_key, kek_salt, nonce)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    public_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    enc, salt, nonce = encrypt_private_key(priv, password)
    return public_pem, enc, salt, nonce


def encrypt_private_key(priv, password: str):
    der = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    salt = os.urandom(16)
    nonce = os.urandom(NONCE_LEN)
    enc = AESGCM(derive_kek(password, salt)).encrypt(nonce, der, b"user-private-key")
    return enc, salt, nonce


def decrypt_private_key(enc: bytes, salt: bytes, nonce: bytes, password: str):
    try:
        der = AESGCM(derive_kek(password, salt)).decrypt(nonce, enc, b"user-private-key")
    except InvalidTag as exc:
        raise IntegrityError("private key could not be unlocked") from exc
    return serialization.load_der_private_key(der, password=None)


def load_public_key(pem: str):
    return serialization.load_pem_public_key(pem.encode())


# ------------------------------------------------------- document encryption
def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt_blob(dek: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(dek).encrypt(nonce, plaintext, aad)


def decrypt_blob(dek: bytes, blob: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(dek).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag as exc:
        raise IntegrityError("AES-GCM authentication tag mismatch") from exc


def doc_aad(doc_id: str, version: int) -> bytes:
    # Binds the ciphertext to its document and version: blobs cannot be
    # swapped between documents or rolled back to an older version.
    return f"securedocs|{doc_id}|v{version}".encode()


def name_aad(doc_id: str) -> bytes:
    return f"securedocs|{doc_id}|filename".encode()


_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def wrap_dek(public_key, dek: bytes) -> bytes:
    return public_key.encrypt(dek, _OAEP)


def unwrap_dek(private_key, wrapped: bytes) -> bytes:
    try:
        return private_key.decrypt(wrapped, _OAEP)
    except ValueError as exc:
        raise IntegrityError("wrapped key could not be unwrapped") from exc


# ----------------------------------------------------- integrity + signature
def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def _sig_message(doc_id: str, version: int, blob_sha512: str) -> bytes:
    return f"securedocs-sig|{doc_id}|{version}|{blob_sha512}".encode()


_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=padding.PSS.MAX_LENGTH)


def sign_document(private_key, doc_id, version, blob_sha512) -> bytes:
    return private_key.sign(_sig_message(doc_id, version, blob_sha512), _PSS, hashes.SHA512())


def verify_document_signature(public_key, signature, doc_id, version, blob_sha512) -> bool:
    try:
        public_key.verify(signature, _sig_message(doc_id, version, blob_sha512), _PSS,
                          hashes.SHA512())
        return True
    except InvalidSignature:
        return False


# ------------------------------------------------------------------- audit
def audit_mac(key: bytes, prev_hash: str, canonical: str) -> str:
    return hmac.new(key, (prev_hash + "|" + canonical).encode(), hashlib.sha512).hexdigest()


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
