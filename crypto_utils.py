"""
TrustChain — Cryptographic Utilities
=====================================
All cryptographic operations live here so app.py stays clean.

Pipeline summary:
  1. SHA-256  → produce a 256-bit digest of the plaintext
  2. RSA-2048 → sign that digest with the sender's private key (PSS padding)
  3. AES-256  → encrypt the plaintext in CBC mode with a fresh random IV
  4. JWT/RS256 → bundle (ciphertext, IV, RSA-sig, sender) into a signed token
"""

import os
import base64
import hashlib
from datetime import datetime, timezone
from typing import Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import jwt


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def generate_rsa_keypair():
    """
    Generate a 2048-bit RSA key pair at application startup.

    2048-bit keys are the current NIST minimum for RSA.  The public exponent
    65537 (0x10001) is standard — it is large enough to resist small-exponent
    attacks yet small enough to keep verification fast.

    Returns:
        (private_key, public_key) — cryptography library key objects held in
        process memory for the lifetime of the Flask application.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return private_key, private_key.public_key()


def generate_aes_key() -> bytes:
    """
    Generate a cryptographically-random 256-bit (32-byte) AES key.

    os.urandom() draws from the OS CSPRNG (/dev/urandom on Linux, CryptGenRandom
    on Windows), making the key computationally indistinguishable from random.

    Returns:
        32 raw bytes suitable for AES-256.
    """
    return os.urandom(32)


# ---------------------------------------------------------------------------
# Step 1 — SHA-256 hashing
# ---------------------------------------------------------------------------

def sha256_hash(message: str) -> str:
    """
    Compute the SHA-256 digest of a UTF-8 encoded message.

    SHA-256 is a one-way, collision-resistant function: the same input always
    produces the same 256-bit (64 hex character) digest, but you cannot reverse
    it to recover the original text, and it is computationally infeasible to
    find two inputs with the same digest.

    The avalanche effect ensures that even a single character change causes
    roughly half the output bits to flip.

    Args:
        message: Plaintext string.

    Returns:
        Hex-encoded 64-character SHA-256 digest.
    """
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Step 2 — RSA-2048 digital signature (PSS)
# ---------------------------------------------------------------------------

def rsa_sign(message: str, private_key) -> bytes:
    """
    Sign *message* with the RSA-2048 private key using PSS padding and SHA-256.

    PSS (Probabilistic Signature Scheme) is recommended over the older PKCS#1
    v1.5 scheme because its security proof is tight and it includes
    randomised salt, preventing identical messages from producing identical
    signatures.

    The cryptography library hashes the message internally with SHA-256 before
    applying the signature operation, so we pass the raw message bytes.

    The resulting signature proves two things:
      - Authenticity: only the holder of the private key could produce it.
      - Integrity:    any alteration to the message will fail verification.

    Args:
        message:     Plaintext string to sign.
        private_key: RSA-2048 private key object (from generate_rsa_keypair).

    Returns:
        Raw signature bytes — 256 bytes for a 2048-bit key.
    """
    return private_key.sign(
        message.encode("utf-8"),
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_verify(message: str, signature: bytes, public_key) -> bool:
    """
    Verify an RSA-PSS signature against *message* using the public key.

    Verification uses only the *public* key — anyone can verify, only the
    private-key holder can sign.  Returns False instead of raising so callers
    can branch cleanly without try/except in route logic.

    Args:
        message:    Plaintext string whose authenticity is being checked.
        signature:  Raw signature bytes (output of rsa_sign).
        public_key: Matching RSA-2048 public key object.

    Returns:
        True if the signature is valid for this exact message, False otherwise.
    """
    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Step 3 — AES-256-CBC symmetric encryption
# ---------------------------------------------------------------------------

def aes_encrypt(message: str, key: bytes) -> Tuple[bytes, bytes]:
    """
    Encrypt *message* with AES-256 in CBC mode using a fresh random IV.

    CBC (Cipher Block Chaining) XORs each plaintext block with the previous
    ciphertext block before encryption, so identical plaintext blocks produce
    different ciphertext blocks.  A fresh 16-byte Initialisation Vector (IV)
    is generated per call so the same plaintext always yields different
    ciphertext — eliminating pattern analysis attacks.

    PKCS#7 padding ensures the data length is always a multiple of the 16-byte
    AES block size; the padding value equals the number of bytes added.

    Args:
        message: Plaintext string to encrypt.
        key:     32-byte AES-256 symmetric key (from generate_aes_key).

    Returns:
        (ciphertext_bytes, iv_bytes) — both must be transmitted to the receiver.
    """
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(message.encode("utf-8")) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return ciphertext, iv


def aes_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> str:
    """
    Decrypt AES-256-CBC *ciphertext* and return the original plaintext.

    Requires the same key and IV used during encryption.  After block
    decryption, PKCS#7 padding is stripped using the unpadder to recover
    the exact original byte string.

    Args:
        ciphertext: Encrypted bytes (output of aes_encrypt).
        key:        32-byte AES-256 symmetric key — must match encryption key.
        iv:         16-byte IV used during encryption.

    Returns:
        Decrypted UTF-8 plaintext string.

    Raises:
        ValueError / cryptography exceptions if the key, IV, or data is wrong.
    """
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    data = unpadder.update(padded) + unpadder.finalize()
    return data.decode("utf-8")


# ---------------------------------------------------------------------------
# Step 4 — JWT token assembly & verification (RS256)
# ---------------------------------------------------------------------------

def _private_pem(private_key) -> bytes:
    """Serialise the RSA private key to PEM bytes for PyJWT."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _public_pem(public_key) -> bytes:
    """Serialise the RSA public key to PEM bytes for PyJWT."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def create_jwt_token(
    ciphertext: bytes,
    iv: bytes,
    rsa_signature: bytes,
    sender: str,
    private_key,
) -> str:
    """
    Bundle all cryptographic artefacts into a JWT token signed with RS256.

    JWT structure:  <base64url-header>.<base64url-payload>.<base64url-signature>

    The *header* declares algorithm RS256 (RSA + SHA-256).
    The *payload* carries:
        encrypted_message — Base64 AES ciphertext
        iv                — Base64 AES initialisation vector
        rsa_signature     — Base64 RSA-PSS signature from step 2
        sender            — sender display name
        iat               — issued-at Unix timestamp

    The JWT *signature* (third segment) is an RS256 signature over the
    concatenated header+payload, signed with the RSA private key.  Any
    modification to the header or payload bytes invalidates this signature.

    Args:
        ciphertext:    AES-encrypted message bytes (step 3).
        iv:            AES IV bytes (step 3).
        rsa_signature: RSA-PSS signature bytes (step 2).
        sender:        Sender's display name.
        private_key:   RSA-2048 private key for RS256 JWT signing.

    Returns:
        Compact JWT string: "<header>.<payload>.<signature>"
    """
    payload = {
        "encrypted_message": base64.b64encode(ciphertext).decode(),
        "iv": base64.b64encode(iv).decode(),
        "rsa_signature": base64.b64encode(rsa_signature).decode(),
        "sender": sender,
        "iat": int(datetime.now(timezone.utc).timestamp()),
    }
    return jwt.encode(payload, _private_pem(private_key), algorithm="RS256")


def decode_jwt_token(token: str, public_key) -> dict:
    """
    Verify the RS256 JWT signature and return the decoded payload dictionary.

    PyJWT re-computes the RS256 signature over the token's header+payload and
    compares it with the signature segment.  Any mismatch — even a single
    flipped bit — raises jwt.InvalidSignatureError.

    Args:
        token:      Compact JWT string to verify and decode.
        public_key: RSA-2048 public key for RS256 signature verification.

    Returns:
        Decoded payload dict (keys: encrypted_message, iv, rsa_signature,
        sender, iat).

    Raises:
        jwt.InvalidTokenError (or subclass) on any verification failure.
    """
    return jwt.decode(
        token,
        _public_pem(public_key),
        algorithms=["RS256"],
        options={"verify_exp": False},
    )
