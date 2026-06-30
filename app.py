"""
TrustChain — Flask Application
================================
Routes only.  Every cryptographic operation is imported from crypto_utils.py.

Global state (keys, last token) is held in module-level variables so the RSA
and AES keys are generated exactly once per process start and are shared
across all requests — mimicking a real server that loads its keys from disk
or a KMS on startup.
"""

import base64
from typing import Optional

from flask import Flask, render_template, request, redirect, url_for

from crypto_utils import (
    generate_rsa_keypair,
    generate_aes_key,
    sha256_hash,
    rsa_sign,
    rsa_verify,
    aes_encrypt,
    aes_decrypt,
    create_jwt_token,
    decode_jwt_token,
)

# ---------------------------------------------------------------------------
# App initialisation — keys generated once at startup
# ---------------------------------------------------------------------------

app = Flask(__name__)

PRIVATE_KEY, PUBLIC_KEY = generate_rsa_keypair()
AES_KEY: bytes = generate_aes_key()

# Holds the most recently generated token so /tamper can access it without
# a database.  In production, tokens would be stored in a session or cache.
_last_token: Optional[str] = None


# ---------------------------------------------------------------------------
# Internal helper: full three-step verification pipeline
# ---------------------------------------------------------------------------

def _run_verification(token: str) -> dict:
    """
    Run all three verification steps against *token* and return a result dict.

    Steps:
        1. Verify the JWT RS256 signature
        2. Decrypt the AES-256-CBC ciphertext
        3. Verify the RSA-PSS digital signature against the decrypted message

    Returns a dict with:
        success   (bool)
        steps     (list of step-dicts, each with number/name/explanation/output/success)
        message   (str)  — present only on success
        sender    (str)  — present only on success
        failed_at (str)  — present only on failure
        reason    (str)  — present only on failure
    """
    steps = []

    # ── Step 1: JWT signature verification ──────────────────────────────────
    try:
        payload = decode_jwt_token(token, PUBLIC_KEY)
        steps.append({
            "number": 1,
            "name": "JWT Signature Verification (RS256)",
            "explanation": (
                "The JWT library re-computes the RS256 signature over the token's "
                "header+payload bytes using the RSA public key, then compares it "
                "with the signature segment.  Any modification — even one character — "
                "changes the bytes and invalidates the signature."
            ),
            "output": "JWT RS256 signature is VALID ✓",
            "success": True,
        })
    except Exception as exc:
        steps.append({
            "number": 1,
            "name": "JWT Signature Verification (RS256)",
            "explanation": (
                "The JWT library re-computes the RS256 signature over the token's "
                "header+payload bytes and compares it with the signature segment."
            ),
            "output": f"JWT signature FAILED: {exc}",
            "success": False,
        })
        return {
            "success": False,
            "steps": steps,
            "failed_at": "JWT Signature Verification",
            "reason": str(exc),
        }

    # ── Step 2: AES-256-CBC decryption ──────────────────────────────────────
    try:
        ciphertext = base64.b64decode(payload["encrypted_message"])
        iv = base64.b64decode(payload["iv"])
        plaintext = aes_decrypt(ciphertext, AES_KEY, iv)
        steps.append({
            "number": 2,
            "name": "AES-256-CBC Decryption",
            "explanation": (
                "The AES-256 symmetric key and the IV stored inside the JWT payload "
                "are used to reverse the encryption and recover the original plaintext. "
                "PKCS#7 padding is stripped after block decryption."
            ),
            "output": f'Decrypted message: "{plaintext}"',
            "success": True,
        })
    except Exception as exc:
        steps.append({
            "number": 2,
            "name": "AES-256-CBC Decryption",
            "explanation": (
                "Decrypts the ciphertext using the shared AES-256 key and the IV "
                "stored inside the JWT payload."
            ),
            "output": f"Decryption FAILED: {exc}",
            "success": False,
        })
        return {
            "success": False,
            "steps": steps,
            "failed_at": "AES-256 Decryption",
            "reason": str(exc),
        }

    # ── Step 3: RSA-PSS digital signature verification ──────────────────────
    try:
        rsa_sig = base64.b64decode(payload["rsa_signature"])
        if not rsa_verify(plaintext, rsa_sig, PUBLIC_KEY):
            raise ValueError(
                "RSA-PSS signature does not match the decrypted message. "
                "The content may have been forged or corrupted."
            )
        steps.append({
            "number": 3,
            "name": "RSA Digital Signature Verification (PSS)",
            "explanation": (
                "The RSA-PSS signature stored in the JWT payload is verified against "
                "the SHA-256 digest of the decrypted message using the public key. "
                "This confirms the sender's identity and proves the content is unaltered."
            ),
            "output": (
                "RSA-PSS signature is VALID ✓\n"
                f"Authenticated sender: {payload.get('sender', 'Unknown')}"
            ),
            "success": True,
        })
    except Exception as exc:
        steps.append({
            "number": 3,
            "name": "RSA Digital Signature Verification (PSS)",
            "explanation": (
                "Verifies the RSA-PSS signature against the SHA-256 digest of the "
                "decrypted message using the RSA public key."
            ),
            "output": f"RSA-PSS verification FAILED: {exc}",
            "success": False,
        })
        return {
            "success": False,
            "steps": steps,
            "failed_at": "RSA Digital Signature Verification",
            "reason": str(exc),
        }

    return {
        "success": True,
        "steps": steps,
        "message": plaintext,
        "sender": payload.get("sender", "Unknown"),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Home page — message compose form."""
    return render_template("index.html")


@app.route("/send", methods=["GET", "POST"])
def send():
    """
    Accept a message + sender name, run all four crypto steps, display results.

    GET  → redirect to home (no form data to process).
    POST → execute pipeline and render step-by-step breakdown.
    """
    global _last_token

    if request.method != "POST":
        return redirect(url_for("index"))

    message = request.form.get("message", "").strip()
    sender = request.form.get("sender", "").strip()

    if not message or not sender:
        return redirect(url_for("index"))

    # ── Step 1: SHA-256 hash (displayed; also computed inside rsa_sign) ─────
    msg_hash = sha256_hash(message)

    # ── Step 2: RSA-PSS signature ────────────────────────────────────────────
    signature_bytes = rsa_sign(message, PRIVATE_KEY)
    sig_b64 = base64.b64encode(signature_bytes).decode()

    # ── Step 3: AES-256-CBC encryption ──────────────────────────────────────
    ciphertext, iv = aes_encrypt(message, AES_KEY)
    cipher_b64 = base64.b64encode(ciphertext).decode()
    iv_b64 = base64.b64encode(iv).decode()

    # ── Step 4: JWT assembly (RS256) ────────────────────────────────────────
    token = create_jwt_token(ciphertext, iv, signature_bytes, sender, PRIVATE_KEY)
    _last_token = token

    steps = [
        {
            "number": 1,
            "name": "SHA-256 Hash",
            "explanation": (
                "Produces a 256-bit (64 hex character) fingerprint of the message using "
                "the SHA-256 algorithm.  The hash is a one-way function — you cannot "
                "reverse it — and the avalanche effect means a single character change "
                "flips roughly half the output bits."
            ),
            "output": msg_hash,
        },
        {
            "number": 2,
            "name": "RSA-2048 Digital Signature (PSS)",
            "explanation": (
                "Signs the message with the sender's RSA-2048 private key using PSS "
                "padding and SHA-256.  PSS includes a random salt, so signing the same "
                "message twice produces different signatures.  Only the private-key "
                "holder can sign; anyone with the public key can verify."
            ),
            "output": sig_b64,
        },
        {
            "number": 3,
            "name": "AES-256-CBC Encryption",
            "explanation": (
                "Encrypts the original message with a 256-bit symmetric key in CBC mode. "
                "A fresh random 16-byte IV is generated so the same plaintext always "
                "produces different ciphertext, preventing pattern analysis.  PKCS#7 "
                "padding aligns the data to the 16-byte block boundary."
            ),
            "output": (
                f"Ciphertext (base64):\n{cipher_b64}\n\n"
                f"IV (base64, transmitted with ciphertext):\n{iv_b64}"
            ),
        },
        {
            "number": 4,
            "name": "JWT Token Assembly (RS256)",
            "explanation": (
                "Bundles the AES ciphertext, IV, RSA-PSS signature, and sender name "
                "into a JWT payload, then signs the entire token header+payload with "
                "RS256 (RSA + SHA-256).  This is the compact artefact transmitted to "
                "the receiver.  Any modification to any field breaks the JWT signature."
            ),
            "output": token,
        },
    ]

    return render_template(
        "send.html",
        steps=steps,
        token=token,
        message=message,
        sender=sender,
    )


@app.route("/receive", methods=["GET", "POST"])
def receive():
    """
    Accept a JWT token, run all three verification steps, display results.

    GET  → show empty form.
    POST → validate token and render step-by-step outcome.
    """
    result = None
    token = ""

    if request.method == "POST":
        token = request.form.get("token", "").strip()
        if token:
            result = _run_verification(token)

    return render_template("receive.html", result=result, token=token)


@app.route("/tamper")
def tamper():
    """
    Demonstration: flip one character in the last generated token's payload
    segment, then run verification to show cryptographic detection.
    """
    global _last_token

    if not _last_token:
        return render_template("tamper.html", no_token=True)

    parts = _last_token.split(".")
    if len(parts) != 3:
        return render_template("tamper.html", no_token=True)

    # Flip one alphanumeric character in the middle of the payload segment.
    # JWT uses URL-safe base64 (A-Z a-z 0-9 - _), no padding.
    payload_chars = list(parts[1])
    mid = len(payload_chars) // 2

    # Walk forward from mid to find an alphanumeric character to flip.
    pos = mid
    while pos < len(payload_chars) and not payload_chars[pos].isalnum():
        pos += 1
    if pos >= len(payload_chars):
        pos = mid

    original_char = payload_chars[pos]
    # Replace with a different alphanumeric character.
    if original_char.lower() == "a":
        payload_chars[pos] = "B"
    else:
        payload_chars[pos] = "A"

    tampered_payload_b64 = "".join(payload_chars)
    tampered_token = f"{parts[0]}.{tampered_payload_b64}.{parts[2]}"

    result = _run_verification(tampered_token)

    return render_template(
        "tamper.html",
        original_token=_last_token,
        tampered_token=tampered_token,
        tamper_position=pos,
        original_char=original_char,
        result=result,
        no_token=False,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print()
    print("  ╔══════════════════════════════════════╗")
    print("  ║   🔐  TrustChain is starting up      ║")
    print("  ║                                      ║")
    print("  ║   RSA-2048 key pair generated ✓      ║")
    print("  ║   AES-256 key generated       ✓      ║")
    print("  ║                                      ║")
    print("  ║   Visit http://127.0.0.1:5000        ║")
    print("  ╚══════════════════════════════════════╝")
    print()
    app.run(debug=True)
