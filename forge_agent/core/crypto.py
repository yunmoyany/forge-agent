"""AES-256-GCM symmetric encryption and API key masking utilities."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENCRYPTED_PREFIX = "aes256gcm:"
_NONCE_LEN = 12


def mask_api_key(key: str) -> str:
    """Return a safe redacted display mask for an API key; never returns full plaintext."""
    raw = (key or "").strip()
    if not raw:
        return ""
    if len(raw) <= 8:
        return "*" * len(raw)
    return f"{raw[:4]}****{raw[-4:]}"


def is_encrypted_secret(value: str) -> bool:
    """Check whether a stored string is already AES-256-GCM encrypted."""
    return isinstance(value, str) and value.startswith(ENCRYPTED_PREFIX)


class SecretCipher:
    """AES-256-GCM cipher backed by `FORGE_ENCRYPTION_KEY` or a local auto-generated key file."""

    def __init__(self, key_dir: Path, master_key: str | None = None) -> None:
        self.key_dir = Path(key_dir)
        self.key_path = self.key_dir / ".secret.key"
        self._key = self._load_or_create_key(master_key)
        self._aesgcm = AESGCM(self._key)

    def _load_or_create_key(self, master_key: str | None) -> bytes:
        env_secret = (master_key if master_key is not None else os.environ.get("FORGE_ENCRYPTION_KEY", "")).strip()
        if env_secret:
            return hashlib.sha256(env_secret.encode("utf-8")).digest()

        self.key_dir.mkdir(parents=True, exist_ok=True)
        if self.key_path.is_file():
            raw_text = self.key_path.read_text(encoding="utf-8").strip()
            try:
                decoded = base64.urlsafe_b64decode(raw_text.encode("ascii"))
                if len(decoded) == 32:
                    return decoded
            except Exception as exc:
                raise RuntimeError(
                    f"Existing encryption key file '{self.key_path}' is corrupted; "
                    "refusing to overwrite to prevent permanent loss of encrypted API keys."
                ) from exc
            raise RuntimeError(
                f"Existing encryption key file '{self.key_path}' has invalid key length; "
                "refusing to overwrite to prevent permanent loss of encrypted API keys."
            )

        key_bytes = os.urandom(32)
        encoded = base64.urlsafe_b64encode(key_bytes).decode("ascii")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(str(self.key_path), flags, 0o600)
            try:
                os.write(fd, encoded.encode("utf-8"))
            finally:
                os.close(fd)
        except FileExistsError:
            # Another concurrent process created the key file first — load it instead of overwriting.
            raw_text = self.key_path.read_text(encoding="utf-8").strip()
            decoded = base64.urlsafe_b64decode(raw_text.encode("ascii"))
            if len(decoded) != 32:
                raise RuntimeError(f"Concurrent key file '{self.key_path}' is invalid.")
            return decoded
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key_bytes

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a non-empty string with AES-256-GCM and a fresh 96-bit random nonce."""
        raw = (plaintext or "").strip()
        if not raw:
            return ""
        nonce = os.urandom(_NONCE_LEN)
        ciphertext = self._aesgcm.encrypt(nonce, raw.encode("utf-8"), None)
        payload = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{ENCRYPTED_PREFIX}{payload}"

    def decrypt(self, token: str) -> str:
        """Decrypt an AES-256-GCM token created by `encrypt`."""
        raw = (token or "").strip()
        if not raw:
            return ""
        if not raw.startswith(ENCRYPTED_PREFIX):
            raise ValueError("Unsupported or unencrypted secret format.")
        b64_data = raw[len(ENCRYPTED_PREFIX) :]
        try:
            blob = base64.urlsafe_b64decode(b64_data.encode("ascii"))
            if len(blob) <= _NONCE_LEN:
                raise ValueError("Encrypted secret payload is truncated.")
            nonce = blob[:_NONCE_LEN]
            ciphertext = blob[_NONCE_LEN:]
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext.decode("utf-8")
        except Exception as exc:
            raise ValueError(f"Failed to decrypt API key: {exc}") from exc
