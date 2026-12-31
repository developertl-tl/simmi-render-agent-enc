"""Decrypt the application bundle into this directory. Prints no secrets.
Same format as the 28 Dec simmi-engine Render deploy: bytes 'SIMMIENC1' + 12-byte nonce + AES-256-GCM
ciphertext, associated data 'simmi-bundle-v1', key = base64 of 32 bytes in SIMMI_BUNDLE_KEY."""
import base64
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENC = ROOT / "app.bundle.enc"
MARKER = ROOT / ".bundle_ready"
MAGIC = b"SIMMIENC1"
AAD = b"simmi-bundle-v1"


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "cryptography==43.0.3"], stdout=subprocess.DEVNULL)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM


def main() -> None:
    if MARKER.exists() and (ROOT / "run.py").exists():
        return
    raw = os.environ.get("SIMMI_BUNDLE_KEY", "").strip()
    if not raw:
        print("SIMMI_BUNDLE_KEY is not set", file=sys.stderr)
        sys.exit(1)
    key = base64.b64decode(raw)
    blob = ENC.read_bytes()
    if len(key) != 32 or not blob.startswith(MAGIC):
        print("bundle key or format is not valid", file=sys.stderr)
        sys.exit(1)
    nonce = blob[len(MAGIC):len(MAGIC) + 12]
    data = _aesgcm()(key).decrypt(nonce, blob[len(MAGIC) + 12:], AAD)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        tf.extractall(ROOT)
    MARKER.write_text("ok\n")
    print("bundle ready")


if __name__ == "__main__":
    main()
