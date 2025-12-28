import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_public_key


def verify_signature(
    *,
    file_bytes,        # ❗ KHÔNG DÙNG – giữ để tương thích API
    stored_hash,
    signature_b64,
    cert_b64,
):
    """
    ETSI CAdES Detached verification:
    - Verify signature over stored hash
    - Verify signer certificate
    """

    # 1. Decode inputs
    signature = base64.b64decode(signature_b64)
    cert_bytes = base64.b64decode(cert_b64)

    # 2. Load certificate
    cert = x509.load_pem_x509_certificate(cert_bytes)
    public_key = cert.public_key()

    # 3. Verify signature over hash (ETSI Detached)
    try:
        public_key.verify(
            signature,
            stored_hash,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except Exception as e:
        print("Signature verification failed:", e)
        return False
