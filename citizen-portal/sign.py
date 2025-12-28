import base64
import requests
from cryptography.hazmat.primitives import hashes

TSP_URL = "http://127.0.0.1:8000/api/sign"


def sign_file_with_tsp(file_bytes: bytes) -> dict:
    """
    ETSI CAdES Detached (Remote Signing)
    - Portal hashes document locally (SHA-256)
    - Sends hash to TSP
    - Receives CMS signature over hash
    """

    # 1️⃣ Hash document (SHA-256) – ETSI EN 319 102-1
    digest = hashes.Hash(hashes.SHA256())
    digest.update(file_bytes)
    document_hash = digest.finalize()

    # 2️⃣ Encode hash Base64 (transport-safe)
    hash_b64 = base64.b64encode(document_hash).decode("ascii")

    # 3️⃣ Send hash to TSP (⚠️ KEY = "hash")
    resp = requests.post(
        TSP_URL,
        json={"hash": hash_b64},
        headers={"Content-Type": "application/json"},
        timeout=10
    )

    if resp.status_code != 200:
        raise RuntimeError(
            f"TSP signing failed ({resp.status_code}): {resp.text}"
        )

    tsp_data = resp.json()

    # 4️⃣ Return ETSI-relevant signing artifacts
    return {
        "hash_algorithm": "SHA-256",
        "document_hash": hash_b64,
        "signature_algorithm": tsp_data.get("algorithm", "RSA-SHA256"),
        "signature_value": tsp_data["signature"],
        "signer_certificate": tsp_data.get("signer_cert"),
    }
