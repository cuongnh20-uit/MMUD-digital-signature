from flask import Flask, request, jsonify
import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

app = Flask(__name__)

# Xác định thư mục gốc của service
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PKI_DIR = os.path.join(BASE_DIR, "..", "PKI", "tsp")

# Load private key của TSP
with open(os.path.join(PKI_DIR, "signer.key"), "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )
# Load certificate của TSP
with open(os.path.join(PKI_DIR, "signer.crt"), "rb") as f:
    cert_pem = f.read()


@app.route("/api/sign", methods=["POST"])
def sign_hash():
    # Ký số trên hash do client gửi (Remote Signing)
    if not request.is_json:
        return jsonify({"error": "JSON required"}), 415

    data = request.get_json(silent=True)
    if not data or "hash" not in data:
        return jsonify({"error": "Missing hash"}), 400

    try:
        file_hash = base64.b64decode(data["hash"])
    except Exception:
        return jsonify({"error": "Invalid base64"}), 400

    signature = private_key.sign(
        file_hash,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    return jsonify({
        "algorithm": "RSA-SHA256",
        "signature": base64.b64encode(signature).decode(),
        "signer_cert": base64.b64encode(cert_pem).decode()
    })


@app.route("/", methods=["GET"])
def health():
    # Health check service
    return "TSP Remote Signing Service is running", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
