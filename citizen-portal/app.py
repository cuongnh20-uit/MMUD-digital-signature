from flask import Flask, render_template, request, abort
from sign import sign_file_with_tsp
from verify import verify_signature
from signing_store import create_signing_record, get_signing_record
from cryptography.hazmat.primitives import hashes
import base64

app = Flask(__name__)
app.secret_key = "dev-secret"


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


# =========================
# SIGN – Remote Signing
# =========================
@app.route("/sign", methods=["POST"])
def sign():
    if "document" not in request.files:
        abort(400, "Missing document")

    file = request.files["document"]
    file_bytes = file.read()

    # 1. Remote signing (ETSI CAdES Detached)
    tsp_result = sign_file_with_tsp(file_bytes)

    # 2. Decode hash để lưu nội bộ
    file_hash_bytes = base64.b64decode(tsp_result["document_hash"])

    # 3. Lưu signing evidence
    signing_id = create_signing_record(
        file_hash=file_hash_bytes,
        signature=tsp_result["signature_value"],
        signer_cert=tsp_result["signer_certificate"],
    )

    return render_template(
        "sign_result.html",
        signing_id=signing_id,
        hash_algorithm=tsp_result["hash_algorithm"],
        signature_algorithm=tsp_result["signature_algorithm"],
        document_hash=tsp_result["document_hash"],
        signature=tsp_result["signature_value"],
        signer_cert=tsp_result["signer_certificate"],
    )


# =========================
# VERIFY – ETSI Signature Verification
# (NO FILE UPLOAD)
# =========================
@app.route("/verify", methods=["POST"])
def verify():
    signing_id = request.form.get("signing_id")
    if not signing_id:
        abort(400, "Missing signing_id")

    record = get_signing_record(signing_id)
    if not record:
        abort(404, "Signing record not found")

    # ETSI verify: signature + cert + signed hash
    is_valid = verify_signature(
        file_bytes=None,              # ❗ KHÔNG DÙNG FILE
        stored_hash=record["file_hash"],
        signature_b64=record["signature"],
        cert_b64=record["signer_cert"],
    )

    return render_template(
        "verify_result.html",
        is_valid=is_valid,
        signing_id=signing_id,
    )


# =========================
# INTEGRITY CHECK – OPTIONAL
# (UPLOAD FILE, NO SIGNATURE VERIFY)
# =========================
@app.route("/integrity-check", methods=["POST"])
def integrity_check():
    signing_id = request.form.get("signing_id")
    file = request.files.get("document")

    if not signing_id or not file:
        abort(400, "Missing signing_id or document")

    record = get_signing_record(signing_id)
    if not record:
        abort(404, "Signing record not found")

    # Hash lại file hiện tại
    digest = hashes.Hash(hashes.SHA256())
    digest.update(file.read())
    current_hash = digest.finalize()

    is_intact = current_hash == record["file_hash"]

    return render_template(
        "integrity_result.html",
        is_intact=is_intact,
        signing_id=signing_id,
    )


if __name__ == "__main__":
    app.run(debug=True)
