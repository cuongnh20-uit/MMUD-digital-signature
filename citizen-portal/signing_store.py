import uuid

# In-memory store (PoC)
_SIGNING_DB = {}

def create_signing_record(*, file_hash, signature, signer_cert):
    """
    Lưu bản ghi ký
    """
    signing_id = str(uuid.uuid4())

    _SIGNING_DB[signing_id] = {
        "file_hash": file_hash,
        "signature": signature,
        "signer_cert": signer_cert,
    }

    return signing_id


def get_signing_record(signing_id):
    """
    Lấy bản ghi ký
    """
    return _SIGNING_DB.get(signing_id)
