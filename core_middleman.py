import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


# Converts message into raw bytes
# (must stay identical to toBytes in core_source.py, or every signature fails)
def toBytes(message):
    return json.dumps(message, sort_keys=True).encode()


# verify a message using the sender's public key (as hex)
def verifyMessage(publicKeyHex, message, signatureHex):
    publicKey = Ed25519PublicKey.from_public_bytes(bytes.fromhex(publicKeyHex))
    try:
        publicKey.verify(bytes.fromhex(signatureHex), toBytes(message))
        return True
    except InvalidSignature:
        return False