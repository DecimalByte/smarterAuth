import json
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption, load_pem_private_key)


# Converts message into raw bytes
# (must stay identical to toBytes in core_middleman.py, or every signature fails)
def toBytes(message):
    return json.dumps(message, sort_keys=True).encode()


# |source| sign the message, return the signature as hex text
def signMessage(privKey, message):
    signature = privKey.sign(toBytes(message))
    return signature.hex()


# |source| takes a PUBLIC key, returns it as hex text (what gets sent at registration)
def publicKeyToHex(pubKey):
    return pubKey.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


# |source| loads the private key from a PEM file, or creates one the first time
def loadOrCreatePrivateKey(path):
    if os.path.exists(path):
        with open(path, "rb") as f:
            return load_pem_private_key(f.read(), password=None)
    privKey = Ed25519PrivateKey.generate()
    with open(path, "wb") as f:
        f.write(privKey.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return privKey