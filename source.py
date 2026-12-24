import json
import secrets
from core_source import signMessage, publicKeyToHex, loadOrCreatePrivateKey


# |src| lives on the website
class Source:
    def __init__(self, name, keyFile):
        self.name = name
        self._privKey = loadOrCreatePrivateKey(keyFile)
        
        # request ids src created and still waits on
        self.pendingRequests = set()                      

    # Returns public key (in hex)
    def getPublicKeyHex(self):
        return publicKeyToHex(self._privKey.public_key())

    # Builds and signs a request. Returns plain text: that's all that leaves src.
    def createRequest(self):
        # generates a 16 byte random requestID
        requestID = secrets.token_hex(16)                 
        self.pendingRequests.add(requestID)
        request = {"request_id": requestID, "question": "over_18", "source_name": self.name}
        packet = {"request": request, "signature": signMessage(self._privKey, request)}
        return json.dumps(packet)