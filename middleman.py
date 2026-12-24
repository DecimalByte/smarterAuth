import json
from core_middleman import verifyMessage


# |mm| the middle man
class MiddleMan:
    def __init__(self):
        # (sitename: publickeyhex) database
        self.approvedSites = {}
        # pairs already accepted
        self.seenRequests = set()     

    # Registration (happens once per site, after MiddleMan has vetted it)
    def register(self, siteName, publicKeyHex):
        self.approvedSites[siteName] = publicKeyHex

    # Receives plain text from Source, exactly like it would from the network
    def receiveRequest(self, packetText):
        packet = json.loads(packetText)
        request = packet["request"]
        site = request["source_name"]

        # check if site is on the approved list
        if site not in self.approvedSites:
            return "REJECTED: site not in approved list"

        # check if request actually signed by that site
        if not verifyMessage(self.approvedSites[site], request, packet["signature"]):
            return "REJECTED: bad signature"

        # check if the exact request been used before
        requestKey = (site, request["request_id"])
        if requestKey in self.seenRequests:
            return "REJECTED: request_id already used"
        self.seenRequests.add(requestKey)

        return "ACCEPTED: request " + request["request_id"] + " from " + site