import json
from source import Source
from middleman import MiddleMan

# Both parties start
src = Source("testsite.com", "src_private.pem")
mm = MiddleMan()
lastPacket = None

MENU = """
1) Register src with mm
2) src sends a new request
3) Replay the last request
4) Tamper with the last request
5) Scam site pretends to be example-site.com
q) Quit"""

while True:
    print(MENU)
    choice = input("> ").strip()

    # register src into mm's database
    if choice == "1":
        keyHex = src.getPublicKeyHex()
        mm.register(src.name, keyHex)
        print("Registered", src.name, "with public key", keyHex)

    elif choice == "2":
        lastPacket = src.createRequest()
        print("src -> mm:", lastPacket)
        print("mm says:", mm.receiveRequest(lastPacket))

    elif choice == "3":
        if lastPacket is None:
            print("Send a request first (option 2).")
            continue
        print("Sending the same packet again...")
        print("mm says:", mm.receiveRequest(lastPacket))

    elif choice == "4":
        if lastPacket is None:
            print("Send a request first (option 2).")
            continue
        packet = json.loads(lastPacket)
        packet["request"]["question"] = "over_21"
        print("Changed question to over_21, signature unchanged.")
        print("mm says:", mm.receiveRequest(json.dumps(packet)))

    elif choice == "5":
        scam = Source("testsite.com", "scam_private.pem")  
        print("mm says:", mm.receiveRequest(scam.createRequest()))

    elif choice == "q":
        break

    else:
        print("Unknown option.")