from cryptography.fernet import Fernet


key = Fernet.generate_key()
key2 = Fernet.generate_key()
f = Fernet(key)
f2 = Fernet(key2)

token = f.encrypt(b'YO MATE!')
token2 = f2.encrypt(b'HAHA!')

print(token)
dec = f2.decrypt(token)

print(dec)
