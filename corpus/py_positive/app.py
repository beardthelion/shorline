import hashlib
import jwt
from cryptography.hazmat.primitives.asymmetric import x25519, ec, ed25519, padding
hashlib.sha256(b'x')
hashlib.md5(b'x')
x25519.X25519PrivateKey.generate()
key.encrypt(msg, padding.OAEP(mgf=padding.MGF1()))
ed25519.Ed25519PrivateKey.generate()
jwt.encode(payload, key, algorithm="RS256")
jwt.decode(token, key, algorithms=["RS256"])
if len(sig) == 64: pass
