import hashlib
import jwt
from cryptography.hazmat.primitives.asymmetric import x25519, ec, ed25519, padding
hashlib.sha256(b'x')
hashlib.md5(b'x')
x25519.X25519PrivateKey.exchange(priv, pub)
key.encrypt(msg, padding.OAEP())
ed25519.Ed25519PrivateKey.sign(key, msg)
jwt.encode(payload, key, algorithm="RS256")
jwt.decode(token, key, algorithms=["RS256"])
if len(sig) == 64: pass
