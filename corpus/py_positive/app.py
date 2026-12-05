import hashlib
import jwt
from cryptography.hazmat.primitives.asymmetric import x25519, ec, ed25519, padding
hashlib.sha256(b'x')
hashlib.md5(b'x')
hashlib.sha1(b'x')
private_key = x25519.X25519PrivateKey.generate()
private_key.exchange(peer_public_key)
key.encrypt(msg, padding.OAEP(mgf=padding.MGF1()))
signing_key = ed25519.Ed25519PrivateKey.generate()
signing_key.sign(msg)
key.sign(msg, ec.ECDSA(None))
jwt.encode(payload, key, algorithm="RS256")
jwt.decode(token, key, algorithms=["RS256"])
if len(sig) == 64: pass
