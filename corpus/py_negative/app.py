examples = [
 'hashlib.sha256(bx)',
 'hashlib.md5(bx)',
 'hashlib.sha1(bx)',
 'private_key.exchange(peer_public_key)',
 'padding.OAEP()',
 'signing_key.sign(msg)',
 'key.sign(msg, ec.ECDSA(None))',
 'jwt.encode(payload, key, algorithm="RS256")',
 'algorithms=["RS256"]',
 'len(sig) == 64',
]
import hashlib
hashlib.md5(b"x", usedforsecurity=False)
hashlib.sha1(b"x", usedforsecurity=False)
# jwt.encode(payload, key, algorithm="ES256")
# len(signature) == 64
