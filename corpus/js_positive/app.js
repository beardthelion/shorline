const crypto = require('crypto');
const jwt = require('jsonwebtoken');
crypto.createHash('sha256');
crypto.createHash('md5');
crypto.publicEncrypt(key, msg);
crypto.diffieHellman(other);
subtle.deriveBits({name: 'ECDH', public: pub}, priv, 256);
nacl.box(msg, nonce, pub, priv);
crypto.sign('ed25519', msg, key);
jwt.sign(payload, key, {expiresIn: '1h', algorithm: 'RS256'});
new SignJWT(payload).setProtectedHeader({alg: 'RS256'});
if (sig.length === 64) {}
