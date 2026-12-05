const examples = [
 `crypto.createHash('sha256')`,
 `crypto.createHash('md5')`,
 `crypto.createHash('sha1')`,
 `crypto.publicEncrypt($K, $M)`,
 `crypto.diffieHellman($X)`,
 `subtle.deriveBits({name: 'X25519', public: pub}, priv, 256)`,
 `subtle.deriveBits({name: 'ECDH', public: pub}, priv, 256)`,
 `crypto.sign($A, $M, $K)`,
 `jwt.sign($P, $K, {expiresIn: $E, ...})`,
 `algorithm: 'RS256'`,
 `alg: 'EdDSA'`,
 `sig.length === 64`,
 `signature.length == 64`,
];
// jwt.sign(payload, key, {algorithm: 'RS256'})
// sig.length === 64
