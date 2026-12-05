const examples = [
 `crypto.createHash('sha256')`,
 `crypto.createHash('md5')`,
 `crypto.publicEncrypt($K, $M)`,
 `crypto.diffieHellman($X)`,
 `subtle.deriveBits({name: 'ECDH'}, priv, 256)`,
 `crypto.sign($A, $M, $K)`,
 `jwt.sign($P, $K, {expiresIn: $E, ...})`,
 `algorithm: 'RS256'`,
 `alg: 'EdDSA'`,
 `sig.length === 64`,
 `signature.length == 64`,
];
// jwt.sign(payload, key, {algorithm: 'RS256'})
// sig.length === 64
