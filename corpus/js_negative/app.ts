const examples: string[] = [
 `jwt.sign(payload, key, {expiresIn: '1h', algorithm: 'RS256'})`,
 `new SignJWT(payload).setProtectedHeader({alg: 'RS256'})`,
 `sig.length === 64`,
];
// jwt.sign(payload, key, {algorithm: 'ES256'})
