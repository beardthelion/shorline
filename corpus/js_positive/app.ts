const typedPayload: object = payload;
jwt.sign(typedPayload, key, {expiresIn: '1h', algorithm: 'RS256'});
new SignJWT(typedPayload).setProtectedHeader({alg: 'RS256'});
if (sig.length === 64) {}
