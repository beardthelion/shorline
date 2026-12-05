package main
var examples = []string{
 "sha256.New()",
 "md5.New()",
 "sha1.New()",
 "rsa.EncryptOAEP($H, $R, $K, $M, $L)",
 "ecdh.X25519().NewPrivateKey($K)",
 "priv.ECDH(pub)",
 "tls.Config{CurvePreferences: []tls.CurveID{...}}",
 "tls.Config{CurvePreferences: []tls.CurveID{..., tls.X25519MLKEM768, ...}}",
 "ed25519.Sign($K, $M)",
 "ecdsa.SignASN1($R, $K, $M)",
 "rsa.SignPSS($R, $K, $H, $M, $O)",
 "jwt.SigningMethodRS256",
}
var examples2 = []string{"len(sig) == 64"}
