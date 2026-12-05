package main
import (
 "crypto/md5"
 "crypto/sha1"
 "crypto/ecdsa"
 "crypto/sha256"
 "crypto/rsa"
 "crypto/ecdh"
 "crypto/tls"
 "crypto/ed25519"
 "github.com/golang-jwt/jwt/v5"
)
func f() {
 _ = sha256.New()
 _ = md5.New()
 _ = sha1.New()
 _, _ = rsa.EncryptOAEP(nil, nil, nil, nil, nil)
 _, _ = ecdh.X25519().NewPrivateKey(nil)
 _, _ = priv.ECDH(pub)
 _ = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
 _ = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
 _ = ed25519.Sign(nil, nil)
 _, _ = ecdsa.SignASN1(nil, nil, nil)
 _ = rsa.SignPSS(nil, nil, 0, nil, nil)
 _ = jwt.SigningMethodRS256
 if len(sig) == 64 {}
}
