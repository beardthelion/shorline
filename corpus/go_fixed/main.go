package main
import (
 "crypto/sha512"
 "crypto/tls"
)
func f() {
 _ = sha512.New()
 _ = tls.Config{}
 _ = hybridKemEncapsulate()
 _ = mlDsaSign(nil, nil)
 _ = negotiatedSigningMethod()
 if len(sig) <= 2048 {}
}
