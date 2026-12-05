pub fn heartbeat(message: &Message, secret: &SecretKey) {
    let signature = secp256k1::sign(message, secret);
}
