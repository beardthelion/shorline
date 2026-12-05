pub fn heartbeat(message: &Message, key: &ChainKey) {
    chain_submit(message, key);
}
