pub fn wrap(params: &HpkeParams) {
    let sealed = single_shot_seal(params).unwrap();
}
