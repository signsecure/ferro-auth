use better_auth_crypto::password::*;

#[test]
fn hash_format() {
    let hash = hash_password("mySecurePassword123!").unwrap();
    let (salt, digest) = hash.split_once(':').unwrap();
    assert_eq!(hex::decode(salt).unwrap().len(), 16);
    assert_eq!(hex::decode(digest).unwrap().len(), 64);
}
#[test]
fn correct_password() {
    roundtrip("correctPassword123!")
}
#[test]
fn incorrect_password() {
    assert!(
        !verify_password(
            &hash_password("correctPassword123!").unwrap(),
            "wrongPassword456!"
        )
        .unwrap()
    )
}
#[test]
fn random_salts() {
    assert_ne!(
        hash_password("samePassword123!").unwrap(),
        hash_password("samePassword123!").unwrap()
    )
}
fn roundtrip(password: &str) {
    assert!(verify_password(&hash_password(password).unwrap(), password).unwrap())
}
#[test]
fn long_password() {
    roundtrip(&"a".repeat(1000))
}
#[test]
fn case_sensitive() {
    let p = "CaseSensitivePassword123!";
    let hash = hash_password(p).unwrap();
    for bad in [p.to_lowercase(), p.to_uppercase()] {
        assert!(!verify_password(&hash, &bad).unwrap())
    }
}
#[test]
fn unicode_password() {
    roundtrip("пароль123!")
}

// Independent node:crypto scrypt fixtures using the legacy noble parameters.
const EXISTING: &str = "e7c6c267a71783f5e5a66fd2bb7a7156d70e1f3c7c79c127a12ecbea5dfd40f05b701b8b29b628f62c723f1cab9964a0440fa7809197fada4d783d8bdb2b1347";
fn legacy(digest: &str, p: &str) -> bool {
    verify_password(&format!("00112233445566778899aabbccddeeff:{digest}"), p).unwrap()
}
#[test]
fn old_hash() {
    assert!(legacy(EXISTING, "ExistingUser123!"))
}
#[test]
fn old_hash_wrong_password() {
    assert!(!legacy(EXISTING, "WrongPassword!"))
}
#[test]
fn old_unicode() {
    assert!(legacy(
        "655b8df908f5f09fe6d3fbb8a2862d91a3a56fc3a5b9265ebef4e040b42354784510332bf7e4b1f877fc7126e9396d5482efa7e7939fa319cef727b5a7af2a3c",
        "비밀번호🔑密码🔒パスワード"
    ))
}
#[test]
fn old_empty() {
    assert!(legacy(
        "497fd99302c442f6627fee539466649b1d40a6c71680cb681c10927ac69fddbfdfaab89fc61bc62faaa91b5099235a7e64362d00e1134a19ce7d03507e9178fa",
        ""
    ))
}
#[test]
fn old_long() {
    assert!(legacy(
        "720831a01b59e1acf00c67702325d07ee3a290d1e6e5181caeb4c495e590f85532b17bb098d6163db185eb9b1dba81854a3ee03dbaae1c72bee10654afbc1cea",
        &"x".repeat(10000)
    ))
}
#[test]
fn nfkc() {
    assert!(legacy(EXISTING, "ＥxistingUser123!"));
    assert!(verify_test_password(&hash_test_password("ﬁ"), "fi"));
    assert_eq!(
        hash_test_password("abc"),
        "$test$sha256$ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(!verify_test_password(&hash_test_password("abc"), "bad"));
}
#[test]
fn malformed() {
    for hash in [
        "",
        ":",
        "abc",
        "123:abc",
        "not:a:hash",
        "x:",
        "$test$sha256$abcdef",
    ] {
        assert!(!verify_password(hash, "").unwrap_or(false))
    }
}
