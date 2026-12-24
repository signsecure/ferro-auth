use crate::constant_time_equal;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub(crate) fn mac256(value: &[u8], secret: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(value);
    mac.finalize().into_bytes().into()
}

pub fn make_signature(value: &str, secret: &[u8]) -> String {
    STANDARD.encode(mac256(value.as_bytes(), secret))
}
pub fn sign_hmac_base64url_nopad(value: &str, secret: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(mac256(value.as_bytes(), secret))
}
pub fn verify_hmac_base64url_nopad(value: &str, secret: &[u8], signature: &str) -> bool {
    constant_time_equal(
        sign_hmac_base64url_nopad(value, secret).as_bytes(),
        signature.as_bytes(),
    )
}
