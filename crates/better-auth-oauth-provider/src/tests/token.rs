//! `token.test.ts`

use serde_json::json;

use crate::token::confirmation_token_type;
use crate::types::Confirmation;

#[test]
fn names_the_type_of_a_token_by_its_confirmation() {
    for malformed in [
        json!("garbage"),
        json!(42),
        json!(["jkt"]),
        json!({ "jkt": "" }),
    ] {
        let confirmation: Option<Confirmation> = serde_json::from_value(malformed).ok();
        assert_eq!(confirmation_token_type(confirmation.as_ref()), "Bearer");
    }
    let bound: Confirmation = serde_json::from_value(json!({ "jkt": "thumbprint" })).unwrap();
    assert_eq!(confirmation_token_type(Some(&bound)), "DPoP");
    assert_eq!(confirmation_token_type(None), "Bearer");
}
