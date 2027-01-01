//! `webauthn-rs` 0.5.5 の登録の既定の options が、`PKEY-4` の実測と同じかを見る（#8328）。
//!
//! 見るのはライブラリの既定の値（`PKEY-4` の確定の範囲）で、登録の既定の要求（`PKEY-45` の `residentKey`）ではない。
//! ブラウザ・実機では流していない。

use serde_json::json;
use webauthn_rs::WebauthnBuilder;
use webauthn_rs::prelude::{Url, Uuid};

#[test]
fn pkey_4_default_registration_options_match_measurement() {
    let origin = Url::parse("https://rp.example.test").expect("origin");
    let webauthn = WebauthnBuilder::new("rp.example.test", &origin)
        .expect("builder")
        .build()
        .expect("webauthn");
    let (challenge, _state) = webauthn
        .start_passkey_registration(Uuid::nil(), "user", "User", None)
        .expect("start");
    let response = serde_json::to_value(&challenge).expect("serialize");
    let options = &response["publicKey"];

    let selection = &options["authenticatorSelection"];
    assert_eq!(selection["userVerification"], json!("required"));
    assert_eq!(selection["residentKey"], json!("discouraged"));
    assert_eq!(selection["requireResidentKey"], json!(false));
    assert_eq!(options["attestation"], json!("none"));
    assert_eq!(
        options["pubKeyCredParams"],
        json!([
            { "type": "public-key", "alg": -7 },
            { "type": "public-key", "alg": -257 },
        ])
    );
}
