//! 登録の項目名の一覧の試験（TASK-296 1/8。`OCL-3`・`CLM-9`）。結合試験から移した（module が crate 内のため）。
//! 期待は実装から導かず、試験側のリテラルで持つ。

use super::CLIENT_REGISTRATION_ITEM_NAMES;

const EXPECTED: [&str; 19] = [
    "client_id",
    "client_type",
    "redirect_uris",
    "default_scopes",
    "grantable_scopes",
    "token_lifetime_secs",
    "declared_max_lifetime_secs",
    "dpop_required",
    "backchannel_logout_uri",
    "id_token_alg",
    "token_endpoint_auth_method",
    "verification_keys",
    "client_secret_hash",
    "sector_identifier",
    "first_party_rp",
    "introspect_audiences",
    "client_name",
    "stateless_verification_only",
    "allow_post",
];

#[test]
fn item_names_match_the_documented_list_in_order() {
    assert_eq!(CLIENT_REGISTRATION_ITEM_NAMES, EXPECTED.as_slice());
}

#[test]
fn item_names_have_no_duplicates() {
    let mut v: Vec<&str> = CLIENT_REGISTRATION_ITEM_NAMES.to_vec();
    v.sort_unstable();
    v.dedup();
    assert_eq!(v.len(), CLIENT_REGISTRATION_ITEM_NAMES.len());
}

/// `sub`・`sid` の単位を切り替える項目が無い（`OCL-3`・`CLM-9`）。
#[test]
fn no_item_switches_sub_or_sid_unit() {
    for name in CLIENT_REGISTRATION_ITEM_NAMES {
        assert!(!matches!(*name, "subject_type" | "sub" | "sid"), "{name}");
        for bad in ["sub_", "sid_", "subject", "pairwise"] {
            assert!(!name.contains(bad), "{name} contains {bad}");
        }
    }
}
