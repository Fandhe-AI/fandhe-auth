//! 標準の scope（`profile`・`email`・`address`・`phone`）が要求するクレーム名の集合と判定（CLM-24・D-2026-10-17-18）。
//!
//! 本体は個人情報を持たない。本人トークンと ID トークンの組み立てで、これらの名前を載せる経路を fail-closed で拒否する。
//! 名前は OIDC Core 1.0 の 5.4 節〔資料〕に拠る。scope からクレームへの対応表（拡張点。CLM-25）は `scope_claim_map`（TASK-343 3/6）。
//! この型があっても CLM-24 を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（LIB-15）。
//! 既定 scope の認可コードのフローを通す〔モック〕の試験は `default_scope_flow_tests`（TASK-343 2/6・#495）。

/// 標準の scope が要求するクレーム名。`profile` 14・`email` 2・`address` 1・`phone` 2。
pub(crate) const STANDARD_SCOPE_CLAIM_NAMES: [&str; 19] = [
    "name",
    "family_name",
    "given_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "updated_at",
    "email",
    "email_verified",
    "address",
    "phone_number",
    "phone_number_verified",
];

fn matches_standard(name: &str) -> bool {
    STANDARD_SCOPE_CLAIM_NAMES
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s))
}

/// 標準の scope のクレーム名に当たるか（CLM-24）。大文字小文字を区別せず、名前の全体と最後の `/` より後ろの両方を見る（安全側の追加。CLM-3 と同じ形）。
/// 完全一致だけで、前方一致は使わない。
pub(crate) fn is_standard_scope_claim_name(name: &str) -> bool {
    matches_standard(name)
        || name
            .rsplit_once('/')
            .is_some_and(|(_, tail)| matches_standard(tail))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(in crate::access_claims) mod default_scope_flow_tests;
