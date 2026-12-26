//! 長さの段が最悪の形の N_max 件の `logout_token` を通すことの確認（TASK-355 の 5/6。`SIGN-16` の関連・`RVPG-16`・`OCL-41`）。
//! 上限は呼び出し側の値で、段は上限以外の隠れた上限を持たない。長さだけを持つ文字列で確かめ、解析はしない。
//! 通っても確定にしない（ACPT-7）。人のレビュー（`TASK-83`）の代わりにならない。

use super::*;

/// 最悪の形の RS256 のトークンの長さ。core の `logout_token_length_tests` の同名の値と揃える（どちらかを変えるときは両方を直す）。
const WORST_LOGOUT_LEN_RS256: usize = 65_393;
/// PoC-5 の検証部の既定の長さの上限（対照用。要件の値ではない）。
const POC5_DEFAULT_LIMIT: usize = 8192;
/// 最悪の形の各部の base64url の長さ（ヘッダ・ペイロード・署名）。
const PARTS: [usize; 3] = [115, 64_764, 512];

fn worst_token() -> PresentedToken {
    let [h, p, s] = PARTS;
    let raw = format!("{}.{}.{}", "h".repeat(h), "p".repeat(p), "s".repeat(s));
    assert_eq!(raw.len(), WORST_LOGOUT_LEN_RS256);
    PresentedToken::new(SecretString::new(&raw))
}

fn logout_policy(max_token_len: usize) -> VerifierPolicy {
    VerifierPolicy::new(
        ExpectedIssuer::new(ISS).unwrap(),
        ExpectedAudience::new(AUD).unwrap(),
        PolicyKind::Logout,
        ALGS.to_vec(),
        max_token_len,
    )
    .unwrap()
}

#[test]
fn shape_accepts_worst_case_logout_token_at_exact_limit_and_above() {
    for limit in [WORST_LOGOUT_LEN_RS256, WORST_LOGOUT_LEN_RS256 * 2] {
        assert!(check_shape(&logout_policy(limit), worst_token()).is_ok());
    }
}

#[test]
fn shape_rejects_worst_case_logout_token_below_limit() {
    for limit in [WORST_LOGOUT_LEN_RS256 - 1, POC5_DEFAULT_LIMIT] {
        assert_eq!(
            check_shape(&logout_policy(limit), worst_token()).unwrap_err(),
            Rejection::TooLong
        );
    }
}
