//! OIDC の再認証の要求の引数（`PLG-39` の OIDC の部分。TASK-746 2/6）。
//!
//! 役割: core の印（[`ReauthRequirement`]）から、認可要求に付ける `prompt` と `max_age` を決める。
//! step-up では `prompt=login` を必ず付け、外す設定・引数・feature は置かない（`DPOL-30`〜`DPOL-32`）。
//! step-up でなければ何も付けない。
//!
//! `max_age` は呼び出し元が渡した値だけを載せる（秒に切り捨て＝短くなる厳しい側）。既定値は置かない。
//! 値は既存の再認証の規則（`SESS-13`〜`SESS-15`）から組込み先が設定で渡すもので、要求（ブラウザの入力）からは取らない。
//!
//! 未決: `prompt=login` と `max_age` の送り方（論点 C）は人が決める。ここは〔提案〕。名前は仮称。
//! `PLG-39` は検討中のままで、この module があることは満たしたことを意味しない（`ACPT-7`）。

use core::time::Duration;

use fandhe_auth_core::external_login::ReauthRequirement;

// この値は `authorization_request` が認可要求の引数に入れる。
// TODO(TASK-739): 引数の組を URL の文字列にする段は未実装（#7757 の残り）。URL のエンコードはその段で行う。

/// 認可要求に付ける再認証の引数。欄は非公開で、作る口は [`reauth_params`] だけ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcReauthParams {
    prompt_login: bool,
    max_age_secs: Option<u64>,
}

impl OidcReauthParams {
    /// `prompt` の値。`login` か、付けない（`None`）かのどちらか。
    #[must_use]
    pub fn prompt(&self) -> Option<&'static str> {
        self.prompt_login.then_some("login")
    }

    /// `max_age`（秒）。
    #[must_use]
    pub fn max_age_secs(&self) -> Option<u64> {
        self.max_age_secs
    }

    /// 付ける引数の組。順序は `prompt`、`max_age` で固定。要求しないなら空。
    #[must_use]
    pub fn query_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(p) = self.prompt() {
            pairs.push(("prompt", p.to_owned()));
        }
        if let Some(s) = self.max_age_secs {
            pairs.push(("max_age", s.to_string()));
        }
        pairs
    }
}

/// 再認証の印から OIDC の引数を決める。要求しないときは `max_age` を渡されても載せない。
#[must_use]
pub fn reauth_params(
    requirement: ReauthRequirement,
    max_age: Option<Duration>,
) -> OidcReauthParams {
    if requirement.is_required() {
        OidcReauthParams {
            prompt_login: true,
            max_age_secs: max_age.map(|d| d.as_secs()),
        }
    } else {
        OidcReauthParams {
            prompt_login: false,
            max_age_secs: None,
        }
    }
}
