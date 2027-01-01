//! 本人トークン（アクセストークン）の 9 クレームを組み立てる型（CLM-1・SIGN-11）。
//!
//! 9 つ全てを必須で持ち、空の `sub` を受け付けない（CLM-1）。`sub` 以外の空の文字列（`jti` を含む）と空の `aud` の拒否は安全側の追加。
//! `iss` は呼び出し側から受け、固定値を置かない（DPOL-48）。時刻は引数で受け、時計を読まない（DPOL-3）。
//! 認証のクレーム `auth_time`・`acr`・`amr` と認証イベント ID を常に持つ（CLM-2。#447）。ID トークンへ渡す 3 つは同じ発行から取り出す。
//! 型と（名前, 値）の列挙までで、値の持ち主は `acr`=TASK-341・`amr`=TASK-342・イベント ID の導出=TASK-337・名前の最終=TASK-346。
//! 閉じた集合で、組み立てで禁止パターンに当たる名前を拒否する（CLM-3）。大文字小文字の無視と最後の `/` の後ろへの適用は安全側の追加。
//! 欠けた入力の拒否は `draft` が持つ（CLM-29。#449）。
//! `jti` の生成器は `jti` が持つ（#450）。形の規則と上限の残りは #3707・#3708。
//! `sub` の導出部品は `sub`（TASK-330 2/8。#472）。形式条件の検査は `sub::format`（3/8。#473）。3×1,000 件の発行の試験は `sub::issuance_tests`（4/8。#474）。ログインをまたいだ安定性の試験は `sub::stability_tests`（5/8。#475）。
//! JSON への直列化は `payload`（#452）。範囲外: 署名への接続、ID トークンの他のクレーム（OPRV-38）。
//! `sid` の導出部品は `sid`（TASK-335 1/6。#487）。`sub`・`sid` の鍵の入れ替え・喪失の部品の段の試験は `key_rotation_tests`。
//! 3 クライアント × 1,000 件の発行の試験は `bulk_issuance_tests`（〔モック〕。#451）。
//! 標準の scope のクレーム名を載せない検査は `standard_claims`（CLM-24。TASK-343 1/6。#494）。
//! scope からクレームへの対応表（設定の形。CLM-25）は `scope_claim_map`（TASK-343 3/6。#496）。試験用の差し込み口は 4/6（#497）、付与済み scope からの選び出しと試験は 5/6（#498）。本番の既定（空の表）での試験は 6/6（#499）。
//! この型があっても CLM-1 を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（LIB-15）。

use core::fmt;

use standard_claims::is_standard_scope_claim_name;

/// 本人トークンの 9 クレームの名前。`CLM-1` の並び。
pub(crate) const ACCESS_TOKEN_CLAIM_NAMES: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "jti",
    "sid",
    "client_id",
    "scope",
];

/// 認証のクレームの名前。`CLM-2` の並びで、アクセストークンと ID トークンが共有する。
pub(crate) const AUTHN_CLAIM_NAMES: [&str; 3] = ["auth_time", "acr", "amr"];

/// 認証イベント ID のクレーム名の `<iss>` に続く部分（CLM-17・D-2026-10-23-9）。名前は `iss` から組み立てる。
// TODO(TASK-346): クレーム名の最終の文字列の当てはめ。TASK-337 が名前の定数を持つ。
pub(crate) const AUTH_EVENT_ID_CLAIM_PATH: &str = "/claims/auth_event_id";

/// 本人トークンに載せない名前のパターン（CLM-3）。
pub(crate) enum ForbiddenClaimPattern {
    Exact(&'static str),
    Prefix(&'static str),
}

/// 禁止クレームのパターン。`CLM-3` の並びで、`act*`・`group*` にはまとめない。
pub(crate) const FORBIDDEN_CLAIM_PATTERNS: [ForbiddenClaimPattern; 11] = [
    ForbiddenClaimPattern::Exact("act"),
    ForbiddenClaimPattern::Prefix("act_"),
    ForbiddenClaimPattern::Prefix("account"),
    ForbiddenClaimPattern::Prefix("org"),
    ForbiddenClaimPattern::Prefix("member"),
    ForbiddenClaimPattern::Prefix("consent"),
    ForbiddenClaimPattern::Prefix("tenant"),
    ForbiddenClaimPattern::Prefix("workspace"),
    ForbiddenClaimPattern::Prefix("role"),
    ForbiddenClaimPattern::Exact("group"),
    ForbiddenClaimPattern::Exact("groups"),
];

fn matches_forbidden(name: &str) -> bool {
    FORBIDDEN_CLAIM_PATTERNS.iter().any(|p| match p {
        ForbiddenClaimPattern::Exact(e) => name.eq_ignore_ascii_case(e),
        ForbiddenClaimPattern::Prefix(x) => name
            .as_bytes()
            .get(..x.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(x.as_bytes())),
    })
}

/// 禁止パターンに当たる名前か（CLM-3）。大文字小文字を区別せず、名前の全体と最後の `/` より後ろの両方を見る（安全側の追加）。
pub(crate) fn is_forbidden_claim_name(name: &str) -> bool {
    matches_forbidden(name)
        || name
            .rsplit_once('/')
            .is_some_and(|(_, tail)| matches_forbidden(tail))
}

/// 組み立てに失敗した。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClaimsBuildError;

impl fmt::Debug for ClaimsBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimsBuildError")
    }
}

/// `AccessTokenClaims::new` に渡す 9 つの値。位置引数の取り違えを避けるため名前付きにする。
pub(crate) struct AccessTokenClaimParts<'a> {
    pub(crate) iss: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) aud: &'a [&'a str],
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    // TODO(#3707): 呼び出し側の任意の文字列をまだ受ける。発行の口を new_access_jti だけにするのは TASK-328。
    pub(crate) jti: &'a str,
    pub(crate) sid: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) scope: &'a str,
    /// 秒の NumericDate。ms からの変換は呼び出し側が行う。
    pub(crate) auth_time: u64,
    pub(crate) acr: &'a str,
    pub(crate) amr: &'a [&'a str],
    /// sector ごとに導いた値（TASK-337）。内部の認証イベント ID を渡さない（AAUD-42）。
    pub(crate) auth_event_id: &'a str,
}

/// `AuthnClaims::new` に渡す 3 つの値。
pub(crate) struct AuthnClaimParts<'a> {
    pub(crate) auth_time: u64,
    pub(crate) acr: &'a str,
    pub(crate) amr: &'a [&'a str],
}

/// `auth_time`・`acr`・`amr`。アクセストークンと ID トークンで共有する（CLM-2）。値は `Debug` に出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AuthnClaims {
    auth_time: u64,
    acr: String,
    amr: Vec<String>,
}

impl fmt::Debug for AuthnClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthnClaims(..)")
    }
}

impl AuthnClaims {
    /// 空の `acr`・空の `amr`・空の要素を拒否する（安全側の追加）。値の形・`auth_time` と `iat` の関係は検めない。
    // TODO(#2359): CLM-23（復旧コードの認証では amr を載せない）と CLM-2（常に持つ）の食い違いは人が決める。それまで必須で空不可。
    pub(crate) fn new(parts: AuthnClaimParts<'_>) -> Result<Self, ClaimsBuildError> {
        if parts.acr.is_empty() || parts.amr.is_empty() || parts.amr.iter().any(|a| a.is_empty()) {
            return Err(ClaimsBuildError);
        }
        Ok(Self {
            auth_time: parts.auth_time,
            acr: parts.acr.to_owned(),
            amr: parts.amr.iter().map(|a| (*a).to_owned()).collect(),
        })
    }

    pub(crate) fn auth_time(&self) -> u64 {
        self.auth_time
    }

    pub(crate) fn acr(&self) -> &str {
        &self.acr
    }

    pub(crate) fn amr(&self) -> &[String] {
        &self.amr
    }

    /// `AUTHN_CLAIM_NAMES` と同じ順序の（名前, 値）。
    pub(crate) fn members(&self) -> [(&'static str, ClaimValue<'_>); 3] {
        [
            ("auth_time", ClaimValue::Int(self.auth_time)),
            ("acr", ClaimValue::Str(&self.acr)),
            ("amr", ClaimValue::StrList(&self.amr)),
        ]
    }
}

impl fmt::Debug for AccessTokenClaimParts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenClaimParts(..)")
    }
}

/// クレームの値の借用。値は `Debug` に出さない（SECR-11・SECR-23。`members()` 経由でも出ない）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimValue<'a> {
    Str(&'a str),
    Int(u64),
    StrList(&'a [String]),
}

impl fmt::Debug for ClaimValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimValue(..)")
    }
}

/// 9 クレームと認証のクレームが全て揃った本人トークンの内容。値は `Debug` に出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AccessTokenClaims {
    iss: String,
    sub: String,
    aud: Vec<String>,
    iat: u64,
    exp: u64,
    jti: String,
    sid: String,
    client_id: String,
    scope: String,
    authn: AuthnClaims,
    auth_event_id: String,
    auth_event_id_claim_name: String,
}

impl fmt::Debug for AccessTokenClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenClaims(..)")
    }
}

impl AccessTokenClaims {
    /// 全てを検めて組み立てる。文字列が空、`aud` が空または空の要素を含むときは拒否する。
    /// 認証のクレームが空のとき、`iss` が `/` で終わるとき（名前に `//` を生じさせない。CLM-17）も拒否する。
    /// 組み立てた 13 の名前のどれかが禁止パターンに当たるとき（`iss` 由来の名前を含む）も拒否する（CLM-3）。
    /// 標準の scope のクレーム名（`email` など）に当たる名前も拒否する（CLM-24）。
    /// 長さ・文字種・形は検めない（別の TASK の担当）。
    pub(crate) fn new(parts: AccessTokenClaimParts<'_>) -> Result<Self, ClaimsBuildError> {
        let strings = [
            parts.iss,
            parts.sub,
            parts.jti,
            parts.sid,
            parts.client_id,
            parts.scope,
            parts.auth_event_id,
        ];
        if strings.iter().any(|s| s.is_empty())
            || parts.iss.ends_with('/')
            || parts.aud.is_empty()
            || parts.aud.iter().any(|a| a.is_empty())
        {
            return Err(ClaimsBuildError);
        }
        let authn = AuthnClaims::new(AuthnClaimParts {
            auth_time: parts.auth_time,
            acr: parts.acr,
            amr: parts.amr,
        })?;
        let claims = Self {
            auth_event_id_claim_name: format!("{}{AUTH_EVENT_ID_CLAIM_PATH}", parts.iss),
            auth_event_id: parts.auth_event_id.to_owned(),
            authn,
            iss: parts.iss.to_owned(),
            sub: parts.sub.to_owned(),
            aud: parts.aud.iter().map(|a| (*a).to_owned()).collect(),
            iat: parts.iat,
            exp: parts.exp,
            jti: parts.jti.to_owned(),
            sid: parts.sid.to_owned(),
            client_id: parts.client_id.to_owned(),
            scope: parts.scope.to_owned(),
        };
        if claims
            .claim_names()
            .into_iter()
            .any(|n| is_forbidden_claim_name(n) || is_standard_scope_claim_name(n))
        {
            return Err(ClaimsBuildError);
        }
        Ok(claims)
    }

    /// 載せる 13 の名前。`members()` の 9 つと `additional_members()` の 4 つを同じ順で並べる（CLM-2）。
    pub(crate) fn claim_names(&self) -> [&str; 13] {
        let m = self.members();
        let a = self.additional_members();
        [
            m[0].0, m[1].0, m[2].0, m[3].0, m[4].0, m[5].0, m[6].0, m[7].0, m[8].0, a[0].0, a[1].0,
            a[2].0, a[3].0,
        ]
    }

    pub(crate) fn iss(&self) -> &str {
        &self.iss
    }

    pub(crate) fn sub(&self) -> &str {
        &self.sub
    }

    pub(crate) fn aud(&self) -> &[String] {
        &self.aud
    }

    pub(crate) fn iat(&self) -> u64 {
        self.iat
    }

    pub(crate) fn exp(&self) -> u64 {
        self.exp
    }

    pub(crate) fn jti(&self) -> &str {
        &self.jti
    }

    pub(crate) fn sid(&self) -> &str {
        &self.sid
    }

    pub(crate) fn client_id(&self) -> &str {
        &self.client_id
    }

    pub(crate) fn scope(&self) -> &str {
        &self.scope
    }

    pub(crate) fn authn(&self) -> &AuthnClaims {
        &self.authn
    }

    pub(crate) fn auth_event_id(&self) -> &str {
        &self.auth_event_id
    }

    pub(crate) fn auth_event_id_claim_name(&self) -> &str {
        &self.auth_event_id_claim_name
    }

    /// 同じ発行の ID トークンに載せる 3 つ（CLM-2）。他のクレームと署名は OPRV-38 の担当。
    pub(crate) fn id_token_authn(&self) -> AuthnClaims {
        self.authn.clone()
    }

    /// 9 つに足す CLM-2 の 4 つ。`auth_time`・`acr`・`amr` と（`<iss>` から組み立てた名前, 認証イベント ID）。
    pub(crate) fn additional_members(&self) -> [(&str, ClaimValue<'_>); 4] {
        let [t, c, a] = self.authn.members();
        [
            t,
            c,
            a,
            (
                &self.auth_event_id_claim_name,
                ClaimValue::Str(&self.auth_event_id),
            ),
        ]
    }

    /// `ACCESS_TOKEN_CLAIM_NAMES` と同じ順序の（名前, 値）。
    pub(crate) fn members(&self) -> [(&'static str, ClaimValue<'_>); 9] {
        [
            ("iss", ClaimValue::Str(&self.iss)),
            ("sub", ClaimValue::Str(&self.sub)),
            ("aud", ClaimValue::StrList(&self.aud)),
            ("iat", ClaimValue::Int(self.iat)),
            ("exp", ClaimValue::Int(self.exp)),
            ("jti", ClaimValue::Str(&self.jti)),
            ("sid", ClaimValue::Str(&self.sid)),
            ("client_id", ClaimValue::Str(&self.client_id)),
            ("scope", ClaimValue::Str(&self.scope)),
        ]
    }
}

pub(crate) mod draft;
pub(crate) mod jti;
pub(crate) mod payload;
pub(crate) mod scope_claim_map;
pub(crate) mod sid;
pub(crate) mod standard_claims;
pub(crate) mod sub;

#[cfg(test)]
mod bulk_issuance_tests;
#[cfg(test)]
mod key_rotation_tests;
#[cfg(test)]
mod tests;
