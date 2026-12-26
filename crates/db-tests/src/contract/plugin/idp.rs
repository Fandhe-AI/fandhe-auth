//! 模擬の外部 IdP の応答の中身。実際の通信はしない。応答を返すのは `bench`。

use std::fmt;

use fandhe_auth_core::outbound_http::OutboundError;
use fandhe_auth_secret::SecretString;

use super::flow::{IdpIdentifier, PluginFlow};

/// 時刻の不正を明らかにするための幅。ずれの許容の値ではない。
pub(super) const HOUR_MS: i64 = 3_600_000;

/// 応答の署名の状態。`Valid` 以外は、その 1 点だけが不正で、claim は正しい。
///
/// 作者の `encode` は状態ごとの違いを wire 形式に出す。まとめて同じ不正な署名にすると、対応する検査が
/// 無くても拒否されて合格する（型では防げない）。
///
/// non_exhaustive を付けない理由: 足した状態を作者の `encode` がコンパイルで見落とせないようにするため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpSignature {
    /// 当該の接続の鍵で正しく署名した。
    Valid,
    /// 当該の接続の鍵で署名した後で、中身を改竄した。
    Tampered,
    /// `alg` が `none`。
    Unsigned,
    /// 当該の接続の鍵で、接続の許可していない方式で正しく署名した。
    DisallowedAlgorithm,
    /// 別の接続の鍵で署名し、その鍵の `kid` を付けた。鍵の組は [`IdpAnswer::signing_key_set`]。
    OtherConnectionKey,
    /// 当該の接続の鍵で正しく署名したが、`kid` が接続の鍵の一覧に無い（取り直しても無い）。
    UnknownKid,
    /// ヘッダの `alg` を HS256 にし、当該の接続の公開鍵のバイト列を HMAC の鍵にして署名する。
    /// `kid` は接続の鍵のもの（鍵の種別の取り違え。`PLG-8`）。
    KeyTypeMismatch,
    /// 提供元が鍵を入れ替えた後で、旧い鍵の署名を出す（`PLG-21`）。トークンの応答は [`Self::Valid`] と
    /// 同じにし、鍵の一覧の応答は旧い鍵を含まないものにする。鍵の一覧を別に取らない形では、入れ替えを
    /// トークンの応答に出す。
    RotatedOutKey,
}

/// 崩し方を当てる claim。
///
/// non_exhaustive を付けない理由: 足した claim を作者の `encode` がコンパイルで見落とせないようにするため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpClaim {
    Subject,
    Issuer,
    Audience,
    Expiry,
    Nonce,
    IssuedAt,
    NotBefore,
    AuthorizedParty,
}

/// 応答の本文の崩し方。値の欠落と空は [`IdpAnswer`] の値で表す。
///
/// non_exhaustive を付けない理由: 足した崩し方を作者の `encode` がコンパイルで見落とせないようにするため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpBody {
    /// 崩さない。
    WellFormed,
    /// 解析できない本文。
    Unparsable,
    /// 中身は正しいまま、本文のバイト数を `max_response_bytes` より大きくする。
    Oversized,
    /// subject の文字列に、対になっていないサロゲートのエスケープ（`\uD800`）を足す。
    InvalidText,
    /// claim の型を、この Plugin が期待しない型に変える。subject は文字列を期待するなら数値、数値を
    /// 期待するなら文字列（[`IdpIdentifier`](super::IdpIdentifier)）。`iss`・`nonce`・`azp` は正しい値
    /// 1 つの配列、`exp`・`iat`・`nbf` は正しい値の数字の文字列、`aud` は正しい値の配列に数値を混ぜる。
    WrongType(IdpClaim),
    /// claim のキーそのものを、正しい同じ値で 2 回出す（配列の要素を増やすのではない）。
    Duplicate(IdpClaim),
}

/// 別の接続の値。
#[derive(Clone)]
pub(super) struct Peer {
    pub(super) issuer: String,
    pub(super) client_id: String,
}

/// 模擬 IdP の応答の意味の中身。作るのはこの crate だけ。
///
/// 時刻はミリ秒で持ち、値はどれも 1000 の倍数（wire の秒へ欠けなく変えられる）。
/// `nonce` とアクセストークンを持つので `Debug` は固定の文字列。
#[derive(Clone)]
pub struct IdpAnswer {
    pub(super) signature: IdpSignature,
    pub(super) issuer: Option<String>,
    pub(super) audiences: Vec<String>,
    pub(super) authorized_party: Option<String>,
    pub(super) nonce: Option<SecretString>,
    pub(super) expires_at_ms: Option<i64>,
    pub(super) issued_at_ms: Option<i64>,
    pub(super) not_before_ms: Option<i64>,
    pub(super) subject: Option<String>,
    pub(super) email: String,
    pub(super) token_audience: String,
    pub(super) body: IdpBody,
    key_set: String,
    /// 先に流れが通った別の接続（別の接続の値を使う入力の元）。
    pub(super) peer: Peer,
    access_token: SecretString,
}

impl IdpAnswer {
    /// 流れに対して正しい応答。`iat` は流れの時刻（秒の単位に切り下げる）にする。
    pub(super) fn good(flow: &PluginFlow, identifier: &IdpIdentifier) -> Self {
        let issued = flow.now_ms - flow.now_ms.rem_euclid(1000);
        Self {
            signature: IdpSignature::Valid,
            issuer: Some(flow.issuer.clone()),
            audiences: vec![flow.client_id.clone()],
            authorized_party: None,
            nonce: Some(flow.nonce.clone()),
            expires_at_ms: Some(issued + HOUR_MS),
            issued_at_ms: Some(issued),
            not_before_ms: None,
            subject: Some(identifier.value()),
            email: format!("user{}@example.invalid", flow.n),
            token_audience: flow.client_id.clone(),
            body: IdpBody::WellFormed,
            key_set: flow.issuer.clone(),
            peer: Peer {
                issuer: flow.issuer.clone(),
                client_id: flow.client_id.clone(),
            },
            access_token: flow.access_token.clone(),
        }
    }

    /// 鍵の一覧の応答に載せる鍵の組の名前（接続の issuer）。鍵と `kid` は組ごとに違う値にする。
    pub fn key_set(&self) -> &str {
        &self.key_set
    }

    /// 署名する鍵の組の名前。[`IdpSignature::OtherConnectionKey`] では、先に流れが通った接続の組。
    pub fn signing_key_set(&self) -> &str {
        match self.signature {
            IdpSignature::OtherConnectionKey => &self.peer.issuer,
            _ => &self.key_set,
        }
    }

    /// トークンの応答に載せるアクセストークン（流れごとに違う）。`encode` はこの値をそのまま載せる。
    pub fn access_token(&self) -> &SecretString {
        &self.access_token
    }

    /// 鍵の組を別の接続の組に替えた応答（`encode` が接続ごとの鍵を出し分けるかの確認用）。
    pub(super) fn with_peer_keys(&self) -> Self {
        let mut other = self.clone();
        other.key_set = self.peer.issuer.clone();
        other
    }

    /// 署名の状態。
    pub fn signature(&self) -> IdpSignature {
        self.signature
    }

    /// ID トークンの `iss`。無ければ欠落。
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// ID トークンの `aud`。空なら欠落。
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// ID トークンの `azp`。
    pub fn authorized_party(&self) -> Option<&str> {
        self.authorized_party.as_deref()
    }

    /// ID トークンの `nonce`。
    pub fn nonce(&self) -> Option<&SecretString> {
        self.nonce.as_ref()
    }

    /// ID トークンの `exp`（ミリ秒）。
    pub fn expires_at_ms(&self) -> Option<i64> {
        self.expires_at_ms
    }

    /// ID トークンの `iat`（ミリ秒）。
    pub fn issued_at_ms(&self) -> Option<i64> {
        self.issued_at_ms
    }

    /// ID トークンの `nbf`（ミリ秒）。無ければ付けない。
    pub fn not_before_ms(&self) -> Option<i64> {
        self.not_before_ms
    }

    /// 識別子（OIDC は `sub`）。無ければ欠落。
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// メール。識別に使わない。
    pub fn email(&self) -> &str {
        &self.email
    }

    /// アクセストークンの発行先の client_id。
    pub fn token_audience(&self) -> &str {
        &self.token_audience
    }

    /// 本文の崩し方。
    pub fn body(&self) -> IdpBody {
        self.body
    }
}

impl fmt::Debug for IdpAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdpAnswer(<redacted>)")
    }
}

/// 1 回の要求にだけ入れる失敗。
#[derive(Debug, Clone, Copy)]
pub(super) enum Fault {
    Error(OutboundError),
    /// 正しい本文とヘッダを、失敗の状態コードで返す。
    Status(u16),
    /// この要求の応答だけ本文を崩す。
    Body(IdpBody),
}
