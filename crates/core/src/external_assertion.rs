//! 外部ログインの検証結果の型（仮称 `ExternalAssertion`）の骨組み。
//!
//! 役割: Plugin が外部の認証（OIDC・OAuth・SAML）の検証を終えた結果として、本体へ返す型。本体が受け入れる結果は
//! この型だけで、生の ID トークン・userinfo の JSON・外部のトークンを受ける公開の口を置かない（`PLG-11`・`PLG-12`）。
//! 作る側は Plugin、照合する側は本体（`PLG-43`）。根拠は `PLG-11`（接続 ID・issuer・subject・認証根拠が必須）・
//! `PLG-13`（認証根拠の種別は必須で、OIDC・OAuth・SAML を区別できる）・`PLG-22`（同一プロセスの Plugin は信頼済みコードで、
//! この封じは誤りを防ぐためのもの。悪意のあるコードからの隔離ではない）・`D-2026-11-21-9`。
//!
//! 境界: I/O・時刻・乱数・ログを持たない（`DPOL-1`）。依存を足さない。検証を外す feature・環境変数を置かない
//! （`DPOL-28`・`DPOL-30`〜`DPOL-32`）。暫定の公開コンストラクタを置かない件そのものは、spec の根拠なし（この repo の方針）。
//!
//! 状態: 名前・置き場はすべて仮称・〔提案〕で、人の確認待ちである（ACPT-7）。この module があることは `PLG-11` を満たしたことを
//! 意味しない。subject の出所の値の集合は `plugin_registry::SubjectSource` に置く（`D-2026-12-19-4` の (3)(c)）。
//!
//! 検証前の値: `UntrustedExternalInput`（`untrusted` module。`PLG-12`）が持つ。
//!
//! やらないこと（受け先）:
//! - 根拠の中身は `verified_evidence`、照合は `external_login::evidence_match`。「不明」の欄と公開の口: `TASK-743`
//! - subject の安定性の検査: 記述子の出所の宣言を登録で検査する（`plugin_registry`。`PLG-15`）
//! - 正の試験は assembly_tests（#5400）、負の試験は `tests/external_assertion_negative.rs`（#5401）。fuzz は `crates/trial-deps/fuzz/fuzz_targets/` の 2 本（#5402）、秘密値の走査は secrecy_tests（#5403）。使い方の文書は `docs/records/task-732-usage.md`
//!
//! 外から作れないことは次で確かめる。`compile_fail` は別の誤りでも合格になるため、同じ import の合格の例を先に置く（陽性対照）。
//! ```
//! // 陽性対照: 公開の型は名指しでき、newtype は作れる
//! use fandhe_auth_core::external_assertion::{
//!     AssertionIssuer, AuthEvidence, ConnectionId, EvidenceKind, ExternalAssertion,
//!     ExternalSubject, VerificationScope,
//! };
//! let _ = ConnectionId::new("c").unwrap();
//! let _ = AuthEvidence::new(EvidenceKind::Oidc);
//! let _ = AssertionIssuer::new("issuer").unwrap();
//! let _ = ExternalSubject::new("subject").unwrap();
//! let _ = EvidenceKind::Oidc;
//! fn _names(_: Option<ExternalAssertion>, _: Option<&VerificationScope>) {}
//! ```
//! 欄は読めない（欄が非公開）。取得のメソッドは使える（陽性対照）。
//! - stable の rustdoc は誤り番号（`E0616` など）を照合せず、別の誤りで落ちても合格になる。
//! - 欄の名前を変えたら、下の例も直す（直さないと「欄が無い」で落ちて合格のままになる）。
//! - `call` の欄を読む 2 例は、型 `CallMark` が非公開なので、欄を公開しても落ち続ける。欄の公開の検知には数えない。
//! ```
//! use fandhe_auth_core::external_assertion::ExternalAssertion;
//! fn read(a: &ExternalAssertion) {
//!     let _ = (a.connection_id(), a.issuer(), a.subject(), a.evidence());
//! }
//! ```
//! ```compile_fail,E0616
//! // PLG-11: 欄 `connection_id` は非公開
//! fn read(a: &fandhe_auth_core::external_assertion::ExternalAssertion) {
//!     let _ = &a.connection_id;
//! }
//! ```
//! ```compile_fail,E0616
//! // PLG-11: 欄 `issuer` は非公開
//! fn read(a: &fandhe_auth_core::external_assertion::ExternalAssertion) {
//!     let _ = &a.issuer;
//! }
//! ```
//! ```compile_fail,E0616
//! // PLG-11: 欄 `subject` は非公開
//! fn read(a: &fandhe_auth_core::external_assertion::ExternalAssertion) {
//!     let _ = &a.subject;
//! }
//! ```
//! ```compile_fail,E0616
//! // PLG-11: 欄 `evidence` は非公開
//! fn read(a: &fandhe_auth_core::external_assertion::ExternalAssertion) {
//!     let _ = &a.evidence;
//! }
//! ```
//! ```compile_fail,E0616
//! // PLG-11: 欄 `call` は非公開
//! fn read(a: &fandhe_auth_core::external_assertion::ExternalAssertion) {
//!     let _ = &a.call;
//! }
//! ```
//! 検証済みの印の型は名指しできる（陽性対照）が、中の欄は読めない:
//! ```
//! fn hold(_: &fandhe_auth_core::external_assertion::VerificationScope) {}
//! ```
//! ```compile_fail,E0616
//! // PLG-11: 検証済みの印の欄は非公開
//! fn read(s: &fandhe_auth_core::external_assertion::VerificationScope) {
//!     let _ = &s.call;
//! }
//! ```
//! 検証済みの印を渡す形でだけ作れる（陽性対照と、印を渡さない形）:
//! ```
//! use fandhe_auth_core::external_assertion::{
//!     AssertionIssuer, AuthEvidence, ConnectionId, EvidenceKind, ExternalAssertion, ExternalSubject,
//! };
//! fn make(scope: &fandhe_auth_core::external_assertion::VerificationScope) {
//!     let _ = ExternalAssertion::new(
//!         scope,
//!         ConnectionId::new("c").unwrap(),
//!         AssertionIssuer::new("i").unwrap(),
//!         ExternalSubject::new("s").unwrap(),
//!         AuthEvidence::new(EvidenceKind::Oidc),
//!     );
//! }
//! ```
//! ```compile_fail,E0061
//! // PLG-11: 検証済みの印なしでは ExternalAssertion::new を呼べない
//! use fandhe_auth_core::external_assertion::{
//!     AssertionIssuer, AuthEvidence, ConnectionId, EvidenceKind, ExternalAssertion, ExternalSubject,
//! };
//! fn make() {
//!     let _ = ExternalAssertion::new(
//!         ConnectionId::new("c").unwrap(),
//!         AssertionIssuer::new("i").unwrap(),
//!         ExternalSubject::new("s").unwrap(),
//!         AuthEvidence::new(EvidenceKind::Oidc),
//!     );
//! }
//! ```
//! ```compile_fail
//! // PLG-11: Default で作れない
//! use fandhe_auth_core::external_assertion::ExternalAssertion;
//! let _ = ExternalAssertion::default();
//! ```
//! ```compile_fail,E0451
//! // PLG-11: 検証済みの印を構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_assertion::VerificationScope;
//! let _ = VerificationScope { call: todo!() };
//! ```
//! ```compile_fail
//! // PLG-11: 検証済みの印を crate の外から作れない
//! use fandhe_auth_core::external_assertion::VerificationScope;
//! let _ = VerificationScope::new();
//! ```
//! ```compile_fail
//! // PLG-11: 検証済みの印を Default で作れない
//! use fandhe_auth_core::external_assertion::VerificationScope;
//! let _ = VerificationScope::default();
//! ```
//! ```compile_fail
//! // PLG-11・PLG-12: 文字列から作れない
//! use fandhe_auth_core::external_assertion::ExternalAssertion;
//! let _ = "token".parse::<ExternalAssertion>();
//! ```

use core::fmt;

use self::verified_evidence::VerifiedEvidence;
use crate::external_login::ConnectionActiveVerified;

#[cfg(test)]
mod assembly_tests;
mod identity_key;
#[cfg(test)]
mod secrecy_tests;
mod untrusted;
pub(crate) mod verified_evidence;
pub use identity_key::ExternalIdentityKey;
pub use untrusted::{UntrustedExternalInput, UntrustedInputKind};

/// 接続 ID。`external_login` の型を再公開し、1 つの型に統一する（`PLG-1`）。
/// 開始時に固定した接続 ID と検証結果の接続 ID を、型変換なしで比べられる。
pub use crate::external_login::ConnectionId;

/// issuer または名前空間（仮称）。空文字だけを拒否し、正規化しない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionIssuer(String);

/// 外部の subject（仮称）。空文字だけを拒否する。
///
/// 中身は検査しない不透明な値で、安定性は記述子の `SubjectSource` の宣言を登録で検査して扱う（`PLG-15`）。
/// 本体は IdP が実際に再割り当てしないかを確かめられない。識別は `ExternalIdentityKey` の 3 つ組だけで、
/// メール・表示名・ログイン名は使わない（`IDLK-1`）。
/// `Debug` は値を出さず固定の印にする（`IDLK-18`・`SECR-23`。subject は個人を指す識別子）。
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalSubject(String);

impl fmt::Debug for ExternalSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalSubject(<redacted>)")
    }
}

/// 値が空で作れなかったことを表す誤り。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmptyValueError;

impl fmt::Display for EmptyValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("value must not be empty")
    }
}

impl core::error::Error for EmptyValueError {}

macro_rules! non_empty_newtype {
    ($name:ident) => {
        impl $name {
            /// 空文字だけを拒否して作る。
            pub fn new(value: impl Into<String>) -> Result<Self, EmptyValueError> {
                let value = value.into();
                if value.is_empty() {
                    return Err(EmptyValueError);
                }
                Ok(Self(value))
            }

            /// 保持している値を返す。
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

non_empty_newtype!(AssertionIssuer);
non_empty_newtype!(ExternalSubject);

/// 認証根拠の種別（`PLG-13`）。「種別が無い」を表す列挙子は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceKind {
    /// OIDC の ID トークンの検証済み。
    Oidc,
    /// OAuth 2.0 の認可による取得。
    OAuth,
    /// SAML の署名を検証した Assertion。
    Saml,
}

/// 認証根拠。種別は必須。方式ごとの根拠は照合前の観測値で、無いものは本体の照合で欠落になる（`PLG-43`）。
/// `Debug` は種別だけを出す。`==` は、`nonce` の観測値を値で比べず、別に作った 2 つを等しくしない。
///
/// TODO(TASK-743): #8018。確かめられないものを「不明」と表す欄を足す。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthEvidence {
    kind: EvidenceKind,
    verified: Option<VerifiedEvidence>,
}

impl fmt::Debug for AuthEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthEvidence")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl AuthEvidence {
    /// 種別から作る。
    #[must_use]
    pub fn new(kind: EvidenceKind) -> Self {
        Self {
            kind,
            verified: None,
        }
    }

    /// 根拠を付けて作る。種別は根拠から導き、食い違いを作れなくする。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no published Plugin entry yet (#8216); only tests call this"
        )
    )]
    pub(crate) fn with_verified(verified: VerifiedEvidence) -> Self {
        Self {
            kind: verified.kind(),
            verified: Some(verified),
        }
    }

    /// 付いている根拠。種別だけの申告は `None`。
    pub(crate) fn verified(&self) -> Option<&VerifiedEvidence> {
        self.verified.as_ref()
    }

    /// 種別を返す。
    #[must_use]
    pub fn kind(&self) -> EvidenceKind {
        self.kind
    }
}

/// Plugin の 1 回の呼び出しを見分ける印（Claude の案）。印 [`VerificationScope`] ごとに新しく作り、結果に写す。
/// 値ではなく確保した場所で比べるので、写しを持つ限り別の呼び出しと一致しない。
#[derive(Clone)]
pub(crate) struct CallMark(std::sync::Arc<()>);

impl CallMark {
    fn new() -> Self {
        Self(std::sync::Arc::new(()))
    }

    /// 同じ呼び出しの印かを見る。
    pub(crate) fn same(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

/// 結果の値の比較には加えない（呼び出しを比べるのは [`CallMark::same`]）。`ExternalAssertion` の比較の導出を
/// 変えないための実装。
impl PartialEq for CallMark {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for CallMark {}

impl fmt::Debug for CallMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallMark")
    }
}

/// 検証済みの印。crate の外からは作れない（`PLG-11`）。
///
/// 本番では、完了の入口（`complete_external_login`）が接続の有効を確かめた印から作る（`PLG-40`）。
/// Plugin への受け渡しは Plugin の trait（#8216）と Plugin の文脈（`TASK-738`）で決まる。
#[derive(Debug)]
pub struct VerificationScope {
    call: CallMark,
}

impl VerificationScope {
    /// 接続が有効だと確かめた印がある流れにだけ作る（`PLG-40`）。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "no production caller until #8217")
    )]
    pub(crate) fn for_active(_active: &ConnectionActiveVerified<'_>) -> Self {
        Self {
            call: CallMark::new(),
        }
    }

    /// 試験専用: `result` を作った呼び出しの印を持つ検証の印。
    #[cfg(test)]
    pub(crate) fn of(result: &ExternalAssertion) -> Self {
        Self {
            call: result.call.clone(),
        }
    }

    /// この印の呼び出し。
    pub(crate) fn call_mark(&self) -> &CallMark {
        &self.call
    }

    /// 試験の準備だけに使う。本番ビルドには無い。
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self {
            call: CallMark::new(),
        }
    }
}

/// Plugin が検証を終えた結果。本体が受け入れる外部ログインの結果はこの型だけ（`PLG-11`）。
///
/// 欄は全て非公開で、必須の 4 項目を欠けられない。`Default`・`Deserialize`・文字列からの変換は持たない。
///
/// `Debug` は認証根拠の種別だけを出す。subject は `IDLK-18` により出さない。issuer・接続 ID を
/// 出してよいかは規約に無いため、伏せる側に倒した（決まったら見直す）。
/// `==` の `nonce` の扱いは [`AuthEvidence`] と同じ。
///
/// TODO(TASK-756): 属性（メールなど。識別にも連結にも使わない）を足す。
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalAssertion {
    connection_id: ConnectionId,
    issuer: AssertionIssuer,
    subject: ExternalSubject,
    evidence: AuthEvidence,
    /// 作るのに使った印の呼び出し。結果の値ではないので、`==` では常に等しく、`Debug` に含めない。
    call: CallMark,
}

impl fmt::Debug for ExternalAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAssertion")
            .field("connection_id", &format_args!("<redacted>"))
            .field("issuer", &format_args!("<redacted>"))
            .field("subject", &format_args!("<redacted>"))
            .field("evidence_kind", &self.evidence.kind())
            .finish()
    }
}

impl ExternalAssertion {
    /// 検証済みの印と必須の 4 項目から作る。
    #[must_use]
    pub fn new(
        scope: &VerificationScope,
        connection_id: ConnectionId,
        issuer: AssertionIssuer,
        subject: ExternalSubject,
        evidence: AuthEvidence,
    ) -> Self {
        Self {
            connection_id,
            issuer,
            subject,
            evidence,
            call: scope.call.clone(),
        }
    }

    /// この結果を作った呼び出し。
    pub(crate) fn call_mark(&self) -> &CallMark {
        &self.call
    }

    /// 接続 ID。
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// issuer または名前空間。
    #[must_use]
    pub fn issuer(&self) -> &AssertionIssuer {
        &self.issuer
    }

    /// 外部の subject。
    #[must_use]
    pub fn subject(&self) -> &ExternalSubject {
        &self.subject
    }

    /// 認証根拠。
    #[must_use]
    pub fn evidence(&self) -> &AuthEvidence {
        &self.evidence
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plg_11_getters_return_given_items() {
        let scope = VerificationScope::new();
        let a = ExternalAssertion::new(
            &scope,
            ConnectionId::new("c").unwrap(),
            AssertionIssuer::new("i").unwrap(),
            ExternalSubject::new("s").unwrap(),
            AuthEvidence::new(EvidenceKind::Saml),
        );
        assert_eq!(a.connection_id().as_str(), "c");
        assert_eq!(a.issuer().as_str(), "i");
        assert_eq!(a.subject().as_str(), "s");
        assert_eq!(a.evidence().kind(), EvidenceKind::Saml);
    }

    #[test]
    fn plg_18_assertion_has_only_identity_and_evidence() {
        // 欄を足すとここが落ちる（TASK-756・TASK-743）。足す欄が所属・権限でないかを見直す。
        let ExternalAssertion {
            connection_id,
            issuer,
            subject,
            evidence,
            // 呼び出しの印は本人の特定にも権限にも使わない。
            call: _,
        } = ExternalAssertion::new(
            &VerificationScope::new(),
            ConnectionId::new("c").unwrap(),
            AssertionIssuer::new("i").unwrap(),
            ExternalSubject::new("s").unwrap(),
            AuthEvidence::new(EvidenceKind::Oidc),
        );
        let _: (ConnectionId, AssertionIssuer, ExternalSubject) = (connection_id, issuer, subject);
        let AuthEvidence { kind, verified } = evidence;
        let _: (EvidenceKind, Option<VerifiedEvidence>) = (kind, verified);
    }

    #[test]
    fn plg_11_newtypes_reject_empty() {
        assert!(ConnectionId::new("").is_err());
        assert_eq!(AssertionIssuer::new(""), Err(EmptyValueError));
        assert_eq!(ExternalSubject::new(""), Err(EmptyValueError));
    }

    #[test]
    fn idlk_18_debug_hides_subject_and_issuer() {
        let subject = ExternalSubject::new("subj-marker-7f3a").unwrap();
        assert!(!format!("{subject:?}").contains("subj-marker-7f3a"));
        assert!(!format!("{subject:#?}").contains("subj-marker-7f3a"));
        let scope = VerificationScope::new();
        let a = ExternalAssertion::new(
            &scope,
            ConnectionId::new("conn-marker-1c2d").unwrap(),
            AssertionIssuer::new("iss-marker-9b8e").unwrap(),
            subject,
            AuthEvidence::new(EvidenceKind::Oidc),
        );
        for out in [format!("{a:?}"), format!("{a:#?}")] {
            assert!(!out.contains("subj-marker-7f3a"));
            assert!(!out.contains("iss-marker-9b8e"));
            assert!(!out.contains("conn-marker-1c2d"));
            assert!(out.contains("Oidc"));
        }
    }

    #[test]
    fn plg_13_kinds_are_distinct() {
        assert_ne!(EvidenceKind::Oidc, EvidenceKind::OAuth);
        assert_ne!(EvidenceKind::OAuth, EvidenceKind::Saml);
        assert_ne!(EvidenceKind::Oidc, EvidenceKind::Saml);
    }
}
