//! 監査の記録を外部の追記専用の写しと照合する受け口の型（TASK-499 3/6。AAUD-29）。
//!
//! 名前・型・形はすべて仮称で人の確認待ち（ACPT-7）。本体に照合・写し・保存先の実装は無い。
//! 署名・ハッシュの連鎖は持たない。義務と限界は `docs/records/task-499-audit-tamper.md` の 3/6。

use std::fmt;
use std::future::Future;
use std::net::IpAddr;

use super::{
    AuditActor, AuditAuthnEventPair, AuditConfirmation, AuditConfirmationMethod, AuditIssuance,
    AuditSource, AuditTarget, NewAuditEntry,
};

/// 正規のバイト列の版。項目の意味を変えるときは上げ、版 1 の作り方も残す（既存の写しと照合するため）。
const VERSION: u8 = 1;

// 項目のタグ。使ったタグと列挙子の番号は変えず、使い回さない。
const TAG_AT_MS: u8 = 1;
const TAG_KIND: u8 = 2;
const TAG_ACTOR: u8 = 3;
const TAG_TARGET: u8 = 4;
const TAG_DETAIL: u8 = 5;
const TAG_PEER: u8 = 6;
const TAG_CLIENT_ADDR: u8 = 7;
const TAG_CLIENT_ID: u8 = 8;
const TAG_SID: u8 = 9;
const TAG_AUTHN_INTERNAL: u8 = 10;
const TAG_AUTHN_SECTOR: u8 = 11;
const TAG_CONFIRMED: u8 = 12;
const TAG_CONFIRM_METHOD: u8 = 13;
const TAG_CONFIRM_ID: u8 = 14;

/// 正規化の入力。監査の 1 件の各欄を借用で持つ（仮称）。
///
/// DB から読み返した値は `NewAuditEntry` に戻せないので、[`Self::new`] から作る。
/// 種別・詳細の文字種は検査しない（書き換えられた値も列にして不一致にする）。`Debug` は値を出さない。
#[derive(Clone, Copy)]
pub struct AuditRecordFields<'a> {
    kind: &'a str,
    at_ms: i64,
    actor: Option<&'a AuditActor>,
    target: Option<&'a AuditTarget>,
    detail: Option<&'a str>,
    source: Option<&'a AuditSource>,
    issuance: Option<&'a AuditIssuance>,
    confirmation: Option<&'a AuditConfirmation>,
}

impl<'a> AuditRecordFields<'a> {
    /// 種別と事象の時刻（UTC Unix ミリ秒）から作る。
    pub fn new(kind: &'a str, at_ms: i64) -> Self {
        Self {
            kind,
            at_ms,
            actor: None,
            target: None,
            detail: None,
            source: None,
            issuance: None,
            confirmation: None,
        }
    }

    /// actor を付ける。
    #[must_use]
    pub fn with_actor(mut self, actor: &'a AuditActor) -> Self {
        self.actor = Some(actor);
        self
    }

    /// 対象を付ける。
    #[must_use]
    pub fn with_target(mut self, target: &'a AuditTarget) -> Self {
        self.target = Some(target);
        self
    }

    /// 詳細を付ける。
    #[must_use]
    pub fn with_detail(mut self, detail: &'a str) -> Self {
        self.detail = Some(detail);
        self
    }

    /// 接続元を付ける。
    #[must_use]
    pub fn with_source(mut self, source: &'a AuditSource) -> Self {
        self.source = Some(source);
        self
    }

    /// 発行の 3 項目を付ける。
    #[must_use]
    pub fn with_issuance(mut self, issuance: &'a AuditIssuance) -> Self {
        self.issuance = Some(issuance);
        self
    }

    /// 人による確認の 3 項目を付ける。
    #[must_use]
    pub fn with_confirmation(mut self, confirmation: &'a AuditConfirmation) -> Self {
        self.confirmation = Some(confirmation);
        self
    }

    /// 正規のバイト列（版 1）。同じ欄の値からは必ず同じ列になる。
    ///
    /// 版 1 バイトの後に、項目をタグの昇順に「タグ 1 バイト・長さ 8 バイト（big-endian）・値」で並べる。
    /// 無い欄は項目ごと書かない。大文字小文字・Unicode・アドレスの形は正規化しない。
    pub fn canonical_bytes(&self) -> AuditCanonicalBytes {
        // `..` を使わず分解し、`match` に `_` を置かない（欄・列挙子の足し忘れをコンパイルで止める）。
        let Self {
            kind,
            at_ms,
            actor,
            target,
            detail,
            source,
            issuance,
            confirmation,
        } = *self;
        let mut out = vec![VERSION];
        push_field(&mut out, TAG_AT_MS, &at_ms.to_be_bytes());
        push_field(&mut out, TAG_KIND, kind.as_bytes());
        if let Some(actor) = actor {
            match actor {
                AuditActor::Principal(id) => push_variant(&mut out, TAG_ACTOR, 1, id.as_bytes()),
            }
        }
        if let Some(target) = target {
            let (variant, id) = match target {
                AuditTarget::Principal(id) => (1, id.as_bytes()),
                AuditTarget::Credential(id) => (2, id.as_bytes()),
                AuditTarget::SigningKey(id) => (3, id.as_str().as_bytes()),
                AuditTarget::DeviceRequest(id) => (4, id.as_bytes()),
            };
            push_variant(&mut out, TAG_TARGET, variant, id);
        }
        if let Some(detail) = detail {
            push_field(&mut out, TAG_DETAIL, detail.as_bytes());
        }
        if let Some(AuditSource { peer, client }) = source {
            push_addr(&mut out, TAG_PEER, *peer);
            if let Some(client) = client {
                push_addr(&mut out, TAG_CLIENT_ADDR, *client);
            }
        }
        if let Some(AuditIssuance {
            client,
            sid,
            auth_event,
        }) = issuance
        {
            push_field(&mut out, TAG_CLIENT_ID, client.as_bytes());
            push_field(&mut out, TAG_SID, sid.as_bytes());
            let AuditAuthnEventPair { internal, sector } = auth_event;
            push_field(&mut out, TAG_AUTHN_INTERNAL, internal.as_bytes());
            push_field(&mut out, TAG_AUTHN_SECTOR, sector.as_bytes());
        }
        if let Some(AuditConfirmation {
            confirmed,
            method,
            id,
        }) = confirmation
        {
            let method: u8 = match method {
                AuditConfirmationMethod::InPerson => 1,
                AuditConfirmationMethod::Phone => 2,
                AuditConfirmationMethod::VideoCall => 3,
            };
            push_field(&mut out, TAG_CONFIRMED, &[u8::from(*confirmed)]);
            push_field(&mut out, TAG_CONFIRM_METHOD, &[method]);
            push_field(&mut out, TAG_CONFIRM_ID, id.as_str().as_bytes());
        }
        AuditCanonicalBytes(out)
    }
}

fn push_field(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}

/// 列挙子の番号 1 バイトと ID を 1 項目にする。
fn push_variant(out: &mut Vec<u8>, tag: u8, variant: u8, id: &[u8]) {
    let mut value = vec![variant];
    value.extend_from_slice(id);
    push_field(out, tag, &value);
}

/// アドレスの族（4 か 6）1 バイトとオクテットを 1 項目にする。
fn push_addr(out: &mut Vec<u8>, tag: u8, addr: IpAddr) {
    match addr {
        IpAddr::V4(a) => push_variant(out, tag, 4, &a.octets()),
        IpAddr::V6(a) => push_variant(out, tag, 6, &a.octets()),
    }
}

impl<'a> From<&'a NewAuditEntry> for AuditRecordFields<'a> {
    fn from(entry: &'a NewAuditEntry) -> Self {
        let NewAuditEntry {
            kind,
            actor,
            target,
            detail,
            source,
            issuance,
            confirmation,
            at_ms,
        } = entry;
        Self {
            kind: kind.as_str(),
            at_ms: *at_ms,
            actor: actor.as_ref(),
            target: target.as_ref(),
            detail: detail.as_ref().map(|d| d.as_str()),
            source: source.as_ref(),
            issuance: issuance.as_ref(),
            confirmation: confirmation.as_ref(),
        }
    }
}

impl fmt::Debug for AuditRecordFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditRecordFields(..)")
    }
}

/// 監査の 1 件の正規のバイト列（仮称）。作れるのは [`AuditRecordFields::canonical_bytes`] だけ。
///
/// 内部の本人 ID・認証イベント ID・接続元を含む。写しの保存先へ渡すためだけに使い、
/// 応答・ログ・エクスポートに出さない（AAUD-42・AAUD-30）。`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct AuditCanonicalBytes(Vec<u8>);

impl AuditCanonicalBytes {
    /// 写しの保存先へ渡すバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AuditCanonicalBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditCanonicalBytes(..)")
    }
}

/// DB の行と写しを対応づけるキー（仮称。不透明な非空のバイト列）。
///
/// 保存の側が決め、書き込みの後に変えない。秘密値を入れない。`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AuditCopyKey(Vec<u8>);

impl AuditCopyKey {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。応答・ログに使わない。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AuditCopyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditCopyKey(..)")
    }
}

/// DB の行と写しの差の種類（仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuditCopyDifference {
    /// 両方にあって内容が違う。
    Mismatch,
    /// 写しにあって DB に無い。
    MissingInStore,
    /// DB にあって写しに無い。
    MissingInCopy,
}

impl AuditCopyDifference {
    /// 同じキーの DB の行と写しを比べる。`None` は差が無い（両方無いときを含む）。
    ///
    /// `stored` は DB の行から作り直した列、`copied` は写しが持つ列。読めない行は、この関数に `None` で
    /// 渡さず `Mismatch` にする（`None` は行が無いことを表す）。
    pub fn between(stored: Option<&AuditCanonicalBytes>, copied: Option<&[u8]>) -> Option<Self> {
        match (stored, copied) {
            (Some(s), Some(c)) if s.as_bytes() == c => None,
            (Some(_), Some(_)) => Some(Self::Mismatch),
            (None, Some(_)) => Some(Self::MissingInStore),
            (Some(_), None) => Some(Self::MissingInCopy),
            (None, None) => None,
        }
    }
}

/// 差の 1 件（仮称）。記録の中身は持たない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCopyFinding {
    key: AuditCopyKey,
    difference: AuditCopyDifference,
}

impl AuditCopyFinding {
    /// キーと差の種類から作る。
    pub fn new(key: AuditCopyKey, difference: AuditCopyDifference) -> Self {
        Self { key, difference }
    }

    /// キー。
    pub fn key(&self) -> &AuditCopyKey {
        &self.key
    }

    /// 差の種類。
    pub fn difference(&self) -> AuditCopyDifference {
        self.difference
    }
}

/// 照合の結果（仮称）。
///
/// `compared` が 0 の結果は、差が 0 件でも合格の根拠にしない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCopyReport {
    compared: u64,
    uncopied: u64,
    findings: Vec<AuditCopyFinding>,
}

impl AuditCopyReport {
    /// `compared` は照合したキーの件数、`uncopied` は転送の前として照合から外した件数。
    pub fn new(compared: u64, uncopied: u64, findings: Vec<AuditCopyFinding>) -> Self {
        Self {
            compared,
            uncopied,
            findings,
        }
    }

    /// 照合したキーの件数。
    pub fn compared(&self) -> u64 {
        self.compared
    }

    /// 転送の前として照合から外した件数。
    pub fn uncopied(&self) -> u64 {
        self.uncopied
    }

    /// 差の一覧。
    pub fn findings(&self) -> &[AuditCopyFinding] {
        &self.findings
    }
}

/// 照合そのものが終わらなかった理由（仮称）。差が 0 件の結果に倒さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditCopyReconcileError {
    /// DB を読めない。
    StoreUnavailable,
    /// 写しを読めない。
    CopyUnavailable,
}

impl fmt::Display for AuditCopyReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StoreUnavailable => "audit store unavailable",
            Self::CopyUnavailable => "audit copy unavailable",
        })
    }
}

impl std::error::Error for AuditCopyReconcileError {}

/// 監査の記録と外部の写しを照合する受け口（仮称）。組込み先が実装する。
///
/// - 本体に実装は無い。組込み先が保存先と照合を実装するまで、改ざんは 1 件も検知されない。
/// - この trait があることは AAUD-29 を満たしたことではない（検討中。ACPT-7・CG-2）。
/// - [`AuditCanonicalBytes`] は内部 ID を含む。写しの保存先の外へ出さない（AAUD-42・AAUD-30）。
/// - 実装の義務と限界は `docs/records/task-499-audit-tamper.md` の 3/6。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     AuditCopyReconcileError, AuditCopyReconciler, AuditCopyReport,
/// };
/// struct Unit;
/// impl AuditCopyReconciler for Unit {
///     fn reconcile_audit_copy(
///         &self,
///     ) -> impl std::future::Future<Output = Result<AuditCopyReport, AuditCopyReconcileError>> + Send
///     {
///         std::future::ready(Err(AuditCopyReconcileError::CopyUnavailable))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::AuditCopyReconciler;
/// struct Unit;
/// impl AuditCopyReconciler for Unit {}
/// ```
pub trait AuditCopyReconciler: Send + Sync {
    /// 実装が持つ範囲で DB の行と写しを照合する。どちらかを読めなければ `Err`。
    fn reconcile_audit_copy(
        &self,
    ) -> impl Future<Output = Result<AuditCopyReport, AuditCopyReconcileError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::{
        AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditConfirmationId, AuditDetail,
        AuditKind, AuditSectorAuthnEventId, AuditSid, CredentialId, DeviceRequestId, PrincipalId,
        SigningKeyId,
    };

    /// 規則どおりの 1 項目を手で組み立てる（実装の出力を写さない）。長さは 255 以下。
    fn item(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, 0, 0, 0, 0, 0, 0, 0, u8::try_from(value.len()).unwrap()];
        v.extend_from_slice(value);
        v
    }

    fn principal(b: u8) -> PrincipalId {
        PrincipalId::new(vec![b]).unwrap()
    }

    fn issuance(client: u8, sid: u8, internal: u8, sector: u8) -> AuditIssuance {
        AuditIssuance::new(
            AuditClientId::new(vec![client]).unwrap(),
            AuditSid::new(vec![sid]).unwrap(),
            AuditAuthnEventPair::new(
                AuditAuthnEventId::new(vec![internal]).unwrap(),
                AuditSectorAuthnEventId::new(vec![sector]).unwrap(),
            ),
        )
    }

    fn confirmation(c: bool, m: AuditConfirmationMethod, id: &str) -> AuditConfirmation {
        AuditConfirmation::new(c, m, AuditConfirmationId::new(id).unwrap())
    }

    fn source(peer: &str, client: Option<&str>) -> AuditSource {
        AuditSource::new(
            peer.parse().unwrap(),
            client.map(|c| c.parse::<IpAddr>().unwrap()),
        )
    }

    fn full() -> NewAuditEntry {
        NewAuditEntry::new(AuditKind::new("k").unwrap(), 1)
            .with_actor(AuditActor::Principal(principal(0xA1)))
            .with_target(AuditTarget::Credential(
                CredentialId::new(vec![0xC1]).unwrap(),
            ))
            .with_detail(AuditDetail::new("d").unwrap())
            .with_source(source("192.0.2.7", Some("2001:db8::1")))
            .with_issuance(issuance(1, 2, 3, 4))
            .with_confirmation(confirmation(true, AuditConfirmationMethod::Phone, "id"))
    }

    fn bytes(f: AuditRecordFields<'_>) -> Vec<u8> {
        f.canonical_bytes().as_bytes().to_vec()
    }

    #[test]
    fn minimal_record_is_fixed() {
        let want = [vec![1], item(1, &[0, 0, 0, 0, 0, 0, 0, 1]), item(2, b"k")].concat();
        assert_eq!(bytes(AuditRecordFields::new("k", 1)), want);
    }

    #[test]
    fn full_record_is_fixed() {
        let v6 = [
            6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let want = [
            vec![1],
            item(1, &[0, 0, 0, 0, 0, 0, 0, 1]),
            item(2, b"k"),
            item(3, &[1, 0xA1]),
            item(4, &[2, 0xC1]),
            item(5, b"d"),
            item(6, &[4, 192, 0, 2, 7]),
            item(7, &v6),
            item(8, &[1]),
            item(9, &[2]),
            item(10, &[3]),
            item(11, &[4]),
            item(12, &[1]),
            item(13, &[2]),
            item(14, b"id"),
        ]
        .concat();
        assert_eq!(full().canonical_bytes().as_bytes(), want);
    }

    #[test]
    fn target_and_method_numbers_are_fixed() {
        let targets = [
            (AuditTarget::Principal(principal(b'x')), 1),
            (
                AuditTarget::Credential(CredentialId::new(vec![b'x']).unwrap()),
                2,
            ),
            (
                AuditTarget::SigningKey(SigningKeyId::new("x".to_owned()).unwrap()),
                3,
            ),
            (
                AuditTarget::DeviceRequest(DeviceRequestId::new(vec![b'x']).unwrap()),
                4,
            ),
        ];
        for (target, n) in targets {
            let got = bytes(AuditRecordFields::new("k", 1).with_target(&target));
            assert!(got.ends_with(&item(4, &[n, b'x'])), "{n}");
        }
        for (method, n) in [
            (AuditConfirmationMethod::InPerson, 1),
            (AuditConfirmationMethod::Phone, 2),
            (AuditConfirmationMethod::VideoCall, 3),
        ] {
            let c = confirmation(false, method, "i");
            let got = bytes(AuditRecordFields::new("k", 1).with_confirmation(&c));
            let tail = [item(12, &[0]), item(13, &[n]), item(14, b"i")].concat();
            assert!(got.ends_with(&tail), "{n}");
        }
    }

    #[test]
    fn same_values_give_same_bytes() {
        let e = full();
        assert_eq!(e.canonical_bytes(), e.canonical_bytes());
        // 読み返した値の入口（`String` 由来の `&str`）からも同じ列になる。
        let (kind, detail) = (String::from("k"), String::from("d"));
        let back = AuditRecordFields::new(&kind, e.at_ms())
            .with_actor(e.actor().unwrap())
            .with_target(e.target().unwrap())
            .with_detail(&detail)
            .with_source(e.source().unwrap())
            .with_issuance(e.issuance().unwrap())
            .with_confirmation(e.confirmation().unwrap());
        assert_eq!(back.canonical_bytes(), e.canonical_bytes());
    }

    #[test]
    fn changing_or_dropping_any_field_changes_bytes() {
        let e = full();
        let base = bytes(AuditRecordFields::from(&e));
        let actor = AuditActor::Principal(principal(0xA2));
        let target = AuditTarget::Credential(CredentialId::new(vec![0xC2]).unwrap());
        let sources = [
            source("192.0.2.8", Some("2001:db8::1")),
            source("192.0.2.7", Some("2001:db8::2")),
            source("192.0.2.7", None),
        ];
        let issuances = [
            issuance(9, 2, 3, 4),
            issuance(1, 9, 3, 4),
            issuance(1, 2, 9, 4),
            issuance(1, 2, 3, 9),
        ];
        let confirmations = [
            confirmation(false, AuditConfirmationMethod::Phone, "id"),
            confirmation(true, AuditConfirmationMethod::InPerson, "id"),
            confirmation(true, AuditConfirmationMethod::Phone, "ie"),
        ];
        let f = AuditRecordFields::from(&e);
        let mut changed = vec![
            AuditRecordFields { at_ms: 2, ..f },
            AuditRecordFields { kind: "j", ..f },
            AuditRecordFields { actor: None, ..f },
            AuditRecordFields { target: None, ..f },
            AuditRecordFields { detail: None, ..f },
            AuditRecordFields { source: None, ..f },
            // 発行と確認は 3〜4 項目が組でしか欠けないので、欠落は組の単位で確かめる。
            AuditRecordFields {
                issuance: None,
                ..f
            },
            AuditRecordFields {
                confirmation: None,
                ..f
            },
            f.with_actor(&actor),
            f.with_target(&target),
            f.with_detail("e"),
        ];
        changed.extend(sources.iter().map(|s| f.with_source(s)));
        changed.extend(issuances.iter().map(|i| f.with_issuance(i)));
        changed.extend(confirmations.iter().map(|c| f.with_confirmation(c)));
        for (i, c) in changed.into_iter().enumerate() {
            assert_ne!(bytes(c), base, "case {i}");
        }
    }

    #[test]
    fn field_boundaries_do_not_collide() {
        let base = AuditRecordFields::new("ab", 1).with_detail("c");
        assert_ne!(
            bytes(base),
            bytes(AuditRecordFields::new("a", 1).with_detail("bc"))
        );

        let f = AuditRecordFields::new("k", 1);
        let as_principal = AuditTarget::Principal(principal(7));
        let as_credential = AuditTarget::Credential(CredentialId::new(vec![7]).unwrap());
        assert_ne!(
            bytes(f.with_target(&as_principal)),
            bytes(f.with_target(&as_credential))
        );
        let actor = AuditActor::Principal(principal(7));
        assert_ne!(
            bytes(f.with_actor(&actor)),
            bytes(f.with_target(&as_principal))
        );
        assert_ne!(
            bytes(f.with_issuance(&issuance(1, 2, 3, 4))),
            bytes(f.with_issuance(&issuance(1, 2, 4, 3)))
        );
        assert_ne!(
            bytes(f.with_source(&source("192.0.2.1", Some("192.0.2.2")))),
            bytes(f.with_source(&source("192.0.2.2", Some("192.0.2.1"))))
        );
        assert_ne!(
            bytes(f.with_source(&source("192.0.2.1", None))),
            bytes(f.with_source(&source("::ffff:192.0.2.1", None)))
        );
    }

    #[test]
    fn time_edges_are_big_endian() {
        for (at_ms, raw) in [
            (i64::MIN, [0x80, 0, 0, 0, 0, 0, 0, 0]),
            (0, [0; 8]),
            (i64::MAX, [0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        ] {
            let want = [vec![1], item(1, &raw), item(2, b"k")].concat();
            assert_eq!(bytes(AuditRecordFields::new("k", at_ms)), want);
        }
    }

    #[test]
    fn out_of_rule_kind_still_encodes_and_differs() {
        let ok = bytes(AuditRecordFields::new("k", 1));
        for bad in ["K", ""] {
            assert_ne!(bytes(AuditRecordFields::new(bad, 1)), ok);
        }
    }

    #[test]
    fn difference_classification() {
        use AuditCopyDifference as D;
        let s = AuditRecordFields::new("k", 1).canonical_bytes();
        let same = s.as_bytes().to_vec();
        assert_eq!(D::between(Some(&s), Some(&same)), None);
        assert_eq!(D::between(Some(&s), Some(b"x")), Some(D::Mismatch));
        assert_eq!(D::between(None, Some(&same)), Some(D::MissingInStore));
        assert_eq!(D::between(Some(&s), None), Some(D::MissingInCopy));
        assert_eq!(D::between(None, None), None);
    }

    #[test]
    fn debug_hides_values_and_empty_key_is_rejected() {
        assert!(AuditCopyKey::new(Vec::new()).is_none());
        let e = full();
        let key = AuditCopyKey::new(vec![0xAB]).unwrap();
        assert_eq!(key.as_bytes(), [0xAB]);
        assert_eq!(format!("{key:?}"), "AuditCopyKey(..)");
        assert_eq!(
            format!("{:?}", e.canonical_bytes()),
            "AuditCanonicalBytes(..)"
        );
        assert_eq!(
            format!("{:?}", AuditRecordFields::from(&e)),
            "AuditRecordFields(..)"
        );
        let report = AuditCopyReport::new(
            1,
            0,
            vec![AuditCopyFinding::new(key, AuditCopyDifference::Mismatch)],
        );
        let want = [
            "AuditCopyReport { compared: 1, uncopied: 0, findings: ",
            "[AuditCopyFinding { key: AuditCopyKey(..), difference: Mismatch }] }",
        ]
        .concat();
        assert_eq!(format!("{report:?}"), want);
    }
}
