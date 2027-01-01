//! 領域「最初の passkey の登録の許可」の入力・出力の型（`TASK-796` 2/6。`AUDB-79`・`IDLK-22`・`IDLK-23`）。
//!
//! 操作は `EnrollmentStore` に置く。名前・型の形は全て仮称で人の確認待ち（`ACPT-7`）。
//! 型を置いただけで `AUDB-79` を満たしたことにはならず、満たすかは実装（組込み先）と契約テストで確かめる。
//! 許可の識別子は秘密値ではなく、防御は結び付きの判定で行う（`IDLK-22`）。`Debug` は衛生のため値を出さない。
//! 新しい識別子は crate 内の `generate` が `Rng` だけから作る。`new` は保存済みの値と、消費で提示された値を型にする口で、
//! 値の由来も長さも確かめない（空だけを拒否する）。
//! 範囲外: 許可の規則（`TASK-759`）・受諾と JIT の発行の口（未決）・契約テスト（5/6）。

use std::fmt;

use super::{NewCredential, PrincipalId, SessionId};
use crate::external_assertion::ExternalIdentityKey;
use crate::ports::{Rng, RngError};

/// 許可の識別子（不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。`Debug` は値・長さを出さない。URL・ログ・監査・イベントに出さない（`IDLK-22`）。
///
/// ```
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantId;
/// assert!(FirstPasskeyGrantId::new(Vec::new()).is_none());
/// assert_eq!(FirstPasskeyGrantId::new(vec![1]).unwrap().as_bytes(), &[1]);
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FirstPasskeyGrantId(Vec<u8>);

impl FirstPasskeyGrantId {
    /// 空なら `None`。
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// 新しい識別子を `Rng` だけから作る。全バイトが乱数で、時刻・本人・連番を含まない（`IDLK-22`・#5569）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗。値を作らずそのまま返す（`HOST-2`）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until the external login flow is wired (#8337)"
        )
    )]
    pub(crate) fn generate(rng: &dyn Rng) -> Result<Self, RngError> {
        /// 128 ビット。長さは仮の値で人の確認待ち。
        const RANDOM_BYTES: usize = 16;
        const _: () = assert!(RANDOM_BYTES * 8 >= 128);
        let mut buf = [0u8; RANDOM_BYTES];
        rng.fill(&mut buf)?;
        Ok(Self(buf.to_vec()))
    }
}

impl fmt::Debug for FirstPasskeyGrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirstPasskeyGrantId(..)")
    }
}

/// 許可が作られた経路（`IDLK-22`。仮称）。
///
/// 集合は後で増えうるため `non_exhaustive`（`LIB-22`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantRoute;
/// fn f(r: FirstPasskeyGrantRoute) -> u8 {
///     match r {
///         FirstPasskeyGrantRoute::Acceptance => 0,
///         FirstPasskeyGrantRoute::Jit => 1,
///         FirstPasskeyGrantRoute::Reissue => 2,
///     }
/// }
/// ```
///
/// 陽性対照（`_` 付きは通る）。
///
/// ```
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantRoute;
/// fn f(r: FirstPasskeyGrantRoute) -> u8 {
///     match r {
///         FirstPasskeyGrantRoute::Reissue => 2,
///         _ => 0,
///     }
/// }
/// assert_eq!(f(FirstPasskeyGrantRoute::Reissue), 2);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstPasskeyGrantRoute {
    /// 招待の受諾。
    Acceptance,
    /// 外部ログインでの本人の作成（JIT）。
    Jit,
    /// 再発行（`D-2026-10-31-1`）。
    Reissue,
}

/// 再発行で保存する許可（`IDLK-22` の (3)。仮称）。
///
/// 経路の欄は持たず、保存の経路は再発行に固定する。受諾・JIT の発行はこの型で行わない
/// （招待の消費・本人の作成・連結・セッションの確立と同じ単位に入れる必要があるため）。
/// 用途の欄も持たず、型と操作の名前が「最初の passkey の登録だけ」に固定する。
/// 期限は絶対の時刻（ミリ秒）。長さは `AuthConfig` の設定から呼び出し側が決める（`TASK-759`。本体の再発行の口は
/// crate 内の `external_login` にあり、設定と `Clock` から作る）。
/// `Debug` は値を出さない。crate の外から構造体リテラルで作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::NewFirstPasskeyGrant;
/// let _ = NewFirstPasskeyGrant { expires_at_ms: 0 };
/// ```
pub struct NewFirstPasskeyGrant {
    id: FirstPasskeyGrantId,
    principal: PrincipalId,
    identity: ExternalIdentityKey,
    sid: SessionId,
    expires_at_ms: i64,
}

impl NewFirstPasskeyGrant {
    /// 許可を作る。
    #[must_use]
    pub fn new(
        id: FirstPasskeyGrantId,
        principal: PrincipalId,
        identity: ExternalIdentityKey,
        sid: SessionId,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            id,
            principal,
            identity,
            sid,
            expires_at_ms,
        }
    }

    /// 許可の識別子。
    #[must_use]
    pub fn id(&self) -> &FirstPasskeyGrantId {
        &self.id
    }

    /// 結び付ける本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 結び付ける外部 Identity の鍵（接続 ID を含む）。
    #[must_use]
    pub fn identity(&self) -> &ExternalIdentityKey {
        &self.identity
    }

    /// 発行が確立したセッションの `sid`。照合は DB の条件の中で行い、等値比較しない。
    #[must_use]
    pub fn sid(&self) -> &SessionId {
        &self.sid
    }

    /// 期限（絶対の時刻、ミリ秒）。`now < expires_at` のときだけ有効。
    #[must_use]
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for NewFirstPasskeyGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewFirstPasskeyGrant(<redacted>)")
    }
}

/// 許可の消費の入力（仮称）。
///
/// 本人は保存する credential の本人から取り、許可の本人と credential の本人を食い違わせて渡せない形にする。
/// 連結・接続・本人が有効かの値は持たない。保存の実装が行から判定する（案で人の確認待ち）。
/// `Debug` は値を出さない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantRedemption;
/// let _ = FirstPasskeyGrantRedemption { id: 0 };
/// ```
pub struct FirstPasskeyGrantRedemption {
    id: FirstPasskeyGrantId,
    identity: ExternalIdentityKey,
    sid: SessionId,
    credential: NewCredential,
}

impl FirstPasskeyGrantRedemption {
    /// 消費の入力を作る。
    #[must_use]
    pub fn new(
        id: FirstPasskeyGrantId,
        identity: ExternalIdentityKey,
        sid: SessionId,
        credential: NewCredential,
    ) -> Self {
        Self {
            id,
            identity,
            sid,
            credential,
        }
    }

    /// 許可の識別子。
    #[must_use]
    pub fn id(&self) -> &FirstPasskeyGrantId {
        &self.id
    }

    /// 提示された外部 Identity の鍵。
    #[must_use]
    pub fn identity(&self) -> &ExternalIdentityKey {
        &self.identity
    }

    /// 提示された `sid`。
    #[must_use]
    pub fn sid(&self) -> &SessionId {
        &self.sid
    }

    /// 保存する credential。
    #[must_use]
    pub fn credential(&self) -> &NewCredential {
        &self.credential
    }

    /// 許可の本人（credential の本人）。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        self.credential.principal()
    }
}

impl fmt::Debug for FirstPasskeyGrantRedemption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirstPasskeyGrantRedemption(<redacted>)")
    }
}

/// 読み取りの結果（`IDLK-22` の `PendingGrantView` の保存側。仮称）。
///
/// 持つのは識別子・期限・経路だけで、本人・外部 Identity・接続の内部の値を持たない。
/// `Debug` は識別子を出さない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PendingFirstPasskeyGrant;
/// let _ = PendingFirstPasskeyGrant { expires_at_ms: 0 };
/// ```
pub struct PendingFirstPasskeyGrant {
    id: FirstPasskeyGrantId,
    expires_at_ms: i64,
    route: FirstPasskeyGrantRoute,
}

impl PendingFirstPasskeyGrant {
    /// 実装する側が作る。
    #[must_use]
    pub fn new(id: FirstPasskeyGrantId, expires_at_ms: i64, route: FirstPasskeyGrantRoute) -> Self {
        Self {
            id,
            expires_at_ms,
            route,
        }
    }

    /// 許可の識別子。
    #[must_use]
    pub fn id(&self) -> &FirstPasskeyGrantId {
        &self.id
    }

    /// 期限（絶対の時刻、ミリ秒）。
    #[must_use]
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// 許可が作られた経路。
    #[must_use]
    pub fn route(&self) -> FirstPasskeyGrantRoute {
        self.route
    }
}

impl fmt::Debug for PendingFirstPasskeyGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingFirstPasskeyGrant")
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::CredentialId;
    use crate::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
    use crate::ports::fixed::{FixedRng, ScriptedRng};
    use std::collections::HashSet;

    const SCRIPT: [u8; 16] = [
        0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x17, 0x28, 0x39, 0x4a, 0x5b, 0x6c, 0x7d, 0x8e, 0x9f,
        0xc0,
    ];

    /// 一部を書いてから失敗する乱数。
    struct PartialRng(RngError);

    impl Rng for PartialRng {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
            if let Some(b) = buf.first_mut() {
                *b = 0xff;
            }
            Err(self.0)
        }
    }

    /// 毎回同じ値を返す乱数（陽性対照）。
    struct ConstantRng;

    impl Rng for ConstantRng {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
            buf.fill(7);
            Ok(())
        }
    }

    /// 1 回目だけ失敗する乱数。
    struct FailsOnce(std::sync::atomic::AtomicUsize);

    impl Rng for FailsOnce {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                return Err(RngError::Timeout);
            }
            buf.fill(7);
            Ok(())
        }
    }

    fn distinct_ids(rng: &dyn Rng) -> usize {
        (0..1_000)
            .map(|_| FirstPasskeyGrantId::generate(rng).expect("id"))
            .collect::<HashSet<_>>()
            .len()
    }

    // 消費の入力の欄か、2 つの `new` の引数を足すとコンパイルが落ちる（`NewCredential` の欄は固定しない）。
    // 有効かの結果を入力で受けない形（案で人の確認待ち）を、この範囲で固定する。
    #[test]
    fn audb_79_redemption_carries_no_validity_result() {
        let _: fn(PrincipalId, CredentialId) -> NewCredential = NewCredential::new;
        let new: fn(
            FirstPasskeyGrantId,
            ExternalIdentityKey,
            SessionId,
            NewCredential,
        ) -> FirstPasskeyGrantRedemption = FirstPasskeyGrantRedemption::new;
        let FirstPasskeyGrantRedemption {
            id,
            identity,
            sid,
            credential,
        } = new(
            FirstPasskeyGrantId::new(vec![1]).expect("id"),
            ExternalIdentityKey::new(
                ConnectionId::new("c").expect("connection"),
                AssertionIssuer::new("https://issuer.example").expect("issuer"),
                ExternalSubject::new("u").expect("subject"),
            ),
            SessionId::new("s").expect("sid"),
            NewCredential::new(
                PrincipalId::new(vec![1]).expect("principal"),
                CredentialId::new(vec![2]).expect("credential"),
            ),
        );
        let _: (
            FirstPasskeyGrantId,
            ExternalIdentityKey,
            SessionId,
            NewCredential,
        ) = (id, identity, sid, credential);
    }

    #[test]
    fn idlk_22_generated_id_is_exactly_the_rng_output() {
        let rng = ScriptedRng::new(&SCRIPT);
        let id = FirstPasskeyGrantId::generate(&rng).expect("id");
        assert_eq!(id.as_bytes(), &SCRIPT);
        // 16 バイトちょうどを引き、残りは無い。
        assert_eq!(rng.fill(&mut [0u8; 1]), Err(RngError::Unavailable));
    }

    #[test]
    fn host_2_short_rng_yields_no_id() {
        let rng = ScriptedRng::new(&SCRIPT[..15]);
        assert_eq!(
            FirstPasskeyGrantId::generate(&rng),
            Err(RngError::Unavailable)
        );
    }

    #[test]
    fn host_2_rng_failure_is_returned_as_is() {
        for e in [RngError::Unavailable, RngError::Timeout] {
            assert_eq!(FirstPasskeyGrantId::generate(&PartialRng(e)), Err(e));
        }
    }

    #[test]
    fn host_2_rng_failure_is_not_retried() {
        let rng = FailsOnce(std::sync::atomic::AtomicUsize::new(0));
        assert_eq!(FirstPasskeyGrantId::generate(&rng), Err(RngError::Timeout));
        assert_eq!(rng.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn idlk_22_each_issue_gets_a_distinct_id() {
        assert_eq!(distinct_ids(&FixedRng::new(1)), 1_000);
        assert_eq!(distinct_ids(&ConstantRng), 1);
    }

    #[test]
    fn idlk_22_generated_id_builds_records_without_leaking() {
        let id = FirstPasskeyGrantId::generate(&ScriptedRng::new(&SCRIPT)).expect("id");
        let new = NewFirstPasskeyGrant::new(
            id.clone(),
            PrincipalId::new(vec![1]).expect("principal"),
            ExternalIdentityKey::new(
                ConnectionId::new("c").expect("connection"),
                AssertionIssuer::new("https://issuer.example").expect("issuer"),
                ExternalSubject::new("u").expect("subject"),
            ),
            SessionId::new("s").expect("sid"),
            42,
        );
        let pending =
            PendingFirstPasskeyGrant::new(id.clone(), 42, FirstPasskeyGrantRoute::Reissue);
        assert_eq!(new.id(), &id);
        assert_eq!(pending.id(), &id);

        assert_eq!(format!("{id:?}"), "FirstPasskeyGrantId(..)");
        assert_eq!(format!("{new:?}"), "NewFirstPasskeyGrant(<redacted>)");
        assert_eq!(
            format!("{pending:?}"),
            "PendingFirstPasskeyGrant { route: Reissue, .. }"
        );

        let shown = format!("{id:?}{id:#?}{new:?}{new:#?}{pending:?}{pending:#?}");
        let hex: String = SCRIPT.iter().map(|b| format!("{b:02x}")).collect();
        let decimal = "161, 178, 195";
        // 陽性対照: 生のバイト列の出力には、探す表記が現れる。
        let raw = format!("{:?}{:02x?}", id.as_bytes(), id.as_bytes());
        assert!(raw.contains(decimal) && raw.contains("a1, b2, c3"));
        for needle in [hex.as_str(), decimal, "161,", "a1, b2", "a1b2"] {
            assert!(!shown.contains(needle), "{needle}");
        }
    }

    #[test]
    fn id_rejects_empty_and_hides_value() {
        assert!(FirstPasskeyGrantId::new(Vec::new()).is_none());
        let id = FirstPasskeyGrantId::new(b"marker-xyz".to_vec()).expect("id");
        assert_eq!(id.as_bytes(), b"marker-xyz");
        assert!(!format!("{id:?}{id:#?}").contains("marker"));
    }

    #[test]
    fn pending_roundtrip_and_debug_hides_id() {
        let id = FirstPasskeyGrantId::new(b"marker-xyz".to_vec()).expect("id");
        let p = PendingFirstPasskeyGrant::new(id.clone(), 42, FirstPasskeyGrantRoute::Reissue);
        assert_eq!(p.id(), &id);
        assert_eq!(p.expires_at_ms(), 42);
        assert_eq!(p.route(), FirstPasskeyGrantRoute::Reissue);
        assert!(!format!("{p:?}{p:#?}").contains("marker"));
    }
}
