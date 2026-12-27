//! 招待の検証（登録の開始 `invite/start` の判定。仮称。#411・`TASK-246`・#7982）。
//!
//! 役割: 招待が無い・不明・不正な形・期限切れ・使用済み・失効の値では検証が成立しないことを、型と関数で表す
//! （`LIFE-4`・`D-2026-10-15-23`。招待なしの自由な登録の経路は作らない）。公開の入口は [`verify_invitation`] の 1 本で、
//! 「試行の制限を通す → 形を検査する → 照会する → 判定する」をまとめて行う（`D-2026-12-27-1` の (3)(f)）。
//! 成功の結果 [`VerifiedInvitation`] は検証した値を持ち、後続の検査（`handle_taken` の見せ分け = `LIFE-13`）はこの結果を要求する。
//!
//! 境界: 本体は判定の意味だけを持つ。`invite/start` の受付・値のハッシュ化・DB の照会の実装・401 `invite_invalid` の出力・
//! Cookie は組込み先の担当（`LIB-1`・`LIB-3`・`D-2026-10-30-1`・`A-2026-10-30-12`）。I/O・時刻の読み取り・乱数を持たず、
//! 時刻は UTC のミリ秒で引数から受ける（`DPOL-1`・`DPOL-3`・`AUDB-16`）。ハッシュは本体で計算しない（`DPOL-47`・`SECR-34`）。
//! 前段の試行の制限は [`AttemptGate`] で問うだけで、計数・上限は組込み先が持つ（`HOST-26`）。
//! 照会は [`InvitationStore::find_invitation`] の読み取りだけで、
//! ここでは消費しない。完了の側の確定の段（消費・本人の作成。`LIFE-10`・`LIFE-11`）は `finish`。
//! 確認コードの検証（`LIFE-16`・`IDLK-15`）は含まない。
//!
//! 外へ出す拒否は [`InvitationVerifyError::Invalid`] の 1 種類で理由を運ばず（`THRT-25`）、内部の理由は `pub(crate)` で
//! 外に出さない〔提案〕。応答の同形・時間の差は `TASK-473`、表示の面の畳みは `InviteRejectReason::fold`（`UISF-31`。
//! 結線は #5810）。時間の差の許容値は測って決める持ち越しで、推測の値を置かない（`THRT-29`）。
//!
//! 型で防げないこと（残る限界）:
//! - 組込み先の口が 1 回の許可を使い回すこと・常に許可する実装。
//! - [`find_invitation`](crate::db_contract::InvitationStore::find_invitation) を直接呼んで、口を通らずに照会すること。
//! - 組込み先が検証より前にハンドルを照会して応答を変えること（`LIFE-13`。順序は組込み先の責任）。
//!
//! 開始したブラウザへの結び付け（`TASK-246` の 4/6）: 完了のときに結び付けの値を開始の state と照らす検査は `binding`（`LIFE-9`）。
//! 照合の担い手は組込み先で、本体は結果の判定と印だけを持つ。
//!
//! 状態: 型・関数の名前は仮称で、人の確認待ち。この module があることは `LIFE-4`・`LIFE-13` を満たしたことを意味しない
//! （ステータスは spec の記録のまま。`ACPT-7`）。
//!
//! 外から作れないことは次で確かめる（`compile_fail` は別の誤りでも合格になるため、陽性対照を先に置く）。
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::invitation::{InvitationVerifyError, VerifiedInvitation};
//! let _ = core::mem::size_of::<(InvitationVerifyError, VerifiedInvitation)>();
//! ```
//! ```compile_fail
//! // LIFE-4: 検証の結果は外から作れない（非公開の欄）
//! use fandhe_auth_core::db_contract::PresentedInvitation;
//! use fandhe_auth_core::invitation::VerifiedInvitation;
//! fn f(presented: PresentedInvitation) -> VerifiedInvitation {
//!     VerifiedInvitation { presented }
//! }
//! ```
//! `HOST-26`: 前段の口を渡さない呼び出しは作れない。
//! ```
//! // 陽性対照: 口を渡せば呼べる
//! use fandhe_auth_core::attempt_gate::AttemptGate;
//! use fandhe_auth_core::db_contract::InvitationStore;
//! use fandhe_auth_core::invitation::{InviteValueFormat, verify_invitation};
//! async fn start(gate: &impl AttemptGate, store: &impl InvitationStore, format: &InviteValueFormat) {
//!     let _ = verify_invitation(gate, store, None, format, 0).await;
//! }
//! ```
//! ```compile_fail
//! use fandhe_auth_core::db_contract::InvitationStore;
//! use fandhe_auth_core::invitation::{InviteValueFormat, verify_invitation};
//! async fn start(store: &impl InvitationStore, format: &InviteValueFormat) {
//!     let _ = verify_invitation(store, None, format, 0).await;
//! }
//! ```
//! ```compile_fail
//! // HOST-26: `AttemptGate` を実装しない型は、口の位置に渡せない（陽性対照は上の「口を渡せば呼べる」）
//! use fandhe_auth_core::db_contract::InvitationStore;
//! use fandhe_auth_core::invitation::{InviteValueFormat, verify_invitation};
//! async fn start(store: &impl InvitationStore, format: &InviteValueFormat) {
//!     let _ = verify_invitation(&(), store, None, format, 0).await;
//! }
//! ```
//! ```compile_fail
//! // THRT-25: 内部の理由は crate の外に出ていない
//! use fandhe_auth_core::invitation::InviteRejectReason;
//! ```
//! ```compile_fail
//! // THRT-25: 拒否は Display を持たない（文言は組込み先の担当）
//! use fandhe_auth_core::invitation::InvitationVerifyError;
//! fn needs_display<T: core::fmt::Display>(_: T) {}
//! needs_display(InvitationVerifyError::Invalid);
//! ```

mod binding;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the finish entry point is decided (TASK-584)"
    )
)]
mod finish;
pub(crate) use finish::{RegistrationResponseRejection, RegistrationVerifyPort};

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use crate::db_contract::{InvitationStore, PresentedInvitation};
use crate::uniform_failure::UniformFailure;

/// 招待の値の書式（長さの範囲）。「不正な形」の判定にだけ使う。
///
/// 文字集合は base64url（パディングなし。英数字・`-`・`_`）に固定する〔提案〕。
/// `Default` は置かず、本番の長さを推測で置かない。
// TODO(TASK-245): 発行側の書式と揃えて長さの値を決める（人）。PoC-8 の値は要件の値ではない。
#[derive(Clone, Copy)]
pub struct InviteValueFormat {
    min_len: usize,
    max_len: usize,
}

impl InviteValueFormat {
    /// 長さの下限・上限（バイト数。許す文字は ASCII だけなので文字数と同じ）から作る。
    /// `min_len == 0` または `min_len > max_len` なら `None`（空の値を許す書式を作らない）。
    #[must_use]
    pub fn new(min_len: usize, max_len: usize) -> Option<Self> {
        if min_len == 0 || min_len > max_len {
            return None;
        }
        Some(Self { min_len, max_len })
    }

    fn accepts(&self, value: &str) -> bool {
        let len = value.len();
        len >= self.min_len
            && len <= self.max_len
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }
}

impl fmt::Debug for InviteValueFormat {
    /// 固定の文字列だけを書く（`SECR-11` に倣う）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteValueFormat")
    }
}

/// 招待の使用の状態。
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InviteUseState {
    /// 未使用。
    Unused,
    /// 使用済み。
    Consumed,
    /// 失効。
    Revoked,
}

impl fmt::Debug for InviteUseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteUseState")
    }
}

/// 見つかった招待の、判定に要る部分。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteRecordView {
    expires_at_ms: i64,
    state: InviteUseState,
}

impl InviteRecordView {
    /// 期限（UTC のミリ秒。`AUDB-16`）と状態から作る。
    #[must_use]
    pub fn new(expires_at_ms: i64, state: InviteUseState) -> Self {
        Self {
            expires_at_ms,
            state,
        }
    }
}

impl fmt::Debug for InviteRecordView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteRecordView")
    }
}

/// 保存先が照会して返す結果。照会の失敗はここに入れない（`AVLB-22`）。
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InviteRecord {
    /// 該当する招待が無い。
    NotFound,
    /// 該当する招待がある。
    Found(InviteRecordView),
}

impl fmt::Debug for InviteRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteRecord")
    }
}

/// 検証に成功した招待。作る道は [`verify_invitation`] の成功だけで、検証した値そのものを持つ。
///
/// 1 回の許可で得た結果を、別の値に使えない。`Clone` を持たず、`Debug` は固定の文字列（`SECR-11`）。
/// 消費はしていないので、招待が有効なことの保証は検証の時点だけ（消費の条件付き更新が改めて拒否する）。
#[must_use]
pub struct VerifiedInvitation {
    presented: PresentedInvitation,
}

impl VerifiedInvitation {
    /// 検証した招待。後の段はこの値を使う。
    #[must_use]
    pub fn invitation(&self) -> &PresentedInvitation {
        &self.presented
    }
}

impl fmt::Debug for VerifiedInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedInvitation")
    }
}

/// 外へ出す拒否の 1 種類（`THRT-25` の `invite_invalid` に当たる意味だけ）。
///
/// 理由を運ばない。状態コード・本文は持たず、出力は組込み先の担当。`Display`・理由からの公開の `From` は無い。
/// 前段の拒否（`HOST-26`）も含む。分け方は [`verify_invitation`] を参照。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteInvalid;

impl fmt::Debug for InviteInvalid {
    /// 固定の文字列だけを書く（`THRT-25`・`SECR-11`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteInvalid")
    }
}

/// 内部の拒否の理由。crate の外に出さない。監査の記録への渡し方は未決で、ここでは外へ出さない。
// TODO(TASK-473): 応答の同形・時間の差の確かめ。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InviteRejectReason {
    /// 前段の試行の制限が拒否した（`HOST-26`。名前は仮称）。
    NotAdmitted,
    Missing,
    Malformed,
    Unknown,
    Consumed,
    Revoked,
    Expired,
}

impl fmt::Debug for InviteRejectReason {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteRejectReason")
    }
}

impl InviteRejectReason {
    /// 理由を捨てて一様な失敗に畳む（`UISF-31`・`LIFE-4`・`THRT-25`）。逆向きと `From` は無い。
    /// 列挙子を足すとコンパイルが落ちる（wildcard を使わない）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "kept crate-private until the wiring exists (#5810, #6236)"
        )
    )]
    pub(crate) const fn fold(self) -> UniformFailure {
        match self {
            Self::NotAdmitted
            | Self::Missing
            | Self::Malformed
            | Self::Unknown
            | Self::Consumed
            | Self::Revoked
            | Self::Expired => UniformFailure::new(),
        }
    }
}

impl From<InviteRejectReason> for InviteInvalid {
    /// 理由を捨てて 1 種類に畳む（`THRT-25`）。crate の中だけの変換。
    fn from(_: InviteRejectReason) -> Self {
        InviteInvalid
    }
}

pub(crate) async fn check_value_reason<G: AttemptGate + ?Sized>(
    gate: &G,
    presented: Option<&SecretString>,
    format: &InviteValueFormat,
) -> Result<(), InviteRejectReason> {
    // HOST-26: 値の有無・書式を見る前に 1 回だけ問う。許可はこの関数の外へ返さない。
    match gate.admit(AttemptKind::Invitation, None).await {
        AttemptDecision::Allow => {}
        AttemptDecision::Deny => return Err(InviteRejectReason::NotAdmitted),
    }
    let Some(secret) = presented else {
        return Err(InviteRejectReason::Missing);
    };
    // SECR-16: expose は書式の検査の中だけ。値は保存・ログ・誤りに載せない。
    if !format.accepts(secret.expose()) {
        return Err(InviteRejectReason::Malformed);
    }
    Ok(())
}

pub(crate) fn decide_reason(record: &InviteRecord, now_ms: i64) -> Result<(), InviteRejectReason> {
    match record {
        InviteRecord::NotFound => Err(InviteRejectReason::Unknown),
        InviteRecord::Found(view) => match view.state {
            InviteUseState::Unused => {
                // AUDB-16: now < expires_at のときだけ有効。exp ちょうどは拒否。
                if now_ms < view.expires_at_ms {
                    Ok(())
                } else {
                    Err(InviteRejectReason::Expired)
                }
            }
            InviteUseState::Consumed => Err(InviteRejectReason::Consumed),
            InviteUseState::Revoked => Err(InviteRejectReason::Revoked),
        },
    }
}

/// [`verify_invitation`] の失敗。理由・値・保存先の誤りの種類を運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvitationVerifyError {
    /// 招待が無効（組込み先は `invite_invalid` の 1 種類に写す。`THRT-25`）。前段の拒否（`HOST-26`）も含む。
    Invalid,
    /// 照会の失敗（組込み先の誤りの経路。`AVLB-22`）。
    LookupFailed,
}

impl fmt::Debug for InvitationVerifyError {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitationVerifyError")
    }
}

/// 前段の口に問い、値の形を検査し、招待を照会して、登録の開始に進めるかを決める（`LIFE-4`・`HOST-26`）。
///
/// - 順序: `gate` は値の有無・書式を見る前に 1 回だけ呼ぶ。拒否・値なし・形の不正では照会しない。
/// - 成功: 招待があり、未使用で、`now_ms < 期限` のときだけ（`AUDB-16`）。`now_ms` は UTC のミリ秒で、呼ぶ直前の値を渡す。
///   口と照会を待つ間に期限を過ぎた招待は通ることがある。消費（`redeem_invitation`）が改めて期限を見て拒否する。
/// - 書き込みをしない。招待の消費は完了の側が行う。
/// - 組込み先の義務: 上限を超えたことによる拒否には HTTP 429 `rate_limited` を返し、その応答は登録済みと未登録で
///   同じにする（`THRT-25`）。見分けるには、要求ごとに作る `gate` の実装に前段の答えを持たせる。持った答えで次の
///   `admit` を許可しない（案。[`AttemptGate`] の義務）。
///
/// # Errors
/// 招待が無効なら、理由を問わず [`InvitationVerifyError::Invalid`]（`THRT-25`）。保存先の失敗は、誤りの種類を捨てて
/// [`InvitationVerifyError::LookupFailed`]。
pub async fn verify_invitation<G: AttemptGate + ?Sized, S: InvitationStore + ?Sized>(
    gate: &G,
    store: &S,
    presented: Option<PresentedInvitation>,
    format: &InviteValueFormat,
    now_ms: i64,
) -> Result<VerifiedInvitation, InvitationVerifyError> {
    let secret = presented.as_ref().map(PresentedInvitation::secret);
    check_value_reason(gate, secret, format)
        .await
        .map_err(|_| InvitationVerifyError::Invalid)?;
    // 検査が通ったので presented は Some。照会には同じ値を渡し、結果もその値を持つ。
    let Some(presented) = presented else {
        return Err(InvitationVerifyError::Invalid);
    };
    let record = store
        .find_invitation(&presented)
        .await
        .map_err(|_| InvitationVerifyError::LookupFailed)?;
    decide_reason(&record, now_ms).map_err(|_| InvitationVerifyError::Invalid)?;
    Ok(VerifiedInvitation { presented })
}

/// 組込み先が自分で照会したハンドルの状態。照会の失敗はここに入れない（`AVLB-22`）。
// TODO(TASK-584): `pub(crate)` を外す前に、照会の契約の置き場と一緒に公開を決める。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the invite lookup contract is decided (TASK-584)"
    )
)]
pub(crate) enum HandleState {
    /// 使用されていない。
    Available,
    /// 使用済み。
    Taken,
}

impl fmt::Debug for HandleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandleState")
    }
}

/// 「ハンドルが使用済み」という外へ出す意味の 1 種類（`handle_taken`）。
///
/// 状態コード・本文は持たず、出力は組込み先の担当。`Display` は持たず、[`InviteInvalid`] との相互の `From` も置かない。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the invite lookup contract is decided (TASK-584)"
    )
)]
pub(crate) struct HandleTaken;

impl fmt::Debug for HandleTaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandleTaken")
    }
}

/// 招待の検証を通した者にだけ、ハンドルの使用済み判定を返す（`LIFE-13`）。
///
/// - 前提: 結果は [`verify_invitation`] の成功でしか得られない。借用で受けるので、後続も同じ結果を使える。
/// - 戻り値: 使用済みなら [`HandleTaken`]。招待の失敗とは混ぜない（`THRT-25`）。
/// - 照会・状態コードは組込み先（`AVLB-22`）。
///
/// # Errors
/// ハンドルが使用済みのとき [`HandleTaken`]。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the invite lookup contract is decided (TASK-584)"
    )
)]
pub(crate) fn decide_registration_handle(
    _verified: &VerifiedInvitation,
    handle: HandleState,
) -> Result<(), HandleTaken> {
    match handle {
        HandleState::Available => Ok(()),
        HandleState::Taken => Err(HandleTaken),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attempt_gate::fake::{FakeAttemptGate, Injected};

    mod binding_mixup_tests;
    mod binding_tests;
    mod finish_bridge_tests;
    mod finish_count_tests;
    mod finish_tests;
    mod finish_verify_tests;
    mod handle_taken_tests;
    mod single_use_tests;
    mod uniform_display_tests;
    mod verify_tests;

    fn format() -> InviteValueFormat {
        InviteValueFormat::new(8, 16).unwrap()
    }

    // SECR-23: 秘密値らしい固定値をコミットしないため、試験の値は実行時に組み立てる。
    // 書式 `InviteValueFormat::new(8, 16)` の範囲（8..=16）に収める。
    fn runtime_value(i: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let len = 8 + (i % 9);
        (0..len)
            .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
            .collect()
    }

    fn allow() -> FakeAttemptGate {
        FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow))
    }

    fn run<T>(f: impl core::future::Future<Output = T>) -> T {
        let mut f = core::pin::pin!(f);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(v) => v,
            core::task::Poll::Pending => panic!("not ready"),
        }
    }

    fn reason(
        presented: Option<&SecretString>,
        format: &InviteValueFormat,
    ) -> Result<(), InviteRejectReason> {
        run(check_value_reason(&allow(), presented, format))
    }

    // 正しい書式の値の 1 文字を差し替えて、不正な形の入力を作る。
    fn with_char_replaced(c: char) -> String {
        let mut chars: Vec<char> = runtime_value(5).chars().collect();
        chars[3] = c;
        chars.into_iter().collect()
    }

    // LIFE-4: 入力の種類ごとに内部の理由が決まる。
    #[test]
    fn reasons_by_input_kind() {
        let f = format();
        assert_eq!(reason(None, &f).err(), Some(InviteRejectReason::Missing));
        let valid = runtime_value(5);
        let too_short: String = valid.chars().take(7).collect();
        let too_long: String = valid.chars().cycle().take(17).collect();
        for bad in [
            String::new(),
            too_short,
            too_long,
            with_char_replaced('/'),
            with_char_replaced('='),
            with_char_replaced('+'),
            with_char_replaced(' '),
            with_char_replaced('\u{3042}'),
        ] {
            assert_eq!(
                reason(Some(&SecretString::new(bad.as_str())), &f).err(),
                Some(InviteRejectReason::Malformed)
            );
        }
        let now = 1_000;
        let rec = |s, e| InviteRecord::Found(InviteRecordView::new(e, s));
        assert_eq!(
            decide_reason(&InviteRecord::NotFound, now).err(),
            Some(InviteRejectReason::Unknown)
        );
        assert_eq!(
            decide_reason(&rec(InviteUseState::Consumed, 2_000), now).err(),
            Some(InviteRejectReason::Consumed)
        );
        assert_eq!(
            decide_reason(&rec(InviteUseState::Revoked, 2_000), now).err(),
            Some(InviteRejectReason::Revoked)
        );
        assert_eq!(
            decide_reason(&rec(InviteUseState::Unused, now), now).err(),
            Some(InviteRejectReason::Expired)
        );
        assert!(decide_reason(&rec(InviteUseState::Unused, now + 1), now).is_ok());
    }

    // THRT-25: 理由の Debug は固定で、列挙子名を出さない。
    #[test]
    fn reason_debug_is_fixed() {
        for r in [
            InviteRejectReason::Missing,
            InviteRejectReason::Expired,
            InviteRejectReason::Consumed,
        ] {
            assert_eq!(format!("{r:?}"), "InviteRejectReason");
            assert_eq!(format!("{r:#?}"), "InviteRejectReason");
        }
    }

    // 書式は空の値を許さない。
    #[test]
    fn format_rejects_degenerate_ranges() {
        assert!(InviteValueFormat::new(0, 4).is_none());
        assert!(InviteValueFormat::new(5, 4).is_none());
        assert!(InviteValueFormat::new(4, 4).is_some());
    }
}
