//! 招待の値の検査と、登録の開始（`invite/start`）の判定（仮称。#411・`TASK-246` の 1/6）。
//!
//! 役割: 招待が無い・不明・不正な形・使用済みの値では、登録の開始が成立しないことを型と関数で表す（`LIFE-4`・
//! `D-2026-10-15-23`。招待なしの自由な登録の経路は作らない）。開始に進めることの印 [`InviteStartAccepted`] を作る道は
//! [`decide_invite_start`] の成功だけで、後続の検査（`handle_taken` の見せ分け = `LIFE-13` は有効な招待の後）はこの印を要求する形で繋ぐ。
//!
//! 境界: 本体は判定の意味だけを持つ。`invite/start` の受付・値のハッシュ化・DB の照会・401 `invite_invalid` の出力・Cookie は
//! 組込み先の担当（`LIB-1`・`LIB-3`・`D-2026-10-30-1`・`A-2026-10-30-12`）。I/O・時刻の読み取り・乱数を持たず、時刻は UTC の
//! ミリ秒の整数で引数から受ける（`DPOL-1`・`DPOL-3`・`AUDB-16`）。ハッシュの計算は本体で行わない（`DPOL-47`。保存の形は `SECR-34`）。
//! 前段の試行の制限は [`AttemptGate`] で問うだけで、計数・上限は組込み先が持つ（`HOST-26`）。
//!
//! 2 段の判定:
//! 1. 第 1 段 [`check_invite_value`] は、値を見る前に [`AttemptGate`] を 1 回呼ぶ。拒否なら検査せず、
//!    値が無い・書式の外なら照会に進ませない（`NotAdmitted`・`Missing`・`Malformed`）。
//! 2. 第 2 段 [`decide_invite_start`] は、呼び出し元が照会した [`InviteRecord`] と時刻から決める。進む腕は
//!    「見つかった・未使用・`now < expires_at`」の 1 つだけで、他はすべて拒否する（fail-closed。`exp` ちょうども拒否）。
//! 3. 入口 `redeem_invite_start`（`pub(crate)`）は 1・照会（`InviteLookup`）・2 を 1 つにまとめる（`Invitation::redeem` の開始の側。仮称）。
//!    照会に渡す値は検査した値そのもので、検査の前に照会しない。ここでは消費しない。完了の側の確定の段（消費・本人の作成。
//!    `LIFE-10`・`LIFE-11`）は `finish`。名前・形が仮称の間は crate の外に出さない（利用者の決定 2026-12-01）。
//!
//! 限界: 1・2 を個別に使うと、検査を通した値と照会の値が同じことは型では縛れない（`redeem_invite_start` なら同じ値になる）。
//! 照会の失敗（DB 不達など）は [`InviteRecord`] に入れず `InviteRedeemError::LookupFailed` で返し、組込み先の誤りの経路（`AVLB-22`）に
//! なって [`InviteStartAccepted`] に届かない。外へ出す拒否は [`InviteInvalid`] の 1 種類で理由を運ばず（`THRT-25`）、内部の理由は
//! `pub(crate)` で外に出さない（`uniform_failure::LoginFailureReason` の前例に合わせた〔提案〕）。応答の同形・時間の差は `TASK-473`、
//! 表示の面の畳みは `InviteRejectReason::fold`（`UISF-31`。結線は #5810）。時間の差の許容値は測って決める持ち越しで、推測の値を置かない（`THRT-29`）。
//!
//! 登録の開始の経路（#412・`TASK-246` の 2/6）: 公開の入口は [`check_invite_value`] → [`decide_invite_start`] の 1 本だけで、
//! `redeem_invite_start` は `check_value_reason` と `decide_reason` を通り印を自分では作らない。2 つの印を作る箇所は各 1 つ、
//! 招待なしで開始に進む道は 0 件で、`tests/invitation_registration_paths.rs`（ソースの走査と型の確認。〔仮想〕）が確かめる。
//! 本人を作る経路の走査は `TASK-249`、`invite/start` の HTTP は組込み先、ストレージ実装に流す契約テストの形は `TASK-718`・`TASK-584` の担当。
//!
//! 使用済みハンドルの見せ分け（#413・`TASK-246` の 3/6）: 「ハンドルが使用済み」の判定を得る道は [`decide_registration_handle`] の 1 本で、
//! [`InviteStartAccepted`] の借用を要求する。招待を持たない者が得るのは [`InviteInvalid`] の 1 種類だけで、ハンドルの状態に依らない（`LIFE-13`・`THRT-25`）。
//! 限界: 組込み先が招待の判定より前にハンドルを照会して応答を変える誤用は、本体の型では止められない（順序は組込み先の責任。HTTP の列挙の試験〔実機〕は組込み先・#416）。
//! 応答の同形・時間の差は `TASK-473`、表示の畳みは `InviteRejectReason::fold`、照会の契約と公開は `TASK-584`・`TASK-718`。
//!
//! 開始したブラウザへの結び付け（#414・`TASK-246` の 4/6）: 完了のときに結び付けの値を開始の state と照らす検査は `binding`（`LIFE-9`）。
//! 照合の担い手は組込み先で、本体は結果の判定と印だけを持つ。各 100 件の取り違えの試験は `tests/binding_mixup_tests.rs`（#415）、ブラウザの試験は #416。
//!
//! 状態: 型・関数の名前は仮称で、人の確認待ち。この module があることは `LIFE-4`・`LIFE-13` を満たしたことを意味しない（ステータスは spec の記録のまま。`ACPT-7`）。
//!
//! 外から作れないことは次で確かめる（`compile_fail` は別の誤りでも合格になるため、陽性対照を先に置く）。
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::invitation::{InviteInvalid, InviteStartAccepted, InviteValueChecked};
//! let _ = core::mem::size_of::<(InviteInvalid, InviteStartAccepted, InviteValueChecked)>();
//! ```
//! ```compile_fail
//! // LIFE-4: 開始の印は外から作れない（非公開の欄）
//! use fandhe_auth_core::invitation::InviteStartAccepted;
//! let _ = InviteStartAccepted { _private: () };
//! ```
//! ```compile_fail
//! // LIFE-4: 形の検査を通した印も外から作れない
//! use fandhe_auth_core::invitation::InviteValueChecked;
//! let _ = InviteValueChecked { _private: () };
//! ```
//! `HOST-26`: 前段の口を渡さない呼び出しは作れない。
//! ```
//! // 陽性対照: 口を渡せば呼べる
//! use fandhe_auth_core::attempt_gate::AttemptGate;
//! use fandhe_auth_core::invitation::{InviteValueFormat, check_invite_value};
//! async fn start(gate: &impl AttemptGate, format: &InviteValueFormat) {
//!     let _ = check_invite_value(gate, None, format).await;
//! }
//! ```
//! ```compile_fail
//! use fandhe_auth_core::attempt_gate::AttemptGate;
//! use fandhe_auth_core::invitation::{InviteValueFormat, check_invite_value};
//! async fn start(gate: &impl AttemptGate, format: &InviteValueFormat) {
//!     let _ = check_invite_value(None, format).await;
//! }
//! ```
//! ```compile_fail
//! // HOST-26: `AttemptGate` を実装しない型は、口の位置に渡せない（陽性対照は上の「口を渡せば呼べる」）
//! use fandhe_auth_core::invitation::{InviteValueFormat, check_invite_value};
//! async fn start(format: &InviteValueFormat) {
//!     let _ = check_invite_value(&(), None, format).await;
//! }
//! ```
//! ```compile_fail
//! // THRT-25: 内部の理由は crate の外に出ていない
//! use fandhe_auth_core::invitation::InviteRejectReason;
//! ```
//! ```compile_fail
//! // THRT-25: 拒否は Display を持たない（文言は組込み先の担当）
//! use fandhe_auth_core::invitation::InviteInvalid;
//! fn needs_display<T: core::fmt::Display>(_: T) {}
//! needs_display(InviteInvalid);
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

/// 形の検査を通したことの印。秘密値を持たず、外から作れない。
///
/// 組込み先は自分の持つ値からハッシュを作って照会する。検査した値と照会する値が同じことは型で縛れない（module の限界を参照）。
#[must_use]
pub struct InviteValueChecked {
    _private: (),
}

impl fmt::Debug for InviteValueChecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteValueChecked")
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
#[derive(Clone, Copy)]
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

/// 呼び出し元（組込み先）が照会して渡す結果。照会の失敗はここに入れない（`AVLB-22`）。
#[derive(Clone, Copy)]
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

/// 開始に進めることの印。成立させる道は [`decide_invite_start`] の成功だけ。
#[must_use]
pub struct InviteStartAccepted {
    _private: (),
}

impl fmt::Debug for InviteStartAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteStartAccepted")
    }
}

/// 外へ出す拒否の 1 種類（`THRT-25` の `invite_invalid` に当たる意味だけ）。
///
/// 理由を運ばない。状態コード・本文は持たず、出力は組込み先の担当。`Display`・理由からの公開の `From` は無い。
/// 前段の拒否（`HOST-26`）も含む。分け方は [`check_invite_value`] を参照。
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
) -> Result<InviteValueChecked, InviteRejectReason> {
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
    Ok(InviteValueChecked { _private: () })
}

pub(crate) fn decide_reason(
    _checked: InviteValueChecked,
    record: &InviteRecord,
    now_ms: i64,
) -> Result<InviteStartAccepted, InviteRejectReason> {
    match record {
        InviteRecord::NotFound => Err(InviteRejectReason::Unknown),
        InviteRecord::Found(view) => match view.state {
            InviteUseState::Unused => {
                // AUDB-16: now < expires_at のときだけ有効。exp ちょうどは拒否。
                if now_ms < view.expires_at_ms {
                    Ok(InviteStartAccepted { _private: () })
                } else {
                    Err(InviteRejectReason::Expired)
                }
            }
            InviteUseState::Consumed => Err(InviteRejectReason::Consumed),
            InviteUseState::Revoked => Err(InviteRejectReason::Revoked),
        },
    }
}

/// 前段の口に問うてから、招待の値の形を検査する（`LIFE-4`・`HOST-26`）。照会の前に呼ぶ。
///
/// `gate` は値の有無・書式を見る前に 1 回だけ呼ぶ。拒否も [`InviteInvalid`] で返り、戻り値では招待の無効と区別できない。
///
/// 組込み先の義務: 上限を超えたことによる拒否には、招待の無効の応答ではなく HTTP 429 `rate_limited` を返し、
/// その応答は登録済みと未登録で同じにする（`THRT-25`）。見分けるには、要求ごとに作る `gate` の実装に前段の答えを持たせる。
/// 持たせるのはこの 429 を見分けるためだけで、持った答えで次の `admit` を許可しない（案。[`AttemptGate`] の義務）。
///
/// # Errors
/// 理由を問わず [`InviteInvalid`] の 1 種類（`THRT-25`）。
pub async fn check_invite_value<G: AttemptGate + ?Sized>(
    gate: &G,
    presented: Option<&SecretString>,
    format: &InviteValueFormat,
) -> Result<InviteValueChecked, InviteInvalid> {
    check_value_reason(gate, presented, format)
        .await
        .map_err(InviteInvalid::from)
}

/// 照会の結果と時刻から、登録の開始に進めるかを決める（`LIFE-4`）。
///
/// 進むのは「見つかった・未使用・`now_ms < expires_at_ms`」だけ。`now_ms` は UTC のミリ秒（`AUDB-16`）で、
/// 呼び出し元が渡す（`DPOL-3`）。
///
/// `checked` の印は値・要求に結び付かないので、`record` には、同じ要求の同じ値の照会結果だけを渡す。
///
/// # Errors
/// 理由を問わず [`InviteInvalid`] の 1 種類（`THRT-25`）。
pub fn decide_invite_start(
    checked: InviteValueChecked,
    record: &InviteRecord,
    now_ms: i64,
) -> Result<InviteStartAccepted, InviteInvalid> {
    decide_reason(checked, record, now_ms).map_err(InviteInvalid::from)
}

/// 照会の失敗（DB 不達など）。招待の状態によらない失敗だけに使い、理由・値を運ばない（`SECR-23`〜`SECR-27`）。
///
/// `#[non_exhaustive]` を付けない。組込み先が実装の中で作る型で、付けると外から作れなくなるため。
// TODO(TASK-584): `pub(crate)` を外す前に、作る側の形を契約 trait の置き場と一緒に決める。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the invite lookup contract is decided (TASK-584)"
    )
)]
pub(crate) struct InviteLookupFailed;

impl fmt::Debug for InviteLookupFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteLookupFailed")
    }
}

/// 招待の読み取りだけの口。組込み先が実装する想定（公開は TASK-584 の後）。書き込み（発行・消費・本人の作成）の口は置かない
/// ので、この入口から本人・passkey を作る経路は型の上で無い（`LIFE-4`）。
///
/// 値のハッシュ化は実装側が `find` の中で行う（`DPOL-47`・`SECR-34`）。該当なしは `Ok(InviteRecord::NotFound)` で返し、
/// `Err` は照会の失敗だけに使う。招待の状態で `Err` と `Ok` を使い分けると列挙の差になる（`THRT-25`）。
// TODO(TASK-584): 契約 trait の置き場と同期／非同期（DPOL-38・TASK-4）を決め直す。
// TODO(TASK-815): 照会を公開するときに、2 段（`check_invite_value` と `decide_invite_start`）を 1 つの関数にまとめる（#7982・TASK-584）。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the invite lookup contract is decided (TASK-584)"
    )
)]
pub(crate) trait InviteLookup {
    /// 提示された値で招待を引く。
    ///
    /// # Errors
    /// 照会の失敗（`AVLB-22` の経路）。
    fn find(&self, presented: &SecretString) -> Result<InviteRecord, InviteLookupFailed>;
}

/// [`redeem_invite_start`] の失敗。
// TODO(TASK-584): 公開するときに名前・形を決め直す。
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the redeem entry point is decided (TASK-584)"
    )
)]
pub(crate) enum InviteRedeemError {
    /// 招待が無効（組込み先は `invite_invalid` の 1 種類に写す。`THRT-25`）。
    /// 前段の拒否（`HOST-26`）も含む。分け方は [`check_invite_value`] を参照。
    Invalid(InviteInvalid),
    /// 照会の失敗（組込み先の誤りの経路。`AVLB-22`）。
    LookupFailed,
}

impl fmt::Debug for InviteRedeemError {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteRedeemError")
    }
}

/// 検査 → 照会 → 判定を 1 つにまとめた、登録の開始の入口（`LIFE-4`）。
///
/// 前段の拒否・形が不正・値が無いときは照会を呼ばない。照会には検査した値と同じ値を渡す。消費はしない（完了の側は `finish`）。
///
/// # Errors
/// 招待が無効なら [`InviteRedeemError::Invalid`]、照会の失敗なら [`InviteRedeemError::LookupFailed`]。
// TODO(TASK-718): LIFE-4 のケース表を、組込み先が dev-dependencies で流せる契約テストとして db-tests へ移す（LIB-11・LIB-12）。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the redeem entry point is decided (TASK-584)"
    )
)]
pub(crate) async fn redeem_invite_start<G: AttemptGate + ?Sized>(
    gate: &G,
    presented: Option<&SecretString>,
    format: &InviteValueFormat,
    lookup: &impl InviteLookup,
    now_ms: i64,
) -> Result<InviteStartAccepted, InviteRedeemError> {
    let checked = check_value_reason(gate, presented, format)
        .await
        .map_err(|r| InviteRedeemError::Invalid(InviteInvalid::from(r)))?;
    // check が通ったので presented は Some。同じ参照を照会に渡す。
    let Some(value) = presented else {
        return Err(InviteRedeemError::Invalid(InviteInvalid));
    };
    let record = lookup
        .find(value)
        .map_err(|_| InviteRedeemError::LookupFailed)?;
    decide_reason(checked, &record, now_ms)
        .map_err(|r| InviteRedeemError::Invalid(InviteInvalid::from(r)))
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

/// 開始の印を持つ者にだけ、ハンドルの使用済み判定を返す（`LIFE-13`）。
///
/// - 前提: 印は [`decide_invite_start`] の成功でしか得られない。印は借用で、後続が同じ印を使える。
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
    _accepted: &InviteStartAccepted,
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
    mod redeem_tests;
    mod single_use_tests;
    mod uniform_display_tests;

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
    ) -> Result<InviteValueChecked, InviteRejectReason> {
        run(check_value_reason(&allow(), presented, format))
    }

    fn checked() -> InviteValueChecked {
        reason(Some(&SecretString::new(runtime_value(3))), &format()).unwrap()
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
            decide_reason(checked(), &InviteRecord::NotFound, now).err(),
            Some(InviteRejectReason::Unknown)
        );
        assert_eq!(
            decide_reason(checked(), &rec(InviteUseState::Consumed, 2_000), now).err(),
            Some(InviteRejectReason::Consumed)
        );
        assert_eq!(
            decide_reason(checked(), &rec(InviteUseState::Revoked, 2_000), now).err(),
            Some(InviteRejectReason::Revoked)
        );
        assert_eq!(
            decide_reason(checked(), &rec(InviteUseState::Unused, now), now).err(),
            Some(InviteRejectReason::Expired)
        );
        assert!(decide_reason(checked(), &rec(InviteUseState::Unused, now + 1), now).is_ok());
    }

    struct Counting(
        core::cell::Cell<usize>,
        Result<InviteRecord, InviteLookupFailed>,
    );

    impl InviteLookup for Counting {
        fn find(&self, _: &SecretString) -> Result<InviteRecord, InviteLookupFailed> {
            self.0.set(self.0.get() + 1);
            self.1
        }
    }

    // LIFE-4: 値が無い・不正な形では照会を呼ばない。
    #[test]
    fn redeem_skips_lookup_on_bad_value() {
        let l = Counting(core::cell::Cell::new(0), Ok(InviteRecord::NotFound));
        let bad = SecretString::new("a b");
        assert!(run(redeem_invite_start(&allow(), None, &format(), &l, 0)).is_err());
        assert!(run(redeem_invite_start(&allow(), Some(&bad), &format(), &l, 0)).is_err());
        assert_eq!(l.0.get(), 0);
    }

    // AVLB-22: 照会の失敗は LookupFailed で、開始の印に届かない。
    #[test]
    fn redeem_lookup_failure() {
        let l = Counting(core::cell::Cell::new(0), Err(InviteLookupFailed));
        let v = SecretString::new(runtime_value(3));
        let r = run(redeem_invite_start(&allow(), Some(&v), &format(), &l, 0));
        assert_eq!(r.err(), Some(InviteRedeemError::LookupFailed));
        assert_eq!(l.0.get(), 1);
        assert_eq!(
            format!("{:?}", InviteRedeemError::LookupFailed),
            "InviteRedeemError"
        );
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
