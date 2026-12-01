//! 招待の値の検査と、登録の開始（`invite/start`）の判定（仮称。#411・`TASK-246` の 1/6）。
//!
//! 役割: 招待が無い・不明・不正な形・使用済みの値では、登録の開始が成立しないことを型と関数で表す
//! （`LIFE-4`・`D-2026-10-15-23`。招待なしの自由な登録の経路は作らない）。
//! 開始に進めることの印 [`InviteStartAccepted`] を作る道は [`decide_invite_start`] の成功だけである。
//! 後続の検査（`handle_taken` の見せ分け = `LIFE-13` は有効な招待の後に行う）は、この印を要求する形で繋ぐ。
//!
//! 境界: 本体は判定の意味だけを持つ。`invite/start` の受付・値のハッシュ化・DB の照会・401 `invite_invalid` の出力・
//! Cookie は Hub の担当で、ここには置かない（`LIB-1`・`LIB-3`・`D-2026-10-30-1`・`A-2026-10-30-12`）。
//! I/O・時刻の読み取り・乱数を持たず、時刻は UTC のミリ秒の整数で引数から受ける（`DPOL-1`・`DPOL-3`・`AUDB-16`）。
//! ハッシュの計算は本体で行わない（`DPOL-47`。保存の形は `SECR-34`）。
//!
//! 2 段の判定:
//! 1. 第 1 段 [`check_invite_value`] は、値が無い・書式の外なら照会に進ませない（`Missing`・`Malformed`）。
//! 2. 第 2 段 [`decide_invite_start`] は、呼び出し元が照会した [`InviteRecord`] と時刻から決める。進む腕は
//!    「見つかった・未使用・`now < expires_at`」の 1 つだけで、他はすべて拒否する（fail-closed。`exp` ちょうども拒否）。
//!
//! 限界: 1 の検査を通した値と、2 に渡す照会の値が同じものであることは型では縛れない。契約での担保は
//! `TASK-245`・`TASK-247` の契約テストに委ねる。照会の失敗（DB 不達など）は [`InviteRecord`] に入れない。
//! Hub の誤りの経路（`AVLB-22`）になり、[`InviteStartAccepted`] に届かない。
//!
//! 外へ出す拒否は [`InviteInvalid`] の 1 種類で、理由を運ばない（`THRT-25`）。内部の理由は `pub(crate)` で
//! crate の外に出さない（`uniform_failure::LoginFailureReason` の前例に合わせた〔提案〕）。
//! 応答の同形・時間の差は `TASK-473`、`UniformFailure`（`UISF-31`）への畳み込みは #5814 で扱う。
//! 時間の差の許容値は測って決める持ち越しで、推測の値を置かない（`THRT-29`）。
//!
//! 登録の開始の経路の一覧（#412・`TASK-246` の 2/6）: 公開の入口は [`check_invite_value`] → [`decide_invite_start`] の
//! 1 本だけで、2 つの印を作る箇所は各 1 つ、招待なしで開始に進む道は 0 件である。
//! 確認は `tests/invitation_registration_paths.rs`（ソースの走査と型の確認。〔仮想〕）。
//! 本人を作る経路の走査は `TASK-249`、HTTP の経路は Hub（`ARUN-63`・`ARUN-64`）の担当である。
//!
//! 状態: 型・関数の名前は仮称で、人の確認待ちである。この module があることは `LIFE-4` を満たしたことを
//! 意味しない（ステータスは spec の記録のまま。`ACPT-7`）。
//!
//! 外から作れないことは次で確かめる（`compile_fail` は別の誤りでも合格になるため、陽性対照を先に置く）。
//!
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::invitation::{InviteInvalid, InviteStartAccepted, InviteValueChecked};
//! let _ = core::mem::size_of::<(InviteInvalid, InviteStartAccepted, InviteValueChecked)>();
//! ```
//!
//! ```compile_fail
//! // LIFE-4: 開始の印は外から作れない（非公開の欄）
//! use fandhe_auth_core::invitation::InviteStartAccepted;
//! let _ = InviteStartAccepted { _private: () };
//! ```
//!
//! ```compile_fail
//! // LIFE-4: 形の検査を通した印も外から作れない
//! use fandhe_auth_core::invitation::InviteValueChecked;
//! let _ = InviteValueChecked { _private: () };
//! ```
//!
//! ```compile_fail
//! // THRT-25: 内部の理由は crate の外に出ていない
//! use fandhe_auth_core::invitation::InviteRejectReason;
//! ```
//!
//! ```compile_fail
//! // THRT-25: 拒否は Display を持たない（文言は Hub の担当）
//! use fandhe_auth_core::invitation::InviteInvalid;
//! fn needs_display<T: core::fmt::Display>(_: T) {}
//! needs_display(InviteInvalid);
//! ```

use core::fmt;

use fandhe_auth_secret::SecretString;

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
/// Hub は自分の持つ値からハッシュを作って照会する。検査した値と照会する値が同じことは型で縛れない（module の限界を参照）。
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

/// 呼び出し元（Hub）が照会して渡す結果。照会の失敗はここに入れない（`AVLB-22`）。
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
/// 理由を運ばない。状態コード・本文は持たず、出力は Hub の担当。`Display`・理由からの公開の `From` は無い。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteInvalid;

impl fmt::Debug for InviteInvalid {
    /// 固定の文字列だけを書く（`THRT-25`・`SECR-11`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteInvalid")
    }
}

/// 内部の拒否の理由。crate の外に出さない。監査の記録への渡し方は未決で、ここでは外へ出さない。
// TODO(#5814): `UniformFailure`（UISF-31）への畳み込みを足す。
// TODO(TASK-473): 応答の同形・時間の差の確かめ。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InviteRejectReason {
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

impl From<InviteRejectReason> for InviteInvalid {
    /// 理由を捨てて 1 種類に畳む（`THRT-25`）。crate の中だけの変換。
    fn from(_: InviteRejectReason) -> Self {
        InviteInvalid
    }
}

pub(crate) fn check_value_reason(
    presented: Option<&SecretString>,
    format: &InviteValueFormat,
) -> Result<InviteValueChecked, InviteRejectReason> {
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

/// 招待の値の形を検査する（`LIFE-4`）。値が無い・書式の外なら照会に進ませない。
///
/// # Errors
/// 理由を問わず [`InviteInvalid`] の 1 種類（`THRT-25`）。
pub fn check_invite_value(
    presented: Option<&SecretString>,
    format: &InviteValueFormat,
) -> Result<InviteValueChecked, InviteInvalid> {
    check_value_reason(presented, format).map_err(InviteInvalid::from)
}

/// 照会の結果と時刻から、登録の開始に進めるかを決める（`LIFE-4`）。
///
/// 進むのは「見つかった・未使用・`now_ms < expires_at_ms`」だけ。`now_ms` は UTC のミリ秒（`AUDB-16`）で、
/// 呼び出し元が渡す（`DPOL-3`）。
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

#[cfg(test)]
mod tests {
    use super::*;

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

    fn checked() -> InviteValueChecked {
        check_value_reason(Some(&SecretString::new(runtime_value(3))), &format()).unwrap()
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
        assert_eq!(
            check_value_reason(None, &f).err(),
            Some(InviteRejectReason::Missing)
        );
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
                check_value_reason(Some(&SecretString::new(bad.as_str())), &f).err(),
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
