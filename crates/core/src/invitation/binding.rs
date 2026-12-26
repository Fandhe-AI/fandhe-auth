//! 開始したブラウザへの結び付けの検査（仮称。#414・`TASK-246` の 4/6。`LIFE-9`）。
//!
//! 役割: 招待で登録を始めたブラウザに付けた結び付けの値を、登録の完了のときに、その開始で保存した state と照らす。
//! 開始に使った招待との一致も見る。照合が通ったことの印 [`RegistrationBindingVerified`] を作る道は [`decide_binding_reason`] の成功だけで、
//! 完了の段（`invitation::finish`）がこの印を要求する（HTTP のハンドラは組込み先）。別のブラウザ・別の開始・追加用の state・使用済み・期限切れは拒否する（fail-closed）。
//!
//! 境界: 値の生成・`__Host-reg` の発行と消去（`CSRF-50`）・DB の照会・ハッシュ化は組込み先の担当（`LIB-1`・`D-2026-10-30-1`）。
//! 本体はハッシュも定数時間の比較も持たず（`DPOL-47`。保存の形は `SECR-34`）、組込み先が [`RegistrationStateLookup`] の中で
//! 値を照らした結果 [`BindingMatch`]・[`InvitationMatch`] を受けて判定する。時刻は UTC のミリ秒で引数から受ける（`AUDB-16`）。
//!
//! 限界: 照合が正しいこと（ハッシュの種類・比較の仕方）は型では縛れず、組込み先の実装とストレージの契約テスト
//! （`TASK-718`・`TASK-588`）に頼る。外へ出す拒否は `InviteInvalid` の 1 種類で理由を運ばない（`THRT-25`）。
//! 表示の面は `BindingRejectReason::fold` で `UniformFailure` に畳む（`UISF-31`）。
//! 応答の同形・時間の差は `TASK-473`。名前・形は仮称で、crate の外に出さない。この module があることは `LIFE-9` を満たしたことを意味しない（`ACPT-7`）。

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::InviteInvalid;
use crate::db_contract::{PresentedInvitation, WebauthnStateId};
use crate::uniform_failure::UniformFailure;

/// state の種類。追加用の state を招待の完了に使う取り違えを拒否するため（`LIFE-9`）。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) enum RegistrationStateKind {
    /// 招待の登録用。
    InviteRegistration,
    /// passkey の追加用。
    AddCredential,
}

/// state の使用の状態。一度だけ消費することは store の担当（`AUDB-9`）。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) enum RegistrationStateUse {
    /// 未使用。
    Unused,
    /// 使用済み。
    Consumed,
}

/// 組込み先の照合の結果。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) enum BindingMatch {
    /// この開始の結び付けと一致した。
    Matched,
    /// 別の開始の結び付けだった。
    Mismatched,
    /// state に結び付けが保存されていない。
    NotStored,
}

/// 提示された招待を、開始のときに state と一緒に保存した招待と照らした結果。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) enum InvitationMatch {
    /// この開始に使った招待と一致した。
    Matched,
    /// 別の招待だった。
    Mismatched,
    /// state に招待が保存されていない。
    NotStored,
}

macro_rules! fixed_debug {
    ($($t:ident),*) => {$(
        impl fmt::Debug for $t {
            /// 固定の文字列だけを書く（`SECR-11`・`THRT-25`）。
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($t))
            }
        }
    )*};
}

fixed_debug!(
    RegistrationStateKind,
    RegistrationStateUse,
    BindingMatch,
    InvitationMatch
);

/// 見つかった state の、判定に要る部分。
#[derive(Clone)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) struct RegistrationStateView {
    state: WebauthnStateId,
    kind: RegistrationStateKind,
    use_state: RegistrationStateUse,
    binding: BindingMatch,
    invitation: InvitationMatch,
    expires_at_ms: i64,
}

impl RegistrationStateView {
    /// 引いた行の state の ID・種類・使用の状態・結び付けと招待の照合の結果・期限（UTC のミリ秒。`AUDB-16`）から作る。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "kept crate-private until the binding contract is decided (TASK-584)"
        )
    )]
    pub(crate) fn new(
        state: WebauthnStateId,
        kind: RegistrationStateKind,
        use_state: RegistrationStateUse,
        binding: BindingMatch,
        invitation: InvitationMatch,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            state,
            kind,
            use_state,
            binding,
            invitation,
            expires_at_ms,
        }
    }
}

/// 組込み先が照会して渡す結果。照会の失敗はここに入れない（`AVLB-22`）。
#[derive(Clone)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) enum RegistrationStateRecord {
    /// 該当する state が無い。
    NotFound,
    /// 該当する state がある。
    Found(RegistrationStateView),
}

/// 照会の失敗（DB 不達など）。理由も値も運ばない（`SECR-23`〜`SECR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) struct RegistrationStateLookupFailed;

fixed_debug!(
    RegistrationStateView,
    RegistrationStateRecord,
    RegistrationStateLookupFailed
);

/// 結び付けの値から state を引く読み取りだけの口。組込み先が実装する想定。
///
/// 開始のときに state と一緒に招待（のハッシュ）も保存し、提示された招待と照らした結果を返すのが実装の条件。
/// 値のハッシュ化と照らし方は実装側が行う（`DPOL-47`・`SECR-34`）。どの state を引くかは実装側が要求ごとに持つ。
/// 返す行には、その行に保存した state の ID を入れる。本体が要求の state と照らす（`LIFE-9`）。
/// 該当なしは `Ok(NotFound)` で返し、`Err` は照会の失敗だけに使う（理由で使い分けると列挙の差になる。`THRT-25`）。
// TODO(TASK-584): 契約 trait の置き場と同期／非同期を決め直す。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) trait RegistrationStateLookup {
    /// 提示された結び付けの値で state を引き、提示された招待をその行の招待と照らす。
    ///
    /// # Errors
    /// 照会の失敗（`AVLB-22` の経路）。
    fn find(
        &self,
        presented: &SecretString,
        invitation: &PresentedInvitation,
    ) -> Result<RegistrationStateRecord, RegistrationStateLookupFailed>;
}

/// 結び付けの照合が通ったことの印。外から作れず、複製できない。完了の側（`TASK-247`）が要求する。
#[must_use]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the binding contract is decided (TASK-584)"
    )
)]
pub(crate) struct RegistrationBindingVerified {
    _private: (),
}

impl fmt::Debug for RegistrationBindingVerified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationBindingVerified")
    }
}

/// 内部の拒否の理由。crate の外に出さない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingRejectReason {
    Missing,
    NotFound,
    Mismatched,
    NotStored,
    WrongKind,
    Consumed,
    InvitationMismatched,
    InvitationNotStored,
    Expired,
}

impl fmt::Debug for BindingRejectReason {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BindingRejectReason")
    }
}

impl BindingRejectReason {
    /// 理由を捨てて一様な失敗に畳む（`UISF-31`・`LIFE-9`・`THRT-25`）。逆向きと `From` は無い。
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
            Self::Missing
            | Self::NotFound
            | Self::Mismatched
            | Self::NotStored
            | Self::WrongKind
            | Self::Consumed
            | Self::InvitationMismatched
            | Self::InvitationNotStored
            | Self::Expired => UniformFailure::new(),
        }
    }
}

impl From<BindingRejectReason> for InviteInvalid {
    /// 理由を捨てて 1 種類に畳む（`THRT-25`）。crate の中だけの変換。
    fn from(_: BindingRejectReason) -> Self {
        InviteInvalid
    }
}

/// [`RegistrationBinding::verify`] の失敗。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistrationBindingError {
    /// 照合が通らない（組込み先は 1 種類に写す。`THRT-25`）。
    Invalid(InviteInvalid),
    /// 照会の失敗（組込み先の誤りの経路。`AVLB-22`）。
    LookupFailed,
}

impl fmt::Debug for RegistrationBindingError {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationBindingError")
    }
}

/// [`RegistrationBinding::verify_reason`] の失敗。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistrationBindingFailure {
    /// 照合が通らない。理由は外へ出さない（`THRT-25`）。
    Rejected(BindingRejectReason),
    /// 照会の失敗（`AVLB-22`）。
    LookupFailed,
}

impl fmt::Debug for RegistrationBindingFailure {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationBindingFailure")
    }
}

/// 照会の結果と時刻から、結び付けの照合が通るかを決める。印を作る箇所はここだけ。
/// 要求の state とは照らさない。確定へ進む入口は [`RegistrationBinding::verify_reason`] で、そこで先に照らす（`LIFE-9`）。
///
/// 通るのは「見つかった・招待用・未使用・結び付けが一致・招待が一致・`now_ms < expires_at_ms`」だけ（`exp` ちょうども拒否。`AUDB-16`）。
pub(crate) fn decide_binding_reason(
    record: &RegistrationStateRecord,
    now_ms: i64,
) -> Result<RegistrationBindingVerified, BindingRejectReason> {
    let RegistrationStateRecord::Found(view) = record else {
        return Err(BindingRejectReason::NotFound);
    };
    // LIFE-9 (3): 追加用の state では招待の完了に進めない。
    if view.kind != RegistrationStateKind::InviteRegistration {
        return Err(BindingRejectReason::WrongKind);
    }
    if view.use_state != RegistrationStateUse::Unused {
        return Err(BindingRejectReason::Consumed);
    }
    // LIFE-9: 別のブラウザ・別の開始の結び付けでは完了できない。
    match view.binding {
        BindingMatch::Matched => {}
        BindingMatch::Mismatched => return Err(BindingRejectReason::Mismatched),
        BindingMatch::NotStored => return Err(BindingRejectReason::NotStored),
    }
    // 開始に使った招待だけが完了に進める。保存が無ければ拒否する。
    match view.invitation {
        InvitationMatch::Matched => {}
        InvitationMatch::Mismatched => return Err(BindingRejectReason::InvitationMismatched),
        InvitationMatch::NotStored => return Err(BindingRejectReason::InvitationNotStored),
    }
    // AUDB-16: now < expires_at のときだけ有効。
    if now_ms < view.expires_at_ms {
        Ok(RegistrationBindingVerified { _private: () })
    } else {
        Err(BindingRejectReason::Expired)
    }
}

/// 開始したブラウザへの結び付けの検査の入口（仮称。`LIFE-9`）。
pub(crate) struct RegistrationBinding;

impl RegistrationBinding {
    /// 提示された結び付けの値を照会し、`state` の行かどうかを含めて判定する。値が無ければ照会を呼ばない。
    ///
    /// # Errors
    /// 照合が通らなければ [`RegistrationBindingError::Invalid`]、照会の失敗なら [`RegistrationBindingError::LookupFailed`]。
    // TODO(TASK-250): state の有効時間の値の宣言（本番の値を推測で置かない）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "kept crate-private until the binding contract is decided (TASK-584)"
        )
    )]
    pub(crate) fn verify(
        state: &WebauthnStateId,
        presented: Option<&SecretString>,
        invitation: &PresentedInvitation,
        lookup: &impl RegistrationStateLookup,
        now_ms: i64,
    ) -> Result<RegistrationBindingVerified, RegistrationBindingError> {
        Self::verify_reason(state, presented, invitation, lookup, now_ms)
            .map(|(mark, _)| mark)
            .map_err(|e| match e {
                RegistrationBindingFailure::Rejected(r) => {
                    RegistrationBindingError::Invalid(InviteInvalid::from(r))
                }
                RegistrationBindingFailure::LookupFailed => RegistrationBindingError::LookupFailed,
            })
    }

    /// [`Self::verify`] と同じ判定で、拒否の理由を crate 内に残す。
    /// 通ったときは、印と、判定に使った state の期限（UTC のミリ秒）を返す。確定の段が期限を確かめ直すため。
    ///
    /// # Errors
    /// 照合が通らなければ理由つきの拒否、照会の失敗なら [`RegistrationBindingFailure::LookupFailed`]。
    pub(crate) fn verify_reason(
        state: &WebauthnStateId,
        presented: Option<&SecretString>,
        invitation: &PresentedInvitation,
        lookup: &impl RegistrationStateLookup,
        now_ms: i64,
    ) -> Result<(RegistrationBindingVerified, i64), RegistrationBindingFailure> {
        let Some(value) = presented else {
            return Err(RegistrationBindingFailure::Rejected(
                BindingRejectReason::Missing,
            ));
        };
        let record = lookup
            .find(value, invitation)
            .map_err(|_| RegistrationBindingFailure::LookupFailed)?;
        // LIFE-9: 別の開始の行は、種類・使用の状態・期限を見る前に拒否する。
        if let RegistrationStateRecord::Found(view) = &record
            && view.state != *state
        {
            return Err(RegistrationBindingFailure::Rejected(
                BindingRejectReason::Mismatched,
            ));
        }
        let mark =
            decide_binding_reason(&record, now_ms).map_err(RegistrationBindingFailure::Rejected)?;
        // 判定が通るのは `Found` だけ。そうでない場合も拒否に倒す。
        let RegistrationStateRecord::Found(view) = record else {
            return Err(RegistrationBindingFailure::Rejected(
                BindingRejectReason::NotFound,
            ));
        };
        Ok((mark, view.expires_at_ms))
    }
}
