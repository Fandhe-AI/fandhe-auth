//! 失敗の一様な表示の型（仮称 `UniformFailure`）の骨組み。
//!
//! 役割: 画面に出す失敗が、理由（未登録・登録済み、使用済み・期限切れ・不明など）によって
//! 変わらないことを型で表す。値は 1 種類しか無く、理由を運ぶ列挙子・フィールド・型引数を持たず、
//! 理由を保つ向きの変換と理由を取り出す口も持たない。
//!
//! 根拠:
//! - 1 種類の表示: `UISF-4`・`UISF-29`・`UISF-31`・`UISF-32`・`UISF-34`
//! - 関連: `UISF-26`（復旧への導線を出し分けない）・`UISF-30`（案内に内部の値を出さない）・
//!   `UISF-33`（上限後の表示が同じ）
//! - サーバー側の応答の差 0: `THRT-3`・`THRT-25`・`THRT-27`
//!
//! 境界: 本体は意味だけを持つ。文言・`data-status` などの E2E の識別子・状態コード・描画は
//! Hub の `ASCR` の担当で、ここには置かない（`D-2026-10-30-1`・`A-2026-10-30-11`）。
//! I/O・時刻・乱数を持たない（`DPOL-1`）。
//!
//! 状態: 型の名前は仮称で、対象の行はすべて検討中である（ACPT-7）。この型があることは
//! 各行を満たしたことを意味しない。
//!
//! 表示の鍵: [`FailureMessageKey`] は「理由の軸」で 1 種類の表示を指す意味だけを持つ（#5812）。
//! 文言の本文は本体に置かない（ログインの失敗の文言は Hub の `ASCR-27`。画面ごとの持ち主は未決）。鍵は復旧への導線の出し分けに使える
//! 情報を運ばない（`UISF-26`）。画面（場面）の軸を鍵に持たせるか、`UISF-33` の上限後の表示を
//! 同じ型に含めるかは〔提案〕・未決で、#5813〜#5816 で人が決める。
//!
//! ログインと再認証: [`LoginFailureReason`] と [`LoginFailureReason::fold`] を置いた（#5813）。理由は内部（監査）だけのもので、
//! 表示には理由を捨てる `fold()` の結果だけを使う。理由から表示への道は `fold()` の 1 本で、逆向きと暗黙の変換は無い
//! （`UISF-4`・`UISF-29`）。型名・置き場・公開範囲は〔提案〕で、人が決める。
//!
//! 集合に入れないもの（#5813 の対象外）:
//! - 再認証の画面で別の本人の passkey を使った場合（`LGUI-10`・`SESS-15`）。別の案内を求める原文のため、`fold()` で畳まない。
//! - 上限に達したときの表示（`LGUI-12`・`THRT-1`・`THRT-3`）。同じ型に含めるかは未決（`UISF-33` と一緒に人が決める）。
//! - fail-closed の間の表示（`AVLB-22`・`UISF-1`）。
//! - 監査の記録の理由の語彙（`PKEY-36`）。本型との関係は未決で、ここでは `AuthEvent` を作らない。
//!
//! 後続: 招待・デバイス・復旧・再招待への適用は #5814〜#5816、文言の走査は #5817、
//! 応答時間の確かめ方は #5818（許容値は測って決める。`THRT-29`）、試験の仕様は #5819、結線は #5820。

use core::fmt;

// TODO(#5814): 招待・デバイス・復旧・再招待の理由の型から、理由を捨てて畳む変換を足す（理由を保つ向きは作らない）。

/// 失敗の一様な表示を表す値。
///
/// 値は 1 種類で、どの 2 つの値も区別できない。呼び出し元（各画面の判定）は、失敗の理由に関わらず
/// この値だけを返し、表示側（Hub）はこの値から固定の表示を出す。理由は `new()` に渡せず、
/// `Debug` にも出ない（`UISF-4`・`THRT-25`。`Debug` の固定の形は `SECR-11` に倣う）。
///
/// 非公開の欄で外からの構築を禁じているため、`#[non_exhaustive]` は付けない（`LIB-22`）。
///
/// 外から構築できないこと、`Display` が無いことは次で確かめる。各 `compile_fail` は
/// パスの誤りでも合格になるため、同じパスで `new()` を呼ぶ合格の例を先に置く（陽性対照）。
///
/// ```
/// // 陽性対照: 以下の compile_fail と同じパスが解決できる
/// let _ = fandhe_auth_core::uniform_failure::UniformFailure::new();
/// ```
///
/// ```compile_fail
/// // UISF-4: struct literal で作れない
/// let _ = fandhe_auth_core::uniform_failure::UniformFailure { _private: () };
/// ```
///
/// ```compile_fail
/// // UISF-4: 理由の値からの変換が無い
/// let _ = fandhe_auth_core::uniform_failure::UniformFailure::from("expired");
/// ```
///
/// ```compile_fail
/// // UISF-4: 文言は Hub が持つため Display が無い
/// let _ = format!("{}", fandhe_auth_core::uniform_failure::UniformFailure::new());
/// ```
#[must_use]
// Default は値が 1 種類で理由を運ばないため、clippy の new_without_default に従って足す。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UniformFailure {
    // 外から struct literal で作れないようにする。理由を隠し持たない ZST のまま保つ。
    _private: (),
}

impl UniformFailure {
    /// 失敗の値を作る。引数を取らない（理由を受け取る口を作らない）。
    pub const fn new() -> Self {
        Self { _private: () }
    }

    /// 表示の鍵を返す。鍵を作る唯一の公開の道で、引数は `self` だけ（理由を受け取る口が無い。`UISF-4`）。
    ///
    /// ```
    /// // 陽性対照: 以下の compile_fail と同じパスが解決できる
    /// let _ = fandhe_auth_core::uniform_failure::UniformFailure::new().message_key();
    /// ```
    ///
    /// ```compile_fail
    /// // UISF-4: 理由を受け取る口が無い
    /// let _ = fandhe_auth_core::uniform_failure::UniformFailure::new().message_key("expired");
    /// ```
    pub const fn message_key(self) -> FailureMessageKey {
        FailureMessageKey { _private: () }
    }
}

/// ログイン・再認証の画面の失敗の内部の理由（仮称〔提案〕。名前・置き場・公開範囲は人が決める）。
///
/// 役割: 呼び出し元（ログイン・再認証の判定）が監査・ログのために理由を区別して持ち、画面には
/// [`LoginFailureReason::fold`] の結果だけを渡す。理由は画面・応答の文言・`data-status` に出してはならない
/// （`UISF-4`・`UISF-29`・`THRT-25`）。列挙子は欄を持たず、ハンドル・ライブラリの誤りの文字列・状態コードを運ばない。
/// 再認証の画面では `UnknownHandle` は起きない。別の本人の passkey（`LGUI-10`）と上限到達（`LGUI-12`）はこの型で扱わない。
///
/// `Display`・`FromStr`・`Default`・`From` は実装しない。`fold` 以外の道で表示に結び付けないため。
///
/// ```
/// // 陽性対照: 以下の compile_fail と同じパスが解決できる
/// use fandhe_auth_core::uniform_failure::{LoginFailureReason, UniformFailure};
/// let _ = LoginFailureReason::UnknownHandle.fold().message_key();
/// let _ = UniformFailure::new();
/// ```
///
/// ```compile_fail
/// // UISF-4: 理由から UniformFailure への From が無い（作る道は fold の 1 本）
/// use fandhe_auth_core::uniform_failure::{LoginFailureReason, UniformFailure};
/// let _ = UniformFailure::from(LoginFailureReason::UnknownHandle);
/// ```
///
/// ```compile_fail
/// // UISF-4: UniformFailure から理由へ戻せない
/// use fandhe_auth_core::uniform_failure::{LoginFailureReason, UniformFailure};
/// let _: LoginFailureReason = UniformFailure::new().into();
/// ```
///
/// ```compile_fail
/// // UISF-4: 理由を保つ向きの From が無い
/// use fandhe_auth_core::uniform_failure::{LoginFailureReason, UniformFailure};
/// let _ = LoginFailureReason::from(UniformFailure::new());
/// ```
///
/// ```compile_fail
/// // UISF-4: 鍵から理由へ戻せない
/// use fandhe_auth_core::uniform_failure::{LoginFailureReason, UniformFailure};
/// let _ = LoginFailureReason::from(UniformFailure::new().message_key());
/// ```
///
/// ```compile_fail
/// // UISF-4: 文言に出せるため Display が無い
/// use fandhe_auth_core::uniform_failure::LoginFailureReason;
/// let _ = format!("{}", LoginFailureReason::UnknownHandle);
/// ```
///
/// ```compile_fail
/// // UISF-4: 文字列から作れない
/// let _ = "x".parse::<fandhe_auth_core::uniform_failure::LoginFailureReason>();
/// ```
///
/// ```compile_fail
/// // UISF-4: 既定の理由を持たない
/// let _ = fandhe_auth_core::uniform_failure::LoginFailureReason::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LoginFailureReason {
    /// 未登録のハンドル（ログインの画面だけで起きる。`THRT-25`・`THRT-27`）。
    UnknownHandle,
    /// 登録済みのハンドルで passkey の操作を取り消した（`UISF-4`）。
    PasskeyCancelled,
    /// state の再使用・期限切れ（API では `state_invalid`。`PKEY-33`）。
    CeremonyStateInvalid,
    /// 署名・origin・RP ID ハッシュ・削除済みの credential など（API では `assertion_invalid`。`PKEY-33`・`PKEY-36`）。
    AssertionInvalid,
}

impl LoginFailureReason {
    /// 理由を捨てて一様な失敗に畳む。理由を捨てる一方向の唯一の道で、逆向きの道は無い（`UISF-4`）。
    /// 列挙子を足したら、ここを見直さないとコンパイルが通らない（wildcard を使わない）。
    pub const fn fold(self) -> UniformFailure {
        match self {
            Self::UnknownHandle
            | Self::PasskeyCancelled
            | Self::CeremonyStateInvalid
            | Self::AssertionInvalid => UniformFailure::new(),
        }
    }
}

/// 失敗の表示の鍵（仮称）。本体は文言を持たない。画面ごとの文言の持ち主と引き方は未決
/// （#5813〜#5816 で人が決める。ログインの失敗の文言は Hub の `ASCR-27`。`UISF-29`）。
///
/// 値は 1 種類で、理由・ハンドルの有無などを運ばない ZST である。したがって鍵の値から
/// 復旧への導線を出し分けることはできず、Hub も出し分けてはならない（`UISF-26`・`UISF-4`）。
/// 導線を常に表示することは画面の試験の対象で、本体の型では確かめられない（Hub の画面試験。#5819）。
/// 軸は「理由」で、画面の軸は持たない（未決。#5813〜#5816 で人が決める。`UISF-30`〜`UISF-33`）。
///
/// `Default` を付けないのは、作る道を [`UniformFailure::message_key`] の 1 つに保つため。
/// 単一の列挙子の enum にしないのは、後で軸を足す余地を非公開の欄で残すため。
/// 非公開の欄で外からの構築を禁じているため `#[non_exhaustive]` は付けない（`LIB-22`）。
///
/// ```
/// // 陽性対照
/// let _ = fandhe_auth_core::uniform_failure::UniformFailure::new().message_key();
/// ```
///
/// ```compile_fail
/// // UISF-4: struct literal で作れない
/// let _ = fandhe_auth_core::uniform_failure::FailureMessageKey { _private: () };
/// ```
///
/// ```compile_fail
/// // UISF-4: 理由の値からの変換が無い
/// let _ = fandhe_auth_core::uniform_failure::FailureMessageKey::from("expired");
/// ```
///
/// ```compile_fail
/// // UISF-4: 文字列から作れない
/// let _ = "x".parse::<fandhe_auth_core::uniform_failure::FailureMessageKey>();
/// ```
///
/// ```compile_fail
/// // UISF-4: 文言は Hub が持つため Display が無い
/// let k = fandhe_auth_core::uniform_failure::UniformFailure::new().message_key();
/// let _ = format!("{}", k);
/// ```
///
/// ```compile_fail
/// // UISF-4: 作る道を 1 つに保つため Default が無い
/// let _ = fandhe_auth_core::uniform_failure::FailureMessageKey::default();
/// ```
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FailureMessageKey {
    // 外から struct literal で作れないようにする。理由を隠し持たない ZST のまま保つ。
    _private: (),
}

impl fmt::Debug for FailureMessageKey {
    /// 固定の文字列だけを書く（`SECR-11` に倣う）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FailureMessageKey")
    }
}

impl fmt::Debug for UniformFailure {
    /// 固定の文字列だけを書く。derive は内部の形に依存するため使わない。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UniformFailure")
    }
}

#[cfg(test)]
mod tests {
    use super::{FailureMessageKey, LoginFailureReason, UniformFailure};
    use core::hash::{Hash, Hasher};
    use std::collections::hash_map::DefaultHasher;
    use std::collections::{HashMap, HashSet};

    fn hash_of(v: &UniformFailure) -> u64 {
        let mut h = DefaultHasher::new();
        v.hash(&mut h);
        h.finish()
    }

    // UISF-4: 前提 = new() で 2 つ作る / 期待 = 等しく、Hash も等しい（区別できる値が無い）
    // 型の形の確認で、理由を運ぶ欄の検出の主体は uisf_4_carries_no_payload（size）の試験。
    #[test]
    fn uisf_4_all_values_are_equal() {
        let a = UniformFailure::new();
        let b = UniformFailure::new();
        assert_eq!(a, b);
        assert_eq!(hash_of(&a), hash_of(&b));
    }

    // UISF-4・THRT-25: Debug は固定の文字列だけ（形は SECR-11 に倣い、{:?} と {:#?} の両方）
    #[test]
    fn uisf_4_debug_is_fixed() {
        assert_eq!(format!("{:?}", UniformFailure::new()), "UniformFailure");
        assert_eq!(format!("{:#?}", UniformFailure::new()), "UniformFailure");
    }

    // UISF-4: 理由を隠し持つ余地が無い（ZST）
    #[test]
    fn uisf_4_carries_no_payload() {
        assert_eq!(core::mem::size_of::<UniformFailure>(), 0);
    }

    // 全列挙子。網羅の match で数え、列挙子を足して配列を直し忘れるとコンパイルが落ちる。
    const ALL_LOGIN_REASONS: [LoginFailureReason; 4] = [
        LoginFailureReason::UnknownHandle,
        LoginFailureReason::PasskeyCancelled,
        LoginFailureReason::CeremonyStateInvalid,
        LoginFailureReason::AssertionInvalid,
    ];
    const fn login_reason_index(r: LoginFailureReason) -> usize {
        match r {
            LoginFailureReason::UnknownHandle => 0,
            LoginFailureReason::PasskeyCancelled => 1,
            LoginFailureReason::CeremonyStateInvalid => 2,
            LoginFailureReason::AssertionInvalid => 3,
            // non_exhaustive のため crate の外では要るが、crate 内では網羅になる。
        }
    }

    // 試験用の仮の理由の列挙（行ごと）。本物の理由の型と畳む変換は各画面の実装で置き換える。
    // TODO(#5814): 招待の本物の理由の型ができたら置き換える（UISF-31）。
    #[derive(Clone, Copy)]
    enum InviteReason {
        Used,
        Expired,
        Unknown,
        Malformed,
        OtherBrowser,
        LinkMismatch,
    }
    // TODO(#5815): 復旧の本物の理由の型ができたら置き換える（UISF-32）。
    #[derive(Clone, Copy)]
    enum RecoveryReason {
        RegisteredWrong,
        UnregisteredWrong,
        Malformed,
        Used,
    }
    // TODO(#5816): 再招待の本物の理由の型ができたら置き換える（UISF-34）。
    #[derive(Clone, Copy)]
    enum ReinviteReason {
        Used,
        Expired,
        OtherBrowser,
        Superseded,
    }

    // 理由を捨てて畳む（試験用）。本体の公開の口は理由を受け取らない（message_key は self だけ）ため、
    // この関数は本体の変換ではなく試験側の仮の畳みである。理由で分岐する構築は本体の公開 API では
    // 書けず、それを防ぐのは size_of == 0 の試験と各 compile_fail の doctest である（本体の試験は
    // この関数の検出力を持たない）。ログインの理由の本物の畳みは LoginFailureReason::fold。
    fn fold<T>(_reason: T) -> UniformFailure {
        UniformFailure::new()
    }

    fn keys<T: Copy>(reasons: &[T]) -> HashSet<FailureMessageKey> {
        reasons.iter().map(|r| fold(*r).message_key()).collect()
    }

    // 試験用の Hub の代わりの文言の表。鍵で引く（引数を捨てない）。spec の文言案・ASCR-27 は写さない。
    // 表は正規の鍵 1 つだけを持つため、鍵の Eq/Hash が値によって割れると引けずに落ちる。
    fn stub_text_table() -> HashMap<FailureMessageKey, &'static str> {
        HashMap::from([(
            UniformFailure::new().message_key(),
            "test-only-uniform-failure-text",
        )])
    }

    // UISF-4・UISF-31・UISF-32・UISF-34: 行ごとに、理由によらず鍵が 1 種類（行をまたいで比べない）
    // 型の形の確認。落ちる変更: 鍵の Eq/Hash を値ごとに割れる手書きの実装にする。
    // 理由を運ぶ欄を足す変更の検出は size_of == 0（uisf_26_key_carries_no_payload）と compile_fail の doctest。
    #[test]
    fn uisf_4_message_key_is_single_per_reason_set() {
        use InviteReason as I;
        use RecoveryReason as R;
        use ReinviteReason as N;
        let login: HashSet<_> = ALL_LOGIN_REASONS
            .iter()
            .map(|r| r.fold().message_key())
            .collect();
        assert_eq!(login.len(), 1);
        assert_eq!(
            keys(&[
                I::Used,
                I::Expired,
                I::Unknown,
                I::Malformed,
                I::OtherBrowser,
                I::LinkMismatch
            ])
            .len(),
            1
        );
        assert_eq!(
            keys(&[
                R::RegisteredWrong,
                R::UnregisteredWrong,
                R::Malformed,
                R::Used
            ])
            .len(),
            1
        );
        assert_eq!(
            keys(&[N::Used, N::Expired, N::OtherBrowser, N::Superseded]).len(),
            1
        );
    }

    // UISF-29: 理由の組の鍵で表を引くと、全員が同じ 1 つの文言に当たる（表に無い鍵は 0 件）。
    // 型の形の確認で、文言の本物の試験ではない（文言は Hub の試験: ログインは ASCR-27）。
    #[test]
    fn uisf_29_text_lookup_yields_one_text_per_reason_set() {
        let table = stub_text_table();
        let texts: HashSet<&str> = ALL_LOGIN_REASONS
            .iter()
            .map(|r| {
                *table
                    .get(&r.fold().message_key())
                    .expect("every key must hit the single table entry")
            })
            .collect();
        assert_eq!(texts.len(), 1);
    }

    // UISF-4: ログインの全理由が同じ値に畳まれ、Hash も等しい。
    // 型の形の確認（値が ZST のため構造上は分かれない）。落ちる変更: fold が値を割る実装になる。
    #[test]
    fn uisf_4_login_reasons_fold_to_one_value() {
        let first = ALL_LOGIN_REASONS[0].fold();
        for r in ALL_LOGIN_REASONS {
            assert_eq!(r.fold(), first);
            assert_eq!(hash_of(&r.fold()), hash_of(&first));
        }
        // 配列が全列挙子を過不足なく含む（match の網羅と合わせて足し忘れを落とす）。
        for (i, r) in ALL_LOGIN_REASONS.iter().enumerate() {
            assert_eq!(login_reason_index(*r), i);
        }
    }

    // UISF-4: 再認証で起きる 3 つの理由（UnknownHandle を除く）がログインと同じ鍵に当たる。
    // 画面の軸を持たない現状の確認で、軸を足すかは未決（UISF-33 と一緒に人が決める）。
    #[test]
    fn uisf_4_reauth_reasons_share_login_key() {
        let login_key = LoginFailureReason::UnknownHandle.fold().message_key();
        for r in ALL_LOGIN_REASONS
            .iter()
            .filter(|r| **r != LoginFailureReason::UnknownHandle)
        {
            assert_eq!(r.fold().message_key(), login_key);
        }
    }

    // UISF-4・SECR-23: 理由は欄を持たない列挙。落ちる変更: ハンドル・誤り文字列の欄の追加。
    #[test]
    fn uisf_4_login_reason_has_no_payload() {
        assert!(core::mem::size_of::<LoginFailureReason>() <= 1);
    }

    // UISF-26: 導線の出し分けに使える欄を鍵が運ばない（size_of == 0）。落ちる変更: ハンドルの有無などの欄を足す。
    // 導線が常に表示されることは本体の型では確かめられず、Hub の画面試験（#5819）で確かめる。
    #[test]
    fn uisf_26_key_carries_no_payload() {
        assert_eq!(core::mem::size_of::<FailureMessageKey>(), 0);
        let a = UniformFailure::new().message_key();
        let b = UniformFailure::new().message_key();
        assert_eq!(a, b);
        let mut ha = DefaultHasher::new();
        a.hash(&mut ha);
        let mut hb = DefaultHasher::new();
        b.hash(&mut hb);
        assert_eq!(ha.finish(), hb.finish());
    }

    // UISF-4・SECR-11: Debug は固定の文字列だけ
    #[test]
    fn uisf_4_message_key_debug_is_fixed() {
        let k = UniformFailure::new().message_key();
        assert_eq!(format!("{k:?}"), "FailureMessageKey");
        assert_eq!(format!("{k:#?}"), "FailureMessageKey");
    }
}
