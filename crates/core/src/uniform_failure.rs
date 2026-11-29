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
//! 文言の本文は Hub の `ASCR-27` が持ち、本体は写さない。鍵は復旧への導線の出し分けに使える
//! 情報を運ばない（`UISF-26`）。画面（場面）の軸を鍵に持たせるか、`UISF-33` の上限後の表示を
//! 同じ型に含めるかは〔提案〕・未決で、#5813〜#5816 で人が決める。
//!
//! 後続: 各画面への適用は #5813〜#5816、文言の走査は #5817、
//! 応答時間の確かめ方は #5818（許容値は測って決める。`THRT-29`）、試験の仕様は #5819、結線は #5820。

use core::fmt;

// TODO(#5813): 各画面の内部の理由の型から、理由を捨てて畳む変換を足す（理由を保つ向きは作らない）。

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
// TODO(#5813): 理由の型ができたら、理由の型からの変換が無いことの compile_fail を足す。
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

/// 失敗の表示の鍵（仮称）。Hub はこの値から固定の文言（`ASCR-27`）を引く。本体は文言を持たない。
///
/// 値は 1 種類で、理由・ハンドルの有無などを運ばない ZST である。したがって鍵やその有無で
/// 復旧への導線を出し分けることはできず、Hub も出し分けてはならない（`UISF-26`・`UISF-4`）。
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
    use super::{FailureMessageKey, UniformFailure};
    use core::hash::{Hash, Hasher};
    use std::collections::HashSet;
    use std::collections::hash_map::DefaultHasher;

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

    // 試験用の仮の理由の列挙（行ごと）。本物の理由の型と畳む変換は各画面の実装で置き換える。
    // TODO(#5813): 本物の理由の型ができたら置き換える（UISF-31・UISF-32・UISF-34）。
    #[derive(Clone, Copy)]
    enum LoginReason {
        Unregistered,
        Revoked,
        PasskeyFailed,
    }
    #[derive(Clone, Copy)]
    enum InviteReason {
        Used,
        Expired,
        Unknown,
        Malformed,
        OtherBrowser,
        LinkMismatch,
    }
    #[derive(Clone, Copy)]
    enum RecoveryReason {
        RegisteredWrong,
        UnregisteredWrong,
        Malformed,
        Used,
    }
    #[derive(Clone, Copy)]
    enum ReinviteReason {
        Used,
        Expired,
        OtherBrowser,
        Superseded,
    }

    // 理由を捨てて畳む（試験用）。落ちる変更: 理由で分岐する構築・理由を運ぶ欄を足す。
    fn fold<T>(_reason: T) -> UniformFailure {
        UniformFailure::new()
    }

    fn keys<T: Copy>(reasons: &[T]) -> HashSet<FailureMessageKey> {
        reasons.iter().map(|r| fold(*r).message_key()).collect()
    }

    // 試験用の Hub の代わりの文言の表。spec の文言案・ASCR-27 は写さない。
    fn stub_text(_: FailureMessageKey) -> &'static str {
        "test-only-uniform-failure-text"
    }

    // UISF-4・UISF-31・UISF-32・UISF-34: 行ごとに、理由によらず鍵が 1 種類（行をまたいで比べない）
    // 落ちる変更: 鍵に理由を運ぶ欄を足す（Hash/Eq が理由で割れる）。
    #[test]
    fn uisf_4_message_key_is_single_per_reason_set() {
        use InviteReason as I;
        use LoginReason as L;
        use RecoveryReason as R;
        use ReinviteReason as N;
        assert_eq!(
            keys(&[L::Unregistered, L::Revoked, L::PasskeyFailed]).len(),
            1
        );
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

    // UISF-29: 理由の組で引いた文言の種類が 1（文言の違い 0 件）。本物の文言は Hub の試験に残る。
    #[test]
    fn uisf_29_text_lookup_yields_one_text_per_reason_set() {
        let texts: HashSet<&str> = [
            LoginReason::Unregistered,
            LoginReason::Revoked,
            LoginReason::PasskeyFailed,
        ]
        .iter()
        .map(|r| stub_text(fold(*r).message_key()))
        .collect();
        assert_eq!(texts.len(), 1);
    }

    // UISF-26: 導線の出し分けに使える欄を鍵が運ばない。落ちる変更: ハンドルの有無などの欄を足す。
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
