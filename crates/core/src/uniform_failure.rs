//! 失敗の一様な表示の型（仮称 `UniformFailure`）の骨組み。
//!
//! 役割: 画面に出す失敗が、理由（未登録・登録済み、使用済み・期限切れ・不明など）によって
//! 変わらないことを型で表す。値は 1 種類しか無く、理由を運ぶ列挙子・フィールド・型引数を持たず、
//! 理由を保つ向きの変換と理由を取り出す口も持たない。
//!
//! 根拠:
//! - 1 種類の表示: `UISF-4`（ログインの失敗表示）・`UISF-31`・`UISF-32`・`UISF-34`。参考: `UISF-29`（移管済み。実行は組込み先）
//! - 関連: `UISF-26`（復旧への導線を出し分けない）・`UISF-30`（案内に内部の値を出さない）・
//!   `UISF-33`（上限後の表示が同じ）
//! - サーバー側の応答の差 0: `THRT-3`・`THRT-25`・`THRT-27`
//!
//! 境界: 本体は意味だけを持つ。文言・`data-status` などの E2E の識別子・状態コード・描画は
//! 組込み先の担当で、ここには置かない（`D-2026-10-30-1`・`A-2026-10-30-11`）。
//! I/O・時刻・乱数を持たない（`DPOL-1`）。
//!
//! 状態: 型の名前は仮称で、対象の行はすべて検討中である（ACPT-7）。この型があることは
//! 各行を満たしたことを意味しない。
//!
//! 表示の鍵: [`FailureMessageKey`] は 1 種類の表示を指す意味だけを持つ。文言の本文は本体に置かない
//! （ログインの失敗の文言は組込み先。画面ごとの持ち主は未決）。鍵は復旧への導線の出し分けに使える情報を運ばない
//! （`UISF-26`）。画面（場面）の軸を鍵に持たせるか、`UISF-33` の上限後の表示を同じ型に含めるかは〔提案〕・未決で、
//! 未決（決める人は利用者。追跡は #5810）。
//!
//! ログインと再認証: 理由は `LoginFailureReason`（内部。監査の記録）だけのもので、表示には理由を捨てる
//! `LoginFailureReason::fold` の結果だけを使う。理由を受け取って [`UniformFailure`] を作る道は `fold` だけで、
//! 逆向きと暗黙の変換は無い（`UniformFailure::new()` は公開で引数を取らず、理由を運ばない。`UISF-4`。参考: `UISF-29`〔移管済み。実行は組込み先〕）。
//! 「逆向きと暗黙の変換は無い」は、crate の外からは確かめられないため、crate の中の試験（`tests` の `assert_not_impl!`）で
//! 確かめる範囲に限る。
//!
//! `LoginFailureReason` は `pub(crate)`（2026-11-30 の利用者の決定。型の doc を参照）。
//! TODO(#6236): 検証の関数ができたら、公開の範囲（列挙子・`audit_label`・`fold`）を決め直す。
//! 公開に戻すときは、消した doctest（`Debug` の固定・`audit_label`・`From`/`Display`/`FromStr`/`Default` が無いことの
//! `compile_fail`・陽性対照）を戻す。型名・置き場も〔提案〕で、人が決める。
//! 理由で表示を分けないことの確かめは、文言の走査（`tests/uniform_failure_wording_scan.rs`）・画面の試験の仕様（`docs/records/task-773-display-compare.md`）。検査への載り方は同記録の 10 章、本番の結線は #5810・#6236。
//!
//! 外から名指しできないことは次で確かめる。`compile_fail` は別の誤りでも合格になるため、同じ形で公開の
//! `UniformFailure` を名指しする合格の例を先に置く（陽性対照）。stable の rustdoc は `compile_fail,E0603` の
//! 誤りコードを照合しない（存在しない名前でも合格になることを確かめた）ため、誤りコードには頼らない。
//! 名前の変更・移動の検出は `tests` の `uisf_4_login_reason_is_nameable_inside_crate`（crate の中で名指しする）が
//! 受け持つ（doctest の綴りの追随は人の確認）。
//!
//! ```
//! // 陽性対照: 以下の compile_fail と同じ形で、公開の型なら名指しできる
//! use fandhe_auth_core::uniform_failure::UniformFailure;
//! let _ = UniformFailure::new();
//! ```
//!
//! ```compile_fail,E0603
//! // UISF-4・#6236: LoginFailureReason は crate の外に出ていない
//! use fandhe_auth_core::uniform_failure::LoginFailureReason;
//! ```
//!
//! 集合に入れないもの:
//! - 再認証の画面で別の本人の passkey を使った場合（`LGUI-10`・`SESS-15`）。別の案内を求める原文のため、`fold()` で畳まない。
//! - 上限に達したときの表示（`LGUI-12`・`THRT-1`・`THRT-3`）。同じ型に含めるかは未決（`UISF-33` と一緒に人が決める）。
//! - fail-closed の間の表示（`AVLB-22`・`UISF-1`）。
//! - 復旧の上限に達した後の表示（`UISF-33`・`THRT-1`）。同じ型に含めるかは未決。
//!
//! 監査の記録との関係: `LoginFailureReason::audit_label` が `PKEY-36` の監査の記録に渡す口。
//! `AuthEvent` へ列挙子で渡すこと・理由を監査の記録にだけ出すことは `D-2026-11-30-5` の (3)(b)(c)。ここでは `AuthEvent` を作らない。
//! 名前・値は `D-2026-12-01-3` に記録がある。文字列で返す形の答えは `D-2026-12-11-1` の (3)(問3)（記録者の読みを含む）。
//! 残りの未決（#6236）は、`AuthEvent` を受ける側がログに書く場合の扱い（`D-2026-11-30-5` の (5)(e)）・検証の関数ができた後の公開の範囲。
//!
//! 招待（`UISF-31`）: 開始と完了の拒否の理由は `InviteRejectReason::fold`・`BindingRejectReason::fold` で畳む（試験は
//! `invitation/tests/uniform_display_tests.rs`）。承認口（`UISF-30`）は畳まず、案内に値を出さないことを
//! `approval_confirmation` の試験と走査で確かめる（場面ごとの案内の差は許される）。
//!
//! 復旧（`UISF-32`）: 理由は `RecoveryFailureReason`（内部）で、表示には `fold` の結果だけを使う（試験は
//! `uniform_failure/recovery_display_tests.rs`）。本体が観測できる違いだけを列挙子にし、ストレージの契約が区別しない
//! 誤り・使用済み・別の本人・失効済みは 1 つにまとめる（`THRT-25`・`LIFE-24`）。`UISF-33` の上限後の表示は同じ型に
//! 含めるか未決で、この型は登録の有無を同じ値に畳むところまでを持つ。型があっても `UISF-32`・`UISF-33` を満たしたことにはならない（ACPT-7）。
//!
//! ```compile_fail,E0603
//! // UISF-32・#6236: RecoveryFailureReason は crate の外に出ていない（陽性対照は上の UniformFailure の例）
//! use fandhe_auth_core::uniform_failure::RecoveryFailureReason;
//! ```
//!
//! 再招待（`UISF-34`）: 理由は `ReinviteFailureReason`（内部）で、表示には `fold` の結果だけを使う（試験は
//! `uniform_failure/reinvite_display_tests.rs`）。本体が観測できる違いだけを列挙子にし、ストレージの契約が区別しない
//! 使用済み・失効済み（新しい再招待の発行による失効を含む）は 1 つにまとめる（`LIFE-42`・`THRT-25`）。
//! 型があっても `UISF-34` を満たしたことにはならない（ACPT-7）。
//!
//! ```compile_fail,E0603
//! // UISF-34・#6236: ReinviteFailureReason は crate の外に出ていない（陽性対照は上の UniformFailure の例）
//! use fandhe_auth_core::uniform_failure::ReinviteFailureReason;
//! ```
//!
//! 後続: 応答時間の確かめ方は `docs/records/task-773-response-time.md`（許容値は測って決める。`THRT-29`）、試験の仕様は `docs/records/task-773-display-compare.md`、本番の結線は #5810・#6236。

use core::fmt;

/// 失敗の一様な表示を表す値。
///
/// 値は 1 種類で、どの 2 つの値も区別できない。呼び出し元（各画面の判定）は、失敗の理由に関わらず
/// この値だけを返し、表示側（組込み先）はこの値から固定の表示を出す。理由は `new()` に渡せず、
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
/// // UISF-4: 文言は組込み先が持つため Display が無い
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
/// 役割: 呼び出し元（ログイン・再認証の判定）が監査の記録のために理由を区別して持ち（`PKEY-36`）、画面には
/// [`LoginFailureReason::fold`] の結果だけを渡す。理由は画面・応答の文言・`data-status` に出してはならない
/// （`UISF-4`・`THRT-25`。参考: `UISF-29`〔移管済み。実行は組込み先〕）。
///
/// 利用者の決定（2026-11-30。`D-2026-11-30-5`）: 理由は監査の記録（`AuthEvent` 経由）にだけ出し、組込み先のログには出さない
/// （(3)(b)）。`AuthEvent` へは列挙子で渡す（(3)(c)）。監査のラベルは公開のコードと重ならない値にする（(3)(d)）。
/// `Debug` を固定にし、監査の記録の理由は別のメソッドで出す。`audit_label` の名前と値は `D-2026-12-01-3`、
/// 文字列で返す形は `D-2026-12-11-1` の (3)(問3)。残りの未決（#6236）は、`AuthEvent` を受ける側が
/// ログに書く場合の扱い（(5)(e)。`HOST-10`・`HOST-13` に関わる）・検証の関数ができた後の公開の範囲。
/// 列挙子は欄を持たず、ハンドル・ライブラリの誤りの文字列・状態コードを運ばない。
/// 再認証の画面では `UnknownHandle` は起きないというのは書き手の読み（再認証はセッションの本人に限るため。`LGUI-6`・`SESS-15`）。
/// 別の本人の passkey（`LGUI-10`）と上限到達（`LGUI-12`）はこの型で扱わない。
///
/// `Debug` は列挙子名を出さず、固定の文字列だけを書く（`{:?}`・`{:#?}` とも。`SECR-11` に倣う）。
/// 理由を文字列として出す口は [`LoginFailureReason::audit_label`] だけで、`Debug`・`Display` の暗黙の経路では出ない。
/// `Display`・`FromStr`・`Default`・`From` は実装しない。理由を表示の文言に直結させず、
/// 理由を受け取って [`UniformFailure`] を作る道を `fold` だけに保つため。
///
/// crate の外に出さない（`pub(crate)`。`UISF-4`。`D-2026-11-30-5` の (3) の付記。実装 repo の範囲で、spec の要求ではない）。
/// 検証の関数ができるまでの措置で、組込み先は理由を `match` で分けられない。公開の作り方は `TASK-773` の続きで決める（#6236）。
/// 上の性質（`From`・`Display` などが無いこと）は crate の外からは確かめられないため、`tests` で確かめる範囲に限る
/// （`Debug` の固定・畳みの 1 種類・欄を持たないこと・変換の trait の実装が無いこと〔`assert_not_impl!`〕）。
/// 実装の無さは `compile_fail` の doctest では確かめられない。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the verification function exists (TASK-773 follow-up, #6236); no code constructs the variants yet"
    )
)]
// `#[non_exhaustive]` は crate の中では効かない。公開に戻すときのために残す（#6236）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub(crate) enum LoginFailureReason {
    /// 未登録のハンドル（`THRT-25`・`THRT-27`）。再認証の画面では起きないというのは書き手の読み（`LGUI-6`・`SESS-15`）。
    UnknownHandle,
    /// 登録済みのハンドルで passkey の操作を取り消した（`UISF-4`）。
    PasskeyCancelled,
    /// state の再使用・期限切れ（`PKEY-33` の記述では API のコードは `state_invalid` だが、外へは返さず `login_failed` を返す。この区別を監査の記録にだけ残す（ラベルは `audit_label`。`D-2026-11-30-5` の (3)(a)・(3)(d)））。
    CeremonyStateInvalid,
    /// 署名・origin・RP ID ハッシュ・削除済みの credential など（`PKEY-33` の記述では API のコードは `assertion_invalid` だが、外へは返さず `login_failed` を返す。この区別を監査の記録にだけ残す（ラベルは `audit_label`。`D-2026-11-30-5` の (3)(a)・(3)(d)。`PKEY-36`））。
    AssertionInvalid,
    /// login/finish に認証以外の種類の state を渡した（`PKEY-14` の `state_kind`。別の本人の `state_mismatch` とは別）。
    /// 外へは `login_failed` を返し（`D-2026-12-11-1` の (3)(問2)）、区別は内部にだけ残す。名前は仮称で人の確認待ち（ACPT-7）。
    StateKindMismatch,
}

// TODO(#6236): 検証の関数（TASK-773 の続き）ができたら公開の範囲を決め、`expect(dead_code)` を外す。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the verification function exists (TASK-773 follow-up, #6236); nothing calls these methods yet"
    )
)]
impl LoginFailureReason {
    /// 監査の記録に残す理由のラベルを返す（`PKEY-36`）。
    ///
    /// 監査の記録にだけ使う。画面・応答・`data-status` に使わない（`UISF-4`・`THRT-25`）。
    /// ログの本文にも使わない（組込み先のログには出さない。`D-2026-11-30-5` の (3)(b)）。
    /// `AuthEvent` を受ける側がログに書く場合の扱いは未決（同 (5)(e)。#6236）。
    /// 返す文字列は列挙子ごとの固定の英字で、値・ハンドル・誤りの文字列を含まない。
    /// 名前（`audit_label`）と値は `D-2026-12-01-3` に記録がある。
    /// `auth_rejected:state_kind` の値の根拠は `D-2026-12-20-3`、この列挙子への割り当ての根拠は #7042。
    /// 値は `PKEY-36` の `auth_rejected:<理由>` の形に従う。接頭辞があるため、公開のコード（`login_failed`・`state_invalid`・
    /// `assertion_invalid` など。`:` を含まないというのは `PKEY-34` の一覧の読み）と重ならない。
    /// 「監査のラベルは公開のコードと重ならない値にする」は `D-2026-11-30-5` の (3)(d)。
    /// 今は crate の外に出さない（同 (3) の付記）。文字列で返す形は `D-2026-12-11-1` の (3)(問3)。残りの未決（#6236）は `AuthEvent` を受ける側がログに書く場合の扱い（同 (5)(e)）・
    /// 検証の関数ができた後の公開の範囲。
    /// `AuthEvent` へは列挙子で渡し、文字列にするのは送り出すときの直列化だけ（同 (3)(c)。`HOST-10`）。
    pub(crate) const fn audit_label(&self) -> &'static str {
        match self {
            Self::UnknownHandle => "auth_rejected:unknown_handle",
            Self::PasskeyCancelled => "auth_rejected:passkey_cancelled",
            Self::CeremonyStateInvalid => "auth_rejected:ceremony_state_invalid",
            Self::AssertionInvalid => "auth_rejected:assertion_invalid",
            Self::StateKindMismatch => "auth_rejected:state_kind",
        }
    }

    /// 理由を捨てて一様な失敗に畳む。理由を受け取って [`UniformFailure`] を作る道はこれだけで、逆向きの道は無い
    /// （引数を取らない `UniformFailure::new()` は別。`UISF-4`）。
    /// 列挙子を足したら、ここを見直さないとコンパイルが通らない（wildcard を使わない）。
    pub(crate) const fn fold(self) -> UniformFailure {
        match self {
            Self::UnknownHandle
            | Self::PasskeyCancelled
            | Self::CeremonyStateInvalid
            | Self::AssertionInvalid
            | Self::StateKindMismatch => UniformFailure::new(),
        }
    }
}

/// 復旧の画面の失敗の内部の理由（仮称〔提案〕。名前・置き場・列挙子の切り方は人が決める）。
///
/// 役割: 呼び出し元（復旧の開始の判定）が理由を持ち、画面には [`RecoveryFailureReason::fold`] の結果だけを渡す
/// （`UISF-32`・`THRT-25`）。理由は画面・応答に出さない。型を置いても `UISF-32`・`UISF-33` を満たしたことにはならない（ACPT-7）。
/// 列挙子は欄を持たず、ハンドル・コード・誤りの文字列・状態コードを運ばない（`SECR-23`）。
/// `Debug` は固定の文字列だけで列挙子名も出さない。`Display`・`FromStr`・`Default`・`From` は実装しない。
/// crate の外に出さない（`pub(crate)`。公開の範囲は #6236、結線は #5810）。監査のラベルは決定が無く置かない。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the wiring exists (TASK-773 follow-up, #5810, #6236); only the crate-private redeem functions construct the variants, and they have no production caller yet"
    )
)]
// `#[non_exhaustive]` は crate の中では効かない。公開に戻すときのために残す（#6236）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub(crate) enum RecoveryFailureReason {
    /// ハンドルから本人を引けない（未登録。`THRT-25`）。
    UnknownHandle,
    /// コードの形式の不正（`UISF-32`）。
    CodeMalformed,
    /// コードを受け付けない。誤り・使用済み・別の本人・失効済みを区別しない（`THRT-25`・`LIFE-24`）。
    /// ストレージの契約の拒否のほか、照会した持ち主の不一致、確認コードの印の本人か復旧の要求の不一致、
    /// その印の期限切れと残り時間の上限超過（`LIFE-63`。印の 3 つは開始の操作を呼ばない）にも使う。
    CodeRejected,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the wiring exists (TASK-773 follow-up, #5810, #6236); nothing calls these methods yet"
    )
)]
impl RecoveryFailureReason {
    /// 理由を捨てて一様な失敗に畳む。逆向きの道は無い（wildcard を使わない）。
    pub(crate) const fn fold(self) -> UniformFailure {
        match self {
            Self::UnknownHandle | Self::CodeMalformed | Self::CodeRejected => UniformFailure::new(),
        }
    }
}

/// 再招待の画面の失敗の内部の理由（仮称〔提案〕。名前・置き場・列挙子の切り方は人が決める）。
///
/// 役割: 呼び出し元（再招待の開始・完了の判定）が理由を持ち、画面には [`ReinviteFailureReason::fold`] の結果だけを渡す
/// （`UISF-34`・`LIFE-42`・`THRT-25`）。理由は画面・応答に出さない。型を置いても `UISF-34` を満たしたことにはならない（ACPT-7）。
/// 列挙子は欄を持たず、値・誤りの文字列を運ばない（`SECR-23`）。`Debug` は固定の文字列だけで列挙子名も出さない。
/// `Display`・`FromStr`・`Default`・`From` は実装しない。crate の外に出さない（`pub(crate)`。公開の範囲は #6236、結線は #5810）。
/// 監査のラベルは決定が無く置かない。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the wiring exists (TASK-773 follow-up, #5810, #6236); no code constructs the variants yet"
    )
)]
// `#[non_exhaustive]` は crate の中では効かない。公開に戻すときのために残す（#6236）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub(crate) enum ReinviteFailureReason {
    /// 値が無い・形が違う（`PresentedReinvitation::new` が `None`）。
    Missing,
    /// ストレージの契約の一様の拒否。使用済み・失効済み（新しい再招待の発行を含む）・不明を区別しない（`THRT-25`・`LIFE-42`）。
    Rejected,
    /// 期限切れ（`AUDB-16`）。
    Expired,
    /// 開始と完了のブラウザが違う（〔提案〕。この理由を出す検査は本体にまだ無く、結線は #5810）。
    BindingRejected,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the wiring exists (TASK-773 follow-up, #5810, #6236); nothing calls these methods yet"
    )
)]
impl ReinviteFailureReason {
    /// 理由を捨てて一様な失敗に畳む。逆向きの道は無い（wildcard を使わない）。
    pub(crate) const fn fold(self) -> UniformFailure {
        match self {
            Self::Missing | Self::Rejected | Self::Expired | Self::BindingRejected => {
                UniformFailure::new()
            }
        }
    }
}

/// 失敗の表示の鍵（仮称）。本体は文言を持たない。画面ごとの文言の持ち主と引き方は未決
/// （未決。決める人は利用者で、追跡は #5810。ログインの失敗の文言は組込み先。`UISF-29`〔移管済み。実行は組込み先〕）。
///
/// 値は 1 種類で、理由・ハンドルの有無などを運ばない ZST である。したがって鍵の値から
/// 復旧への導線を出し分けることはできず、組込み先も出し分けてはならない（`UISF-26`・`UISF-4`）。
/// 導線を常に表示することは画面の試験の対象で、本体の型では確かめられない（組込み先の画面試験。`docs/records/task-773-display-compare.md`）。
/// 軸は「理由」で、画面の軸は持たない（未決。決める人は利用者で、追跡は #5810。`UISF-30`〜`UISF-33`）。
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
/// // UISF-4: 文言は組込み先が持つため Display が無い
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

impl fmt::Debug for LoginFailureReason {
    /// 固定の文字列だけを書く。列挙子名も出さない（`THRT-25`・`SECR-11` に倣う）。
    /// 区別が要る監査の記録は [`LoginFailureReason::audit_label`] を明示して呼ぶ。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginFailureReason")
    }
}

impl fmt::Debug for RecoveryFailureReason {
    /// 固定の文字列だけを書く。列挙子名も出さない（`THRT-25`・`SECR-11` に倣う）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryFailureReason")
    }
}

impl fmt::Debug for ReinviteFailureReason {
    /// 固定の文字列だけを書く。列挙子名も出さない（`THRT-25`・`SECR-11` に倣う）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReinviteFailureReason")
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
    use super::{
        FailureMessageKey, LoginFailureReason, RecoveryFailureReason, ReinviteFailureReason,
        UniformFailure,
    };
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
    const ALL_LOGIN_REASONS: [LoginFailureReason; 5] = [
        LoginFailureReason::UnknownHandle,
        LoginFailureReason::PasskeyCancelled,
        LoginFailureReason::CeremonyStateInvalid,
        LoginFailureReason::AssertionInvalid,
        LoginFailureReason::StateKindMismatch,
    ];
    const fn login_reason_index(r: LoginFailureReason) -> usize {
        match r {
            LoginFailureReason::UnknownHandle => 0,
            LoginFailureReason::PasskeyCancelled => 1,
            LoginFailureReason::CeremonyStateInvalid => 2,
            LoginFailureReason::AssertionInvalid => 3,
            LoginFailureReason::StateKindMismatch => 4,
            // `#[non_exhaustive]` は crate の中では効かず、ここの match は網羅になる（wildcard は要らない）。
        }
    }

    // 本物の理由の型と畳む変換: 招待（UISF-31）は `invitation/tests/uniform_display_tests.rs`、
    // 復旧（UISF-32）は `recovery_display_tests.rs`、再招待（UISF-34）は `reinvite_display_tests.rs`。

    // 試験用の組込み先の代わりの文言の表。鍵で引く（引数を捨てない）。spec の文言案は写さない。
    // 表は正規の鍵 1 つだけを持つため、鍵の Eq/Hash が値によって割れると引けずに落ちる。
    fn stub_text_table() -> HashMap<FailureMessageKey, &'static str> {
        HashMap::from([(
            UniformFailure::new().message_key(),
            "test-only-uniform-failure-text",
        )])
    }

    // UISF-4・UISF-32・UISF-34: 行ごとに、理由によらず鍵が 1 種類（行をまたいで比べない）
    // 型の形の確認。落ちる変更: 鍵の Eq/Hash を値ごとに割れる手書きの実装にする。
    // 理由を運ぶ欄を足す変更の検出は size_of == 0（uisf_26_key_carries_no_payload）と compile_fail の doctest。
    #[test]
    fn uisf_4_message_key_is_single_per_reason_set() {
        let login: HashSet<_> = ALL_LOGIN_REASONS
            .iter()
            .map(|r| r.fold().message_key())
            .collect();
        assert_eq!(login.len(), 1);
        let recovery: HashSet<_> = [
            RecoveryFailureReason::UnknownHandle,
            RecoveryFailureReason::CodeMalformed,
            RecoveryFailureReason::CodeRejected,
        ]
        .iter()
        .map(|r| r.fold().message_key())
        .collect();
        assert_eq!(recovery.len(), 1);
        let reinvite: HashSet<_> = [
            ReinviteFailureReason::Missing,
            ReinviteFailureReason::Rejected,
            ReinviteFailureReason::Expired,
            ReinviteFailureReason::BindingRejected,
        ]
        .iter()
        .map(|r| r.fold().message_key())
        .collect();
        assert_eq!(reinvite.len(), 1);
    }

    // UISF-29（移管済み。実行は組込み先）: 理由の組の鍵で表を引くと、全員が同じ 1 つの文言に当たる（表に無い鍵は 0 件）。
    // 型の形の確認で、文言の本物の試験ではない（文言は組込み先の試験）。
    // UISF-29 は移管済みで、この試験は UISF-4 の条件のうち型の形の部分（理由によらず 1 種類）を確かめる。試験名は履歴を追いやすいよう変えない。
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

    // UISF-4: UnknownHandle を除く 4 つの理由がログインと同じ鍵に当たる。
    // 再認証では UnknownHandle は起きないというのは書き手の読み（再認証はセッションの本人に限るため。LGUI-6・SESS-15）で、
    // 断定しない。画面の軸を持たない現状の確認で、軸を足すかは未決（UISF-33 と一緒に人が決める）。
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
    // 導線が常に表示されることは本体の型では確かめられず、組込み先の画面試験（`docs/records/task-773-display-compare.md`）で確かめる。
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

    // UISF-4・THRT-25・SECR-11: LoginFailureReason の Debug は 5 つの列挙子すべてで固定の文字列と完全一致し、
    // 列挙子名・監査のラベルを含まない（{:?} と {:#?} の両方）。
    #[test]
    fn uisf_4_login_reason_debug_is_fixed_for_all_variants() {
        for r in ALL_LOGIN_REASONS {
            assert_eq!(format!("{r:?}"), "LoginFailureReason");
            assert_eq!(format!("{r:#?}"), "LoginFailureReason");
            for out in [format!("{r:?}"), format!("{r:#?}")] {
                for name in [
                    "UnknownHandle",
                    "PasskeyCancelled",
                    "CeremonyStateInvalid",
                    "AssertionInvalid",
                    "StateKindMismatch",
                ] {
                    assert!(!out.contains(name));
                }
                assert!(!out.contains(r.audit_label()));
                // 接頭辞を除いた理由の部分も出ない（接頭辞だけを外した出力を見逃さない）。
                let reason = r.audit_label().strip_prefix("auth_rejected:").unwrap();
                assert!(!out.contains(reason));
            }
        }
    }

    // PKEY-36: audit_label は 5 つの列挙子で互いに異なる。
    // 値と名前は利用者の決定（`D-2026-12-01-3`。`state_kind` の値は `D-2026-12-20-3`、割り当ては #7042）。値を変えるときはここも直す。
    #[test]
    fn pkey_36_audit_label_is_distinct_per_variant() {
        let labels: HashSet<&str> = ALL_LOGIN_REASONS.iter().map(|r| r.audit_label()).collect();
        assert_eq!(labels.len(), ALL_LOGIN_REASONS.len());
        // 本体に定数が無いため、期待値をここに写して完全一致で比べる。
        assert_eq!(
            LoginFailureReason::UnknownHandle.audit_label(),
            "auth_rejected:unknown_handle"
        );
        assert_eq!(
            LoginFailureReason::PasskeyCancelled.audit_label(),
            "auth_rejected:passkey_cancelled"
        );
        assert_eq!(
            LoginFailureReason::CeremonyStateInvalid.audit_label(),
            "auth_rejected:ceremony_state_invalid"
        );
        assert_eq!(
            LoginFailureReason::AssertionInvalid.audit_label(),
            "auth_rejected:assertion_invalid"
        );
    }

    // PKEY-14・PKEY-36: 種類の取り違えは監査の記録で専用の語になり、state 不正と区別できる（#7042）。
    #[test]
    fn pkey_14_state_kind_mismatch_has_its_own_label() {
        assert_eq!(
            LoginFailureReason::StateKindMismatch.audit_label(),
            "auth_rejected:state_kind"
        );
        assert_ne!(
            LoginFailureReason::StateKindMismatch,
            LoginFailureReason::CeremonyStateInvalid
        );
    }

    // PKEY-36・PKEY-33: 監査のラベルはすべて `auth_rejected:` で始まり、代表の公開のコード 3 件と一致しない。
    // 公開のコードとの重なりを防いでいるのは接頭辞で、公開のコードが `:` を含まないのは PKEY-34 の一覧の読み
    // （一覧の全件との照合ではない）。列挙子を足すと下の match が網羅でなくなりコンパイルが落ちる。
    // 落ちる変更: 接頭辞を外す・代表の 3 件と同じ文字列に戻す。
    #[test]
    fn pkey_36_audit_label_has_prefix_and_differs_from_sample_public_codes() {
        const PUBLIC_CODES: [&str; 3] = ["login_failed", "state_invalid", "assertion_invalid"];
        for r in ALL_LOGIN_REASONS {
            // 網羅の強制（wildcard を使わない）。
            match r {
                LoginFailureReason::UnknownHandle
                | LoginFailureReason::PasskeyCancelled
                | LoginFailureReason::CeremonyStateInvalid
                | LoginFailureReason::AssertionInvalid
                | LoginFailureReason::StateKindMismatch => {}
            }
            let label = r.audit_label();
            assert!(label.starts_with("auth_rejected:"));
            assert!(label.len() > "auth_rejected:".len());
            for code in PUBLIC_CODES {
                assert_ne!(label, code);
            }
        }
    }

    // 「型 T に trait の実装が無い」をコンパイル時に確かめる（static_assertions の assert_not_impl_any! と同じ曖昧性の手法）。
    // 実装があると `AmbiguousIfImpl<_>` の候補が 2 つになり推論できず、コンパイルが落ちる。依存は足さない。
    // 陽性対照: 境界を実装のある trait（`Debug` など）に替えるとコンパイルが落ちる（scratch で確かめた）。
    macro_rules! assert_not_impl {
        ($t:ty: $($bound:tt)+) => {
            const _: fn() = || {
                trait AmbiguousIfImpl<A> {
                    fn some_item() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
                let _ = <$t as AmbiguousIfImpl<_>>::some_item;
            };
        };
    }

    // UISF-4: 理由から UniformFailure を作る道は fold だけ（From が無い）。
    assert_not_impl!(UniformFailure: From<LoginFailureReason>);
    // UISF-4: UniformFailure から理由へ戻せない（From が無い）。
    assert_not_impl!(LoginFailureReason: From<UniformFailure>);
    // Into の境界は blanket の From を経た実装も、直接の impl Into も含む。
    assert_not_impl!(UniformFailure: Into<LoginFailureReason>);
    assert_not_impl!(FailureMessageKey: Into<LoginFailureReason>);
    // UISF-4: 鍵から理由へ戻せない。
    assert_not_impl!(LoginFailureReason: From<FailureMessageKey>);
    // UISF-4: 理由を文言に直結させない（Display が無い）。
    assert_not_impl!(LoginFailureReason: core::fmt::Display);
    // UISF-4: 文字列から作れない（FromStr が無い）。
    assert_not_impl!(LoginFailureReason: core::str::FromStr);
    // UISF-4: 既定の理由を持たない（Default が無い）。
    assert_not_impl!(LoginFailureReason: Default);
    // UISF-32: 復旧の理由も同じ性質（From・Into・Display・FromStr・Default が無い）。
    assert_not_impl!(UniformFailure: From<RecoveryFailureReason>);
    assert_not_impl!(RecoveryFailureReason: From<UniformFailure>);
    assert_not_impl!(UniformFailure: Into<RecoveryFailureReason>);
    assert_not_impl!(FailureMessageKey: Into<RecoveryFailureReason>);
    assert_not_impl!(RecoveryFailureReason: From<FailureMessageKey>);
    assert_not_impl!(RecoveryFailureReason: core::fmt::Display);
    assert_not_impl!(RecoveryFailureReason: core::str::FromStr);
    assert_not_impl!(RecoveryFailureReason: Default);
    // UISF-34: 再招待の理由も同じ性質。ストレージの拒否から暗黙に作る道も置かない。
    assert_not_impl!(UniformFailure: From<ReinviteFailureReason>);
    assert_not_impl!(ReinviteFailureReason: From<UniformFailure>);
    assert_not_impl!(UniformFailure: Into<ReinviteFailureReason>);
    assert_not_impl!(FailureMessageKey: Into<ReinviteFailureReason>);
    assert_not_impl!(ReinviteFailureReason: From<FailureMessageKey>);
    assert_not_impl!(ReinviteFailureReason: From<crate::db_contract::Rejection>);
    assert_not_impl!(ReinviteFailureReason: core::fmt::Display);
    assert_not_impl!(ReinviteFailureReason: core::str::FromStr);
    assert_not_impl!(ReinviteFailureReason: Default);
    // 公開の型側の同じ性質（公開の doctest の compile_fail と二重に守る）。
    assert_not_impl!(UniformFailure: core::fmt::Display);
    assert_not_impl!(FailureMessageKey: core::fmt::Display);
    assert_not_impl!(FailureMessageKey: Default);

    // UISF-4・#6236: crate の中では型名を名指しできる。外から使えない側は module doc の compile_fail が受け持ち、
    // stable の rustdoc は誤りコードを照合しないため、名前の変更・移動は本試験で検出する（doctest の綴りの追随は人の確認）。
    #[test]
    fn uisf_4_login_reason_is_nameable_inside_crate() {
        let r: crate::uniform_failure::LoginFailureReason =
            crate::uniform_failure::LoginFailureReason::UnknownHandle;
        assert_eq!(r.fold(), UniformFailure::new());
    }

    // UISF-32・#6236: crate の中では型名を名指しできる（名前の変更・移動を検出する）。
    #[test]
    fn uisf_32_recovery_reason_is_nameable_inside_crate() {
        let r: crate::uniform_failure::RecoveryFailureReason =
            crate::uniform_failure::RecoveryFailureReason::UnknownHandle;
        assert_eq!(r.fold(), UniformFailure::new());
    }

    // UISF-34・#6236: crate の中では型名を名指しできる（名前の変更・移動を検出する）。
    #[test]
    fn uisf_34_reinvite_reason_is_nameable_inside_crate() {
        let r: crate::uniform_failure::ReinviteFailureReason =
            crate::uniform_failure::ReinviteFailureReason::Missing;
        assert_eq!(r.fold(), UniformFailure::new());
    }
}

#[cfg(test)]
mod display_test_support;
#[cfg(test)]
mod login_display_tests;
#[cfg(test)]
mod recovery_display_tests;
#[cfg(test)]
mod reinvite_display_tests;
#[cfg(test)]
mod target_coverage_tests;
