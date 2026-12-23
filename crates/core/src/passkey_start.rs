//! passkey の操作（authenticator の確認）を始めてよいかの判定（`UISF-7` の本体の部分・`PKEY-1`。TASK-774）。
//!
//! 呼び出し元への契約:
//! - 出来事を [`PersonAction`] に写すのは呼び出し元。読み込みの完了・タイマー・スクリプトからの呼び出しは `None` にする（型では保証できない）。
//! - [`PasskeyStart::WaitForCandidate`] は `mediation=conditional` の待機だけを許し、確認の開始を許さない。
//! - 結果を認証の成否・認可コードの発行の判断に使わない。
//!
//! 保留した認可要求・`state_id` は引数にも戻り値にも持たず、`req` の状態で挙動を変えない。
//! 描画・スクリプト・HTTP は持たない（LIB-1）。
//! `UISF-7` は検討中で、この module は満たした根拠にも確定にもならない（`ACPT-7`）。名前・置き場・公開は人の確認待ち。

/// 本人の画面上の操作。画面を開いた・読み込みが終わった・時間が経った、は含まない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PersonAction {
    /// 通常のボタンを押した。
    Button,
    /// conditional UI の候補を本人が選んだ。
    ConditionalCandidate,
}

/// conditional UI を補助に使うか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConditionalUi {
    /// 使わない。
    Unused,
    /// 使う。
    Used,
}

/// 判定の結果。値を運ぶ列挙子は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasskeyStart {
    /// 何も始めない。
    DoNotStart,
    /// 呼び出しの待機だけ許す。確認は始めない。
    WaitForCandidate,
    /// 確認を始めてよい。
    Start,
}

/// 本人の操作と conditional UI の有無から、始めてよいかを決める。
///
/// 起きないはずの組（使わないのに候補を選んだ）は始めない側に倒す。
pub(crate) const fn decide(
    action: Option<PersonAction>,
    conditional: ConditionalUi,
) -> PasskeyStart {
    // `_` を使わない。列挙子が増えたら、判定の見直しをコンパイルで促す。
    match (action, conditional) {
        (Some(PersonAction::Button), ConditionalUi::Unused | ConditionalUi::Used)
        | (Some(PersonAction::ConditionalCandidate), ConditionalUi::Used) => PasskeyStart::Start,
        (Some(PersonAction::ConditionalCandidate) | None, ConditionalUi::Unused) => {
            PasskeyStart::DoNotStart
        }
        (None, ConditionalUi::Used) => PasskeyStart::WaitForCandidate,
    }
}

// 列挙子に欄を足すと整数への変換がコンパイルできなくなる。
const _: u8 = PasskeyStart::Start as u8;
// 署名を固定し、保留した要求・`state_id`・文字列を引数に足せないようにする。
const _: fn(Option<PersonAction>, ConditionalUi) -> PasskeyStart = decide;

#[cfg(test)]
mod tests;
