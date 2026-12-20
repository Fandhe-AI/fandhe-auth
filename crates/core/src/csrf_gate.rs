//! CSRF の Gate の判定の入出力の型（`CSRF-1`・`CSRF-20`）。
//!
//! 置き場が core であることは `D-2026-12-19-4` の (3)(a) で決まった。module 名・型名は仮称で、crate 内にとどめる（TASK-523）。
//! 判定の実装は TASK-523 の後続の段で足す。Gate の登録と 403 応答の送出は組込み先が行う（`D-2026-10-30-1`）。
//! ヘッダの値は組込み先が取り出して渡す。core は HTTP のヘッダの型を持たない（DPOL-1）。

/// 判定の入力。ヘッダの値は組込み先が取り出した文字列で、無ければ `None`。
#[derive(Debug, Clone, Copy)]
pub(crate) struct CsrfGateRequest<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) sec_fetch_site: Option<&'a str>,
    pub(crate) origin: Option<&'a str>,
}

/// 判定の設定。除外のパスは 1 パス 1 件で、完全一致で使う（`CSRF-20`）。
#[derive(Debug, Clone)]
pub(crate) struct CsrfGatePolicy {
    pub(crate) allowed_origins: Vec<String>,
    pub(crate) excluded_paths: Vec<String>,
}

/// 判定の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CsrfGateDecision {
    /// 検査して通す。
    Allow,
    /// 検査の対象外（安全なメソッド、除外のパスへの完全一致）。
    NotChecked,
    /// 403 を本文なしで返し、状態を変えない。応答の送出は組込み先。
    Reject,
}

#[cfg(test)]
mod tests;
