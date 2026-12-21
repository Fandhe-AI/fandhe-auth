//! CSRF の Gate の判定の入出力の型（`CSRF-1`・`CSRF-20`）。
//!
//! 置き場が core であることは `D-2026-12-19-4` の (3)(a) で決まった。module 名・型名は仮称で、crate 内にとどめる（TASK-523）。
//! Sec-Fetch-Site・Origin・安全なメソッドの判定は 2/8 で入った。パス除外の完全一致（`CSRF-20`）は 3/8 で入った。Gate の登録と 403 応答の送出は組込み先が行う（`D-2026-10-30-1`）。
//! ヘッダの値は組込み先が取り出して渡す。core は HTTP のヘッダの型を持たない（DPOL-1）。
//!
//! 除外のパス（`CSRF-20`・`CSRF-21`）。除外した項目は `Sec-Fetch-Site`・`Origin` を見ずに検査の対象外になる。
//! - 除外にできるのは、ブラウザを通らないクライアントのパスだけで、そのパスは Cookie を認証に使わず、クライアント認証または
//!   資格情報の検証を前提とする（`CSRF-20` の期待、`CSRF-21` の本体の部分）。どのパスがこれに当たるかの一覧は組込み先の経路表が持ち、
//!   `CSRF-21` は検討中のため、一覧の範囲と区分は人が判断して記録する（AI は確定しない）。core はこの条件を満たすかを判定できない。
//! - 項目は 1 パス 1 件の完全一致で、[`CsrfGatePolicy::new`] が形だけを検査する: 空でなく、`/` で始まり、`?`・`#` を含まない。
//!   検査を通らない項目があれば政策を作らない（黙って捨てない。`CSRF-7`）。前方一致・ワイルドカードにはならず、`*` も文字そのものとして一致する。
//! - 一致は正規化しない。大文字小文字・末尾の `/`・パーセント符号化の違う `request.path` は一致しない。`request.path` は、組込み先が
//!   除外の項目と同じ形（クエリ・フラグメントを除いたパス）で渡す。

/// 判定の入力。ヘッダの値は組込み先が取り出した文字列で、無ければ `None`。
#[derive(Debug, Clone, Copy)]
pub(crate) struct CsrfGateRequest<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) sec_fetch_site: Option<&'a str>,
    pub(crate) origin: Option<&'a str>,
}

/// 判定の設定。除外のパスは 1 パス 1 件で、完全一致で使う（`CSRF-20`）。
///
/// 除外の項目の形は [`CsrfGatePolicy::new`] だけが検査する。module 内（試験を含む）の外から欄を直に組み立てる道は置かない。
#[derive(Debug, Clone)]
pub(crate) struct CsrfGatePolicy {
    allowed_origins: Vec<String>,
    excluded_paths: Vec<String>,
}

/// 除外のパスの項目が形の検査を通らなかった理由。項目の値は持たない（外へ出さない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CsrfGatePolicyError {
    /// 空の項目。
    EmptyExcludedPath,
    /// `/` で始まらない項目（パスとして成立しない。URL 形式を含む）。
    ExcludedPathNotAbsolute,
    /// `?`（クエリ）か `#`（フラグメント）を含む項目。照合は、クエリを除いたパスと行う。
    ExcludedPathHasQueryOrFragment,
}

impl CsrfGatePolicy {
    /// 項目の形を検査して政策を作る（`CSRF-20`）。1 件でも通らなければ `Err` で、一部だけの政策は返さない。
    ///
    /// 検査するのは形だけで、項目が除外にできるパスか（ブラウザを通らず、クライアント認証が前提か。`CSRF-21`）は検査しない。
    /// 除外の項目を空にすれば全てのパスが検査の対象になる。`allowed_origins` は検査せず、完全一致で使う（`CSRF-1`）。
    pub(crate) fn new(
        allowed_origins: Vec<String>,
        excluded_paths: Vec<String>,
    ) -> Result<Self, CsrfGatePolicyError> {
        for p in &excluded_paths {
            if p.is_empty() {
                return Err(CsrfGatePolicyError::EmptyExcludedPath);
            }
            if !p.starts_with('/') {
                return Err(CsrfGatePolicyError::ExcludedPathNotAbsolute);
            }
            if p.contains(['?', '#']) {
                return Err(CsrfGatePolicyError::ExcludedPathHasQueryOrFragment);
            }
        }
        Ok(Self {
            allowed_origins,
            excluded_paths,
        })
    }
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

impl CsrfGateDecision {
    /// 拒否のときの HTTP 状態。本文の欄は持たず、拒否の理由も外へ分けない（`CSRF-1`）。
    pub(crate) const fn rejection_status(self) -> Option<u16> {
        match self {
            Self::Reject => Some(403),
            Self::Allow | Self::NotChecked => None,
        }
    }
}

/// `CSRF-1` の判定。純関数で、I/O・確保を持たない。検査を外す口は置かない（`CSRF-7`）。
///
/// `NotChecked` になるのは安全なメソッドと、除外のパスへの完全一致の 2 つだけ。
/// 許可は (a) `Sec-Fetch-Site` が `same-origin`・`none`、(c) その欄が無く `Origin` が
/// 許可リストと完全一致、の 2 条件だけ。他の入力は全て `Reject`（fail-closed）。
pub(crate) fn decide(policy: &CsrfGatePolicy, request: &CsrfGateRequest<'_>) -> CsrfGateDecision {
    // CSRF-4: 安全なメソッドは検査しない。メソッド名は大文字小文字を区別する（RFC 9110）。
    if matches!(request.method, "GET" | "HEAD" | "OPTIONS") {
        return CsrfGateDecision::NotChecked;
    }
    // CSRF-20: 除外は 1 パス 1 件の完全一致。前方一致・ワイルドカード・正規化（末尾の `/`・大文字小文字・
    // パーセント符号化・クエリの除去）をしない。一致しなければ下の検査に進む（fail-closed）。
    if policy.excluded_paths.iter().any(|p| p == request.path) {
        return CsrfGateDecision::NotChecked;
    }

    // CSRF-1 (a)(b): Sec-Fetch-Site があればその値だけで決め、Origin へは落とさない。
    if let Some(site) = request.sec_fetch_site {
        return if matches!(site, "same-origin" | "none") {
            CsrfGateDecision::Allow
        } else {
            CsrfGateDecision::Reject
        };
    }
    // CSRF-1 (c)(d)(e): 正規化せず許可リストと完全一致。空のリストは全て拒否。
    match request.origin {
        Some(o) if policy.allowed_origins.iter().any(|a| a == o) => CsrfGateDecision::Allow,
        _ => CsrfGateDecision::Reject,
    }
}

#[cfg(test)]
mod decide_tests;
#[cfg(test)]
mod exclusion_tests;
#[cfg(test)]
mod tests;
