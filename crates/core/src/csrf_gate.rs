//! CSRF の Gate の判定の入出力の型（`CSRF-1`・`CSRF-20`・`CSRF-22`）。
//!
//! 置き場が core であることは `D-2026-12-19-4` の (3)(a) で決まった。module 名・型名は仮称で、名前の確定は人が行う（TASK-523）。
//! 2026-12-21 の追記: 公開に変えた（`TASK-524` 3/8。根拠は #627 のコメントの決定で、spec に記録なし）。外の crate から呼ぶときも、ヘッダの契約（`CsrfGateRequest` の doc。`CSRF-22`）を守る。
//! Sec-Fetch-Site・Origin・安全なメソッドの判定は 2/8 で入った。パス除外の完全一致（`CSRF-20`）と、除外のパスでのブラウザ由来のヘッダの拒否（`CSRF-22`）は 3/8 で入った。Gate の登録と 403 応答の送出は組込み先が行う（`D-2026-10-30-1`）。
//! 試験専用の受付（`test_receiver`。`#[cfg(test)]` で本番のビルドに入らない）と `CSRF-4` の代わりの経路の試験は 6/8 で入った。`CSRF-5` の代わりの経路での 403 の試験（`origin_reject_tests`）は 7/8 で入った。本番の経路・Gate の登録・DB の確認は組込み先が行う。
//! 検査を外す口（feature・cfg・環境変数・実行時の設定）が 0 件で、受付が試験専用の側だけにあることの走査は 8/8 で入った（`crates/core/tests/csrf_gate_switch_scan/`。`CSRF-7`）。登録箇所が 1 つであること・本番の経路から Gate なしの受付へ届かないことは #610 と組込み先に残る。
//! ヘッダの値は組込み先が取り出して渡す。core は HTTP のヘッダの型を持たない（DPOL-1）。
//!
//! 除外のパス（`CSRF-20`・`CSRF-21`・`CSRF-22`）。除外したパスの要求は、`Sec-Fetch-Site`・`Origin` の許可の判定（`CSRF-1`）の
//! 対象外になるが、ブラウザ由来のヘッダ（`Origin`・`Sec-Fetch-Site`・`Sec-Fetch-Mode`・`Sec-Fetch-Dest`）のどれかが付いた要求は
//! 値によらず `Reject` になる（`CSRF-22`。除外にできるのはブラウザを通らないクライアントのパスだけ）。どれも付いていなければ `NotChecked`。
//! - `NotChecked` は通過を意味しない。この module の検査をしなかったという結果で、バックチャネルのクライアント認証または
//!   資格情報の検証（`CSRF-21`）は別に要る。
//!   `TODO(TASK-529)`: `CSRF-22` の拒否は今は `decide` の中にある。`BackchannelGuard`〔仮称〕として分けるかは TASK-529 で決める。
//!   TASK-529 の対象に `CSRF-23`（`/revoke`・`/introspect` の同じ試験。検討中）もあり、ここでは確かめたと書かない。
//!   `TODO(TASK-529)`: 除外のパスへの安全なメソッド（`GET`・`HEAD`・`OPTIONS`）は、ブラウザ由来のヘッダが付いていても今は
//!   `NotChecked` のまま（`CSRF-1`・`CSRF-4` による。安全なメソッドは先に判定する）。これを `CSRF-22` に合わせて拒否するかは
//!   TASK-529 で決める。
//!   組込み先の前提: 除外のパスは、安全なメソッドで状態を変えず、トークンなども発行しない（`CSRF-4`）。
//! - 除外にできるのは、ブラウザを通らないクライアントのパスだけで、そのパスは Cookie を認証に使わず、クライアント認証または
//!   資格情報の検証を前提とする（`CSRF-20` の期待、`CSRF-21` の本体の部分）。どのパスがこれに当たるかの一覧は組込み先の経路表が持ち、
//!   `CSRF-21` は検討中のため、一覧の範囲と区分は人が判断して記録する（AI は確定しない）。core はこの条件を満たすかを判定できない。
//! - 項目は 1 パス 1 件の完全一致で、[`CsrfGatePolicy::new`] が形だけを検査する: 空でなく、`/` で始まり、`/` だけでなく、
//!   `?`・`#`・`%`・空白・制御文字・`//`・`.`／`..` のセグメントを含まない（[`CsrfGatePolicyError`]）。
//!   検査を通らない項目があれば政策を作らない（黙って捨てない。`CSRF-7`）。前方一致・ワイルドカードにはならず、`*` も文字そのものとして一致する。
//! - 一致は正規化しない。大文字小文字・末尾の `/`・パーセント符号化の違う `request.path` は一致しない。`request.path` は、組込み先が
//!   除外の項目と同じ形（クエリ・フラグメントを除いたパス）で渡す。

/// 判定の入力。ヘッダの値は組込み先が取り出した文字列で、無ければ `None`。
///
/// 契約（`CSRF-22`）: ヘッダが付いていれば、値が空・UTF-8 でない・重複していても必ず `Some` にする。値を読めなければ、
/// 組込み先が要求を拒否する（`None` にしない）。`None` に落とすと、ブラウザ由来のヘッダが付いた要求でも、除外のパスでだけ
/// 拒否が外れる（`decide` は `None` を「ヘッダが付いていない」と読む）。
///
/// non_exhaustive を付けない理由: 組込み先・試験が欄を直接組み立てる入力の型で、欄の集合は `CSRF-1`・`CSRF-22` の入力に固定し、走査（K4）が形を固定する。
#[derive(Debug, Clone, Copy)]
pub struct CsrfGateRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub sec_fetch_site: Option<&'a str>,
    pub origin: Option<&'a str>,
    /// `Sec-Fetch-Mode`。除外のパスでブラウザ由来かの判定（`CSRF-22`）にだけ使い、`CSRF-1` の許可の判定には使わない。
    pub sec_fetch_mode: Option<&'a str>,
    /// `Sec-Fetch-Dest`。`sec_fetch_mode` と同じく、除外のパスの判定（`CSRF-22`）にだけ使う。
    pub sec_fetch_dest: Option<&'a str>,
}

impl CsrfGateRequest<'_> {
    /// ブラウザ由来のヘッダ（`CSRF-22`）のどれかが付いているか。値は見ず、付いていれば真（空文字・未知の値も含む）。
    const fn has_browser_header(&self) -> bool {
        self.origin.is_some()
            || self.sec_fetch_site.is_some()
            || self.sec_fetch_mode.is_some()
            || self.sec_fetch_dest.is_some()
    }
}

/// 判定の設定。除外のパスは 1 パス 1 件で、完全一致で使う（`CSRF-20`）。
///
/// 欄は非公開で、crate の他の module からは [`CsrfGatePolicy::new`]（形の検査つき）でしか作れない。子 module（試験）からは
/// 欄を直に組み立てられるが、試験でも `new` を通す（形の検査を通らない設定で表を流さないため）。
#[derive(Debug, Clone)]
pub struct CsrfGatePolicy {
    allowed_origins: Vec<String>,
    /// 除外のパス。`CSRF-14` の `POST /authorize` の例外はここに入れない（ブラウザを通る経路で、`CSRF-20` のバックチャネルの
    /// 除外とは別の規則）。`TODO(TASK-528)`: 別の欄か別の型で受ける。
    excluded_paths: Vec<String>,
}

/// 除外のパスの項目が形の検査を通らなかった理由。項目の値は持たない（外へ出さない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CsrfGatePolicyError {
    /// 空の項目。
    EmptyExcludedPath,
    /// `/` で始まらない項目（パスとして成立しない。URL 形式を含む）。
    ExcludedPathNotAbsolute,
    /// `?`（クエリ）か `#`（フラグメント）を含む項目。照合は、クエリを除いたパスと行う。
    ExcludedPathHasQueryOrFragment,
    /// 空白か制御文字を含む項目。
    ExcludedPathHasWhitespaceOrControl,
    /// `%`（パーセント符号化）を含む項目。照合は復号しない。
    ExcludedPathHasPercent,
    /// `//`（空のセグメント）を含む項目。
    ExcludedPathHasEmptySegment,
    /// `/` だけの項目（ルートの除外は広すぎる）。
    ExcludedPathIsRoot,
    /// `.`・`..` のセグメントを含む項目。
    ExcludedPathHasDotSegment,
}

impl std::fmt::Display for CsrfGatePolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 項目の値は含めない（外へ出さない）。
        f.write_str(match self {
            Self::EmptyExcludedPath => "excluded path is empty",
            Self::ExcludedPathNotAbsolute => "excluded path is not absolute",
            Self::ExcludedPathHasQueryOrFragment => "excluded path has a query or fragment",
            Self::ExcludedPathHasWhitespaceOrControl => {
                "excluded path has whitespace or control characters"
            }
            Self::ExcludedPathHasPercent => "excluded path has percent-encoding",
            Self::ExcludedPathHasEmptySegment => "excluded path has an empty segment",
            Self::ExcludedPathIsRoot => "excluded path is the root",
            Self::ExcludedPathHasDotSegment => "excluded path has a dot segment",
        })
    }
}

impl std::error::Error for CsrfGatePolicyError {}

impl CsrfGatePolicy {
    /// 項目の形を検査して政策を作る（`CSRF-20`）。1 件でも通らなければ `Err` で、一部だけの政策は返さない。
    ///
    /// 検査するのは形だけで、項目が除外にできるパスか（ブラウザを通らず、クライアント認証が前提か。`CSRF-21`）は検査しない。
    /// 除外の項目を空にすれば全てのパスが検査の対象になる。`allowed_origins` は検査せず、完全一致で使う（`CSRF-1`）。
    pub fn new(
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
            if p.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(CsrfGatePolicyError::ExcludedPathHasWhitespaceOrControl);
            }
            if p.contains('%') {
                return Err(CsrfGatePolicyError::ExcludedPathHasPercent);
            }
            if p.contains("//") {
                return Err(CsrfGatePolicyError::ExcludedPathHasEmptySegment);
            }
            if p == "/" {
                return Err(CsrfGatePolicyError::ExcludedPathIsRoot);
            }
            if p.split('/').any(|seg| seg == "." || seg == "..") {
                return Err(CsrfGatePolicyError::ExcludedPathHasDotSegment);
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
#[non_exhaustive]
pub enum CsrfGateDecision {
    /// 検査して通す。
    Allow,
    /// 検査の対象外（安全なメソッド、ブラウザ由来のヘッダが無い除外のパスへの完全一致）。通過を意味しない。
    NotChecked,
    /// 403 を本文なしで返し、状態を変えない。応答の送出は組込み先。
    Reject,
}

impl CsrfGateDecision {
    /// 拒否のときの HTTP 状態。本文の欄は持たず、拒否の理由も外へ分けない（`CSRF-1`）。
    #[must_use]
    pub const fn rejection_status(self) -> Option<u16> {
        match self {
            Self::Reject => Some(403),
            Self::Allow | Self::NotChecked => None,
        }
    }
}

/// `CSRF-1` の判定。純関数で、I/O・確保を持たない。検査を外す口は置かない（`CSRF-7`）。
///
/// `NotChecked` になるのは安全なメソッドと、ブラウザ由来のヘッダが無い除外のパスへの完全一致の 2 つだけ。`NotChecked` は
/// 通過を意味しない（この検査をしなかったという結果）。除外のパスへの完全一致でも、`Origin`・`Sec-Fetch-Site`・`Sec-Fetch-Mode`・
/// `Sec-Fetch-Dest` のどれかが付いていれば値によらず `Reject`（`CSRF-22`。値が `same-origin` や自 origin でも許可しない）。
/// 安全なメソッドは先に `NotChecked` になり、この拒否は掛からない。
/// `TODO(TASK-529)`: `CSRF-22` の拒否を `BackchannelGuard`〔仮称〕に分けるかは TASK-529 で決める。
/// 除外のパス以外の許可は (a) `Sec-Fetch-Site` が `same-origin`・`none`、(c) その欄が無く `Origin` が
/// 許可リストと完全一致、の 2 条件だけ。他の入力は全て `Reject`（fail-closed）。
#[must_use]
pub fn decide(policy: &CsrfGatePolicy, request: &CsrfGateRequest<'_>) -> CsrfGateDecision {
    // CSRF-4: 安全なメソッドは検査しない。メソッド名は大文字小文字を区別する（RFC 9110）。
    if matches!(request.method, "GET" | "HEAD" | "OPTIONS") {
        return CsrfGateDecision::NotChecked;
    }
    // CSRF-20: 除外は 1 パス 1 件の完全一致。前方一致・ワイルドカード・正規化（末尾の `/`・大文字小文字・
    // パーセント符号化・クエリの除去）をしない。一致しなければ下の検査に進む（fail-closed）。
    if policy.excluded_paths.iter().any(|p| p == request.path) {
        // CSRF-22: 除外はブラウザを通らないクライアントのパスだけ。ブラウザ由来のヘッダが 1 つでも付けば、値を見ずに拒否する。
        return if request.has_browser_header() {
            CsrfGateDecision::Reject
        } else {
            CsrfGateDecision::NotChecked
        };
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
mod get_route_tests;
#[cfg(test)]
mod origin_reject_tests;
#[cfg(test)]
mod test_receiver;
#[cfg(test)]
mod tests;
