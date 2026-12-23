//! 認証の画面の応答が満たすヘッダの要求値の型（仮称 `SecurityHeaders`）。
//!
//! 役割: 画面の応答に付けるヘッダの規則を、組込み先が読める型で持つ。
//! 本体は画面を描画せず HTTP も受けないため、ヘッダの付与は行わない（`D-2026-10-30-1`・`A-2026-10-30-11`）。
//! 付与の実行は組込み先の担当である。組込み先の値・本文は写さない。
//!
//! 根拠: `UISF-10`・`UISF-22`・`UISF-23`・`UISF-36`、`CSRF-28`・`CSRF-29`・`CSRF-30`・`CSRF-31`・`CSRF-32`・`CSRF-51`。
//!
//! ステータス: `UISF-10`・`UISF-22`・`UISF-36`・`CSRF-30`・`CSRF-31`・`CSRF-32`・`CSRF-51` は検討中。
//! `CSRF-28`・`CSRF-29` は確定だが、確定の範囲は旧構成の PoC-12 の SSR の画面の範囲で、新しい構成では確かめていない。
//! `UISF-23` も確定だが、範囲は「PoC-9 の承認画面のスクリプトと CSP の設定（PoC のパラメータ）の範囲」で、
//! 新しい構成では確かめていない（`D-2026-10-30-2`・`Q-2026-10-30-4`）。ここで確定と読まない（ACPT-7）。
//! 型の名前は spec 上の仮称で、確定は人が行う。
//!
//! 検証を外す設定・feature は作らない（`CSRF-7`・`DPOL-30`）。型にも「付けない」「緩める」値を置かない。
//! 外からの文字列をヘッダの値に入れる口も置かない（値は列挙型の固定の語だけから作る）。
//! 公開の列挙型は `#[non_exhaustive]`（`LIB-22`）で、列挙子は `CSRF-28`〜`CSRF-32` の値に限る。
//! `style-src` の暫定の許可（`CSRF-30`）は型に置かない。置くかどうかは #3772（TASK-531 3/8）で人が決め
//! （`TASK-532` の 2026-10-27 の追記〔`D-2026-10-27-2`〕を参照）、決まるまで `'unsafe-inline'` は足さない。
//!
//! 実装の範囲: `ScreenScripting::Standard` の CSP の必須の指令の組み立てと検査、`SecurityHeaders::new`、
//! wasm を読む画面（`ScreenScripting::LoadsWebAuthnWasm`）だけの例外（`script-src 'self' 'wasm-unsafe-eval'` と
//! `connect-src 'self'`。`CSRF-29`・`UISF-10`・`UISF-36`）。必須の組は spec から導いた案で、強さ
//! （`CSRF-32` の Should を必須に含めたこと等）と型の名前の判定は人が行う（ACPT-7）。
//! 例外の 2 点以外は Standard と同じ値になることを、表の作り方で保証する。例外は 2 点がそろい、かつ完全一致
//! （`script-src` の並びを含む）のときだけ受け入れる（この比べ方の可否も人が判定する）。
//! どの画面が wasm を読むか（範囲は `D-2026-12-11-1` の (3)(問1)。`CSRF-29` の前提の 3 種。`UISF-36` の行にこの答えの追記は無く、その行は今のまま効く）は本体は知らず、
//! 画面と `ScreenScripting` の対応を選ぶのは組込み先。組込み先が選ぶ対応は `CSRF-29`（wasm を読む画面だけに足す）と
//! `D-2026-12-11-1` の (3)(問1) を満たさなければならない（本体は対応を検査しない）。承認画面に `LoadsWebAuthnWasm` を当てない。承認画面は wasm も `fetch` も使わない（同項）。
//! 承認画面にはスクリプトを置かない（0 個が規則。`D-2026-12-22-9` の (3)(e)）。
//! `UISF-23` の期待と CSP の要求値は変えない。組込み先が描く画面は本体から見えず、`check_response` はスクリプトの数を
//! 検査しない。本体の本番のソースの側の検査と負の試験は `tests/security_headers_scan`（描画後の画面は対象外）。
//! `UISF-23` の承認画面にも `CSRF-29` をそのまま当てる（wasm を読む画面だけに `connect-src` を足す。
//! `D-2026-11-29-1` の (3)(c)）。`UISF-23` の CSP の例の `connect-src 'self'` は
//! PoC のパラメータと読む（`D-2026-11-29-1` の (3)(c)。この repo は `docs/spec` を編集しない）。
//! フレーム・補助ヘッダの規則・欠けの検査は `required_headers`・`check_response` が持つ。`frame-ancestors 'none'` を必須にしても、`UISF-22` の期待
//! （ブラウザで埋め込めないこと）を満たしたことにはならない（実機の試験の追跡先は `CSRF-12`。付与の実行は組込み先）。
//! `CSRF-24` のキャッシュのヘッダは、spec では仮称 `ResponsePolicy`（`CSRF-24` の 2026-10-30 の追記）が持つ。
//! `SecurityHeaders` に入れるかは未決で人が決める（`TASK-530`）。
//!
//! # 使い方（組込み先）
//!
//! 画面の種類を選んで規則を組み、`required_headers` の全てを応答に付け、実際の応答の全ヘッダを `check_response` に渡す。
//! 手順・`Ok` が意味しないこと・行と試験の対応は `docs/records/task-772.md`。
//!
//! ```
//! use fandhe_auth_core::security_headers::{
//!     ContentSecurityPolicy, HeaderRuleError, ScreenHeader, ScreenScripting, SecurityHeaders,
//!     StyleSrcMode,
//! };
//!
//! fn rules(screen: ScreenScripting) -> SecurityHeaders {
//!     SecurityHeaders::new(ContentSecurityPolicy::for_screen(screen, StyleSrcMode::SelfOnly))
//! }
//!
//! // wasm を読まない画面（承認画面を含む）。
//! let standard = rules(ScreenScripting::Standard);
//! let sent = standard.required_headers();
//! let observed: Vec<(&str, &str)> = sent.iter().map(|(h, v)| (h.name(), v.as_str())).collect();
//! assert_eq!(standard.check_response(&observed), Ok(()));
//! // 1 つ欠けると失敗する。
//! assert_eq!(
//!     standard.check_response(&observed[1..]),
//!     Err(HeaderRuleError::MissingHeader(ScreenHeader::ContentSecurityPolicy))
//! );
//! // 別の種類の画面の規則では通らない。
//! assert_eq!(
//!     rules(ScreenScripting::LoadsWebAuthnWasm).check_response(&observed),
//!     Err(HeaderRuleError::UnexpectedValue(ScreenHeader::ContentSecurityPolicy))
//! );
//! ```
//!
//! # 型の制約の確認
//!
//! 各 `compile_fail` は陽性対照で、直後の通る例が陰性対照。`SecurityHeaders` の対は同じ形の式で、
//! 他の対の通る例は、同じ型・import が使えること（落ちる理由が型名や import の誤りでないこと）を示す。
//! stable の rustdoc は `compile_fail,E....` のコードを照合しない（照合は nightly だけ）。コードは期待の記録にとどまり、
//! 検出力は対の差（陽性対照が落ちて陰性対照が通ること）から来る。
//! 限界: 欄の名前を変えると、陽性対照は別のエラー（E0615）で落ちるので、見かけ上は通り続ける。
//!
//! `StyleSrcMode` は `Default` を持たない。設計の選択で、組込み先が明示して選ばせる。
//!
//! ```compile_fail,E0599
//! use fandhe_auth_core::security_headers::StyleSrcMode;
//! let _ = StyleSrcMode::default();
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::StyleSrcMode;
//! let _ = StyleSrcMode::SelfOnly;
//! ```
//!
//! `ScreenScripting` は `Default` を持たない。設計の選択で、wasm の例外（`CSRF-29`）を暗黙にしない。
//!
//! ```compile_fail,E0599
//! use fandhe_auth_core::security_headers::ScreenScripting;
//! let _ = ScreenScripting::default();
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::ScreenScripting;
//! let _ = ScreenScripting::Standard;
//! ```
//!
//! `SecurityHeaders` は、外から欄を読み書きできず、作った後に方針（特に `csp`）を差し替えられない
//! 形にする（`CSRF-28`・`CSRF-29`・`CSRF-51`）。欄は private で、読み出しは同名のメソッドだけにする。
//!
//! ```compile_fail,E0616
//! use fandhe_auth_core::security_headers::{FrameOptions, SecurityHeaders};
//! fn _f(h: &SecurityHeaders) -> FrameOptions { h.frame_options }
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::{FrameOptions, SecurityHeaders};
//! fn _f(h: &SecurityHeaders) -> FrameOptions { h.frame_options() }
//! ```
//!
//! ```compile_fail,E0616
//! use fandhe_auth_core::security_headers::{ContentSecurityPolicy, SecurityHeaders};
//! fn _f(h: &SecurityHeaders) -> &ContentSecurityPolicy { &h.csp }
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::{ContentSecurityPolicy, SecurityHeaders};
//! fn _f(h: &SecurityHeaders) -> &ContentSecurityPolicy { h.csp() }
//! ```
//!
//! 検査を通らずに作れない形にするため、`SecurityHeaders`・`ContentSecurityPolicy` は `Default` を持たず、
//! `ContentSecurityPolicy` の指令の欄も読み出しだけにする。陰性対照は同じ形の関連関数・メソッドの呼び出し。
//!
//! ```compile_fail,E0599
//! use fandhe_auth_core::security_headers::SecurityHeaders;
//! let _ = SecurityHeaders::default();
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::SecurityHeaders;
//! fn _f(h: &SecurityHeaders) -> SecurityHeaders { SecurityHeaders::clone(h) }
//! ```
//!
//! ```compile_fail,E0599
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! let _ = ContentSecurityPolicy::default();
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! fn _f(p: &ContentSecurityPolicy) -> ContentSecurityPolicy { ContentSecurityPolicy::clone(p) }
//! ```
//!
//! ```compile_fail,E0616
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! fn _f(p: &ContentSecurityPolicy) -> usize { p.directives.len() }
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! fn _f(p: &ContentSecurityPolicy) -> usize { p.directives().len() }
//! ```
//!
//! 文字列から `CspSource` を作る口として、`From<&str>` と `new` が無いことを確かめる（試した範囲はこの 2 つ）。
//!
//! ```compile_fail,E0277
//! use fandhe_auth_core::security_headers::CspSource;
//! let _ = CspSource::from("'self'");
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::CspSource;
//! let _ = CspSource::from(CspSource::SelfOrigin);
//! ```
//!
//! ```compile_fail,E0599
//! use fandhe_auth_core::security_headers::CspSource;
//! let _ = CspSource::new("'self'");
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::CspSource;
//! let _ = CspSource::SelfOrigin.token();
//! ```
//!
//! 検査を通らない組を作る口が無いこと。`Vec` からの `From` は無く、外から組を渡す経路は `from_directives` と `from_directives_for_screen` だけ。
//!
//! ```compile_fail,E0277
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! let _ = ContentSecurityPolicy::from(Vec::new());
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! let _ = ContentSecurityPolicy::from_directives(Vec::new());
//! ```
//!
//! 指令を後から足す・差し替える口（`&mut` を返す読み出し）は無い。
//!
//! ```compile_fail,E0599
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! fn _f(p: &mut ContentSecurityPolicy) { p.directives_mut().clear(); }
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::ContentSecurityPolicy;
//! fn _f(p: &ContentSecurityPolicy) { p.directives().len(); }
//! ```
//!
//! `SecurityHeaders` は欄の構造体式で作れない。作る経路は検査済みの CSP を受ける `new` だけ。
//!
//! ```compile_fail,E0451
//! use fandhe_auth_core::security_headers::{
//!     ContentSecurityPolicy, ContentTypeOptions, FrameOptions, ReferrerPolicy, SecurityHeaders,
//! };
//! fn _f(csp: ContentSecurityPolicy) -> SecurityHeaders {
//!     SecurityHeaders {
//!         csp,
//!         frame_options: FrameOptions::Deny,
//!         content_type_options: ContentTypeOptions::Nosniff,
//!         referrer_policy: ReferrerPolicy::NoReferrer,
//!     }
//! }
//! ```
//!
//! ```
//! use fandhe_auth_core::security_headers::{ContentSecurityPolicy, SecurityHeaders, StyleSrcMode};
//! let _ = SecurityHeaders::new(ContentSecurityPolicy::standard(StyleSrcMode::SelfOnly));
//! ```

mod response_check;

pub use response_check::{HeaderRuleError, ScreenHeader};

/// 画面がブラウザ側の WebAuthn の wasm を読むか。
///
/// 例外を足してよいのは wasm を読む画面だけ（`CSRF-29`・`UISF-10`・`UISF-36`）。
/// 本体が持つのは画面ごとの規則だけで、どの画面がどちらかを選ぶのは組込み先（付与の実行は組込み先）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScreenScripting {
    /// wasm を読まない画面。
    Standard,
    /// wasm を読む画面。`'wasm-unsafe-eval'` と `connect-src 'self'` を足す対象。
    LoadsWebAuthnWasm,
}

/// CSP の指令の名前（`CSRF-28`・`CSRF-29`・`CSRF-32`・`CSRF-51`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CspDirective {
    /// `default-src`
    DefaultSrc,
    /// `script-src`
    ScriptSrc,
    /// `style-src`
    StyleSrc,
    /// `connect-src`
    ConnectSrc,
    /// `form-action`
    FormAction,
    /// `frame-ancestors`
    FrameAncestors,
    /// `base-uri`
    BaseUri,
}

impl CspDirective {
    /// ヘッダに書く指令の名前。
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DefaultSrc => "default-src",
            Self::ScriptSrc => "script-src",
            Self::StyleSrc => "style-src",
            Self::ConnectSrc => "connect-src",
            Self::FormAction => "form-action",
            Self::FrameAncestors => "frame-ancestors",
            Self::BaseUri => "base-uri",
        }
    }
}

/// CSP の指令に置ける値。外から任意の文字列を入れる口は無い。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CspSource {
    /// `'none'`
    None,
    /// `'self'`
    SelfOrigin,
    /// `'wasm-unsafe-eval'`。wasm を読む画面だけ（`CSRF-29`）。
    WasmUnsafeEval,
}

impl CspSource {
    /// ヘッダに書く値の語。
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::None => "'none'",
            Self::SelfOrigin => "'self'",
            Self::WasmUnsafeEval => "'wasm-unsafe-eval'",
        }
    }
}

/// `style-src` の構成。組込み先が明示して選ぶ（`Default` は実装しない）。
///
/// 暫定の許可（`CSRF-30`）は置かない。置くかどうかは #3772（TASK-531 3/8）で人が決める
/// （`CSRF-30`・`TASK-532` の 2026-10-27 の追記を参照）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StyleSrcMode {
    /// `'self'` だけ。`UISF-10` の厳格な構成。
    SelfOnly,
}

/// CSP の規則の違反。入力は列挙型だけなので、秘密値は含まない。
///
/// `from_directives` が返す（`CSRF-28`・`CSRF-51`・`UISF-22`）。文言は英語（`D-2026-11-20-13`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CspRuleError {
    /// 同じ指令が 2 回以上ある。ブラウザは最初だけを使うため、曖昧な組は拒否する。
    DuplicateDirective(CspDirective),
    /// この画面の規則に無い指令がある。
    DirectiveNotAllowed(CspDirective),
    /// 指令の値が要求値と完全一致しない。
    UnexpectedSources(CspDirective),
    /// 必須の指令が無い。
    MissingDirective(CspDirective),
}

impl core::fmt::Display for CspRuleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DuplicateDirective(d) => write!(f, "CSP directive is duplicated: {}", d.name()),
            Self::DirectiveNotAllowed(d) => write!(f, "CSP directive is not allowed: {}", d.name()),
            Self::UnexpectedSources(d) => {
                write!(f, "CSP directive has unexpected sources: {}", d.name())
            }
            Self::MissingDirective(d) => {
                write!(f, "required CSP directive is missing: {}", d.name())
            }
        }
    }
}

impl std::error::Error for CspRuleError {}

/// 画面ごとの必須の指令の表（この順で組み、この順で欠けを探す）。
///
/// 規則を 1 か所に持ち、組み立てと検査が同じ表を使う。まず Standard の 6 指令を組み、
/// wasm の画面だけ `script-src` の差し替えと `connect-src` の追加の 2 点を足す（`CSRF-29`）。
/// 他の指令が Standard と同じ値になることを、作り方の上で保証する。
/// 組は spec から導いた案で、強さの判定は人が行う（ACPT-7）。
fn required_directives(
    screen: ScreenScripting,
    style: StyleSrcMode,
) -> Vec<(CspDirective, &'static [CspSource])> {
    let style_sources: &'static [CspSource] = match style {
        // UISF-10・CSRF-30: 'self' だけ。暫定の 'unsafe-inline' は置かない（#3772 で人が決める）
        StyleSrcMode::SelfOnly => &[CspSource::SelfOrigin],
    };
    let mut table: Vec<(CspDirective, &'static [CspSource])> = vec![
        // CSRF-32・UISF-36: default-src 'none'
        (CspDirective::DefaultSrc, &[CspSource::None]),
        // CSRF-28・CSRF-51: script-src 'self'（'wasm-unsafe-eval' は wasm の画面だけ。下で差し替える）
        (CspDirective::ScriptSrc, &[CspSource::SelfOrigin]),
        (CspDirective::StyleSrc, style_sources),
        // CSRF-28・CSRF-51: form-action 'self'
        (CspDirective::FormAction, &[CspSource::SelfOrigin]),
        // CSRF-28・CSRF-51・UISF-22: frame-ancestors は 'none' だけ
        (CspDirective::FrameAncestors, &[CspSource::None]),
        // CSRF-32・UISF-36: base-uri 'none'
        (CspDirective::BaseUri, &[CspSource::None]),
    ];
    match screen {
        ScreenScripting::Standard => {}
        ScreenScripting::LoadsWebAuthnWasm => {
            // CSRF-29・UISF-10・UISF-36: wasm の画面だけ、例外はこの 2 点に限る
            table[1].1 = &[CspSource::SelfOrigin, CspSource::WasmUnsafeEval];
            // connect-src は CspDirective の宣言順（style-src の直後）に入れる
            table.insert(3, (CspDirective::ConnectSrc, &[CspSource::SelfOrigin]));
        }
    }
    table
}

/// CSP の指令と値の組の入れ物。検査を通った組だけを持つ。
///
/// 作る経路は `standard`・`for_screen`・`from_directives`・`from_directives_for_screen` だけで、
/// どれも同じ表（画面ごとの規則）を通る。どの画面の規則で作った値かは `screen` で読める。
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentSecurityPolicy {
    screen: ScreenScripting,
    directives: Vec<(CspDirective, Vec<CspSource>)>,
}

impl ContentSecurityPolicy {
    /// ヘッダの名前。
    pub const HEADER_NAME: &'static str = "Content-Security-Policy";

    /// wasm を読まない画面（`ScreenScripting::Standard`）の必須の指令を組む。
    #[must_use]
    pub fn standard(style: StyleSrcMode) -> Self {
        Self::for_screen(ScreenScripting::Standard, style)
    }

    /// 画面の種類を明示して、その規則の必須の指令を組む。
    ///
    /// `LoadsWebAuthnWasm` だけが `'wasm-unsafe-eval'` と `connect-src 'self'` を持つ（`CSRF-29`）。
    /// 画面の種類は指令の組から推測せず、組込み先が明示して選ぶ。
    #[must_use]
    pub fn for_screen(screen: ScreenScripting, style: StyleSrcMode) -> Self {
        let directives = required_directives(screen, style)
            .into_iter()
            .map(|(d, sources)| (d, sources.to_vec()))
            .collect();
        Self { screen, directives }
    }

    /// どの画面の規則で作った値か。
    #[must_use]
    pub fn screen(&self) -> ScreenScripting {
        self.screen
    }

    /// 外から渡された組を `ScreenScripting::Standard` の規則で検査して作る。
    ///
    /// 検査の順は、重複 → 規則に無い指令 → 値の不一致 → 必須の指令の欠け。
    /// 受け入れるのは `standard(StyleSrcMode::SelfOnly)` と同じ指令・値の組に限る。
    /// 指令の並び順は問わない（順序違いは受け入れ、渡された順のまま保持する）。
    /// そのため等値（`==`）と `header_value` は並び順に依り、順序違いの組は `standard` と等しくならない。
    ///
    /// # Errors
    ///
    /// 必須の指令が無い・値が要求値と完全一致しない・同じ指令が重複する・規則に無い指令がある
    /// （例: `connect-src`。wasm の画面は `from_directives_for_screen` を使う）ときに `CspRuleError` を返す。
    pub fn from_directives(
        directives: Vec<(CspDirective, Vec<CspSource>)>,
    ) -> Result<Self, CspRuleError> {
        Self::from_directives_for_screen(ScreenScripting::Standard, directives)
    }

    /// 外から渡された組を、画面の種類を明示してその規則で検査して作る。
    ///
    /// 検査の順・完全一致・並び順の扱いは `from_directives` と同じ。`LoadsWebAuthnWasm` では
    /// `script-src 'self' 'wasm-unsafe-eval'`（この並び）と `connect-src 'self'` の両方が要り、片方だけ・値の過不足・並びの違いは拒否する
    /// （`CSRF-29`）。並びまで完全一致で比べる選択の可否は人が判定する。
    ///
    /// # Errors
    ///
    /// `from_directives` と同じ。例: Standard に `connect-src` を足すと `DirectiveNotAllowed`、
    /// wasm の画面で `connect-src` が無いと `MissingDirective`。
    pub fn from_directives_for_screen(
        screen: ScreenScripting,
        directives: Vec<(CspDirective, Vec<CspSource>)>,
    ) -> Result<Self, CspRuleError> {
        let rules = required_directives(screen, StyleSrcMode::SelfOnly);
        for (i, (d, _)) in directives.iter().enumerate() {
            if directives[..i].iter().any(|(e, _)| e == d) {
                return Err(CspRuleError::DuplicateDirective(*d));
            }
        }
        for (d, _) in &directives {
            if !rules.iter().any(|(r, _)| r == d) {
                return Err(CspRuleError::DirectiveNotAllowed(*d));
            }
        }
        for (d, sources) in &directives {
            if let Some((_, want)) = rules.iter().find(|(r, _)| r == d)
                && sources.as_slice() != *want
            {
                return Err(CspRuleError::UnexpectedSources(*d));
            }
        }
        for (r, _) in &rules {
            if !directives.iter().any(|(d, _)| d == r) {
                return Err(CspRuleError::MissingDirective(*r));
            }
        }
        Ok(Self { screen, directives })
    }

    /// 指令と値の組を順に返す。
    #[must_use]
    pub fn directives(&self) -> &[(CspDirective, Vec<CspSource>)] {
        &self.directives
    }

    /// ヘッダの値。`"<name> <src> <src>; <name> <src>"` の形で、列挙型の固定の語だけから作る。
    #[must_use]
    pub fn header_value(&self) -> String {
        self.directives
            .iter()
            .map(|(d, sources)| {
                let mut part = String::from(d.name());
                for s in sources {
                    part.push(' ');
                    part.push_str(s.token());
                }
                part
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// `X-Frame-Options` の値。`DENY` だけを表す（`CSRF-31`・`UISF-22`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameOptions {
    /// `DENY`
    Deny,
}

impl FrameOptions {
    /// ヘッダの名前。
    pub const HEADER_NAME: &'static str = "X-Frame-Options";

    /// ヘッダの値。
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Deny => "DENY",
        }
    }
}

/// `X-Content-Type-Options` の値。`nosniff` だけを表す（`CSRF-32`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentTypeOptions {
    /// `nosniff`
    Nosniff,
}

impl ContentTypeOptions {
    /// ヘッダの名前。
    pub const HEADER_NAME: &'static str = "X-Content-Type-Options";

    /// ヘッダの値。
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Nosniff => "nosniff",
        }
    }
}

/// `Referrer-Policy` の値。`no-referrer` だけを表す（`CSRF-32`。`UISF-36` の招待のリンクの値の漏れに関わる）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReferrerPolicy {
    /// `no-referrer`
    NoReferrer,
}

impl ReferrerPolicy {
    /// ヘッダの名前。
    pub const HEADER_NAME: &'static str = "Referrer-Policy";

    /// ヘッダの値。
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::NoReferrer => "no-referrer",
        }
    }
}

/// 認証の画面の応答が満たすヘッダの要求値（仮称）。
///
/// フィールドは private。作る経路は、検査済みの `ContentSecurityPolicy` を受ける `new` だけ。
/// 応答の検査は `check_response`。wasm の画面の例外は `ContentSecurityPolicy::for_screen` が持つ。付与の実行は組込み先。
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityHeaders {
    csp: ContentSecurityPolicy,
    frame_options: FrameOptions,
    content_type_options: ContentTypeOptions,
    referrer_policy: ReferrerPolicy,
}

impl SecurityHeaders {
    /// 検査済みの CSP から作る。他の 3 欄は値が 1 つの列挙型で固定する（`CSRF-31`・`CSRF-32`）。
    #[must_use]
    pub fn new(csp: ContentSecurityPolicy) -> Self {
        Self {
            csp,
            frame_options: FrameOptions::Deny,
            content_type_options: ContentTypeOptions::Nosniff,
            referrer_policy: ReferrerPolicy::NoReferrer,
        }
    }

    /// CSP の要求値。
    #[must_use]
    pub fn csp(&self) -> &ContentSecurityPolicy {
        &self.csp
    }

    /// `X-Frame-Options` の要求値。
    #[must_use]
    pub fn frame_options(&self) -> FrameOptions {
        self.frame_options
    }

    /// `X-Content-Type-Options` の要求値。
    #[must_use]
    pub fn content_type_options(&self) -> ContentTypeOptions {
        self.content_type_options
    }

    /// `Referrer-Policy` の要求値。
    #[must_use]
    pub fn referrer_policy(&self) -> ReferrerPolicy {
        self.referrer_policy
    }
}

// TODO(TASK-530): Cache-Control・Vary（CSRF-24・UISF-36）をどの型が持つかは人が決める。
