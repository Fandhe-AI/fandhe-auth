//! 認証の画面の応答が満たすヘッダの要求値の型（仮称 `SecurityHeaders`）。
//!
//! 役割: 画面の応答に付けるヘッダの規則を、組込み先（Hub）が読める型で持つ。
//! 本体は画面を描画せず HTTP も受けないため、ヘッダの付与は行わない（`D-2026-10-30-1`・`A-2026-10-30-11`）。
//! 付与の実行は Hub の担当で、CSP・フレーム・補助ヘッダは `ASCR-3`・`ASCR-4`、
//! キャッシュのヘッダは `ARUN-48` で引く。Hub の値・本文は写さない。
//!
//! 根拠: `UISF-10`・`UISF-22`・`UISF-23`・`UISF-36`、
//! `CSRF-28`・`CSRF-29`・`CSRF-30`・`CSRF-31`・`CSRF-32`・`CSRF-51`。
//!
//! ステータス: `UISF-10`・`UISF-22`・`UISF-36`・`CSRF-30`・`CSRF-31`・`CSRF-32`・`CSRF-51` は検討中。`CSRF-28`・`CSRF-29` は確定だが、
//! 確定の範囲は旧構成の PoC-12 の SSR の画面の範囲で、新しい構成では確かめていない。
//! `UISF-23` も確定だが、範囲は「PoC-9 の承認画面のスクリプトと CSP の設定（PoC のパラメータ）の範囲」で、
//! 新しい構成では確かめていない（`D-2026-10-30-2`・`Q-2026-10-30-4`）。
//! ここで確定と読まない（ACPT-7）。
//! 型の名前は spec 上の仮称で、確定は人が行う。
//!
//! 検証を外す設定・feature は作らない（`CSRF-7`・`DPOL-30`）。型にも「付けない」「緩める」値を置かない。
//! 外からの文字列をヘッダの値に入れる口も置かない。値は列挙型の固定の語だけから作る。
//! `style-src` の暫定の許可（`CSRF-30`）は型に置かない。置くかどうかは #3772（TASK-531 3/8）で人が決める
//! （`CSRF-30`・`TASK-532` の 2026-10-27 の追記〔`D-2026-10-27-2`〕を参照）。
//! `'unsafe-inline'` は、#3772 で人が決めるまで足さない。
//! 公開の列挙型は `#[non_exhaustive]` を付ける（`LIB-22`）。列挙子は `CSRF-28`〜`CSRF-32` の値に限る。
//!
//! 現状は 1/6（#5804）の骨組みで、公開のコンストラクタは無い。必須の指令の検査は #5805、
//! wasm の画面の例外は #5806、フレーム・補助ヘッダの規則は #5807 で足す。
//! `CSRF-24` のキャッシュのヘッダは、spec では仮称 `ResponsePolicy`（`CSRF-24` の 2026-10-30 の追記）が持つ。
//! `SecurityHeaders` に入れるかは #5807 で人が決める。
//!
//! # 型の制約の確認
//!
//! 各 `compile_fail` は陽性対照で、直後の通る例が陰性対照である。`SecurityHeaders` の対は同じ形の式で、
//! 他の対の通る例は、同じ型・import が使えること（落ちる理由が型名や import の誤りでないこと）を示す。
//! stable の rustdoc は `compile_fail,E....` のコードを照合しない（照合は nightly だけ）。
//! コードは期待の記録にとどまり、検出力は、陽性対照が落ちて陰性対照が通るという対の差から来る。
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

/// 画面がブラウザ側の WebAuthn の wasm を読むか。
///
/// 例外を足してよいのは wasm を読む画面だけ（`CSRF-29`・`UISF-10`・`UISF-36`）。判定は #5806 で作る。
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

/// CSP の指令と値の組の入れ物。必須の指令の組み立てと検査は #5805 で足す。
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentSecurityPolicy {
    directives: Vec<(CspDirective, Vec<CspSource>)>,
}

impl ContentSecurityPolicy {
    /// 指令と値の組を順に返す。
    #[must_use]
    pub fn directives(&self) -> &[(CspDirective, Vec<CspSource>)] {
        &self.directives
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
/// フィールドは private。検査を通らないと作れない形にするため、公開のコンストラクタは置かない。
/// 作る関数は #5805・#5806・#5807 で足す。付与の実行は Hub（`ASCR-3`・`ASCR-4`）。
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityHeaders {
    csp: ContentSecurityPolicy,
    frame_options: FrameOptions,
    content_type_options: ContentTypeOptions,
    referrer_policy: ReferrerPolicy,
}

impl SecurityHeaders {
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

// TODO(#5805): 必須の指令の組み立てと、欠けたときの検査（UISF-10・UISF-36・CSRF-28・CSRF-51）。SecurityHeaders を作る関数もここで足す。
// TODO(#5806): wasm を読む画面だけの例外（UISF-10・UISF-36・CSRF-29）。UISF-23 の確定の範囲（PoC-9。CSP は PoC のパラメータ）では承認画面に connect-src 'self' がある。CSRF-29 は wasm の画面にだけ足すので、承認画面の扱いを #5806 の前に人が決める。
// TODO(#5807): フレームのヘッダとその他のヘッダの規則（UISF-36）。
