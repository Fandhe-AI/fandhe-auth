//! RP（登録済み自社クライアント）の設定の環境区分の型（TASK-197 の 1/8）。
//!
//! 本体が持つのは区分の型だけである。組込み先へ移したのは、プロファイルの設定値（`PKEY-17`）と、検査で拒否したときに
//! 起動しない実行（`PKEY-17`〜`PKEY-19`）である（`D-2026-10-30-1`）。本体は設定を自ら読み込まない（`PKEY-43`・`HOST-22`）。
//! 不明な区分の値の扱い（設定の文字列の読み込みを組込み先に任せ、文字列からの変換と綴りを本体に置かない）は
//! 2026-12-01 の利用者の決定で、spec に記録なし。
//!
//! 区分ごとの許可の幅（`localhost`・http の origin・公開サフィックス）の検査は、`PKEY-40` の検査関数
//! （仮称 `RpConfig::validate(profile)`）が受け持つ。開発の区分の規則は #404（TASK-197 の 3/8）で入った。
//! 本番の区分の規則は #405〜#408、型の本体と公開は TASK-781（#5445）が追う。名前（`RpProfile`・`Development`・`Production`）は仮称で、spec に定めが無い（人が決める）。
//! 根拠の行は検討中のものを含み、この型があることは各行を満たしたことを意味しない（`ACPT-7`）。
//!
//! # 検査の結果の契約（TASK-197 の 2/8。`PKEY-17`・`PKEY-19`・`PKEY-40`）
//! 起動時の検査の結果の形だけを本体が固定する〔提案。名前・形は仮称で人が決める〕。検査関数 `RpConfig::validate`（crate 内）は
//! `Result<(), RpConfigRejected>` を返す。`Ok(())` は受理、`Err(RpConfigRejected)` は拒否。
//! 組込み先は起動時に 1 回呼び、`Err` なら受付を始めない。受理と拒否を終了コードへ対応づける実行と起動の停止は組込み先が担い、
//! 本体は終了コードの値・プロセスの制御を持たず、値を写さない（`DPOL-1`・`HOST-22`）。最初の規則（`PKEY-17`・`PKEY-40` の (a)）は、
//! 開発の区分で RP ID と origin のホスト名が `localhost` の組だけを受理する（`D-2026-12-12-16`）。
//! 本番の区分は #405〜#408 が規則を入れるまで全部拒否する（検査が済んでいない区分を受理しない）。
//! 名前（`RpConfig`・`validate`）と公開の範囲は人が決める。
//! TODO(#5442): `RpConfig` の型の本体（表示名などの欄）と公開は TASK-781 の 1/8 が受け持つ。
//! ```
//! use fandhe_auth_core::rp_config::RpProfile;
//!
//! // 全部の列挙子を書く。区分が増えると、この `match` を持つ組込み先のビルドが失敗する。
//! fn is_strict(p: RpProfile) -> bool {
//!     match p {
//!         RpProfile::Development => false,
//!         RpProfile::Production => true,
//!     }
//! }
//! assert!(is_strict(RpProfile::Production));
//! ```
//! `Default` は持たない（区分の取り違えで検査が緩むのを防ぐための設計。spec に定め無し〔提案〕）。
//! 次の `compile_fail` は `Default` が無いことを確かめる意図だが、`compile_fail` は
//! 別の理由のコンパイルエラーでも通る。弱い確認であり、確実な保証ではない。
//! ```compile_fail
//! use fandhe_auth_core::rp_config::RpProfile;
//!
//! let _ = RpProfile::default();
//! ```

/// RP の設定の環境区分（仮称）。
///
/// 組込み先が設定から 1 回決めて本体に渡し、本番と開発の許可の幅を切り替える検査
/// （`PKEY-40`。根拠 `PKEY-17`・`PKEY-18`・`PKEY-19`・`PKEY-24`）が使う。
///
/// `#[non_exhaustive]` は付けない。付ける理由が無く、付けない理由をここに書く（`LIB-22` が
/// 付けない型に求める。semver の観点。〔提案〕、spec に定めが無い設計の選び）。
/// 組込み先の `match` は全部の列挙子を書く形にする。区分を足す変更は破壊的変更で、組込み先の
/// ビルドが失敗して気づける。wildcard の腕で区分を取り違えて検査が緩むのを防ぐ。
///
/// `Default` は持たない（取り違えの防止。spec に定め無し〔提案〕）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpProfile {
    /// 開発。
    Development,
    /// 本番。
    Production,
}

/// 拒否の理由の分類（非公開。値は持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "crate-private until the check is made public")
)]
pub(crate) enum RejectReason {
    /// 開発の区分で RP ID が `localhost` でない。
    DevelopmentRpIdNotLocalhost,
    /// 開発の区分で origin が localhost の形でない。
    DevelopmentOriginNotLocalhost,
    /// origin の許可リストが空。
    NoOrigin,
    /// 本番の区分の規則が未実装（#405〜#408）。
    ProductionRulesPending,
}

/// RP の設定の検査（`PKEY-40`）が拒否したことを表す（仮称〔提案〕）。
///
/// 検査関数が `Err` で返す。組込み先は受付を始めずに終了する（終了コードの対応づけと起動の停止は
/// 組込み先。根拠 `PKEY-17`・`PKEY-18`・`PKEY-19`・`D-2026-10-30-1`）。
/// 名前・形は仮称で人の判断待ちのため crate 内にとどめる（2026-12-01 の利用者の決定）。
/// `#[non_exhaustive]` のため作れるのは本体の検査だけである。
/// `Display`・`Debug` は固定の文言で、設定の値（RP ID・origin）と理由を載せない。
/// `Display` の文言 `rp config rejected` は AI が置いた仮の文言で、人が決めたものではない。
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "crate-private until the check is made public")
)]
// TODO(#5442): 検査関数と一緒に公開の範囲を人が決める。
pub(crate) struct RpConfigRejected {
    reason: RejectReason,
}

impl RpConfigRejected {
    fn new(reason: RejectReason) -> Self {
        Self { reason }
    }

    #[cfg(test)]
    fn reason(&self) -> RejectReason {
        self.reason
    }
}

impl core::fmt::Debug for RpConfigRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RpConfigRejected")
    }
}

impl core::fmt::Display for RpConfigRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("rp config rejected")
    }
}

impl std::error::Error for RpConfigRejected {}

/// RP の設定（仮称〔提案〕。型の本体は #5442）。
///
/// `Debug` は値を出さない固定の文字列にする。
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "crate-private until the check is made public")
)]
pub(crate) struct RpConfig {
    rp_id: String,
    origins: Vec<String>,
}

impl core::fmt::Debug for RpConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RpConfig { .. }")
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "crate-private until the check is made public")
)]
impl RpConfig {
    pub(crate) fn new<I, S>(rp_id: impl Into<String>, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            rp_id: rp_id.into(),
            origins: origins.into_iter().map(Into::into).collect(),
        }
    }

    /// 区分に応じて設定を検査する。`Err` は拒否（起動しない実行は組込み先）。
    pub(crate) fn validate(&self, profile: RpProfile) -> Result<(), RpConfigRejected> {
        match profile {
            // PKEY-17・PKEY-40 (a): 開発の区分は RP ID と origin のホスト名が localhost の組だけを受理する（D-2026-12-12-16）。
            RpProfile::Development => {
                if self.origins.is_empty() {
                    return Err(RpConfigRejected::new(RejectReason::NoOrigin));
                }
                if self.rp_id != "localhost" {
                    return Err(RpConfigRejected::new(
                        RejectReason::DevelopmentRpIdNotLocalhost,
                    ));
                }
                if !self.origins.iter().all(|o| is_localhost_origin(o)) {
                    return Err(RpConfigRejected::new(
                        RejectReason::DevelopmentOriginNotLocalhost,
                    ));
                }
                Ok(())
            }
            // TODO(#405): 本番の受理と拒否の規則（#406〜#408）が入るまで全部拒否する（fail-closed）。
            RpProfile::Production => {
                Err(RpConfigRejected::new(RejectReason::ProductionRulesPending))
            }
        }
    }
}

/// `http(s)://localhost` と、明示する場合は正規形の port（1〜65535。既定 port の明示と先頭の 0 は不可）だけを受理する。
/// 形が合わない入力は全部 `false`（fail-closed）。
fn is_localhost_origin(origin: &str) -> bool {
    let (default_port, rest) = if let Some(r) = origin.strip_prefix("http://localhost") {
        ("80", r)
    } else if let Some(r) = origin.strip_prefix("https://localhost") {
        ("443", r)
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(port) = rest.strip_prefix(':') else {
        return false;
    };
    if port.is_empty()
        || port.len() > 5
        || port.starts_with('0')
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port == default_port
    {
        return false;
    }
    matches!(port.parse::<u32>(), Ok(1..=65535))
}

#[cfg(test)]
mod tests {
    use super::{RejectReason, RpConfig, RpConfigRejected, RpProfile};

    fn dev(rp_id: &str, origins: &[&str]) -> Result<(), RpConfigRejected> {
        RpConfig::new(rp_id, origins.iter().copied()).validate(RpProfile::Development)
    }

    fn reason(r: Result<(), RpConfigRejected>) -> RejectReason {
        r.expect_err("must be rejected").reason()
    }

    #[test]
    fn display_is_fixed_english_text() {
        let e = RpConfigRejected::new(RejectReason::NoOrigin);
        assert_eq!(e.to_string(), "rp config rejected");
    }

    #[test]
    fn debug_is_fixed() {
        let e = RpConfigRejected::new(RejectReason::NoOrigin);
        assert_eq!(format!("{e:?}"), "RpConfigRejected");
    }

    fn assert_error<T: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn is_send_sync_error() {
        assert_error::<RpConfigRejected>();
    }

    // PKEY-17: 開発の区分で本番風の RP ID を名乗る 2 組は拒否。
    #[test]
    fn development_rejects_production_like_rp_id() {
        for origin in ["https://localhost:18201", "https://auth.example.test"] {
            assert_eq!(
                reason(dev("auth.example.test", &[origin])),
                RejectReason::DevelopmentRpIdNotLocalhost
            );
        }
    }

    #[test]
    fn development_accepts_localhost_pairs() {
        for origins in [
            vec!["http://localhost"],
            vec!["https://localhost:18201"],
            vec!["http://localhost:8080"],
            vec!["http://localhost:8080", "https://localhost"],
        ] {
            assert!(dev("localhost", &origins).is_ok(), "{origins:?}");
        }
    }

    // PKEY-40 の追記: localhost 以外のホスト名の origin は拒否。
    #[test]
    fn development_rejects_non_localhost_origin_hosts() {
        for origin in [
            "http://127.0.0.1",
            "http://[::1]",
            "http://app.example.test",
            "https://app.example.test",
        ] {
            assert_eq!(
                reason(dev("localhost", &[origin])),
                RejectReason::DevelopmentOriginNotLocalhost,
                "{origin}"
            );
        }
    }

    #[test]
    fn development_rejects_alternate_rp_id_spellings() {
        for rp_id in ["LOCALHOST", "localhost.", ""] {
            assert!(dev(rp_id, &["http://localhost"]).is_err(), "{rp_id:?}");
        }
    }

    #[test]
    fn development_rejects_malformed_origins() {
        for origin in [
            "http://localhost/",
            "http://LOCALHOST",
            "HTTP://localhost",
            "http://localhost:80",
            "https://localhost:443",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:080",
            "http://localhost:",
            "http://localhost:123456",
            "http://localhost:+80",
            "http://user@localhost",
            "http://localhost/path",
            "http://localhost?x",
            "http://localhost#x",
            "http://sub.localhost",
            "http://localhost.",
            "http://localhost ",
            "ws://localhost",
            "localhost",
            "",
        ] {
            assert!(dev("localhost", &[origin]).is_err(), "{origin:?}");
        }
    }

    #[test]
    fn development_rejects_mixed_allow_list() {
        let r = dev(
            "localhost",
            &["http://localhost", "https://app.example.test"],
        );
        assert_eq!(reason(r), RejectReason::DevelopmentOriginNotLocalhost);
    }

    #[test]
    fn development_rejects_empty_allow_list() {
        assert_eq!(reason(dev("localhost", &[])), RejectReason::NoOrigin);
    }

    // #405 が本番の規則を入れるまで、本番の区分は全部拒否する。
    #[test]
    fn production_is_rejected_until_rules_land() {
        let c = RpConfig::new("localhost", ["http://localhost"]);
        let r = c.validate(RpProfile::Production);
        assert_eq!(reason(r), RejectReason::ProductionRulesPending);
    }

    #[test]
    fn debug_does_not_leak_values() {
        let c = RpConfig::new("auth.example.test", ["https://localhost:18201"]);
        let shown = format!("{c:?}");
        assert!(!shown.contains("auth.example.test") && !shown.contains("18201"));
        let e = c.validate(RpProfile::Development).unwrap_err();
        for s in [format!("{e}"), format!("{e:?}")] {
            assert!(!s.contains("auth.example.test") && !s.contains("18201"));
        }
    }
}
