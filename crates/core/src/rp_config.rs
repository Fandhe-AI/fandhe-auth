//! RP（登録済み自社クライアント）の設定の環境区分の型と、設定の型・検査関数（TASK-197・TASK-781）。
//!
//! 本体が持つのは区分の型 `RpProfile`（公開）と、設定の型と検査関数 `RpConfig`・`validate`・`RpConfigRejected`（crate 内）である。
//! 組込み先へ移したのは、プロファイルの設定値（`PKEY-17`）と、検査で拒否したときに
//! 起動しない実行（`PKEY-17`〜`PKEY-19`）である（`D-2026-10-30-1`）。本体は設定を自ら読み込まない（`PKEY-43`・`HOST-22`）。
//! 不明な区分の値の扱い（設定の文字列の読み込みを組込み先に任せ、文字列からの変換と綴りを本体に置かない）は
//! 2026-12-01 の利用者の決定で、spec に記録なし。
//!
//! 区分ごとの許可の幅（`localhost`・http の origin・公開サフィックス）の検査は、`PKEY-40` の検査関数
//! （仮称 `RpConfig::validate(profile)`）が受け持つ。開発の区分の規則は #404（TASK-197 の 3/8）で入った。
//! 本番の区分の規則は #405（受理の条件。下記）と #406〜#408（名前の付いた拒否。#406〜#408 は実装済み）、公開の範囲は未決で TASK-781 が追う。名前（`RpProfile`・`Development`・`Production`）は仮称で、spec に定めが無い（人が決める）。
//! 根拠の行は検討中のものを含み、この型があることは各行を満たしたことを意味しない（`ACPT-7`）。
//!
//! # 検査の結果の契約（TASK-197 の 2/8。`PKEY-17`・`PKEY-19`・`PKEY-40`）
//! 起動時の検査の結果の形だけを本体が固定する〔提案。名前・形は仮称で人が決める〕。検査関数 `RpConfig::validate`（crate 内）は
//! `Result<(), RpConfigRejected>` を返す。`Ok(())` は受理、`Err(RpConfigRejected)` は拒否。
//! 組込み先は起動時に 1 回呼び、`Err` なら受付を始めない。受理と拒否を終了コードへ対応づける実行と起動の停止は組込み先が担い、
//! 本体は終了コードの値・プロセスの制御を持たず、値を写さない（`DPOL-1`・`HOST-22`）。最初の規則（`PKEY-17`・`PKEY-40` の (a)）は、
//! 開発の区分で RP ID と origin のホスト名が `localhost` の組だけを受理する（`D-2026-12-12-16`）。
//! 本番の区分（`PKEY-17`・`PKEY-18`・`PKEY-40`）は、RP ID が正規形の DNS 名（2 ラベル以上・`localhost` でない）で、全ての origin が
//! 正規形の `https://<host>[:<port>]` かつ host が RP ID と等しいか `.` + RP ID で終わる組だけを受理する。
//! `localhost` と `*.localhost` の RP ID は `ProductionRpIdLocalhost` で拒否する（`PKEY-18`・`PKEY-24`）。
//! http の origin は `ProductionOriginNotHttps` で拒否する（`PKEY-19`。#408）。
//! 公開サフィックスの RP ID（Public Suffix List の項目そのもの。ICANN・private の両方。`com`・`co.jp`・`herokuapp.com`・
//! `cloudfront.net` 等と、1 ラベルの名前）は `psl` で判定し（下限は 2.1.278 で、版は Cargo.lock で固定する。psl を足すことは利用者の決定 2026-12-14。完全一致の固定をやめたのは監査の指摘による main の判断）、
//! `ProductionRpIdPublicSuffix` で拒否する（`PKEY-19`。#407）。リストに無い末尾ラベル（`test` 等）の名前そのものも 1 ラベルなので拒否し、
//! その下位（`example.test` 以下）は登録可能なドメインとして受理する。公開サフィックスの一覧は `psl` の版で決まり、組込み先は lock の更新で新しくできる。古い一覧は新しい接尾辞を登録可能と判定する。
//! 開発の区分は RP ID が `localhost` の 1 つだけを受理するため、公開サフィックスは常に拒否される（`localhost` は特例）。
//! 本体は本番のホスト名の値を持たず、値は組込み先が設定で渡す（当て込みは `TASK-200`）。試験の `auth.example.test` は仮の値。
//! 開発の区分で拒否する「本番の RP ID を名乗り origin が localhost の組」は、`PKEY-18`・`PKEY-40` (b) の suffix の拒否と
//! 衝突するため本番でも拒否のまま残す（`PKEY-17` の「同じ組は本番で受理」との食い違い。`docs/records/task-781-rp-config.md` の 3/8）。
//! 名前（`RpConfig`・`validate`）と公開の範囲は人が決める。
//! TODO(TASK-781): 公開の範囲（人が決める。`A-2026-10-30-6` は本体の公開を前提にする）と表示名の欄（`PKEY-43`。検査の規則は未定）。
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
    /// 本番の区分で origin の許可リストに http の origin がある（`PKEY-19`・`PKEY-40` (c)。#408）。
    ProductionOriginNotHttps,
    /// 本番の区分で RP ID が `localhost` または `.localhost` で終わる名前（`PKEY-18`・`PKEY-24`・`PKEY-40` (b)）。
    /// `*.localhost` も含めるのは、狭めると PSL 上の登録可能名として受理に変わるため（fail-closed の維持）。
    ProductionRpIdLocalhost,
    /// 本番の区分で RP ID が公開サフィックスそのもの（`PKEY-19`。1 ラベルの RP ID を含む）。
    ProductionRpIdPublicSuffix,
    /// 本番の区分で RP ID が正規形の DNS 名でない。
    ProductionRpIdMalformed,
    /// 本番の区分で origin が正規形の `http(s)://<DNS 名>[:<port>]` でない（host の DNS 名・port の検査を含む）。
    ProductionOriginMalformed,
    /// 本番の区分で origin の host が RP ID と等しくも下位でもない（`PKEY-18`・`PKEY-40` (b)）。
    ProductionRpIdNotOriginSuffix,
}

/// RP の設定の検査（`PKEY-40`）が拒否したことを表す（仮称〔提案〕）。
///
/// 検査関数が `Err` で返す。組込み先は受付を始めずに終了する（終了コードの対応づけと起動の停止は
/// 組込み先。根拠 `PKEY-17`・`PKEY-18`・`PKEY-19`・`D-2026-10-30-1`）。
/// 名前・形は仮称で人の判断待ちのため crate 内にとどめる（2026-12-01 の利用者の決定）。
/// 欄 `reason` と `new` が非公開のため、この module の外からは作れない。
/// `Display`・`Debug` は固定の文言で、設定の値（RP ID・origin）と理由を載せない。
/// `Display` の文言 `rp config rejected` は AI が置いた仮の文言で、人が決めたものではない。
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "crate-private until the check is made public")
)]
// TODO(TASK-781): 検査関数と一緒に公開の範囲を人が決める。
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

/// RP の設定（仮称〔提案〕）。RP ID と origin の許可リストを持ち、環境区分は `validate` の引数で受ける。
/// 値を決めて所有するのは組込み先（`PKEY-40`・`PKEY-43`）。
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
            // PKEY-17・PKEY-18・PKEY-40 (b): 正規形の https の origin で、host が RP ID と等しいか下位の組だけを受理する。
            RpProfile::Production => {
                let reject = |r| Err(RpConfigRejected::new(r));
                if self.origins.is_empty() {
                    return reject(RejectReason::NoOrigin);
                }
                // 形式不正の RP ID は、localhost・1 ラベルの判定より先に ProductionRpIdMalformed で拒否する。
                if !is_dns_name(&self.rp_id) {
                    return reject(RejectReason::ProductionRpIdMalformed);
                }
                // PKEY-18・PKEY-24: 本番の区分は localhost と *.localhost の RP ID を拒否する。公開サフィックスの判定より先に行う。
                if self.rp_id == "localhost" || self.rp_id.ends_with(".localhost") {
                    return reject(RejectReason::ProductionRpIdLocalhost);
                }
                // PKEY-19: 公開サフィックスそのものの RP ID を拒否する。1 ラベルは常に公開サフィックスなので明示して拒否する。
                if self.rp_id.split('.').count() < 2 || is_public_suffix(&self.rp_id) {
                    return reject(RejectReason::ProductionRpIdPublicSuffix);
                }
                let mut parsed = Vec::with_capacity(self.origins.len());
                for o in &self.origins {
                    match parse_origin(o) {
                        Some(p) => parsed.push(p),
                        None => return reject(RejectReason::ProductionOriginMalformed),
                    }
                }
                // PKEY-19・PKEY-40 (c): http の origin は host の一致の判定より先に拒否する。
                if parsed.iter().any(|(https, _)| !https) {
                    return reject(RejectReason::ProductionOriginNotHttps);
                }
                if !parsed
                    .iter()
                    .all(|(_, host)| host_matches_rp_id(host, &self.rp_id))
                {
                    return reject(RejectReason::ProductionRpIdNotOriginSuffix);
                }
                // PKEY-18: RP ID が origin の host の公開サフィックスより短い（境をまたぐ）組は拒否する。
                if !parsed
                    .iter()
                    .all(|(_, host)| rp_id_covers_registrable_domain(host, &self.rp_id))
                {
                    return reject(RejectReason::ProductionRpIdNotOriginSuffix);
                }
                Ok(())
            }
        }
    }
}

/// `name` が公開サフィックス（Public Suffix List の項目）そのもの、または登録可能なドメインを持たない名前なら `true`（`PKEY-19`）。
///
/// 呼び出し前に `is_dns_name` を満たす小文字の正規形であること。ICANN の項目と private の項目（`herokuapp.com` 等）の両方を対象にする。
/// リストに無い末尾ラベルは最後のラベルを接尾辞として扱う（PSL の既定の規則）ため、1 ラベルの名前は常に `true`。
/// 一方 `auth.example.test` のようにリストに無い末尾ラベルの下位は、登録可能なドメインを持つので `false`（受理側）。
/// 判定できない形（`None`）は拒否側に倒す。
fn is_public_suffix(name: &str) -> bool {
    use psl::Psl;
    psl::List.domain(name.as_bytes()).is_none()
}

/// RP ID のラベル数が host の公開サフィックスのラベル数より多い（登録可能なドメイン以下を指す）なら `true`。
/// `host_matches_rp_id` が真の組に対し、公開サフィックスの境をまたぐ RP ID（例: ワイルドカード規則の親）を除く。
/// 公開サフィックスを求められない形は `false`（fail-closed）。
fn rp_id_covers_registrable_domain(host: &str, rp_id: &str) -> bool {
    use psl::Psl;
    let Some(suffix) = psl::List.suffix(host.as_bytes()) else {
        return false;
    };
    let suffix_labels = suffix.as_bytes().split(|b| *b == b'.').count();
    rp_id.split('.').count() > suffix_labels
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
    is_canonical_port(port, default_port)
}

/// 1〜65535 の数字だけで、先頭が 0 でなく、scheme の既定 port の明示でない port。
fn is_canonical_port(port: &str, default_port: &str) -> bool {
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

/// 小文字の ASCII 英数字と `-` のラベル（各 1〜63 文字、先頭・末尾は `-` でない）を `.` で連ねた DNS 名。
/// 全体は 253 文字以下で、最後のラベルが数字だけ・`0x` + 16 進の形（IPv4 の別表記）は不可。
fn is_dns_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let mut last = "";
    for label in s.split('.') {
        let ok = (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return false;
        }
        last = label;
    }
    !ends_in_a_number(last)
}

/// WHATWG の ends-in-a-number に当たる最後のラベル（10 進の数字だけ、または `0x` に 16 進が続く。`0x` だけも含む）。
/// IPv4 の別表記（`127.0.0.0x1` 等）を DNS 名として受けないために拒否する。
fn ends_in_a_number(last: &str) -> bool {
    last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// 正規形の `http(s)://<host>[:<port>]` を `(https か, host)` に分ける。形が合わなければ `None`（fail-closed）。
fn parse_origin(origin: &str) -> Option<(bool, &str)> {
    let (https, default_port, rest) = if let Some(r) = origin.strip_prefix("https://") {
        (true, "443", r)
    } else {
        (false, "80", origin.strip_prefix("http://")?)
    };
    let host = match rest.split_once(':') {
        Some((h, port)) => {
            if !is_canonical_port(port, default_port) {
                return None;
            }
            h
        }
        None => rest,
    };
    is_dns_name(host).then_some((https, host))
}

/// host が RP ID と等しいか、`.` + RP ID で終わる（ラベルの境で一致させる）。
fn host_matches_rp_id(host: &str, rp_id: &str) -> bool {
    host == rp_id
        || host
            .strip_suffix(rp_id)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::{RejectReason, RpConfig, RpConfigRejected, RpProfile};

    // 7/8 の 20 組の表。#409 の組ごとの結果の試験と共有する（値・順序は変えない）。
    const PUBLIC_SUFFIX_TEN: [&str; 10] = [
        "com",
        "test",
        "jp",
        "co.uk",
        "co.jp",
        "ne.jp",
        "herokuapp.com",
        "cloudfront.net",
        "netlify.app",
        "foo.kawasaki.jp",
    ];
    const HTTP_ORIGIN_TEN: [(&str, &[&str]); 10] = [
        ("auth.example.test", &["http://auth.example.test"]),
        ("auth.example.test", &["http://auth.example.test:8080"]),
        ("auth.example.test", &["http://app.auth.example.test"]),
        (
            "auth.example.test",
            &["https://auth.example.test", "http://auth.example.test"],
        ),
        (
            "auth.example.test",
            &["http://auth.example.test", "https://auth.example.test"],
        ),
        (
            "auth.example.test",
            &[
                "https://app.auth.example.test",
                "https://auth.example.test:8443",
                "http://a.b.auth.example.test",
            ],
        ),
        ("example.com", &["http://example.com"]),
        ("example.com", &["http://auth.example.com:8443"]),
        ("example.co.jp", &["http://a.example.co.jp"]),
        ("foo.herokuapp.com", &["http://foo.herokuapp.com"]),
    ];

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
            assert_eq!(
                reason(dev(rp_id, &["http://localhost"])),
                RejectReason::DevelopmentRpIdNotLocalhost,
                "{rp_id:?}"
            );
        }
    }

    // PKEY-17・PKEY-40: localhost に似た RP ID は開発の区分で拒否する。
    #[test]
    fn development_rejects_malformed_rp_id() {
        for rp_id in [
            "127.0.0.1",
            "[::1]",
            "sub.localhost",
            " localhost",
            "localhost ",
            "localhost:8080",
            "http://localhost",
        ] {
            let own = format!("http://{rp_id}");
            for origin in ["http://localhost", own.as_str()] {
                assert_eq!(
                    reason(dev(rp_id, &[origin])),
                    RejectReason::DevelopmentRpIdNotLocalhost,
                    "{rp_id:?} {origin:?}"
                );
            }
        }
    }

    // PKEY-17: 本番の RP ID は、どの origin と組んでも開発の区分で拒否する。
    #[test]
    fn development_rejects_production_rp_ids_with_any_origin() {
        for rp_id in [
            "auth.example.test",
            "example.com",
            "auth.example.co.jp",
            "foo.herokuapp.com",
        ] {
            let own = format!("https://{rp_id}");
            for origin in ["http://localhost", "https://localhost:18201", own.as_str()] {
                assert_eq!(
                    reason(dev(rp_id, &[origin])),
                    RejectReason::DevelopmentRpIdNotLocalhost,
                    "{rp_id} {origin}"
                );
            }
            // 陽性対照: 同じ RP ID は本番で受理される（`.test` の下位は受理のまま。`docs/records/task-781-rp-config.md` の 3/8）。
            assert!(prod(rp_id, &[own.as_str()]).is_ok(), "{rp_id}");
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
            assert_eq!(
                reason(dev("localhost", &[origin])),
                RejectReason::DevelopmentOriginNotLocalhost,
                "{origin:?}"
            );
        }
    }

    // PKEY-40 の追記・D-2026-12-12-16（試す組は本体の設計）: localhost に似た host と IP の別表記は、許可リストのどの位置でも開発の区分で拒否する。
    #[test]
    fn development_rejects_localhost_lookalike_origins() {
        for origin in [
            "http://localhostx",
            "http://localhost-x",
            "http://localhost.example.test",
            "http://localhost@app.example.test",
            "http://localhost:@app.example.test",
            "http://127.0.0.1:8080",
            "https://127.0.0.1",
            "http://[::1]:8080",
            "http://127.1",
            "http://0x7f000001",
            "http://0.0.0.0",
            "http://localhost:8080/",
            "http://localhost:8080:1",
            " http://localhost",
            "http://localhost\u{a}",
            "null",
            "*",
        ] {
            for origins in [
                vec![origin],
                vec!["http://localhost", origin],
                vec![origin, "http://localhost"],
            ] {
                assert_eq!(
                    reason(dev("localhost", &origins)),
                    RejectReason::DevelopmentOriginNotLocalhost,
                    "{origins:?}"
                );
            }
        }
    }

    // port の範囲の両端は受理（本体の設計）。
    #[test]
    fn development_accepts_localhost_port_boundaries() {
        for origin in ["http://localhost:1", "http://localhost:65535"] {
            assert!(dev("localhost", &[origin]).is_ok(), "{origin:?}");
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

    fn prod(rp_id: &str, origins: &[&str]) -> Result<(), RpConfigRejected> {
        RpConfig::new(rp_id, origins.iter().copied()).validate(RpProfile::Production)
    }

    // PKEY-18・PKEY-24・PKEY-40 (b): 本番の localhost と *.localhost の RP ID は名前付きで拒否。
    #[test]
    fn production_rejects_localhost_subdomain_rp_id() {
        for (rp_id, origin) in [
            ("x.localhost", "https://x.localhost"),
            ("a.b.localhost", "https://a.b.localhost"),
        ] {
            assert_eq!(
                reason(prod(rp_id, &[origin])),
                RejectReason::ProductionRpIdLocalhost,
                "{rp_id}"
            );
        }
    }

    #[test]
    fn production_rejects_localhost_rp_id() {
        for origins in [
            vec!["https://localhost"],
            vec!["https://localhost:18201"],
            vec!["http://localhost"],
            vec!["http://localhost:8080", "https://localhost"],
            vec!["https://auth.example.test"],
        ] {
            assert_eq!(
                reason(prod("localhost", &origins)),
                RejectReason::ProductionRpIdLocalhost,
                "{origins:?}"
            );
        }
        // 開発の区分では同じ組が受理される（本番へ持ち込まない対照）。
        assert!(dev("localhost", &["https://localhost:18201"]).is_ok());
    }

    // 優先順: 空の origin と形式不正が localhost の理由より先。
    #[test]
    fn production_localhost_check_order() {
        assert_eq!(reason(prod("localhost", &[])), RejectReason::NoOrigin);
        for rp_id in ["LOCALHOST", "Localhost", "localhost."] {
            assert_eq!(
                reason(prod(rp_id, &["https://localhost"])),
                RejectReason::ProductionRpIdMalformed,
                "{rp_id}"
            );
        }
    }

    // PKEY-17・PKEY-40: 開発で拒否した RP ID 名乗りの組が、origin が RP ID の host なら本番で受理される。
    #[test]
    fn production_accepts_pair_rejected_in_development() {
        for origin in [
            "https://auth.example.test",
            "https://auth.example.test:18201",
        ] {
            assert!(prod("auth.example.test", &[origin]).is_ok(), "{origin}");
            assert_eq!(
                reason(dev("auth.example.test", &[origin])),
                RejectReason::DevelopmentRpIdNotLocalhost
            );
        }
    }

    // PKEY-17 と PKEY-18・PKEY-40 (b) の食い違い: RP ID が origin の suffix でない組は本番でも拒否のまま（`docs/records/task-781-rp-config.md` の 3/8）。
    #[test]
    fn production_keeps_rejecting_localhost_origin_pair() {
        assert_eq!(
            reason(prod("auth.example.test", &["https://localhost:18201"])),
            RejectReason::ProductionRpIdNotOriginSuffix
        );
    }

    // PKEY-18: origin の host が RP ID の下位なら受理。
    #[test]
    fn production_accepts_subdomain_origins() {
        let r = prod(
            "auth.example.test",
            &[
                "https://app.auth.example.test",
                "https://auth.example.test",
                "https://a.b.auth.example.test:8443",
            ],
        );
        assert!(r.is_ok());
    }

    // PKEY-18・PKEY-40 (b): ラベルの境で一致しない host は拒否。
    #[test]
    fn production_rejects_non_suffix_hosts() {
        for origin in [
            "https://example.test",
            "https://evilauth.example.test",
            "https://auth.example.test.evil.test",
            "https://other.test",
        ] {
            assert_eq!(
                reason(prod("auth.example.test", &[origin])),
                RejectReason::ProductionRpIdNotOriginSuffix,
                "{origin}"
            );
        }
    }

    // PKEY-19・PKEY-40 (c): http の origin を許可リストに入れた 10 組は全て拒否（TASK-197 7/8）。
    #[test]
    fn production_rejects_http_origin_pairs() {
        let pairs = HTTP_ORIGIN_TEN;
        assert_eq!(pairs.len(), 10);
        for (rp_id, origins) in pairs {
            assert_eq!(
                reason(prod(rp_id, origins)),
                RejectReason::ProductionOriginNotHttps,
                "{rp_id} {origins:?}"
            );
            // 陽性対照: http だけを https に替えた組は受理される。
            let https: Vec<String> = origins
                .iter()
                .map(|o| o.replacen("http://", "https://", 1))
                .collect();
            let https: Vec<&str> = https.iter().map(String::as_str).collect();
            assert!(prod(rp_id, &https).is_ok(), "{rp_id} {https:?}");
        }
    }

    // PKEY-19: http で host も RP ID の下位でない組は、http の理由が先に返る（判定の順序）。
    #[test]
    fn production_http_is_checked_before_suffix_match() {
        assert_eq!(
            reason(prod("auth.example.test", &["http://other.test"])),
            RejectReason::ProductionOriginNotHttps
        );
    }

    // 既定の port の明示は形式不正のまま（http の理由にならない）。
    #[test]
    fn production_http_default_port_is_malformed() {
        assert_eq!(
            reason(prod("auth.example.test", &["http://auth.example.test:80"])),
            RejectReason::ProductionOriginMalformed
        );
    }

    // PKEY-19・PKEY-40 (c): 公開サフィックスの RP ID の 10 組は全て拒否（TASK-197 6/8 の 10 組）。
    #[test]
    fn production_rejects_ten_public_suffix_pairs() {
        let rp_ids = PUBLIC_SUFFIX_TEN;
        assert_eq!(rp_ids.len(), 10);
        for rp_id in rp_ids {
            let origin = format!("https://app.{rp_id}");
            assert_eq!(
                reason(prod(rp_id, &[origin.as_str()])),
                RejectReason::ProductionRpIdPublicSuffix,
                "{rp_id}"
            );
        }
    }

    // PKEY-19: 公開サフィックスそのもの（1 ラベル・多段・private・ワイルドカード規則）は本番で拒否。
    #[test]
    fn production_rejects_public_suffix_rp_ids() {
        for rp_id in [
            "com",
            "test",
            "uk",
            "jp",
            "co.uk",
            "com.au",
            "co.jp",
            "ne.jp",
            "go.jp",
            "herokuapp.com",
            "blogspot.com",
            "cloudfront.net",
            "netlify.app",
            "foo.ck",
            "foo.kawasaki.jp",
        ] {
            let origin = format!("https://app.{rp_id}");
            let r = prod(rp_id, &[origin.as_str()]);
            assert_eq!(
                reason(r),
                RejectReason::ProductionRpIdPublicSuffix,
                "{rp_id}"
            );
        }
    }

    // PKEY-18: origin の host の公開サフィックスをまたぐ RP ID は拒否（ワイルドカード規則の親）。
    #[test]
    fn production_rejects_rp_id_crossing_origin_public_suffix() {
        for (rp_id, origin) in [
            ("kawasaki.jp", "https://x.foo.kawasaki.jp"),
            ("kobe.jp", "https://x.y.kobe.jp"),
        ] {
            assert_eq!(
                reason(prod(rp_id, &[origin])),
                RejectReason::ProductionRpIdNotOriginSuffix,
                "{rp_id} {origin}"
            );
        }
    }

    // origin が複数で 1 つだけ境をまたぐ組は拒否。
    #[test]
    fn production_rejects_when_one_of_many_origins_crosses_suffix() {
        assert_eq!(
            reason(prod(
                "kawasaki.jp",
                &["https://kawasaki.jp", "https://x.foo.kawasaki.jp"]
            )),
            RejectReason::ProductionRpIdNotOriginSuffix
        );
    }

    // 陽性対照: 正当な組は受理。
    #[test]
    fn production_accepts_legitimate_pairs_across_suffix_check() {
        for (rp_id, origin) in [
            ("example.com", "https://auth.example.com"),
            ("example.com", "https://example.com"),
            ("bar.foo.kawasaki.jp", "https://x.bar.foo.kawasaki.jp"),
            ("kawasaki.jp", "https://kawasaki.jp"),
            // PSL の例外規則: `city.kawasaki.jp` は登録可能で、その下位も受理。
            ("city.kawasaki.jp", "https://x.city.kawasaki.jp"),
            ("example.co.jp", "https://a.example.co.jp"),
        ] {
            assert!(prod(rp_id, &[origin]).is_ok(), "{rp_id} {origin}");
        }
    }

    // punycode の公開サフィックスは拒否、その下位は受理。
    #[test]
    fn production_punycode_public_suffix() {
        assert_eq!(
            reason(prod("xn--ehqz56n.jp", &["https://app.xn--ehqz56n.jp"])),
            RejectReason::ProductionRpIdPublicSuffix
        );
        assert!(
            prod(
                "example.xn--ehqz56n.jp",
                &["https://example.xn--ehqz56n.jp"]
            )
            .is_ok()
        );
    }

    // IPv4 の別表記（最後のラベルが 0x + 16 進）は DNS 名として受けない。
    #[test]
    fn production_rejects_hex_ipv4_forms() {
        for rp_id in [
            "127.0.0.0x1",
            "0x7f.0x0.0x0.0x1",
            "example.0x",
            "example.0xff",
        ] {
            assert_eq!(
                reason(prod(rp_id, &["https://auth.example.test"])),
                RejectReason::ProductionRpIdMalformed,
                "{rp_id}"
            );
        }
        assert_eq!(
            reason(prod("auth.example.test", &["https://127.0.0.0x1"])),
            RejectReason::ProductionOriginMalformed
        );
    }

    // PKEY-19: 公開サフィックスの判定は origin の検査より前で、origin が正しくても拒否する。
    #[test]
    fn production_public_suffix_rejected_even_with_matching_origin() {
        assert_eq!(
            reason(prod("co.jp", &["https://co.jp", "https://app.co.jp"])),
            RejectReason::ProductionRpIdPublicSuffix
        );
    }

    // PKEY-19 の陰性対照: 登録可能なドメインとそのサブドメインは受理（2 ラベルの通常のドメインを含む）。
    #[test]
    fn production_accepts_registrable_domains_and_subdomains() {
        for (rp_id, origin) in [
            ("example.com", "https://example.com"),
            ("auth.example.com", "https://app.auth.example.com"),
            ("example.co.jp", "https://example.co.jp"),
            ("auth.example.co.jp", "https://auth.example.co.jp:8443"),
            ("example.co.uk", "https://example.co.uk"),
            ("foo.herokuapp.com", "https://foo.herokuapp.com"),
            ("app.foo.herokuapp.com", "https://app.foo.herokuapp.com"),
            ("example.test", "https://example.test"),
            ("auth.example.test", "https://auth.example.test"),
            // PSL の例外規則（`!city.kawasaki.jp`）と、ワイルドカード規則の親（`kawasaki.jp` は suffix でない）。
            ("city.kawasaki.jp", "https://city.kawasaki.jp"),
            ("kawasaki.jp", "https://kawasaki.jp"),
            ("bar.foo.kawasaki.jp", "https://bar.foo.kawasaki.jp"),
        ] {
            assert!(prod(rp_id, &[origin]).is_ok(), "{rp_id}");
        }
    }

    // 大文字・末尾のドット・IP は公開サフィックスの判定に届く前に形式不正で拒否（正規形だけを判定に渡す）。
    #[test]
    fn production_non_canonical_suffix_spellings_are_malformed() {
        for rp_id in ["CO.JP", "Co.Jp", "co.jp.", "com.", "127.0.0.1", "1.2.3.4"] {
            assert_eq!(
                reason(prod(rp_id, &["https://auth.example.test"])),
                RejectReason::ProductionRpIdMalformed,
                "{rp_id}"
            );
        }
    }

    // 開発の区分は localhost 以外の RP ID を全て拒否するので、公開サフィックスも拒否される（localhost は特例で受理）。
    #[test]
    fn development_rejects_public_suffix_rp_ids() {
        for rp_id in ["com", "co.jp", "herokuapp.com", "test"] {
            assert_eq!(
                reason(dev(rp_id, &["http://localhost"])),
                RejectReason::DevelopmentRpIdNotLocalhost,
                "{rp_id}"
            );
        }
        assert!(dev("localhost", &["http://localhost"]).is_ok());
    }

    // 形式不正の *.localhost は Malformed が先。
    #[test]
    fn production_malformed_localhost_names_are_malformed() {
        for rp_id in [".localhost", "A.localhost"] {
            assert_eq!(
                reason(prod(rp_id, &["https://auth.example.test"])),
                RejectReason::ProductionRpIdMalformed,
                "{rp_id:?}"
            );
        }
    }

    #[test]
    fn production_rejects_malformed_rp_id() {
        let long = format!("{}.example.test", "a".repeat(64));
        for rp_id in [
            "Auth.example.test",
            "auth.example.test.",
            ".example.test",
            "auth..example.test",
            "-auth.example.test",
            "127.0.0.1",
            "",
            long.as_str(),
        ] {
            assert_eq!(
                reason(prod(rp_id, &["https://auth.example.test"])),
                RejectReason::ProductionRpIdMalformed,
                "{rp_id:?}"
            );
        }
    }

    // 素の DNS 名でない RP ID は形式不正（本体の設計。PKEY-40 の行に形の定めは無い）。origin の拒否に隠れないよう 2 通りで渡す。
    #[test]
    fn production_rejects_rp_id_that_is_not_a_bare_dns_name() {
        for rp_id in [
            "https://auth.example.test",
            "auth.example.test:443",
            "auth.example.test/",
            "user@auth.example.test",
            " auth.example.test",
            "auth.example.test ",
            "auth.exam ple.test",
            "auth.example.test\u{a}",
            "auth\u{0}.example.test",
            "*.example.test",
            "auth_x.example.test",
            "auth-.example.test",
            "auth.-example.test",
            "auth.example-.test",
            "auth.example.test-",
            "auth.example.123",
            "[::1]",
            "\u{8a8d}\u{8a3c}.example.test",
            "auth\u{3002}example.test",
            "auth\u{200b}.example.test",
        ] {
            let own = format!("https://{rp_id}");
            for origin in ["https://auth.example.test", own.as_str()] {
                assert_eq!(
                    reason(prod(rp_id, &[origin])),
                    RejectReason::ProductionRpIdMalformed,
                    "{rp_id:?} {origin:?}"
                );
            }
        }
    }

    // 全体は 253 文字、ラベルは 63 文字まで（DNS 名の上限。PKEY-40 の行に長さの定めは無い）。
    #[test]
    fn production_rp_id_length_boundaries() {
        let name = |last: usize| {
            let l = "a".repeat(63);
            format!("{l}.{l}.{l}.{}.example.com", "b".repeat(last))
        };
        let (max, over) = (name(49), name(50));
        assert_eq!((max.len(), over.len()), (253, 254));
        assert!(prod(&max, &[format!("https://{max}").as_str()]).is_ok());
        assert_eq!(
            reason(prod(&over, &[format!("https://{over}").as_str()])),
            RejectReason::ProductionRpIdMalformed
        );
        // 先頭でないラベルも 64 文字は拒否する。
        let long_label = format!("auth.{}.example.com", "b".repeat(64));
        assert_eq!(
            reason(prod(
                &long_label,
                &[format!("https://{long_label}").as_str()]
            )),
            RejectReason::ProductionRpIdMalformed
        );
    }

    #[test]
    fn production_rejects_malformed_origins() {
        for origin in [
            "https://auth.example.test/",
            "https://AUTH.example.test",
            "HTTPS://auth.example.test",
            "https://auth.example.test:443",
            "https://auth.example.test:0",
            "https://auth.example.test:65536",
            "https://auth.example.test:080",
            "https://auth.example.test:",
            "https://user@auth.example.test",
            "https://auth.example.test/path",
            "https://auth.example.test?x",
            "https://auth.example.test#x",
            "https://auth.example.test.",
            "https://[::1]",
            "https://127.0.0.1",
            "wss://auth.example.test",
            "auth.example.test",
            "",
            "https://auth.example.test ",
        ] {
            assert_eq!(
                reason(prod("auth.example.test", &[origin])),
                RejectReason::ProductionOriginMalformed,
                "{origin:?}"
            );
        }
    }

    // 素の scheme・host・port でない origin は形式不正（本体の設計。PKEY-18・PKEY-40 の行に形の定めは無い）。
    #[test]
    fn production_rejects_origin_that_is_not_a_bare_scheme_host_port() {
        for origin in [
            // 空白・制御文字
            " https://auth.example.test",
            "\u{9}https://auth.example.test",
            "https:// auth.example.test",
            "https://auth.example.test\u{a}",
            "https://auth\u{0}.example.test",
            // scheme・host の欠け
            "https://",
            "https://:8443",
            "https:auth.example.test",
            "https:/auth.example.test",
            "https:///auth.example.test",
            "https://https://auth.example.test",
            // port の周り
            "https://auth.example.test:8443/",
            "https://auth.example.test:8443:1",
            "https://auth.example.test:+443",
            "https://auth.example.test: 8443",
            "https://auth.example.test:\u{ff18}\u{ff14}\u{ff14}\u{ff13}",
            // userinfo・host の取り違え
            "https://user@evil.test@auth.example.test",
            "https://auth.example.test@evil.test",
            "https://auth.example.test:@evil.test",
            "https://auth.example.test\\",
            "https://auth.example.test%2e",
            // ワイルドカード・特別な値
            // `\u{2a}` は `*`（`config_item_list_scan` が行内のスラッシュと `*` の並びをコメントの開きと読むため）
            "https://\u{2a}.auth.example.test",
            "*",
            "null",
            // host の文字
            "https://\u{8a8d}\u{8a3c}.auth.example.test",
            "https://auth\u{3002}example.test",
            "https://a_b.auth.example.test",
            "https://-app.auth.example.test",
            "https://app-.auth.example.test",
            "https://app..auth.example.test",
            "https://.auth.example.test",
            // 1 つの文字列に 2 つの origin
            "https://auth.example.test,https://auth.example.test",
            "https://auth.example.test https://auth.example.test",
        ] {
            assert_eq!(
                reason(prod("auth.example.test", &[origin])),
                RejectReason::ProductionOriginMalformed,
                "{origin:?}"
            );
        }
    }

    // 形式不正の origin が 1 件でもあれば、位置によらず全体を拒否する（本体の設計）。
    #[test]
    fn production_rejects_allow_list_with_one_malformed_origin() {
        let good = "https://auth.example.test";
        let bad = "https://auth.example.test/";
        for origins in [[good, bad], [bad, good]] {
            assert_eq!(
                reason(prod("auth.example.test", &origins)),
                RejectReason::ProductionOriginMalformed,
                "{origins:?}"
            );
        }
        assert!(
            prod(
                "auth.example.test",
                &[good, "https://app.auth.example.test"]
            )
            .is_ok()
        );
    }

    // PKEY-18・PKEY-40 (b): RP ID が suffix でない origin が 1 件でもあれば、位置によらず全体を拒否する（位置の組は本体の設計）。
    #[test]
    fn production_rejects_allow_list_with_one_non_suffix_origin() {
        for (rp_id, good, bad) in [
            (
                "auth.example.test",
                "https://auth.example.test",
                "https://other.test",
            ),
            (
                "auth.example.test",
                "https://auth.example.test",
                "https://localhost:18201",
            ),
            (
                "kawasaki.jp",
                "https://kawasaki.jp",
                "https://x.foo.kawasaki.jp",
            ),
        ] {
            assert!(prod(rp_id, &[good]).is_ok(), "{rp_id}");
            for origins in [[good, bad], [bad, good]] {
                assert_eq!(
                    reason(prod(rp_id, &origins)),
                    RejectReason::ProductionRpIdNotOriginSuffix,
                    "{origins:?}"
                );
            }
        }
    }

    // origin の host も全体 253 文字・ラベル 63 文字まで（DNS 名の上限。PKEY-18・PKEY-40 の行に長さの定めは無い）。
    #[test]
    fn production_origin_host_length_boundaries() {
        let host = |last: usize| {
            let l = "a".repeat(63);
            format!("{l}.{l}.{l}.{}.auth.example.test", "b".repeat(last))
        };
        let (max, over) = (host(43), host(44));
        assert_eq!((max.len(), over.len()), (253, 254));
        let check = |h: &str| prod("auth.example.test", &[format!("https://{h}").as_str()]);
        assert!(check(&max).is_ok());
        assert_eq!(
            reason(check(&over)),
            RejectReason::ProductionOriginMalformed
        );
        let label = |n: usize| format!("{}.auth.example.test", "b".repeat(n));
        assert!(check(&label(63)).is_ok());
        assert_eq!(
            reason(check(&label(64))),
            RejectReason::ProductionOriginMalformed
        );
    }

    // port の範囲の両端は受理（本体の設計）。
    #[test]
    fn production_accepts_origin_port_boundaries() {
        for origin in [
            "https://auth.example.test:1",
            "https://auth.example.test:65535",
        ] {
            assert!(prod("auth.example.test", &[origin]).is_ok(), "{origin:?}");
        }
    }

    #[test]
    fn production_rejects_empty_allow_list() {
        assert_eq!(
            reason(prod("auth.example.test", &[])),
            RejectReason::NoOrigin
        );
    }

    fn outcome(r: Result<(), RpConfigRejected>) -> Result<(), RejectReason> {
        r.map_err(|e| e.reason())
    }

    // PKEY-18・PKEY-40 (b)・TASK-197 8/8: RP ID が origin の suffix でない 10 組は本番で拒否される対照。
    #[test]
    fn production_rejects_rp_id_not_origin_suffix_pairs() {
        let pairs: [(&str, &[&str]); 10] = [
            ("auth.example.test", &["https://app.example.test"]),
            ("auth.example.test", &["https://example.test"]),
            ("auth.example.test", &["https://other.test"]),
            ("auth.example.test", &["https://evilauth.example.test"]),
            (
                "auth.example.test",
                &["https://auth.example.test.evil.test"],
            ),
            // PKEY-17 との食い違いの組（fail-closed で拒否のまま。`docs/records/task-781-rp-config.md` の 3/8）。
            ("auth.example.test", &["https://localhost:18201"]),
            ("example.com", &["https://example.co.jp"]),
            ("foo.herokuapp.com", &["https://bar.herokuapp.com"]),
            (
                "auth.example.test",
                &["https://auth.example.test", "https://other.test"],
            ),
            ("kawasaki.jp", &["https://x.foo.kawasaki.jp"]),
        ];
        assert_eq!(pairs.len(), 10);
        for (rp_id, origins) in pairs {
            assert_eq!(
                outcome(prod(rp_id, origins)),
                Err(RejectReason::ProductionRpIdNotOriginSuffix),
                "{rp_id} {origins:?}"
            );
            assert_eq!(
                outcome(dev(rp_id, origins)),
                Err(RejectReason::DevelopmentRpIdNotLocalhost),
                "{rp_id} {origins:?}"
            );
            // 陽性対照: origin を RP ID そのものにした組は本番で受理される。
            let own = format!("https://{rp_id}");
            assert_eq!(outcome(prod(rp_id, &[own.as_str()])), Ok(()), "{rp_id}");
        }
    }

    // PKEY-18・PKEY-24・PKEY-40: 開発の localhost の対照は開発で受理、本番で拒否。
    #[test]
    fn development_accepts_localhost_control_pairs() {
        for origin in [
            "http://localhost",
            "https://localhost:18201",
            "http://localhost:8080",
        ] {
            assert_eq!(outcome(dev("localhost", &[origin])), Ok(()), "{origin}");
            assert_eq!(
                outcome(prod("localhost", &[origin])),
                Err(RejectReason::ProductionRpIdLocalhost),
                "{origin}"
            );
        }
    }

    // PKEY-40 の組ごとの結果の表。受理 2 件・拒否 25 件（終了コードへの対応づけは組込み先）。
    #[test]
    fn pkey40_pair_outcomes_by_profile() {
        use RejectReason::*;
        type Row = (
            RpProfile,
            &'static str,
            String,
            Vec<String>,
            Result<(), RejectReason>,
        );
        let mut rows: Vec<Row> = Vec::new();
        let mut add = |p: RpProfile, g: &'static str, rp: &str, o: &[&str], e| {
            rows.push((
                p,
                g,
                rp.into(),
                o.iter().map(|s| s.to_string()).collect(),
                e,
            ));
        };
        let (d, p) = (RpProfile::Development, RpProfile::Production);
        add(
            d,
            "a",
            "auth.example.test",
            &["https://localhost:18201"],
            Err(DevelopmentRpIdNotLocalhost),
        );
        add(
            d,
            "a",
            "auth.example.test",
            &["https://auth.example.test"],
            Err(DevelopmentRpIdNotLocalhost),
        );
        add(
            p,
            "a-control",
            "auth.example.test",
            &["https://auth.example.test"],
            Ok(()),
        );
        // PKEY-17 との食い違い: 行の対照は受理だが、PKEY-18・PKEY-40 (b) に合わせて拒否のまま（`docs/records/task-781-rp-config.md` の 3/8）。
        add(
            p,
            "a-control",
            "auth.example.test",
            &["https://localhost:18201"],
            Err(ProductionRpIdNotOriginSuffix),
        );
        add(
            p,
            "b",
            "localhost",
            &["https://localhost"],
            Err(ProductionRpIdLocalhost),
        );
        add(
            p,
            "b",
            "auth.example.test",
            &["https://other.test"],
            Err(ProductionRpIdNotOriginSuffix),
        );
        for rp in PUBLIC_SUFFIX_TEN {
            add(
                p,
                "c",
                rp,
                &[format!("https://app.{rp}").as_str()],
                Err(ProductionRpIdPublicSuffix),
            );
        }
        for (rp, o) in HTTP_ORIGIN_TEN {
            add(p, "c", rp, o, Err(ProductionOriginNotHttps));
        }
        add(d, "control", "localhost", &["http://localhost"], Ok(()));
        let (mut ok, mut ng) = (0, 0);
        for (profile, group, rp, origins, expected) in &rows {
            let cfg = RpConfig::new(rp.as_str(), origins.iter().map(String::as_str));
            let got = outcome(cfg.validate(*profile));
            assert_eq!(&got, expected, "{group} {profile:?} {rp} {origins:?}");
            if got.is_ok() { ok += 1 } else { ng += 1 }
        }
        assert_eq!((ok, ng), (2, 25));
    }

    #[test]
    fn debug_does_not_leak_values() {
        let c = RpConfig::new("auth.example.test", ["https://localhost:18201"]);
        let shown = format!("{c:?}");
        assert!(!shown.contains("auth.example.test") && !shown.contains("18201"));
        for profile in [RpProfile::Development, RpProfile::Production] {
            let e = c.validate(profile).unwrap_err();
            for s in [format!("{e}"), format!("{e:?}")] {
                assert!(!s.contains("auth.example.test") && !s.contains("18201"));
            }
        }
        let ok = RpConfig::new("auth.example.test", ["https://auth.example.test"]);
        assert!(ok.validate(RpProfile::Production).is_ok());
        assert!(!format!("{ok:?}").contains("auth.example.test"));
    }

    // PKEY-24・PKEY-40: 1 つの設定が開発と本番の両方で受理される組は無い（組の選びは本体の設計）。
    #[test]
    fn no_config_is_accepted_by_both_profiles() {
        let rp_ids = [
            "localhost",
            "x.localhost",
            "auth.example.test",
            "example.com",
            "com",
        ];
        let origins = [
            "http://localhost",
            "https://localhost:18201",
            "https://x.localhost",
            "https://auth.example.test",
            "https://app.auth.example.test",
            "http://auth.example.test",
            "https://example.com",
            "https://app.com",
            "http://127.0.0.1",
        ];
        // 許可リストは 1 件の全部と、異なる 2 件の順序つきの全部。
        let mut lists: Vec<Vec<&str>> = origins.iter().map(|o| vec![*o]).collect();
        for a in origins {
            lists.extend(origins.iter().filter(|b| **b != a).map(|b| vec![a, *b]));
        }

        let (mut total, mut dev_ok, mut prod_ok) = (0, 0, 0);
        for rp_id in rp_ids {
            for list in &lists {
                let cfg = RpConfig::new(rp_id, list.iter().copied());
                let dev = outcome(cfg.validate(RpProfile::Development));
                let prod = outcome(cfg.validate(RpProfile::Production));
                total += 1;
                if dev.is_ok() {
                    dev_ok += 1;
                    assert_eq!(
                        prod,
                        Err(RejectReason::ProductionRpIdLocalhost),
                        "{rp_id} {list:?}"
                    );
                }
                if prod.is_ok() {
                    prod_ok += 1;
                    assert_eq!(
                        dev,
                        Err(RejectReason::DevelopmentRpIdNotLocalhost),
                        "{rp_id} {list:?}"
                    );
                }
            }
        }
        // 受理が 0 件のまま通らないように、件数も固定する。
        assert_eq!((total, dev_ok, prod_ok), (405, 4, 5));
    }

    // PKEY-18・PKEY-19・PKEY-24・PKEY-40: 本番の許可リストに localhost・IP の origin が 1 件混ざれば、位置によらず全体を拒否する
    // （位置の組と、IP の origin を形式不正とする扱いは本体の設計）。
    #[test]
    fn production_rejects_allow_list_with_one_localhost_or_ip_origin() {
        use RejectReason::*;
        let good = "https://auth.example.test";
        let sub = "https://app.auth.example.test";
        assert_eq!(outcome(prod("auth.example.test", &[good])), Ok(()));
        assert_eq!(outcome(prod("auth.example.test", &[good, sub])), Ok(()));
        for (bad, expected) in [
            ("http://localhost", ProductionOriginNotHttps),
            ("http://localhost:8080", ProductionOriginNotHttps),
            ("https://localhost", ProductionRpIdNotOriginSuffix),
            ("http://127.0.0.1:8080", ProductionOriginMalformed),
            ("http://[::1]:8080", ProductionOriginMalformed),
            ("https://127.0.0.1", ProductionOriginMalformed),
            ("https://[::1]:8443", ProductionOriginMalformed),
        ] {
            for origins in [
                vec![bad],
                vec![bad, good],
                vec![good, bad],
                vec![good, bad, sub],
                vec![good, sub, bad],
            ] {
                assert_eq!(
                    outcome(prod("auth.example.test", &origins)),
                    Err(expected),
                    "{origins:?}"
                );
            }
        }
    }

    // 正しい 4 件は受理され、不正な 1 件はどの位置に入れても拒否されることを確かめる。
    fn assert_rejected_at_any_position(
        check: fn(&str, &[&str]) -> Result<(), RpConfigRejected>,
        rp_id: &str,
        good: [&str; 4],
        bad: &str,
        expected: RejectReason,
    ) {
        assert_eq!(outcome(check(rp_id, &good)), Ok(()), "{good:?}");
        for i in 0..=good.len() {
            let mut origins = good.to_vec();
            origins.insert(i, bad);
            assert_eq!(
                outcome(check(rp_id, &origins)),
                Err(expected),
                "{origins:?}"
            );
        }
    }

    // PKEY-40・D-2026-12-12-16: 開発の区分は、許可リストの後ろに混ざった不正な origin も拒否する（位置と組は本体の設計）。
    #[test]
    fn development_rejects_bad_origin_at_any_position() {
        let good = [
            "http://localhost",
            "https://localhost",
            "http://localhost:8080",
            "https://localhost:18201",
        ];
        for bad in [
            "http://127.0.0.1",
            "http://[::1]",
            "http://app.example.test",
            "https://app.example.test",
            "http://localhost/",
        ] {
            assert_rejected_at_any_position(
                dev,
                "localhost",
                good,
                bad,
                RejectReason::DevelopmentOriginNotLocalhost,
            );
        }
    }

    // PKEY-18・PKEY-19・PKEY-40: 本番の各検査は、許可リストの全件にかかる（位置と組は本体の設計）。
    #[test]
    fn production_rejects_bad_origin_at_any_position() {
        use RejectReason::*;
        let good = [
            "https://auth.example.test",
            "https://auth.example.test:8443",
            "https://app.auth.example.test",
            "https://a.b.auth.example.test",
        ];
        for (bad, expected) in [
            ("https://auth.example.test/", ProductionOriginMalformed),
            ("http://auth.example.test", ProductionOriginNotHttps),
            ("https://other.test", ProductionRpIdNotOriginSuffix),
        ] {
            assert_rejected_at_any_position(prod, "auth.example.test", good, bad, expected);
        }
    }

    // PKEY-18・PKEY-40: 公開サフィックスをまたぐ origin は、許可リストのどの位置でも拒否する（位置と組は本体の設計）。
    #[test]
    fn production_rejects_suffix_crossing_origin_at_any_position() {
        let good = [
            "https://kawasaki.jp",
            "https://kawasaki.jp:1",
            "https://kawasaki.jp:8443",
            "https://kawasaki.jp:65535",
        ];
        assert_rejected_at_any_position(
            prod,
            "kawasaki.jp",
            good,
            "https://x.foo.kawasaki.jp",
            RejectReason::ProductionRpIdNotOriginSuffix,
        );
    }

    // PKEY-18・PKEY-40: RP ID が origin の公開サフィックスと同じラベル数なら拒否（host が PSL の例外規則の名前か、その下位。本体の設計）。
    #[test]
    fn production_rejects_rp_id_equal_to_origin_public_suffix() {
        for (rp_id, origin) in [
            ("kawasaki.jp", "https://city.kawasaki.jp"),
            ("kawasaki.jp", "https://x.city.kawasaki.jp"),
            ("kobe.jp", "https://city.kobe.jp"),
        ] {
            assert_eq!(
                outcome(prod(rp_id, &[origin])),
                Err(RejectReason::ProductionRpIdNotOriginSuffix),
                "{rp_id} {origin}"
            );
        }
        for (rp_id, origin) in [
            ("city.kawasaki.jp", "https://x.city.kawasaki.jp"),
            ("city.kobe.jp", "https://city.kobe.jp"),
        ] {
            assert_eq!(outcome(prod(rp_id, &[origin])), Ok(()), "{rp_id} {origin}");
        }
    }

    // PKEY-18・PKEY-40: origin の host 自体が公開サフィックスの組は拒否（組は本体の設計）。
    #[test]
    fn production_rejects_origin_host_that_is_public_suffix() {
        for (rp_id, origin) in [
            ("kawasaki.jp", "https://foo.kawasaki.jp"),
            ("amazonaws.com", "https://s3.amazonaws.com"),
        ] {
            assert_eq!(
                outcome(prod(rp_id, &[origin])),
                Err(RejectReason::ProductionRpIdNotOriginSuffix),
                "{rp_id} {origin}"
            );
            let own = format!("https://{rp_id}");
            assert_eq!(outcome(prod(rp_id, &[own.as_str()])), Ok(()), "{rp_id}");
        }
    }

    // PKEY-18・PKEY-40: PSL の private の項目をまたぐ組も拒否（組は本体の設計）。
    #[test]
    fn production_rejects_rp_id_crossing_private_public_suffix() {
        for (rp_id, origin) in [
            ("amazonaws.com", "https://x.s3.amazonaws.com"),
            ("core.windows.net", "https://x.blob.core.windows.net"),
        ] {
            assert_eq!(
                outcome(prod(rp_id, &[origin])),
                Err(RejectReason::ProductionRpIdNotOriginSuffix),
                "{rp_id} {origin}"
            );
            let own = format!("https://{rp_id}");
            assert_eq!(outcome(prod(rp_id, &[own.as_str()])), Ok(()), "{rp_id}");
        }
    }
}
