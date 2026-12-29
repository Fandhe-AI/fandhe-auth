//! 境界を持つ設定項目の一覧（`docs/records/` の TASK-726 の記録）と、公開の設定の型の照合
//! （`HOST-18`。TASK-726 の 9/10）。
//!
//! - 一覧の全行を V（`validate` が検査）・E（別の場所の検査か固定）・N（未検査。持ち主つき）の 1 つに割り当てる。
//!   N は 0 件ではないので、この試験の成功は `HOST-18` を満たしたことを意味しない（`ACPT-7`）。
//! - `core`・`client`・`secret`・`plugin-oidc`・`backend` の `src/` の公開 struct で数値の欄（時点を除く）を持つものは、
//!   [`STRUCTS`] の表と欄の単位で一致させる。読めない形は U（検査不能）で失敗する。
//! - 外す口は置かない（`DPOL-30`〜`DPOL-32`）。失敗の表示はファイル・行・型と欄の名前だけ。
//! - 限界: 関数の引数だけの設定、`pub(crate)` の型、enum・型の別名・マクロや型引数の欄、`bool` や文字列の設定は
//!   見えない。人のレビュー（`TASK-83`）の代わりにならない。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

// ファイル名は分けて書く（1 つの綴りだと秘密情報の検査の規則に当たる。#6293）。
const MAIN_LIST: &str = concat!("task-", "726-config-items.md");
const LIMITS_LIST: &str = concat!("task-", "726-config-items-limits.md");

/// V: `validate` が検査する行と、その欄。
const VALIDATED: &[(&str, &[&str])] = &[
    ("A1", &["notice_retry_cutoff"]),
    ("A2", &["change_feed_retention"]),
    ("A3", &["max_partition"]),
    ("A4", &["first_passkey_grant_ttl"]),
    ("A5", &["status_probe_interval"]),
    ("A6", &["status_snapshot_max_age"]),
    ("A7", &["external_login_flow_ttl"]),
    ("A8", &["outbox_lease"]),
    ("A9", &["delivered_code_length"]),
    ("A10", &["delivered_code_alphabet"]),
    ("A11", &["logout_token_lifetime"]),
    ("A12", &["logout_receiver_clock_skew"]),
    ("A13", &["ledger_mark_interval"]),
    ("T1", &["session_absolute_lifetime"]),
    ("T2", &["session_idle_timeout"]),
    ("T3", &["session_touch_interval"]),
    ("T4", &["reauth_window"]),
    ("T5", &["session_country_retention"]),
    ("T11", &["passkey_state_ttl"]),
    ("T14", &["invitation_ttl"]),
    ("P1", &["pending_authz_ttl"]),
    ("P2", &["pending_authz_capacity"]),
    ("P3", &["auth_code_ttl"]),
    ("P5", &["clock_skew"]),
    ("P7", &["client_assertion_max_lifetime"]),
    ("P10", &["rp_jwks_max_stale"]),
    ("P21", &["authz_requests_per_source"]),
    ("G6", &["device_code_expires_in"]),
    ("G7", &["device_poll_interval"]),
    ("M2", &["delivered_code_ttl"]),
    ("M3", &["delivered_code_max_failures"]),
    ("M4", &["api_key_default_lifetime", "api_key_max_lifetime"]),
    ("M8", &["outbound_timeout"]),
    (
        "C1",
        &[
            "notice_retry_cutoff",
            "change_feed_retention",
            "max_partition",
        ],
    ),
    ("C2", &["status_probe_interval", "status_snapshot_max_age"]),
    ("C3", &["pending_authz_ttl", "passkey_state_ttl"]),
    ("C4", &["passkey_state_ttl"]),
    ("C5", &["session_idle_timeout", "session_touch_interval"]),
    ("C6", &["reauth_window"]),
    ("C8", &["rp_iat_future_tolerance", "clock_skew"]),
    ("C9", &["first_passkey_grant_ttl", "passkey_state_ttl"]),
    (
        "C11",
        &["logout_token_lifetime", "logout_receiver_clock_skew"],
    ),
    ("C15", &["api_key_default_lifetime", "api_key_max_lifetime"]),
    ("C17", &["outbound_timeout", "outbox_lease"]),
];

/// E: 別の場所の検査を持つ行と、その（`crates/` からのファイル, 試験の関数）。
const CHECKED_ELSEWHERE: &[(&str, &[(&str, &str)])] = &[
    (
        "T12",
        &[
            (RP_CONFIG, "production_rejects_non_suffix_hosts"),
            (RP_CONFIG, "development_rejects_non_localhost_origin_hosts"),
        ],
    ),
    (
        "T13",
        &[
            (
                "client/src/authorization_start/state_cookie/tests.rs",
                "csrf49_max_age_accepts_only_one_to_six_hundred_seconds",
            ),
            (
                "client/src/authorization_start/tests.rs",
                "csrf49_configured_max_age_reaches_the_issued_cookie",
            ),
        ],
    ),
    ("P4", LIFETIME_TESTS),
    (
        "P16",
        &[("core/src/rs256_sign/tests.rs", "sign3_modulus_bit_boundary")],
    ),
    (
        "P19",
        &[
            (
                "core/src/client_registry/client_name/tests.rs",
                "length_bounds_in_scalar_values",
            ),
            (
                "core/src/client_registry/load_tests.rs",
                "ocl63_bad_client_name_is_rejected_by_the_loader",
            ),
        ],
    ),
    ("G9", DPOP_TESTS),
    (
        "M6",
        &[(
            "plugin-oidc/src/claims/iat_tests.rs",
            "plg_10_tolerance_range_and_default",
        )],
    ),
    ("C7", LIFETIME_TESTS),
    ("C14", DPOP_TESTS),
    (
        "C16",
        &[(
            "core/src/client_registry/lifetime_limit/session_bound_tests.rs",
            "sess25_lifetime_is_bounded_by_the_session_lifetime",
        )],
    ),
];

const RP_CONFIG: &str = "core/src/rp_config.rs";

/// 寿命の上限（`OCL-7`・`OCL-9`・`OCL-10`）の拒否。
const LIFETIME_TESTS: &[(&str, &str)] = &[
    (
        "core/src/client_registry/lifetime_limit/tests.rs",
        "ocl7_loader_rejects_lifetime_over_declared_max",
    ),
    (
        "core/src/client_registry/lifetime_limit/tests.rs",
        "ocl7_loader_rejects_declared_max_over_common_max",
    ),
    (
        "core/src/client_registry/lifetime_limit/first_party_tests.rs",
        "ocl9_loader_always_applies_l_and_rejects_all",
    ),
    (
        "core/src/client_registry/lifetime_limit/unmarked_tests.rs",
        "ocl10_loader_applies_l_by_the_two_marks",
    ),
    (
        "core/src/client_registry/lifetime_limit/stateless_exception_tests.rs",
        "ocl10_loader_always_applies_the_exception_and_rejects_all",
    ),
];

const DPOP_TESTS: &[(&str, &str)] = &[(
    "core/src/dpop/limits_tests.rs",
    "agcr_26_retention_below_window_is_rejected_at_the_boundary",
)];

/// E: 設定の口が無い行と理由。
const NO_SETTING: &[(&str, &str)] = &[("P22", "固定の幅で、欄を作らない（記録の 11 章）")];

/// N: 検査していない行と持ち主。検査が入ったら V か E へ移し、記録も直す。
const UNCHECKED: &[(&str, &str)] = &[
    ("T6", "TASK-813"),
    ("T7", "TASK-250"),
    ("T8", "TASK-250"),
    ("T9", "TASK-250"),
    // 固定値で、検査は要らないと決まった行。API Key は `RANDOM_BYTES`、復旧コードは `recovery_code_issue` の `SECRET_BYTES`。
    ("T10", "TASK-256"),
    ("P8", "TASK-307"),
    ("P9", "TASK-310・TASK-311"),
    ("P11", "#2590"),
    ("P12", "#2590"),
    ("P13", "#2590"),
    ("P14", "#2590"),
    ("P15", "#2829"),
    ("P17", "#2147"),
    ("P18", "#2148"),
    ("P20", "TASK-451"),
    // 掃除の周期。欄を作らず、本体はどこも検査していない（実行は組込み先）。
    ("P23", "TASK-279"),
    ("G1", "TASK-424"),
    ("G2", "TASK-424"),
    ("G3", "#7173"),
    ("G4", "#7173"),
    ("G5", "TASK-429"),
    ("G8", "固定値の実装を持つ各 TASK"),
    ("M1", "#5615"),
    ("M5", "TASK-767"),
    ("M7", "TASK-740"),
    // 固定値で、検査は要らないと決まった行（`-checks` の記録の 12.3）。
    ("M9", "plugin-oidc の固定値"),
    ("M10", "plugin-oidc の固定値"),
    ("R1", "TASK-476"),
    ("R2", "TASK-764"),
    ("R3", "TASK-476"),
    ("R4", "TASK-476"),
    ("R5", "TASK-476"),
    ("R6", "TASK-764"),
    ("R7", "#3735"),
    ("R8", "#5628"),
    ("R9", "#3556"),
    ("C10", "TASK-424"),
    ("C12", "#2590"),
    ("C13", "#2829"),
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory")
        .to_path_buf()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|_| panic!("unreadable: {}", path.display()))
}

fn is_row_id(id: &str) -> bool {
    let mut chars = id.chars();
    let head = chars.next().is_some_and(|c| c.is_ascii_uppercase());
    let number = chars.as_str();
    head && !number.is_empty() && number.bytes().all(|c| c.is_ascii_digit())
}

/// 一覧の表の行 ID。`sections` が空なら全部の表、そうでなければ `## n. ` の章に限る。
fn list_ids(md: &str, sections: &[u32]) -> Result<Vec<String>, usize> {
    let mut ids = Vec::new();
    let mut section = 0;
    let mut in_table = false;
    for (i, line) in md.lines().enumerate() {
        if let Some(rest) = line.strip_prefix("## ") {
            section = rest
                .split_once('.')
                .and_then(|(n, _)| n.parse().ok())
                .unwrap_or(0);
        }
        if !(sections.is_empty() || sections.contains(&section)) {
            in_table = false;
            continue;
        }
        if !line.starts_with('|') {
            // 字下げした行と行頭の `|` が無い行は、読み飛ばさず失敗にする。
            let text = line.trim_start();
            let first = text.split('|').next().unwrap_or("").trim();
            let first = first.trim_end_matches('※').trim();
            if text.starts_with('|')
                || (in_table && !text.is_empty() && !text.starts_with('#'))
                || (text.contains('|') && is_row_id(first))
            {
                return Err(i + 1);
            }
            in_table = false;
            continue;
        }
        in_table = true;
        let cell = line.split('|').nth(1).unwrap_or("").trim();
        let id = cell.trim_end_matches('※').trim();
        if id == "#" || id.chars().all(|c| c == '-') && !id.is_empty() {
            continue;
        }
        if !is_row_id(id) {
            return Err(i + 1);
        }
        ids.push(id.to_owned());
    }
    Ok(ids)
}

fn all_list_ids() -> Vec<String> {
    let records = crates_dir().join("../docs/records");
    let parse = |name: &str, sections: &[u32]| {
        list_ids(&read(&records.join(name)), sections)
            .unwrap_or_else(|line| panic!("U: unreadable row in docs/records/{name}:{line}"))
    };
    let mut ids = parse(MAIN_LIST, &[3, 5]);
    ids.extend(parse(LIMITS_LIST, &[]));
    ids
}

fn assigned_ids() -> Vec<&'static str> {
    let validated = VALIDATED.iter().map(|r| r.0);
    let elsewhere = CHECKED_ELSEWHERE.iter().map(|r| r.0);
    let fixed = NO_SETTING.iter().map(|r| r.0);
    let unchecked = UNCHECKED.iter().map(|r| r.0);
    validated
        .chain(elsewhere)
        .chain(fixed)
        .chain(unchecked)
        .collect()
}

fn sorted<T: Ord>(mut values: Vec<T>) -> Vec<T> {
    values.sort();
    values
}

/// HOST-18: 一覧の全行は V・E・N のちょうど 1 つに割り当てる。記録の表を変えたらこのファイルも直す。
#[test]
fn every_list_row_has_one_classification() {
    let listed = all_list_ids();
    for (prefix, count) in [
        ("A", 13),
        ("C", 17),
        ("T", 14),
        ("P", 22),
        ("G", 9),
        ("M", 10),
        ("R", 9),
    ] {
        let found = listed.iter().filter(|id| id.starts_with(prefix)).count();
        assert_eq!(
            found, count,
            "rows {prefix} in {MAIN_LIST} and {LIMITS_LIST}"
        );
    }
    let listed = sorted(listed);
    let assigned = sorted(assigned_ids().iter().map(|s| (*s).to_owned()).collect());
    assert_eq!(listed, assigned);
    assert_eq!(listed.iter().collect::<BTreeSet<_>>().len(), listed.len());
}

/// HOST-18: V の欄の集合は `AuthConfig` の全欄と一致する。
#[test]
fn validated_rows_cover_every_config_field() {
    let fields = scan_tree().found;
    let auth = fields
        .iter()
        .find(|f| f.name == "AuthConfig")
        .expect("struct AuthConfig");
    let mut expected: BTreeSet<&str> = auth.fields.iter().map(String::as_str).collect();
    // 文字列の欄は数値の走査に当たらない。
    expected.insert("delivered_code_alphabet");
    assert_eq!(validated_fields(), expected);
}

fn validated_fields() -> BTreeSet<&'static str> {
    VALIDATED.iter().flat_map(|r| r.1.iter().copied()).collect()
}

/// `name` の試験が、直前の属性に `#[test]`（tokio を含む）を持ち、`ignore` もコメントアウトも無いか。
/// `cfg` での無効化と、読み込まれないモジュールは見ない。
fn is_live_test(source: &str, name: &str) -> bool {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let heads = [format!("fn {name}("), format!("async fn {name}(")];
    let Some(at) = lines
        .iter()
        .position(|l| heads.iter().any(|h| l.starts_with(h.as_str())))
    else {
        return false;
    };
    let before = lines[..at].join("\n");
    if before.matches("/*").count() > before.matches("*/").count() {
        return false;
    }
    let attributes: Vec<&str> = lines[..at]
        .iter()
        .rev()
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .take_while(|l| !l.ends_with(['{', '}', ';']))
        .copied()
        .collect();
    attributes
        .iter()
        .any(|l| *l == "#[test]" || l.starts_with("#[tokio::test"))
        && !attributes.iter().any(|l| l.contains("ignore"))
}

#[test]
fn disabled_tests_are_not_counted_as_checks() {
    for live in [
        "#[test]\nfn a() {}\n",
        "}\n\n#[tokio::test]\n// note;\nasync fn a() {}\n",
    ] {
        assert!(is_live_test(live, "a"), "{live}");
    }
    for dead in [
        "fn a() {}\n",
        "// #[test]\nfn a() {}\n",
        "#[test]\n// fn a() {}\n",
        "#[test]\n#[ignore]\nfn a() {}\n",
        "#[ignore = \"x\"]\n#[test]\nfn a() {}\n",
        "#[ignore]\n\n#[test]\nfn a() {}\n",
        "#[test]\n#[cfg_attr(x, ignore)]\nfn a() {}\n",
        "/*\n#[test]\nfn a() {}\n*/\n",
        "#[test]\nfn b() {}\nfn a() {}\n",
    ] {
        assert!(!is_live_test(dead, "a"), "{dead}");
    }
}

/// E の行が指す試験が存在し、N は持ち主を持つ。N の件数は 0 ではない。
#[test]
fn referenced_checks_exist_and_unchecked_rows_have_owners() {
    for (row, tests) in CHECKED_ELSEWHERE {
        assert!(!tests.is_empty(), "{row}");
        for (file, name) in *tests {
            let source = read(&crates_dir().join(file));
            assert!(is_live_test(&source, name), "{row}: {file} {name}");
        }
    }
    assert!(UNCHECKED.iter().all(|r| !r.1.is_empty()));
    assert_eq!(UNCHECKED.len(), 39);
}

/// 公開の設定の型の走査の対象。`crates/` の全 crate の割り当ては記録の 5 章の表が持つ。
const CRATES: [&str; 5] = ["core", "client", "secret", "plugin-oidc", "backend"];

const COVERAGE: &str = concat!("task-", "726-config-items-coverage.md");

/// 記録の割り当ての表の（crate, 走査の対象か）。読めない行は（行）で失敗する。
fn crate_scopes(md: &str) -> Result<Vec<(String, bool)>, usize> {
    let mut rows = Vec::new();
    let mut inside = false;
    for (i, line) in md.lines().enumerate() {
        if line.starts_with('#') {
            inside = line == "### crate の割り当て";
            continue;
        }
        if !inside
            || line.is_empty()
            || line == "| crate | 走査 | 理由 |"
            || line == "| --- | --- | --- |"
        {
            continue;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if !line.starts_with('|') {
            return Err(i + 1);
        }
        let ["", name, scope, reason, ""] = cells[..] else {
            return Err(i + 1);
        };
        let scanned = match scope {
            "対象" => true,
            "対象外" => false,
            _ => return Err(i + 1),
        };
        let name = name.strip_prefix('`').and_then(|n| n.strip_suffix('`'));
        match name {
            Some(name) if !reason.is_empty() => rows.push((name.to_owned(), scanned)),
            _ => return Err(i + 1),
        }
    }
    Ok(rows)
}

/// crate の区分の表（`scripts/check-crate-deps.sh` が読み、区分を検査する表）。
const CATEGORY_MAP: &str = ".claude/rules/coding-rust.md";

/// 区分が試験専用でなくても対象外にできる crate。理由は記録の割り当ての表に書く。
const EXCLUDED_EXCEPTION: &str = "db-tests";

/// 区分の表の（`crates/` のディレクトリ名, 区分）。同じ crate が 2 行なら `None`。
fn crate_categories(md: &str) -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut inside = false;
    for line in md.lines() {
        if line.starts_with("## ") {
            inside = line == "## workspace と crate";
            continue;
        }
        if !inside || !line.starts_with("| ") {
            continue;
        }
        let mut cells = line.split('|').skip(1).map(str::trim);
        let (Some(category), Some(names)) = (cells.next(), cells.next()) else {
            continue;
        };
        for part in names.split("`crates/").skip(1) {
            let name = part.split_once('`')?.0;
            if out.insert(name.to_owned(), category.to_owned()).is_some() {
                return None;
            }
        }
    }
    Some(out)
}

/// 対象外にできない crate。区分が無い crate も含む。
fn wrongly_excluded<'a>(
    rows: &'a [(String, bool)],
    categories: &BTreeMap<String, String>,
) -> Vec<&'a str> {
    rows.iter()
        .filter(|(name, scanned)| !scanned && name != EXCLUDED_EXCEPTION)
        .filter(|(name, _)| categories.get(name).map(String::as_str) != Some("試験専用"))
        .map(|(name, _)| name.as_str())
        .collect()
}

#[test]
fn only_test_only_crates_can_be_excluded() {
    let map = "## workspace と crate\n| 区分 | crate |\n| 段階 2 | `x`（`crates/a`） |\n| 試験専用 | `crates/b` |\n## 次\n| 試験専用 | `crates/c` |\n";
    let categories = crate_categories(map).expect("categories");
    let rows: Vec<(String, bool)> = ["a", "b", "c", "db-tests"]
        .map(|n| (n.to_owned(), false))
        .into();
    assert_eq!(wrongly_excluded(&rows, &categories), ["a", "c"]);
    let twice = format!("{map}## workspace と crate\n| 試験専用 | `crates/a` |\n");
    assert_eq!(crate_categories(&twice), None);
}

/// HOST-18: `crates/` の crate は、走査の対象か対象外かのどちらかに割り当てる。
#[test]
fn every_crate_has_a_scan_scope() {
    let mut actual = Vec::new();
    for entry in fs::read_dir(crates_dir()).expect("readable directory") {
        let path = entry.expect("directory entry").path();
        if path.join("Cargo.toml").is_file() {
            let name = path.file_name().and_then(|n| n.to_str());
            actual.push(name.expect("crate directory name").to_owned());
        }
    }
    let record = crates_dir().join("../docs/records").join(COVERAGE);
    let rows = crate_scopes(&read(&record))
        .unwrap_or_else(|line| panic!("U: unreadable row in docs/records/{COVERAGE}:{line}"));
    let assigned = rows.iter().map(|r| r.0.clone()).collect();
    assert_eq!(sorted(actual), sorted(assigned));
    let scanned = rows.iter().filter(|r| r.1).map(|r| r.0.as_str()).collect();
    assert_eq!(sorted(scanned), sorted(CRATES.to_vec()));
    let map = read(&crates_dir().join("..").join(CATEGORY_MAP));
    let categories =
        crate_categories(&map).unwrap_or_else(|| panic!("U: unreadable table in {CATEGORY_MAP}"));
    assert_eq!(wrongly_excluded(&rows, &categories), Vec::<&str>::new());
}

#[test]
fn crate_scope_table_rejects_unreadable_rows() {
    let head = "### crate の割り当て\n\n| crate | 走査 | 理由 |\n| --- | --- | --- |\n";
    let ok = format!("{head}| `a` | 対象 | x |\n## 6\nprose\n");
    assert_eq!(crate_scopes(&ok), Ok(vec![("a".to_owned(), true)]));
    for row in [
        "  | `a` | 対象 | x |",
        "`a` | 対象 | x",
        "| `a` | 対象 |  |",
        "| `a` | 保留 | x |",
        "| a | 対象 | x |",
    ] {
        assert_eq!(crate_scopes(&format!("{head}{row}\n")), Err(5), "{row}");
    }
}

enum Class {
    /// `AuthConfig`。欄は [`VALIDATED`] が持つ。
    Config,
    /// 一覧の行にある型。
    Listed(&'static [&'static str]),
    /// 境界を持ちうるのに一覧に無い型。扱いは人の判断待ち。
    Unlisted(&'static str),
    /// 設定ではない型と理由。
    NotConfig(&'static str),
}

/// （crate, 型, 数値の欄, 分類）。欄を足す・型を足すときは、理由を付けてここを直す。
const STRUCTS: &[(&str, &str, &[&str], Class)] = &[
    ("core", "AuthConfig", &[], Class::Config),
    (
        "core",
        "PendingAuthzCapacity",
        &["0"],
        Class::Listed(&["P2"]),
    ),
    (
        "plugin-oidc",
        "ClockSkewTolerance",
        &["millis"],
        Class::Listed(&["M6"]),
    ),
    (
        "plugin-oidc",
        "DiscoveryLimits",
        &["max_body_len"],
        Class::Listed(&["M7"]),
    ),
    (
        "plugin-oidc",
        "JwksFetchLimits",
        &["max_body_len"],
        Class::Listed(&["M7"]),
    ),
    (
        "plugin-oidc",
        "JwksUriLimits",
        &["max_len"],
        Class::Listed(&["M7"]),
    ),
    (
        "core",
        "InviteValueFormat",
        &["min_len", "max_len"],
        Class::Unlisted("招待の値の長さの下限と上限"),
    ),
    (
        "plugin-oidc",
        "TokenExchangeLimits",
        &["max_body_len"],
        Class::Unlisted("トークンの応答の本文の上限"),
    ),
    ("core", "StartedAt", &["0"], Class::NotConfig("時点の値")),
    (
        "core",
        "SessionRecord",
        &["idle_timeout_ms"],
        Class::NotConfig("行に保存する作成時の値で、設定は `AuthConfig` が持つ"),
    ),
    (
        "core",
        "SessionTouchInterval",
        &["millis"],
        Class::NotConfig("設定の T_touch を検査して写した値で、項目は `AuthConfig` が持つ"),
    ),
    (
        "core",
        "AuditCopyReport",
        &["compared", "uncopied"],
        Class::NotConfig("照合の結果の件数"),
    ),
    (
        "core",
        "StoredCredential",
        &["sign_count"],
        Class::NotConfig("保存した記録"),
    ),
    (
        "core",
        "LedgerSeq",
        &["0"],
        Class::NotConfig("台帳の通し番号"),
    ),
    (
        "core",
        "OutboundResponse",
        &["status"],
        Class::NotConfig("応答の状態コード"),
    ),
    (
        "core",
        "PluginContractVersion",
        &["major", "minor"],
        Class::NotConfig("契約の版"),
    ),
    (
        "client",
        "SendMark",
        &["0"],
        Class::NotConfig("送信前の印の番号"),
    ),
    (
        "core",
        "HaltEventDetail",
        &["sequence"],
        Class::NotConfig("イベントの通し番号"),
    ),
    (
        "core",
        "PendingAuthzRequest",
        &["max_age_s"],
        Class::NotConfig("要求ごとの値"),
    ),
    (
        "plugin-oidc",
        "OidcReauthParams",
        &["max_age_secs"],
        Class::NotConfig("要求ごとの値"),
    ),
    ("core", "CommonLifetimeMax", &["0"], Class::Listed(&["P4"])),
    (
        "core",
        "FirstPartyRpLifetimeMax",
        &["0"],
        Class::Listed(&["P4"]),
    ),
    (
        "core",
        "StatelessExceptionLifetimeMax",
        &["0"],
        Class::Listed(&["P4"]),
    ),
    (
        "core",
        "InvitationListLimit",
        &["0"],
        Class::NotConfig("要求ごとの件数で、上限の 100 は定数"),
    ),
    (
        "core",
        "RegistrationLoadError",
        &["index"],
        Class::NotConfig("拒否した登録の位置"),
    ),
    (
        "core",
        "ConnectionLoadError",
        &["index"],
        Class::NotConfig("拒否した接続の位置"),
    ),
];

#[derive(Debug, PartialEq, Eq)]
struct Found {
    name: String,
    fields: Vec<String>,
}

#[derive(Default)]
struct Scan {
    found: Vec<Found>,
    /// U の（行）。
    unreadable: Vec<usize>,
}

fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn without_visibility(s: &str) -> &str {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("pub ") {
        rest
    } else if let Some(rest) = s.strip_prefix("pub(") {
        rest.split_once(") ").map_or(s, |(_, r)| r)
    } else {
        s
    }
}

/// 一番外側の `,` で分ける。
fn split_top(body: &str) -> Vec<String> {
    let body = body.replace("->", "  ");
    let mut parts = vec![String::new()];
    let mut depth = 0i32;
    for c in body.chars() {
        match c {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            parts.push(String::new());
        } else if let Some(last) = parts.last_mut() {
            last.push(c);
        }
    }
    parts.retain(|p| !p.trim().is_empty());
    parts
}

/// 数値か時間を含む型か。バイト列（`Vec<u8>`・`[u8; N]`）は数えない。
fn is_numeric(ty: &str) -> bool {
    let mut ty = ty.replace("Vec<u8>", "");
    while let Some(start) = ty.find("[u8;") {
        let Some(len) = ty[start..].find(']') else {
            break;
        };
        ty.replace_range(start..=start + len, "");
    }
    ty.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| {
            matches!(
                word,
                "Duration"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "f32"
                    | "f64"
            ) || word.starts_with("NonZero")
        })
}

/// 時点の欄（長さではないので数えない）。
fn is_point_in_time(name: &str, ty: &str) -> bool {
    matches!(ty, "i64" | "Option<i64>")
        && (name.ends_with("_at_ms") || matches!(name, "at_ms" | "now_ms" | "auth_time_ms"))
}

/// `<` で始まる型引数を飛ばす。閉じなければ `None`。
fn skip_generics(rest: &str) -> Option<&str> {
    if !rest.starts_with('<') {
        return Some(rest);
    }
    let mut depth = 0i32;
    for (i, c) in rest.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some(&rest[i + 1..]);
        }
    }
    None
}

/// 属性の行を読み、閉じていない `[` の数を返す。閉じた後ろに残りがあれば欄を隠せるので `None`。
fn attribute_depth(mut depth: i32, line: &str) -> Option<i32> {
    for (i, c) in line.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 && !line[i + 1..].is_empty() {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(depth)
}

/// `lines[at]` の `pub struct` の（名前, 数値の欄）。読めない形は `None`。
fn definition(lines: &[&str], at: usize) -> Option<Found> {
    let line = lines[at];
    let rest = line.trim_start().strip_prefix("pub struct ")?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    let tail = skip_generics(tail)?.trim_end();
    if !is_ident(name.trim_start_matches('$')) {
        return None;
    }
    let mut fields = Vec::new();
    if tail == " {" {
        let close = format!("{}}}", &line[..line.len() - line.trim_start().len()]);
        let end = at + lines[at..].iter().position(|&l| l == close)?;
        let mut body = String::new();
        // 複数行の属性は括弧が閉じるまで飛ばす。
        let mut attribute = 0i32;
        for l in &lines[at + 1..end] {
            let l = l.trim();
            if is_comment(l) {
                continue;
            }
            if attribute > 0 || l.starts_with("#[") {
                attribute = attribute_depth(attribute, l)?;
                continue;
            }
            // 行末のコメントは欄を隠せるので読まない。
            if l.contains("//") {
                return None;
            }
            body.push_str(l);
            body.push(' ');
        }
        if attribute != 0 {
            return None;
        }
        for part in split_top(&body) {
            let (field, ty) = without_visibility(&part).split_once(':')?;
            let (field, ty) = (field.trim(), ty.trim());
            if !is_ident(field) || ty.is_empty() {
                return None;
            }
            if is_numeric(ty) && !is_point_in_time(field, ty) {
                fields.push(field.to_owned());
            }
        }
    } else if tail.starts_with('(') {
        let mut text = tail.to_owned();
        let mut next = at + 1;
        while !text.ends_with(");") {
            let l = lines.get(next)?.trim();
            if l.contains("//") {
                return None;
            }
            text.push_str(l);
            next += 1;
        }
        let inner = text.strip_prefix('(')?.strip_suffix(");")?;
        for (i, part) in split_top(inner).iter().enumerate() {
            if is_numeric(without_visibility(part)) {
                fields.push(i.to_string());
            }
        }
    } else if tail != ";" && tail != " {}" {
        return None;
    }
    Some(Found {
        name: name.to_owned(),
        fields,
    })
}

fn scan(src: &str) -> Scan {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Scan::default();
    for (i, line) in lines.iter().enumerate() {
        if is_comment(line) {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if line.trim_start().starts_with("pub struct ") {
            match definition(&lines, i) {
                Some(found) if !found.fields.is_empty() => out.found.push(found),
                Some(_) => {}
                None => out.unreadable.push(i + 1),
            }
        } else if line.contains("/*")
            || words == ["pub"]
            || words.windows(2).any(|w| w == ["pub", "struct"])
        {
            out.unreadable.push(i + 1);
        }
    }
    out
}

fn is_target(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs")
}

fn source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("readable directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n != "tests") {
                source_files(&path, out);
            }
        } else if is_target(&path) {
            out.push(path);
        }
    }
}

struct Tree {
    found: Vec<Found>,
    /// crate ごとの（型, 欄）。
    by_crate: BTreeMap<(&'static str, String), Vec<Vec<String>>>,
    unreadable: Vec<String>,
}

fn scan_tree() -> Tree {
    let mut tree = Tree {
        found: Vec::new(),
        by_crate: BTreeMap::new(),
        unreadable: Vec::new(),
    };
    for name in CRATES {
        let mut files = Vec::new();
        source_files(&crates_dir().join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "no sources: {name}");
        for file in files {
            let scanned = scan(&read(&file));
            let shown = file.display();
            tree.unreadable
                .extend(scanned.unreadable.iter().map(|l| format!("U: {shown}:{l}")));
            for found in scanned.found {
                tree.by_crate
                    .entry((name, found.name.clone()))
                    .or_default()
                    .push(found.fields.clone());
                tree.found.push(found);
            }
        }
    }
    tree
}

/// HOST-18: 数値の欄を持つ公開の struct は、表と欄の単位で一致する。
#[test]
fn public_structs_with_numeric_fields_are_all_classified() {
    let tree = scan_tree();
    assert!(tree.unreadable.is_empty(), "{:#?}", tree.unreadable);
    let auth: Vec<&str> = validated_fields()
        .into_iter()
        .filter(|f| *f != "delivered_code_alphabet")
        .collect();
    let mut expected = BTreeMap::new();
    for (krate, name, fields, class) in STRUCTS {
        let fields = match class {
            Class::Config => auth.clone(),
            _ => fields.to_vec(),
        };
        let fields = sorted(fields.iter().map(|f| (*f).to_owned()).collect());
        expected.insert((*krate, (*name).to_owned()), vec![fields]);
    }
    let found: BTreeMap<_, Vec<Vec<String>>> = tree
        .by_crate
        .into_iter()
        .map(|(key, all)| (key, all.into_iter().map(sorted).collect()))
        .collect();
    assert_eq!(
        found, expected,
        "update STRUCTS in this file, with a reason"
    );
}

/// 分類の理由は空にできず、「一覧にある」型は一覧の行を指し、「一覧に無い」型は 2 つだけ。
#[test]
fn struct_classes_are_backed() {
    let listed: BTreeSet<String> = all_list_ids().into_iter().collect();
    let mut unlisted = Vec::new();
    for (_, name, _, class) in STRUCTS {
        match class {
            Class::Config => assert_eq!(*name, "AuthConfig"),
            Class::Listed(rows) => {
                assert!(
                    !rows.is_empty() && rows.iter().all(|r| listed.contains(*r)),
                    "{name}"
                );
            }
            Class::Unlisted(reason) => {
                assert!(!reason.is_empty(), "{name}");
                unlisted.push(*name);
            }
            Class::NotConfig(reason) => assert!(!reason.is_empty(), "{name}"),
        }
    }
    assert_eq!(unlisted, ["InviteValueFormat", "TokenExchangeLimits"]);
}

fn fields_of(src: &str) -> Vec<String> {
    let scanned = scan(src);
    assert!(scanned.unreadable.is_empty(), "{src}");
    scanned.found.into_iter().flat_map(|f| f.fields).collect()
}

#[test]
fn scanner_finds_numeric_fields() {
    let braced = concat!(
        "pub struct A {\n",
        "    /// doc\n",
        "    name: String,\n",
        "    pub ttl: Option<Duration>,\n",
        "    raw: Vec<u8>,\n",
        "    key: [u8; 32],\n",
        "    #[expect(\n        dead_code\n    )]\n",
        "    map: Map<String,\n        u8>,\n",
        "}\n",
    );
    assert_eq!(fields_of(braced), ["ttl", "map"]);
    assert_eq!(
        fields_of("pub struct B<T: Into<u8>>(pub T, NonZeroU32);\n"),
        ["1"]
    );
    assert_eq!(fields_of("pub struct C(\n    f64,\n);\n"), ["0"]);
    for none in [
        "pub(crate) struct D {\n    n: u8,\n}\n",
        "pub struct E;\n",
        "// pub struct F(u8);\n",
        "pub struct G(Vec<u8>);\n",
    ] {
        assert!(fields_of(none).is_empty(), "{none}");
    }
}

#[test]
fn scanner_separates_points_in_time_from_lengths() {
    let src = concat!(
        "pub struct A {\n",
        "    at_ms: i64,\n",
        "    now_ms: i64,\n",
        "    expires_at_ms: i64,\n",
        "    revoked_at_ms: Option<i64>,\n",
        "    auth_time_ms: i64,\n",
        "    ttl_ms: i64,\n",
        "    lease_at_ms: u32,\n",
        "}\n",
    );
    assert_eq!(fields_of(src), ["ttl_ms", "lease_at_ms"]);
}

#[test]
fn scanner_rejects_unreadable_shapes() {
    for src in [
        "pub struct A<T>\nwhere\n    T: Copy,\n{\n    n: u8,\n}\n",
        "pub struct A {\n    n: u8, // note\n}\n",
        "pub struct A {\n    n: u8,\n",
        "pub struct A(\n    u8,\n",
        "pub struct A {\n    #[cfg(\n    n: u8,\n}\n",
        "pub struct A {\n    #[doc(hidden)] pub ttl: Duration,\n}\n",
        "pub struct A {\n    #[cfg(\n        x\n    )] ttl: u8,\n}\n",
        "#[derive(Debug)] pub struct A(u8);\n",
        "pub\nstruct A(u8);\n",
        "pub  struct A(u8);\n",
        "/* c */\n",
    ] {
        assert!(!scan(src).unreadable.is_empty(), "{src}");
    }
}

#[test]
fn list_parser_reads_rows_and_rejects_others() {
    let md = "## 3. a\n| # | x |\n| --- | --- |\n| A1 | y |\n| C3 ※ | y |\n## 4. b\n| T1 | y |\n";
    assert_eq!(
        list_ids(md, &[3]),
        Ok(vec!["A1".to_owned(), "C3".to_owned()])
    );
    assert_eq!(list_ids(md, &[]).map(|v| v.len()), Ok(3));
    assert_eq!(list_ids("| total | 1 |\n", &[]), Err(1));
    assert!(!is_target(Path::new("a_tests.rs")) && !is_target(Path::new("tests.rs")));
    assert!(is_target(Path::new("fake.rs")));
}

#[test]
fn list_parser_rejects_rows_it_would_skip() {
    let head = "| # | x |\n| --- | --- |\n| A1 | y |\n";
    for (tail, line) in [
        ("  | A2 | y |\n", 4),
        ("A2 | y |\n", 4),
        ("note\n", 4),
        ("\nA2 | y\n", 5),
        ("\n  | A2 | y |\n", 5),
    ] {
        assert_eq!(list_ids(&format!("{head}{tail}"), &[]), Err(line), "{tail}");
    }
    let prose = format!("{head}\n`a | b` の形。\n## 4. b\n");
    assert_eq!(list_ids(&prose, &[]), Ok(vec!["A1".to_owned()]));
}
