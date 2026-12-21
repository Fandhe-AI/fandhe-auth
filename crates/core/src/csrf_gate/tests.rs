//! `CSRF-1` の組み合わせ表の期待値。`decide` を `mismatches` に渡して全件を通し、14 件の対応を名前で固定する。
//! 表を緩める変更（行を減らす・期待を `Allow` にする）はしない。

use super::{CsrfGateDecision, CsrfGatePolicy, CsrfGateRequest};

const SELF_ORIGIN: &str = "https://auth.example.test";
const OTHER_HOST: &str = "https://evil.example.test";
const OTHER_PORT: &str = "https://auth.example.test:8443";
const OTHER_SCHEME: &str = "http://auth.example.test";
const EXCLUDED: &str = "/token";
const OTHER_PATH: &str = "/x";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Category {
    A,
    B,
    C,
    D,
    E,
    Safe,
    /// 除外のパスで、ブラウザ由来のヘッダが無い（NotChecked）。
    Excluded,
    /// 除外のパスで、ブラウザ由来のヘッダが付いている（CSRF-22。値によらず Reject）。
    ExcludedBrowser,
}

struct Case {
    name: &'static str,
    category: Category,
    request: CsrfGateRequest<'static>,
    expected: CsrfGateDecision,
}

fn policy() -> CsrfGatePolicy {
    CsrfGatePolicy::new(vec![SELF_ORIGIN.to_owned()], vec![EXCLUDED.to_owned()])
        .expect("valid exclusion entries")
}

fn case(
    name: &'static str,
    category: Category,
    method: &'static str,
    path: &'static str,
    sec_fetch_site: Option<&'static str>,
    origin: Option<&'static str>,
    expected: CsrfGateDecision,
) -> Case {
    Case {
        name,
        category,
        request: CsrfGateRequest {
            method,
            path,
            sec_fetch_site,
            origin,
            sec_fetch_mode: None,
            sec_fetch_dest: None,
        },
        expected,
    }
}

/// `Sec-Fetch-Mode`・`Sec-Fetch-Dest` を指定する行。除外のパスの POST だけを作る（CSRF-22）。
fn case_fetch_meta(
    name: &'static str,
    sec_fetch_mode: Option<&'static str>,
    sec_fetch_dest: Option<&'static str>,
) -> Case {
    Case {
        name,
        category: Category::ExcludedBrowser,
        request: CsrfGateRequest {
            method: "POST",
            path: EXCLUDED,
            sec_fetch_site: None,
            origin: None,
            sec_fetch_mode,
            sec_fetch_dest,
        },
        expected: CsrfGateDecision::Reject,
    }
}

fn table() -> Vec<Case> {
    use CsrfGateDecision::{Allow, NotChecked, Reject};
    let p = OTHER_PATH;
    vec![
        case(
            "a_same_origin",
            Category::A,
            "POST",
            p,
            Some("same-origin"),
            None,
            Allow,
        ),
        case("a_none", Category::A, "POST", p, Some("none"), None, Allow),
        case(
            "b_same_site",
            Category::B,
            "POST",
            p,
            Some("same-site"),
            Some(SELF_ORIGIN),
            Reject,
        ),
        case(
            "b_cross_site",
            Category::B,
            "POST",
            p,
            Some("cross-site"),
            Some(SELF_ORIGIN),
            Reject,
        ),
        case(
            "c_exact_origin",
            Category::C,
            "POST",
            p,
            None,
            Some(SELF_ORIGIN),
            Allow,
        ),
        case(
            "d_other_host",
            Category::D,
            "POST",
            p,
            None,
            Some(OTHER_HOST),
            Reject,
        ),
        case(
            "d_other_port",
            Category::D,
            "POST",
            p,
            None,
            Some(OTHER_PORT),
            Reject,
        ),
        case(
            "d_other_scheme",
            Category::D,
            "POST",
            p,
            None,
            Some(OTHER_SCHEME),
            Reject,
        ),
        case(
            "d_null_origin",
            Category::D,
            "POST",
            p,
            None,
            Some("null"),
            Reject,
        ),
        case("e_post_none", Category::E, "POST", p, None, None, Reject),
        case("e_put_none", Category::E, "PUT", p, None, None, Reject),
        case("e_patch_none", Category::E, "PATCH", p, None, None, Reject),
        case(
            "e_delete_none",
            Category::E,
            "DELETE",
            p,
            None,
            None,
            Reject,
        ),
        case(
            "safe_get_cross_site",
            Category::Safe,
            "GET",
            p,
            Some("cross-site"),
            None,
            NotChecked,
        ),
        case(
            "safe_head",
            Category::Safe,
            "HEAD",
            p,
            None,
            None,
            NotChecked,
        ),
        case(
            "safe_options",
            Category::Safe,
            "OPTIONS",
            p,
            None,
            None,
            NotChecked,
        ),
        case(
            "excluded_exact",
            Category::Excluded,
            "POST",
            EXCLUDED,
            None,
            None,
            NotChecked,
        ),
        // CSRF-22: 除外のパスでも、ブラウザ由来のヘッダが付いていれば値によらず Reject（Sec-Fetch-Site が
        // same-origin・none、Origin が自 origin のときも拒否する。非除外のパスなら Allow になる値）。
        case(
            "excluded_with_cross_site_is_rejected",
            Category::ExcludedBrowser,
            "POST",
            EXCLUDED,
            Some("cross-site"),
            None,
            Reject,
        ),
        case(
            "excluded_with_foreign_origin_is_rejected",
            Category::ExcludedBrowser,
            "POST",
            EXCLUDED,
            None,
            Some(OTHER_HOST),
            Reject,
        ),
        case(
            "excluded_with_same_origin_site_is_rejected",
            Category::ExcludedBrowser,
            "POST",
            EXCLUDED,
            Some("same-origin"),
            None,
            Reject,
        ),
        case(
            "excluded_with_self_origin_is_rejected",
            Category::ExcludedBrowser,
            "POST",
            EXCLUDED,
            None,
            Some(SELF_ORIGIN),
            Reject,
        ),
        case_fetch_meta(
            "excluded_with_sec_fetch_mode_is_rejected",
            Some("cors"),
            None,
        ),
        case_fetch_meta(
            "excluded_with_sec_fetch_dest_is_rejected",
            None,
            Some("empty"),
        ),
        case(
            "e_exclusion_prefix_is_checked",
            Category::E,
            "POST",
            "/token/x",
            None,
            None,
            Reject,
        ),
        case(
            "e_exclusion_trailing_slash_is_checked",
            Category::E,
            "POST",
            "/token/",
            None,
            None,
            Reject,
        ),
    ]
}

/// 判定関数を全行に流し、期待と違った行の名前を返す。
fn mismatches(
    decide: impl Fn(&CsrfGatePolicy, &CsrfGateRequest<'_>) -> CsrfGateDecision,
) -> Vec<&'static str> {
    let policy = policy();
    table()
        .iter()
        .filter(|c| decide(&policy, &c.request) != c.expected)
        .map(|c| c.name)
        .collect()
}

#[test]
fn table_covers_csrf_1_combinations() {
    let rows = table();
    assert!(rows.len() >= 14);
    for cat in [
        Category::A,
        Category::B,
        Category::C,
        Category::D,
        Category::E,
        Category::Safe,
        Category::Excluded,
        Category::ExcludedBrowser,
    ] {
        assert!(rows.iter().any(|c| c.category == cat), "missing {cat:?}");
    }
}

#[test]
fn table_expectations_follow_csrf_1() {
    for c in table() {
        let want = match c.category {
            Category::A | Category::C => CsrfGateDecision::Allow,
            Category::B | Category::D | Category::E => CsrfGateDecision::Reject,
            Category::Safe | Category::Excluded => CsrfGateDecision::NotChecked,
            Category::ExcludedBrowser => CsrfGateDecision::Reject,
        };
        // 完全一致でない除外の行は E に置き、Reject を期待する。
        assert_eq!(c.expected, want, "{}", c.name);
    }
}

#[test]
fn table_rows_are_consistent() {
    let policy = policy();
    let is_self =
        |o: Option<&str>| o.is_some_and(|v| policy.allowed_origins.iter().any(|a| a == v));
    for c in table() {
        let r = &c.request;
        let unsafe_method = !matches!(r.method, "GET" | "HEAD" | "OPTIONS");
        let excluded = policy.excluded_paths.iter().any(|p| p == r.path);
        let has_browser_header = r.sec_fetch_site.is_some()
            || r.origin.is_some()
            || r.sec_fetch_mode.is_some()
            || r.sec_fetch_dest.is_some();
        // Mode・Dest は除外のパスの行（CSRF-22）だけが持つ。CSRF-1 の行は 2 欄を使わない。
        if !matches!(c.category, Category::ExcludedBrowser) {
            assert!(
                r.sec_fetch_mode.is_none() && r.sec_fetch_dest.is_none(),
                "{}",
                c.name
            );
        }
        match c.category {
            Category::A => {
                assert!(
                    matches!(r.sec_fetch_site, Some("same-origin" | "none")),
                    "{}",
                    c.name
                );
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::B => {
                assert!(
                    matches!(r.sec_fetch_site, Some("same-site" | "cross-site")),
                    "{}",
                    c.name
                );
                assert!(
                    is_self(r.origin) && unsafe_method && !excluded,
                    "{}",
                    c.name
                );
            }
            Category::C => {
                assert!(
                    r.sec_fetch_site.is_none() && is_self(r.origin),
                    "{}",
                    c.name
                );
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::D => {
                assert!(r.sec_fetch_site.is_none(), "{}", c.name);
                assert!(r.origin.is_some() && !is_self(r.origin), "{}", c.name);
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::E => {
                assert!(
                    r.sec_fetch_site.is_none() && r.origin.is_none(),
                    "{}",
                    c.name
                );
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::Safe => assert!(!unsafe_method, "{}", c.name),
            Category::Excluded => {
                assert!(
                    excluded && unsafe_method && !has_browser_header,
                    "{}",
                    c.name
                );
                assert_eq!(c.expected, CsrfGateDecision::NotChecked, "{}", c.name);
            }
            Category::ExcludedBrowser => {
                assert!(
                    excluded && unsafe_method && has_browser_header,
                    "{}",
                    c.name
                );
                assert_eq!(c.expected, CsrfGateDecision::Reject, "{}", c.name);
            }
        }
        // NotChecked は安全なメソッドか、ブラウザ由来のヘッダが無い除外の完全一致の行だけ（CSRF-20・CSRF-22）。
        if c.expected == CsrfGateDecision::NotChecked {
            assert!(
                !unsafe_method || (excluded && !has_browser_header),
                "{}",
                c.name
            );
        }
    }
}

#[test]
fn runner_detects_always_allow() {
    assert!(!mismatches(|_, _| CsrfGateDecision::Allow).is_empty());
}

#[test]
fn runner_detects_always_reject() {
    assert!(!mismatches(|_, _| CsrfGateDecision::Reject).is_empty());
}

/// 全行が期待どおり（#611・5/8）。14 件の対応は `fourteen_cases_are_pinned_to_rows`。
/// Gate の登録と応答の送出は組込み先の確認で、この試験の範囲外。
#[test]
fn decide_matches_table() {
    assert_eq!(mismatches(super::decide), Vec::<&str>::new());
}

/// 検出力の対照: 除外を前方一致で判定する緩んだ実装を表が見つける（CSRF-20）。
#[test]
fn runner_detects_prefix_exclusion() {
    let found = mismatches(|policy, request| {
        if !matches!(request.method, "GET" | "HEAD" | "OPTIONS")
            && policy
                .excluded_paths
                .iter()
                .any(|p| request.path.starts_with(p.as_str()))
        {
            return CsrfGateDecision::NotChecked;
        }
        super::decide(policy, request)
    });
    assert!(found.contains(&"e_exclusion_prefix_is_checked"));
    assert!(found.contains(&"e_exclusion_trailing_slash_is_checked"));
}

/// 検出力の対照: 除外を見ない実装を表が見つける。
#[test]
fn runner_detects_missing_exclusion() {
    let found = mismatches(|policy, request| {
        let no_exclusion = CsrfGatePolicy::new(policy.allowed_origins.clone(), vec![])
            .expect("empty exclusion list");
        super::decide(&no_exclusion, request)
    });
    assert!(found.contains(&"excluded_exact"));
}

/// 検出力の対照: 除外のパスでブラウザ由来のヘッダを見ない実装を表が見つける（CSRF-22）。
#[test]
fn runner_detects_ignored_browser_headers_on_excluded_path() {
    let found = mismatches(|policy, request| {
        if !matches!(request.method, "GET" | "HEAD" | "OPTIONS")
            && policy.excluded_paths.iter().any(|p| p == request.path)
        {
            return CsrfGateDecision::NotChecked;
        }
        super::decide(policy, request)
    });
    for name in [
        "excluded_with_cross_site_is_rejected",
        "excluded_with_foreign_origin_is_rejected",
        "excluded_with_same_origin_site_is_rejected",
        "excluded_with_self_origin_is_rejected",
        "excluded_with_sec_fetch_mode_is_rejected",
        "excluded_with_sec_fetch_dest_is_rejected",
    ] {
        assert!(found.contains(&name), "{name}");
    }
}

/// 検出力の対照: Sec-Fetch-Site と Origin だけを見る実装は、Mode・Dest の行を見落とす（CSRF-22 は 4 つ全て）。
#[test]
fn runner_detects_checking_only_site_and_origin_on_excluded_path() {
    let found = mismatches(|policy, request| {
        if !matches!(request.method, "GET" | "HEAD" | "OPTIONS")
            && policy.excluded_paths.iter().any(|p| p == request.path)
        {
            return if request.sec_fetch_site.is_some() || request.origin.is_some() {
                CsrfGateDecision::Reject
            } else {
                CsrfGateDecision::NotChecked
            };
        }
        super::decide(policy, request)
    });
    assert_eq!(
        found,
        vec![
            "excluded_with_sec_fetch_mode_is_rejected",
            "excluded_with_sec_fetch_dest_is_rejected"
        ]
    );
}

/// `CSRF-1` の根拠欄（PoC-12 の内訳）の 14 項目と表の行名の対応（main の読み。人の確認は未了）。
/// 14 番目（403 で本文なし）は全行に掛かるので行名を持たない。
const FOURTEEN_CASES: [(&str, &[&str], CsrfGateDecision); 14] = [
    (
        "sfs_same_origin",
        &["a_same_origin"],
        CsrfGateDecision::Allow,
    ),
    ("sfs_none", &["a_none"], CsrfGateDecision::Allow),
    ("sfs_same_site", &["b_same_site"], CsrfGateDecision::Reject),
    (
        "sfs_cross_site",
        &["b_cross_site"],
        CsrfGateDecision::Reject,
    ),
    ("origin_match", &["c_exact_origin"], CsrfGateDecision::Allow),
    (
        "origin_mismatch",
        &["d_other_host", "d_other_scheme"],
        CsrfGateDecision::Reject,
    ),
    (
        "origin_other_port",
        &["d_other_port"],
        CsrfGateDecision::Reject,
    ),
    ("origin_null", &["d_null_origin"], CsrfGateDecision::Reject),
    (
        "no_headers",
        &["e_post_none", "e_put_none", "e_patch_none", "e_delete_none"],
        CsrfGateDecision::Reject,
    ),
    (
        "method_get",
        &["safe_get_cross_site"],
        CsrfGateDecision::NotChecked,
    ),
    ("method_head", &["safe_head"], CsrfGateDecision::NotChecked),
    (
        "method_options",
        &["safe_options"],
        CsrfGateDecision::NotChecked,
    ),
    (
        "path_exclusion_exact_only",
        &[
            "excluded_exact",
            "e_exclusion_prefix_is_checked",
            "e_exclusion_trailing_slash_is_checked",
        ],
        CsrfGateDecision::NotChecked,
    ),
    ("reject_has_no_body", &[], CsrfGateDecision::Reject),
];

/// 13 項目が指す行名のうち、`rows` に無いものを返す。
fn missing_pinned(rows: &[Case]) -> Vec<&'static str> {
    FOURTEEN_CASES
        .iter()
        .flat_map(|(_, names, _)| names.iter().copied())
        .filter(|n| rows.iter().filter(|c| c.name == *n).count() != 1)
        .collect()
}

#[test]
fn table_row_names_are_unique() {
    let rows = table();
    for c in &rows {
        assert_eq!(
            rows.iter().filter(|o| o.name == c.name).count(),
            1,
            "{}",
            c.name
        );
    }
}

#[test]
fn fourteen_cases_are_pinned_to_rows() {
    assert_eq!(FOURTEEN_CASES.len(), 14);
    assert_eq!(missing_pinned(&table()), Vec::<&str>::new());
    let rows = table();
    for (label, names, want) in FOURTEEN_CASES {
        for n in names {
            // 除外の完全一致の対（接頭辞・末尾スラッシュ）だけは期待が逆で、表の期待を別に確かめる。
            let row = rows.iter().find(|c| c.name == *n).expect("pinned row");
            let expected = if n.starts_with("e_exclusion_") {
                CsrfGateDecision::Reject
            } else {
                want
            };
            assert_eq!(row.expected, expected, "{label}/{n}");
        }
    }
}

#[test]
fn fourteen_cases_pass_with_decide() {
    let policy = policy();
    let rows = table();
    for (label, names, _) in FOURTEEN_CASES {
        for n in names {
            let row = rows.iter().find(|c| c.name == *n).expect("pinned row");
            assert_eq!(
                super::decide(&policy, &row.request),
                row.expected,
                "{label}/{n}"
            );
        }
    }
}

/// 状態コードの対応が表と一致しない行の名前を返す。
fn status_mismatches(
    decide: impl Fn(&CsrfGatePolicy, &CsrfGateRequest<'_>) -> CsrfGateDecision,
    status: impl Fn(CsrfGateDecision) -> Option<u16>,
) -> Vec<&'static str> {
    let policy = policy();
    table()
        .iter()
        .filter(|c| {
            let want = (c.expected == CsrfGateDecision::Reject).then_some(403);
            status(decide(&policy, &c.request)) != want
        })
        .map(|c| c.name)
        .collect()
}

/// 14 番目: 拒否は 403 だけで、他は応答を作らない。`CsrfGateDecision` は本文を運ばない。
/// 実際の応答の送出は組込み先の確認で、ここでは満たしたとしない。
#[test]
fn rejection_status_follows_table() {
    let none = status_mismatches(super::decide, CsrfGateDecision::rejection_status);
    assert_eq!(none, Vec::<&str>::new());
}

#[test]
fn pinning_detects_dropped_row() {
    let mut rows = table();
    rows.retain(|c| c.name != "d_other_port");
    assert_eq!(missing_pinned(&rows), vec!["d_other_port"]);
}

#[test]
fn rejection_status_check_detects_wrong_mapping() {
    let found = status_mismatches(super::decide, |d| {
        (d != CsrfGateDecision::Allow).then_some(403)
    });
    assert!(found.contains(&"safe_head"));
}
