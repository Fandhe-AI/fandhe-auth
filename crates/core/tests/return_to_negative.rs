//! 戻り先（`return_to`）の検査の負の試験（TASK-774 2/8・#5823）。
//! 根拠: UISF-6・CSRF-33・CSRF-35。型を満たさない値は既定に落ち、受け付けた値は再デコードせずに使えば同じ origin に留まる。
//! 範囲外: 正の側の通過（`return_to.rs`・CSRF-34）、契約テストと変異の検知（`return_to_contract.rs`）、使い方の文書（docs/records/task-774.md）、`Location` の出力と HTTP の経路（組込み先）。
//! 限界: 〔仮想〕の確認で、CSRF-33〜35・UISF-6 の確定の範囲を広げない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない。
//! ソースの走査は `return_to` の module だけを見る発見的な確認で、呼び出し元と組込み先の `Location` の組み立ては見えない。

use std::fs;
use std::path::Path;

use fandhe_auth_core::return_to::{ReturnTo, ReturnToDecision, validate_return_to};
use url::Url;

/// 経路ごとの既定の遷移先（UISF-6: ログアウトは `/`、ログインの完了後は `/home`）。
const DEFAULTS: [&str; 2] = ["/", "/home"];

/// 解決の基準にする試験用の URL。
const BASE: &str = "https://auth.example/logout";

fn dflt(path: &str) -> ReturnTo {
    ReturnTo::default_destination(path).expect("default must be valid")
}

/// 値が既定に落ち、既定の遷移先の型としても作れないことを確かめる。
fn assert_rejected(value: &str) {
    for path in DEFAULTS {
        let default = dflt(path);
        let decision = validate_return_to(Some(value), &default);
        assert!(
            matches!(decision, ReturnToDecision::Default(_)),
            "{value:?}"
        );
        assert_eq!(decision.target().as_str(), path, "{value:?}");
    }
    assert!(ReturnTo::default_destination(value).is_none(), "{value:?}");
}

/// `Location` の値として WHATWG の URL で解決し、別の origin を指すか解決できなければ `true`。
fn leaves_origin(location: &str) -> bool {
    let base = Url::parse(BASE).expect("base url");
    base.join(location)
        .map_or(true, |resolved| resolved.origin() != base.origin())
}

#[test]
fn csrf_33_absolute_urls_and_schemes_are_rejected() {
    for value in [
        "https://evil.example/",
        "HTTPS://evil.example/",
        "http://auth.example/home",
        "https://auth.example/home",
        "http:evil.example",
        "http:/evil.example",
        "ws://evil.example/",
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html,x",
        "vbscript:x",
        "file:///x",
        "blob:https://evil.example/x",
        "mailto:x",
    ] {
        assert_rejected(value);
    }
}

#[test]
fn csrf_33_double_slash_prefixes_are_rejected() {
    // IP の別表記は文書用のアドレス（192.0.2.1・2001:db8::1）を指す。
    for value in [
        "//",
        "//evil.example",
        "///evil.example",
        "////evil.example",
        "//evil.example/home",
        "//auth.example/home",
        "//192.0.2.1",
        "//3221225985",
        "//0xc0000201",
        "//0300.0.02.01",
        "//[2001:db8::1]",
        "//%65vil.example",
    ] {
        assert_rejected(value);
    }
}

#[test]
fn csrf_33_backslashes_are_rejected_at_any_position() {
    for value in [
        "\\",
        "\\evil.example",
        "\\\\evil.example",
        "/\\",
        "/\\evil.example",
        "/\\/evil.example",
        "/a\\b",
        "/a?next=\\evil.example",
        "/a#\\",
        "/home\\",
    ] {
        assert_rejected(value);
    }
}

// 文字の範囲は実装の述語（`char::is_control`）を使わず直書きする。
#[test]
fn csrf_33_every_control_character_is_rejected_at_any_position() {
    let controls: Vec<char> = ('\u{0}'..='\u{1f}').chain('\u{7f}'..='\u{9f}').collect();
    assert_eq!(controls.len(), 65);
    for c in controls {
        for value in [
            format!("{c}/evil.example"),
            format!("/{c}/evil.example"),
            format!("/a{c}b"),
            format!("/ab{c}"),
        ] {
            assert_rejected(&value);
        }
    }
}

#[test]
fn csrf_33_values_not_starting_with_a_slash_are_rejected() {
    for value in [
        "",
        " ",
        " /home",
        "\u{3000}",
        "\u{3000}/home",
        "\u{a0}/home",
        "\u{feff}/home",
        "\u{ff0f}home",
        "\u{ff0f}\u{ff0f}evil.example",
        "evil.example",
        "home",
        "?next=/home",
        "#top",
        "..",
        "../home",
        "./home",
        "%2F%2Fevil.example",
        "%2Fhome",
    ] {
        assert_rejected(value);
    }
}

#[test]
fn csrf_35_accepted_values_stay_on_origin_only_without_redecoding() {
    // (受け付ける値, それをデコードした値)
    let encoded = [
        ("/%5Cevil.example", "/\\evil.example"),
        ("/%2F%2Fevil.example", "///evil.example"),
        ("/%09/evil.example", "/\t/evil.example"),
        ("/%0A/evil.example", "/\n/evil.example"),
        ("/%0D/evil.example", "/\r/evil.example"),
    ];
    let dot_segments = ["/..//evil.example", "/.//evil.example"];

    let default = dflt("/");
    let accepted = encoded.iter().map(|(v, _)| *v).chain(dot_segments);
    for value in accepted {
        match validate_return_to(Some(value), &default) {
            ReturnToDecision::Requested(target) => {
                assert_eq!(target.as_str().as_bytes(), value.as_bytes());
                assert!(!leaves_origin(target.as_str()), "{value:?}");
            }
            other => panic!("expected Requested for {value:?}, got {other:?}"),
        }
    }

    // 対照: デコードした値を `Location` にすると別の origin を指し、検査に掛ければ拒まれる。
    for (_, decoded) in encoded {
        assert!(leaves_origin(decoded), "{decoded:?}");
        assert_rejected(decoded);
    }
    // 対照: 解決後のパスだけを `Location` にし直すと別の origin を指す。
    let base = Url::parse(BASE).expect("base url");
    for value in dot_segments {
        let resolved = base.join(value).expect("resolvable");
        assert_eq!(resolved.path(), "//evil.example", "{value:?}");
        assert!(leaves_origin(resolved.path()), "{value:?}");
        assert_rejected(resolved.path());
    }
}

#[test]
fn csrf_33_no_short_combination_of_delimiters_leaves_the_origin() {
    const ALPHABET: [char; 14] = [
        '/', '\\', '\t', '\n', '\r', ':', '.', '%', '@', '?', '#', ' ', 'a', '\u{ff0f}',
    ];
    let default = dflt("/");
    let mut values = vec![String::new()];
    let mut previous = values.clone();
    for _ in 0..4 {
        previous = previous
            .iter()
            .flat_map(|prefix| ALPHABET.iter().map(move |c| format!("{prefix}{c}")))
            .collect();
        values.extend_from_slice(&previous);
    }
    assert_eq!(values.len(), 41_371);

    let mut raw_leaving = 0_usize;
    for value in &values {
        let decision = validate_return_to(Some(value), &default);
        assert!(!leaves_origin(decision.target().as_str()), "{value:?}");
        raw_leaving += usize::from(leaves_origin(value));
    }
    // 対照: 検査を通さない生の値には別の origin を指すものがある（解決の確認が空回りしていない）。
    assert!(raw_leaving > 0);
}

/// デコード・再解析を示す語。
const REDECODE_WORDS: [&str; 5] = [
    "decode",
    "percent_encoding",
    "from_str_radix",
    "unescape",
    "Url::",
];

/// コメント行を除いたコードに現れる [`REDECODE_WORDS`] を返す。行末とブロックのコメントは数える（多めに数える側）。
fn redecode_words_in(source: &str) -> Vec<&'static str> {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| {
            REDECODE_WORDS
                .into_iter()
                .filter(move |word| line.contains(word))
        })
        .collect()
}

/// module のソースを読む。読めなければ失敗させる。
fn assert_no_redecode(path: &Path) {
    if path.is_dir() {
        for entry in fs::read_dir(path).expect("read module dir") {
            assert_no_redecode(&entry.expect("dir entry").path());
        }
        return;
    }
    let source = fs::read_to_string(path).expect("read module source");
    assert_eq!(
        redecode_words_in(&source),
        Vec::<&str>::new(),
        "{}",
        path.display()
    );
}

#[test]
fn csrf_35_return_to_module_does_not_redecode() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    assert_no_redecode(&src.join("return_to.rs"));
    let submodules = src.join("return_to");
    if submodules.exists() {
        assert_no_redecode(&submodules);
    }
}

#[test]
fn csrf_35_redecode_detector_finds_planted_code() {
    for word in REDECODE_WORDS {
        let planted = format!("fn f(s: &str) {{\n    let _ = {word}(s);\n}}\n");
        assert_eq!(redecode_words_in(&planted), vec![word]);
    }
    let comments_only = "//! decode\n/// Url::parse\n    // unescape\nfn f() {}\n";
    assert!(redecode_words_in(comments_only).is_empty());
}
