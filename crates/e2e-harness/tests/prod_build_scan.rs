//! TASK-675 4/4（DPOL-27）: 本番メンバーの release 成果物に試験用コードが無いことの走査。
//!
//! 本番 6 crate（`scripts/check-openssl-vendored.sh` の PROD_PKGS と同じ表）を既定の feature で release ビルドし、
//! 推移の依存を含む rlib・rmeta に、ハーネスの部品名・試験用ログインの語・試験専用 crate の名前が 0 件であることを確かめる。
//! ハーネス自身の成果物で同じ走査が印を検出する（陽性対照）。空振り・分類漏れ・ビルド失敗はすべて失敗（fail-closed）。
//! 仮想 authenticator の結果を実機に数えない側（ACPT-7・ACPT-8）は型と scope.rs・run_record.rs が守る。
//! 限界: ライブラリの成果物だけ（組込み先の最終バイナリは対象外）・発見的な文字列照合・既定の feature のみ
//! （feature の後ろの経路は TASK-676・TASK-677）。人のレビュー（TASK-83）の代わりにならない。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PROD: [&str; 6] = [
    "fandhe-auth-core",
    "fandhe-auth-secret",
    "fandhe-auth-db-tests",
    "fandhe-auth-client",
    "fandhe-auth-plugin-oidc",
    "fandhe-auth-backend",
];
const TEST_ONLY: [&str; 9] = [
    "fandhe-auth-rp-stub",
    "fandhe-auth-console-stub",
    "fandhe-auth-it-harness",
    "fandhe-auth-e2e-harness",
    "fandhe-auth-load-harness",
    "fandhe-auth-trial-deps",
    "fandhe-auth-third-party-host",
    "fandhe-auth-adapter-pg",
    "fandhe-auth-minimal-host",
];
const HARNESS_MARKS: [&str; 5] = [
    "conformance_login",
    "conformance_modules",
    "virtual_authenticator",
    "webdriver",
    "fandhe-auth-e2e-module-run-record",
];
const LOGIN_WORDS: [&str; 5] = [
    "test-login",
    "test_login",
    "testlogin",
    "poc6-test",
    "poc6_test",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// cargo を引数の配列で起動する（シェルを通さない）。失敗時は副命令と終了コードだけを出す（絶対パスを出さない）。
fn cargo(args: &[&str]) -> Vec<u8> {
    let out = Command::new(env!("CARGO"))
        .args(args)
        .current_dir(workspace_root())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("cargo could not be started");
    assert!(
        out.status.success(),
        "cargo {} failed (exit {:?})",
        args.first().copied().unwrap_or(""),
        out.status.code()
    );
    out.stdout
}

/// release ビルドして (crate 名, 成果物のパス) を集める。パスは cargo の報告をそのまま使う。
fn build(pkgs: &[&str]) -> Vec<(String, PathBuf)> {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prod-build-scan");
    let target = target.to_string_lossy().into_owned();
    let mut args = vec![
        "build",
        "--release",
        "--locked",
        "--offline",
        "--message-format=json",
        "--target-dir",
        &target,
    ];
    for p in pkgs {
        args.push("-p");
        args.push(p);
    }
    let stdout = cargo(&args);
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&stdout).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v["reason"] != "compiler-artifact" {
            continue;
        }
        let name = v["target"]["name"].as_str().unwrap_or("").to_string();
        for f in v["filenames"].as_array().into_iter().flatten() {
            if let Some(f) = f.as_str()
                && (f.ends_with(".rlib") || f.ends_with(".rmeta"))
            {
                found.push((name.clone(), PathBuf::from(f)));
            }
        }
    }
    found
}

/// 大文字小文字を区別しない部分一致の件数。直前が ASCII 英字の一致は数えない（`latest_login` を拾わない）。
fn hits(hay: &[u8], mark: &str) -> usize {
    count(hay, mark, true)
}

/// crate 名の照合用。`libfandhe_auth_rp_stub` のように英字に続く一致も数える（先頭条件なし）。
fn hits_anywhere(hay: &[u8], mark: &str) -> usize {
    count(hay, mark, false)
}

fn count(hay: &[u8], mark: &str, bounded: bool) -> usize {
    let m = mark.as_bytes();
    if m.is_empty() || hay.len() < m.len() {
        return 0;
    }
    let first = m[0].to_ascii_lowercase();
    let mut n = 0;
    for i in 0..=hay.len() - m.len() {
        if hay[i].to_ascii_lowercase() != first {
            continue;
        }
        if bounded && i > 0 && hay[i - 1].is_ascii_alphabetic() {
            continue;
        }
        if hay[i..i + m.len()].eq_ignore_ascii_case(m) {
            n += 1;
        }
    }
    n
}

fn crate_names(x: &str) -> [String; 2] {
    [x.to_string(), x.replace('-', "_")]
}

#[test]
fn every_member_is_classified() {
    let out = cargo(&[
        "metadata",
        "--no-deps",
        "--format-version=1",
        "--locked",
        "--offline",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&out).expect("metadata is not json");
    let members: BTreeSet<String> = v["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|p| p["name"].as_str().unwrap_or("").to_string())
        .collect();
    let prod: BTreeSet<String> = PROD.iter().map(|s| s.to_string()).collect();
    let test: BTreeSet<String> = TEST_ONLY.iter().map(|s| s.to_string()).collect();
    assert!(prod.is_disjoint(&test), "PROD and TEST_ONLY overlap");
    let all: BTreeSet<String> = prod.union(&test).cloned().collect();
    assert_eq!(members, all, "workspace members are not fully classified");
}

#[test]
fn release_build_has_no_test_code() {
    let artifacts = build(&PROD);
    let built: BTreeSet<&str> = artifacts.iter().map(|(n, _)| n.as_str()).collect();
    for p in PROD {
        assert!(
            built.contains(p.replace('-', "_").as_str()),
            "no artifact for {p}"
        );
    }
    for t in TEST_ONLY {
        for n in crate_names(t) {
            assert!(!built.contains(n.as_str()), "test-only crate built: {t}");
        }
    }
    let marks: Vec<&str> = HARNESS_MARKS
        .iter()
        .chain(LOGIN_WORDS.iter())
        .copied()
        .collect();
    let mut bad = Vec::new();
    for (name, path) in &artifacts {
        let bytes = std::fs::read(path).expect("artifact unreadable");
        for m in &marks {
            let c = hits(&bytes, m);
            if c > 0 {
                bad.push(format!("{name}: {m} x{c}"));
            }
        }
        for t in TEST_ONLY {
            for n in crate_names(t) {
                let c = hits_anywhere(&bytes, &n);
                if c > 0 {
                    bad.push(format!("{name}: {n} x{c}"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "test code in production build: {bad:?}");

    // 陽性対照: 同じ関数・profile でハーネスをビルドし、印がそれぞれ見つかる。
    let harness = build(&["fandhe-auth-e2e-harness"]);
    let own: Vec<_> = harness
        .iter()
        .filter(|(n, _)| n == "fandhe_auth_e2e_harness")
        .collect();
    assert!(!own.is_empty(), "no harness artifact");
    let bytes: Vec<Vec<u8>> = own
        .iter()
        .map(|(_, p)| std::fs::read(p).expect("harness artifact unreadable"))
        .collect();
    for m in HARNESS_MARKS {
        let c: usize = bytes.iter().map(|b| hits(b, m)).sum();
        assert!(c > 0, "control: mark not found in harness: {m}");
    }
}

#[test]
fn marker_matching_has_teeth() {
    assert_eq!(hits(b"x/test-login?y", "test-login"), 1);
    assert_eq!(hits(b"_ZN10test_login3fooE", "test_login"), 1);
    assert_eq!(hits(b"TEST_LOGIN", "test_login"), 1);
    assert_eq!(hits(b"poc6-test", "poc6-test"), 1);
    assert_eq!(hits(b"latest_login_at", "test_login"), 0);
    assert_eq!(
        hits_anywhere(b"libfandhe_auth_rp_stub.rlib", "fandhe_auth_rp_stub"),
        1
    );
    assert_eq!(hits(b"", "test_login"), 0);
    assert_eq!(hits(b"abc", "test_login"), 0);
}
