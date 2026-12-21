//! 許可リストの固定の試験（SIGN-5・SIGN-6。TASK-353 の 2/8。〔モック〕）。
//! 件数の行列は 3/8 以降。この試験が通っても SIGN-5・SIGN-6 を満たしたことにはならない（ACPT-7）。

use std::fs;
use std::path::{Path, PathBuf};

use super::*;

fn cfg(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

fn spelling(alg: SigningAlg) -> &'static str {
    match alg {
        SigningAlg::Es256 => "ES256",
        SigningAlg::Rs256 => "RS256",
    }
}

#[test]
fn a1_accepts_only_registered_alg() {
    // 前提: 種別 3 × 方式 2。期待: 受理は登録の綴り 1 つだけで、返る値は設定の方式（SIGN-5）。
    for kind in TokenKind::ALL {
        for alg in SigningAlg::ALL {
            let list = cfg(kind, alg).allowlist();
            let accepted = ["ES256", "RS256"]
                .into_iter()
                .filter(|h| list.check(h).is_ok())
                .count();
            assert_eq!(accepted, 1);
            assert_eq!(list.check(spelling(alg)), Ok(alg));
        }
    }
}

const REJECTED_SPELLINGS: [&str; 22] = [
    "none",
    "None",
    "NONE",
    "HS256",
    "HS384",
    "HS512",
    "es256",
    "rs256",
    "Es256",
    " ES256",
    "ES256 ",
    "ES256\0",
    "ES256\n",
    "\tRS256",
    "ES384",
    "EdDSA",
    "Ed25519",
    "PS256",
    "RS512",
    "",
    "ES256,RS256",
    "ES 256",
];

#[test]
fn a2_rejects_other_spellings() {
    // 前提: 各設定。操作: 別の綴り・none・HS 系・大小違い・空白付きを渡す。期待: AlgNotAllowed（SIGN-5・SIGN-6）。
    for kind in TokenKind::ALL {
        for alg in SigningAlg::ALL {
            let list = cfg(kind, alg).allowlist();
            for h in REJECTED_SPELLINGS {
                assert_eq!(list.check(h), Err(VerifyRejection::AlgNotAllowed), "{h:?}");
            }
            let other = if alg == SigningAlg::Es256 {
                "RS256"
            } else {
                "ES256"
            };
            assert_eq!(list.check(other), Err(VerifyRejection::AlgNotAllowed));
        }
    }
}

#[test]
fn a3_check_does_not_change_list() {
    // 操作: 拒否される入力を繰り返した後。期待: 受理は登録の方式だけのまま。
    let list = cfg(TokenKind::Access, SigningAlg::Es256).allowlist();
    for _ in 0..3 {
        for h in REJECTED_SPELLINGS {
            let _ = list.check(h);
        }
        let _ = list.check("RS256");
    }
    assert_eq!(list.check("ES256"), Ok(SigningAlg::Es256));
    assert_eq!(list.check("RS256"), Err(VerifyRejection::AlgNotAllowed));
}

// A4: 作る口が無い（SIGN-6）。
assert_not_impl!(AlgAllowlist: Default);
assert_not_impl!(AlgAllowlist: core::str::FromStr);
assert_not_impl!(AlgAllowlist: for<'a> From<&'a str>);
assert_not_impl!(AlgAllowlist: for<'a> TryFrom<&'a str>);
assert_not_impl!(AlgAllowlist: From<SigningAlg>);
assert_not_impl!(AlgAllowlist: FromIterator<SigningAlg>);
assert_not_impl!(VerifyRejection: Default);

#[test]
fn a5_rejection_debug_does_not_echo_input() {
    // SECR-23 の向き: 誤りは入力の値を運ばない。
    let e = cfg(TokenKind::Id, SigningAlg::Es256)
        .allowlist()
        .check("leak-marker")
        .unwrap_err();
    let dbg = format!("{e:?}");
    assert_eq!(dbg, "AlgNotAllowed");
    assert!(!dbg.contains("leak-marker"));
}

pub(super) fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn s2_module_has_no_unscanned_production_file() {
    // 期待: jws_verify/ の本番のファイルは signature_stage.rs・claims_stage.rs・claim_sets.rs・claim_sets/logout.rs・org_id_policy.rs だけ（s3 が src 全体を走査する。増えたら足すまで失敗する）。
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/jws_verify");
    let mut files = Vec::new();
    rs_files(&dir, &mut files);
    assert!(!files.is_empty());
    let prod: Vec<_> = files
        .iter()
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            // 相対パスで比べる（他のサブディレクトリの同名ファイルを許さない）。
            let rel = p
                .strip_prefix(&dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            !n.ends_with("_tests.rs")
                && !matches!(
                    rel.as_str(),
                    "signature_stage.rs"
                        | "claims_stage.rs"
                        | "claim_sets.rs"
                        | "claim_sets/logout.rs"
                        | "org_id_policy.rs"
                )
        })
        .collect();
    assert!(
        prod.is_empty(),
        "unscanned production files: {}",
        prod.len()
    );
}

/// 文字列から方式を作る腕の行数（コメント行を除く）。
fn arm_lines(src: &str) -> usize {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .filter(|l| {
            let f = l.split_whitespace().collect::<Vec<_>>().join(" ");
            f.contains("\"ES256\" =>") || f.contains("\"RS256\" =>")
        })
        .count()
}

pub(super) fn is_test_file(p: &Path) -> bool {
    let n = p.file_name().unwrap().to_string_lossy();
    n.ends_with("_tests.rs")
        || n == "tests.rs"
        || n == "test_support.rs"
        || p.components().any(|c| c.as_os_str() == "tests")
}

#[test]
fn s3_no_string_to_alg_arm_in_core() {
    // 期待: core の本番部に、文字列から方式を作る腕が 0 件（SIGN-6）。
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&dir, &mut files);
    let mut scanned = 0;
    for p in files.iter().filter(|p| !is_test_file(p)) {
        let src = fs::read_to_string(p).unwrap();
        let body = src.split("#[cfg(test)]").next().unwrap();
        scanned += 1;
        let n = arm_lines(body);
        assert_eq!(n, 0, "{}: {n} arm(s)", p.display());
    }
    assert!(scanned > 0);
}

#[test]
fn s3_scan_detects_arm() {
    // 陽性対照。
    assert_eq!(arm_lines("match s { \"ES256\" => 1, _ => 2 }"), 1);
    assert_eq!(arm_lines("    \"RS256\"\t=> x,\n// \"ES256\" => y"), 1);
    assert_eq!(arm_lines("fn ok() {}"), 0);
}
