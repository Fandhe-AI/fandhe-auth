//! TASK-677 2/4（DPOL-29）: 試験用ログインの feature が本番の既定の feature 集合に現れないことの検査の雛形。
//!
//! 本番 6 crate を起点に、`cargo tree -e features`（検査 A）と `cargo metadata`（検査 B）の両方で既定の集合を調べる。
//! 使い捨ての fixture の workspace で、現れる形・現れない形の対照を取る。feature 名は `LOGIN_FEATURES` の表で照合する。
//! 雛形であり `DPOL-29` の実施ではない（実 workspace には feature が無い）。採る場合は表に実名を足す。
//! 限界: 名前の照合・既定の集合だけ（`--features` の明示は対象外）・組込み先の最終成果物は対象外。`TASK-83` の代わりにならない。
//! 3/4 の前提として、本番 6 crate が試験用ログインの feature を宣言していないことも調べる（`declared_hits`）。
//! 空の出力・分類漏れ・cargo の失敗はすべて失敗（fail-closed）。

use std::collections::{BTreeMap, BTreeSet};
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
/// 試験用ログインの feature 名の表（`_` は `-` に揃えて照合する）。採用時に実名を足す。
const LOGIN_FEATURES: [&str; 3] = ["poc6-test-login", "test-login", "testlogin"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// cargo を引数の配列で起動する（シェルを通さない）。失敗時は副命令と終了コードだけを出す。
fn cargo_in(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new(env!("CARGO"))
        .args(args)
        .current_dir(dir)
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

/// 大文字小文字・`_`/`-` を揃えて表と照合する。直前が ASCII 英字の一致は数えない（`latest-login` を拾わない）。
fn is_login_feature(name: &str) -> bool {
    let n: Vec<u8> = name
        .bytes()
        .map(|b| {
            if b == b'_' {
                b'-'
            } else {
                b.to_ascii_lowercase()
            }
        })
        .collect();
    LOGIN_FEATURES.iter().any(|m| {
        let m = m.as_bytes();
        !m.is_empty()
            && n.len() >= m.len()
            && (0..=n.len() - m.len())
                .any(|i| n[i..i + m.len()] == *m && (i == 0 || !n[i - 1].is_ascii_alphabetic()))
    })
}

/// 検査 A の解析。出力は `cargo tree -f '{p}|{f}' --prefix none`。起点の package 行が欠けたら Err。
fn tree_hits(output: &str, roots: &[&str]) -> Result<Vec<String>, String> {
    let mut seen_roots = BTreeSet::new();
    let mut hits = BTreeSet::new();
    for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let name = line.split_whitespace().next().unwrap_or("");
        if let Some((_, rest)) = line.split_once(" feature \"") {
            let feat = rest.split('"').next().unwrap_or("");
            if is_login_feature(feat) {
                hits.insert(format!("{name}: {feat}"));
            }
            continue;
        }
        let Some((_, feats)) = line.rsplit_once('|') else {
            continue;
        };
        if roots.contains(&name) {
            seen_roots.insert(name.to_string());
        }
        for f in feats.trim_end_matches(" (*)").split(',').map(str::trim) {
            if is_login_feature(f) {
                hits.insert(format!("{name}: {f}"));
            }
        }
    }
    for r in roots {
        if !seen_roots.contains(*r) {
            return Err(format!("root package line missing: {r}"));
        }
    }
    Ok(hits.into_iter().collect())
}

fn run_tree(dir: &Path, roots: &[&str], extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "tree",
        "-e",
        "features,normal,build",
        "--target",
        "all",
        "--prefix",
        "none",
        "-f",
        "{p}|{f}",
    ];
    args.extend_from_slice(extra);
    for r in roots {
        args.push("-p");
        args.push(r);
    }
    let out = cargo_in(dir, &args);
    tree_hits(&String::from_utf8_lossy(&out), roots).expect("tree output")
}

struct Meta<'a> {
    pkgs: BTreeMap<&'a str, &'a serde_json::Value>,
    set: BTreeSet<(String, String)>,
    active: BTreeSet<String>,
}

impl<'a> Meta<'a> {
    fn deps(&self, p: &str) -> Vec<&'a serde_json::Value> {
        let d = self.pkgs[p]["dependencies"]
            .as_array()
            .into_iter()
            .flatten();
        // dev 依存は本番の集合に入らない。target は問わない。
        d.filter(|d| d["kind"].is_null() || d["kind"] == "build")
            .collect()
    }

    fn request(&mut self, dep: &serde_json::Value) {
        let target = dep["name"].as_str().unwrap_or("").to_string();
        let feats: Vec<String> = dep["features"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f.as_str().map(str::to_string))
            .collect();
        self.request_feats(&target, &feats, dep["uses_default_features"] != false);
    }

    fn request_feats(&mut self, target: &str, feats: &[String], default: bool) {
        if self.pkgs.contains_key(target) {
            self.activate_pkg(target);
            if default {
                self.feat(target, "default");
            }
            for f in feats {
                self.feat(target, f);
            }
        } else {
            // 外部の package は名前だけを集合に入れる（先は検査 A が見る）。
            for f in feats {
                self.set.insert((target.to_string(), f.clone()));
            }
        }
    }

    fn activate_pkg(&mut self, p: &str) {
        if !self.active.insert(p.to_string()) {
            return;
        }
        for d in self.deps(p) {
            if d["optional"] != true {
                self.request(d);
            }
        }
    }

    fn dep_by_key(&self, p: &str, key: &str) -> Vec<&'a serde_json::Value> {
        self.deps(p)
            .into_iter()
            .filter(|d| d["rename"].as_str().or(d["name"].as_str()) == Some(key))
            .collect()
    }

    fn feat(&mut self, p: &str, f: &str) {
        if !self.pkgs.contains_key(p) || !self.set.insert((p.to_string(), f.to_string())) {
            return;
        }
        let vals: Vec<String> = self.pkgs[p]["features"][f]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        for v in vals {
            if let Some(key) = v.strip_prefix("dep:") {
                for d in self.dep_by_key(p, key) {
                    self.request(d);
                }
            } else if let Some((key, sub)) = v.split_once('/') {
                // `x?/f` は安全側に `x/f` と同じ（依存を有効にする）扱い。
                let key = key.trim_end_matches('?');
                for d in self.dep_by_key(p, key) {
                    let target = d["name"].as_str().unwrap_or("").to_string();
                    self.request(d);
                    self.request_feats(&target, &[sub.to_string()], false);
                }
            } else if self.pkgs[p]["features"].get(&v).is_some() {
                self.feat(p, &v);
            } else {
                for d in self.dep_by_key(p, &v) {
                    self.request(d);
                }
            }
        }
    }
}

/// 検査 B: `cargo metadata --no-deps` の宣言から既定で効く (package, feature) を固定点まで求める。
/// `resolve` は workspace 全体で合流し、試験専用 crate の要求が本番に立つため使わない。
fn default_hits(metadata: &serde_json::Value, roots: &[&str]) -> Vec<String> {
    let pkgs: BTreeMap<&str, &serde_json::Value> = metadata["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|p| (p["name"].as_str().expect("name"), p))
        .collect();
    for r in roots {
        assert!(pkgs.contains_key(r), "root package missing: {r}");
    }
    let mut m = Meta {
        pkgs,
        set: BTreeSet::new(),
        active: BTreeSet::new(),
    };
    for r in roots {
        m.activate_pkg(r);
        m.feat(r, "default");
    }
    m.set
        .iter()
        .filter(|(_, f)| is_login_feature(f))
        .map(|(p, f)| format!("{p}: {f}"))
        .collect()
}

fn run_metadata(dir: &Path, roots: &[&str], extra: &[&str]) -> Vec<String> {
    let mut args = vec!["metadata", "--no-deps", "--format-version=1"];
    args.extend_from_slice(extra);
    let out = cargo_in(dir, &args);
    let v: serde_json::Value = serde_json::from_slice(&out).expect("metadata is not json");
    default_hits(&v, roots)
}

/// 3/4 の前提: 起点の package の `features` の宣言に試験用ログインの名前があれば列挙する。起点の欠けは Err。
fn declared_hits(metadata: &serde_json::Value, roots: &[&str]) -> Result<Vec<String>, String> {
    let pkgs = metadata["packages"].as_array().ok_or("packages missing")?;
    let mut hits = Vec::new();
    for r in roots {
        let p = pkgs
            .iter()
            .find(|p| p["name"] == *r)
            .ok_or(format!("root package missing: {r}"))?;
        let feats = p["features"].as_object().ok_or("features missing")?;
        hits.extend(
            feats
                .keys()
                .filter(|f| is_login_feature(f))
                .map(|f| format!("{r}: {f}")),
        );
    }
    Ok(hits)
}

const FEAT: &str = "poc6-test-login";

/// (a の [features]、b の追加 TOML、検査 A・B が検出するか)
type Case = (&'static str, String, String, bool);

fn cases() -> Vec<Case> {
    let dep = |tbl: &str, attrs: &str| format!("[{tbl}]\na = {{ path = \"../a\", {attrs} }}\n");
    let req = format!("default-features = false, features = [\"{FEAT}\"]");
    vec![
        ("not_default", format!("{FEAT} = []"), String::new(), false),
        (
            "default_direct",
            format!("{FEAT} = []\ndefault = [\"{FEAT}\"]"),
            String::new(),
            true,
        ),
        (
            "default_indirect",
            format!("{FEAT} = []\nx = [\"{FEAT}\"]\ndefault = [\"x\"]"),
            String::new(),
            true,
        ),
        (
            "dep_request",
            format!("{FEAT} = []"),
            dep("target.'cfg(windows)'.dependencies", &req),
            true,
        ),
        (
            "renamed_default",
            format!("{FEAT} = []"),
            format!(
                "[dependencies]\nz = {{ package = \"a\", path = \"../a\", default-features = false }}\n\
[features]\ndefault = [\"z/{FEAT}\"]\n"
            ),
            true,
        ),
        (
            "dev_only",
            format!("{FEAT} = []"),
            dep("dev-dependencies", &req),
            false,
        ),
        (
            "optional_dep",
            format!("{FEAT} = []"),
            dep("dependencies", &format!("optional = true, {req}")),
            false,
        ),
        (
            "test_only_crate",
            format!("{FEAT} = []"),
            String::new(),
            false,
        ),
    ]
}

fn write_crate(dir: &Path, name: &str, toml_tail: &str) {
    std::fs::create_dir_all(dir.join("src")).expect("mkdir");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n{toml_tail}"
        ),
    )
    .expect("write manifest");
    std::fs::write(dir.join("src/lib.rs"), "").expect("write lib");
}

/// 使い捨ての workspace を作る。a は feature を持つ側、b は本番の依存元、t は試験専用の役（起点にしない）。
fn fixture(case: &Case) -> PathBuf {
    let (name, a_feats, b_extra, _) = case;
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("prod-feature-scan")
        .join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir root");
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\", \"b\", \"t\"]\nresolver = \"3\"\n",
    )
    .expect("write workspace");
    write_crate(&root.join("a"), "a", &format!("[features]\n{a_feats}\n"));
    write_crate(&root.join("b"), "b", b_extra);
    let t_dep = if *name == "test_only_crate" {
        format!(
            "[dependencies]\na = {{ path = \"../a\", default-features = false, features = [\"{FEAT}\"] }}\n"
        )
    } else {
        String::new()
    };
    write_crate(&root.join("t"), "t", &t_dep);
    root
}

#[test]
fn every_member_is_classified() {
    let out = cargo_in(
        &workspace_root(),
        &[
            "metadata",
            "--no-deps",
            "--format-version=1",
            "--locked",
            "--offline",
        ],
    );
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
fn login_feature_is_absent_from_default_tree() {
    let hits = run_tree(&workspace_root(), &PROD, &["--locked", "--offline"]);
    assert!(hits.is_empty(), "login feature in default tree: {hits:?}");
}

#[test]
fn login_feature_is_absent_from_default_metadata() {
    let hits = run_metadata(&workspace_root(), &PROD, &["--locked", "--offline"]);
    assert!(
        hits.is_empty(),
        "login feature in default metadata: {hits:?}"
    );
}

#[test]
fn controls_match_measured_shapes() {
    for case in cases() {
        let root = fixture(&case);
        let a = run_tree(&root, &["a", "b"], &["--offline"]);
        let b = run_metadata(&root, &["a", "b"], &["--offline"]);
        assert_eq!(
            !a.is_empty(),
            case.3,
            "tree control mismatch: {} {a:?}",
            case.0
        );
        assert_eq!(
            !b.is_empty(),
            case.3,
            "metadata control mismatch: {} {b:?}",
            case.0
        );
    }
}

#[test]
fn feature_name_matching_has_teeth() {
    assert!(is_login_feature("poc6-test-login"));
    assert!(is_login_feature("POC6_TEST_LOGIN"));
    assert!(is_login_feature("test_login"));
    assert!(!is_login_feature("latest-login"));
    assert!(!is_login_feature("default"));
    assert!(!is_login_feature(""));
}

#[test]
fn tree_parser_fails_closed() {
    assert!(tree_hits("", &["a"]).is_err());
    assert!(tree_hits("b v0.1.0 (/x)|default\n", &["a"]).is_err());
    assert_eq!(tree_hits("a v0.1.0 (/x)|default\n", &["a"]), Ok(vec![]));
    let hit = tree_hits("a v0.1.0 (/x)|default,test-login\n", &["a"]).expect("parse");
    assert_eq!(hit, vec!["a: test-login".to_string()]);
    let hit = tree_hits("a v0.1.0 (/x)|default\na feature \"testlogin\"\n", &["a"]).expect("parse");
    assert_eq!(hit.len(), 1);
}

#[test]
fn prod_crates_declare_no_login_feature() {
    let out = cargo_in(
        &workspace_root(),
        &[
            "metadata",
            "--no-deps",
            "--format-version=1",
            "--locked",
            "--offline",
        ],
    );
    let v: serde_json::Value = serde_json::from_slice(&out).expect("metadata is not json");
    let hits = declared_hits(&v, &PROD).expect("metadata shape");
    assert!(
        hits.is_empty(),
        "login feature declared: {hits:?}; see docs/records/task-677-login.md section 11 (adoption steps)"
    );
}

#[test]
fn declaration_check_has_teeth() {
    let m = |feats: &str| -> serde_json::Value {
        serde_json::from_str(&format!(
            r#"{{"packages":[{{"name":"a","features":{feats}}}]}}"#
        ))
        .expect("json")
    };
    assert_eq!(
        declared_hits(&m(r#"{"poc6-test-login":[]}"#), &["a"]),
        Ok(vec!["a: poc6-test-login".to_string()])
    );
    assert_eq!(declared_hits(&m(r#"{"x":[]}"#), &["a"]), Ok(vec![]));
    assert!(declared_hits(&m("{}"), &["b"]).is_err());
    assert!(declared_hits(&serde_json::json!({}), &["a"]).is_err());
}
