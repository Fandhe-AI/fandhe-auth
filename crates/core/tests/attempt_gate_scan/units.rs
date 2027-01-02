//! 本番ソースの読み込みの部品（`attempt_gate_scan` と `key_port_scan` が共有する）。
//!
//! `lex` と `production` を同じ親に持つ test target から使う。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::lex::{self, Parsed};
use super::production;

pub struct Unit {
    pub path: String,
    pub parsed: Parsed,
    pub test_mods: Vec<String>,
    /// 本番の宣言が指す mod。
    pub mods: Vec<String>,
    pub whole_file_is_test: bool,
    /// 本番の字句の列。
    pub tokens: Vec<String>,
}

/// crate の根か（`crate/src/..` の形のパス。拡張子は除く）。`src/bin` の直下は、どれも根になりうる。
pub fn is_root(stem: &str) -> bool {
    let below: Vec<&str> = stem.split('/').skip(2).collect();
    matches!(
        below[..],
        ["lib" | "main"] | ["bin", _] | ["bin", _, "main"]
    )
}

/// 子の mod のファイルを置くディレクトリ。crate の根と `mod.rs` は同じ、ほかは自分の名前。
pub fn module_dir(path: &str) -> &str {
    let stem = path.strip_suffix(".rs").unwrap_or(path);
    match stem.rsplit_once('/') {
        Some((dir, name)) if name == "mod" || is_root(stem) => dir,
        _ => stem,
    }
}

pub fn unit(path: &str, src: &str) -> Result<Unit, String> {
    let read = || -> Result<Unit, String> {
        let p = production::production(&lex::tokens(src)?)?;
        let base = module_dir(path);
        let full = |mods: &[String]| -> Vec<String> {
            mods.iter().map(|m| format!("{base}/{m}")).collect()
        };
        let test_mods = full(&p.test_mods);
        // crate の根と同じファイルを指すと、根まで除いてしまう。
        if let Some(m) = test_mods
            .iter()
            .find(|m| is_root(m) || m.ends_with("/src/bin"))
        {
            return Err(format!("試験の mod が crate の根を指す {m}"));
        }
        Ok(Unit {
            path: path.to_owned(),
            parsed: lex::parse(&p.tokens)?,
            test_mods,
            mods: full(&p.mods),
            whole_file_is_test: p.whole_file_is_test,
            tokens: p.tokens,
        })
    };
    read().map_err(|e| format!("{path}: {e}"))
}

/// 試験専用の別ファイルを除いた本番のファイル。同じ mod を本番でも宣言していれば除かない。
pub fn production_units<'a>(all: &[&'a Unit]) -> Vec<&'a Unit> {
    let declared: Vec<&String> = all.iter().flat_map(|u| &u.mods).collect();
    let mods: Vec<&String> = all
        .iter()
        .flat_map(|u| &u.test_mods)
        .filter(|m| !declared.contains(m))
        .collect();
    all.iter()
        .copied()
        .filter(|u| {
            !u.whole_file_is_test
                && !mods
                    .iter()
                    .any(|m| u.path == format!("{m}.rs") || u.path.starts_with(&format!("{m}/")))
        })
        .collect()
}

/// 暗号の走査の script の一覧（`PROD_DIRS`・`TEST_ONLY_DIRS`）。並びは整列する。
pub fn script_list(key: &str) -> Vec<String> {
    let script = fs::read_to_string(crates_dir().join("../scripts/check-crypto-primitives.sh"))
        .expect("script");
    let line = script
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix("=("))
        .expect("一覧の行");
    let mut out: Vec<String> = line
        .trim_end_matches(')')
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    out.sort_unstable();
    out
}

pub fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// `crates` の下のディレクトリのうち、`test_only` に無いものは本番として走査する。
pub fn crate_dirs(crates: &Path, test_only: &[String]) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(crates)
        .expect("crates")
        .map(|e| e.expect("エントリ"))
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !test_only.contains(n))
        .collect();
    out.sort_unstable();
    out
}

pub fn production_crates() -> Vec<String> {
    crate_dirs(&crates_dir(), &script_list("TEST_ONLY_DIRS"))
}

pub fn collect(dir: &Path, rel: &str, out: &mut Vec<Unit>) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|_| format!("{rel} を読めない"))? {
        let e = e.map_err(|_| format!("{rel} のエントリを読めない"))?;
        let name = format!("{rel}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            collect(&e.path(), &name, out)?;
        } else if name.ends_with(".rs") {
            let src = fs::read_to_string(e.path()).map_err(|_| format!("{name} を読めない"))?;
            out.push(unit(&name, &src).map_err(|e| format!("検査不能 {e}"))?);
        }
    }
    Ok(())
}

/// `crates` の下の本番の全 crate の `src`。`src` が無い・読めないときは `Err`。
pub fn read_crates(crates: &Path, test_only: &[String]) -> Result<Vec<Unit>, String> {
    let mut out = Vec::new();
    for c in crate_dirs(crates, test_only) {
        collect(&crates.join(&c).join("src"), &format!("{c}/src"), &mut out)?;
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// 実物の本番のソース。読むのは 1 回だけ。
pub fn real() -> &'static [Unit] {
    static REAL: OnceLock<Vec<Unit>> = OnceLock::new();
    REAL.get_or_init(|| {
        read_crates(&crates_dir(), &script_list("TEST_ONLY_DIRS")).unwrap_or_else(|e| panic!("{e}"))
    })
}
