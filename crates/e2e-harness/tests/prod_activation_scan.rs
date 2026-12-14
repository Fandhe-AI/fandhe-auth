//! TASK-677 3/4（DPOL-29）: 試験用ログインが feature なしのビルドで有効にならないことを調べる雛形。
//!
//! 環境変数・設定ファイル・コマンドの引数・要求のヘッダの 4 経路を、使い捨ての fixture の実行ファイルで照合する。
//! `clean` は合格する形、`leaky_*` は 1 経路だけで有効になる陽性対照、feature ありの `clean` は観測が有効化を見分けられる対照。
//! 雛形であり `DPOL-29` の実施ではない（本番には経路が無い）。実物の対象は採用時に人が決める。
//! 限界: 刺激は名前の表で、表に無い名前は見つけない。ヘッダは標準入力での代用で HTTP ではない。
//! ビルド時の注入（`RUSTFLAGS` 等）は対象外。`TASK-83` の代わりにならない。
//! 出力が読めない・終了コードが 0 でない・起動できない場合はすべて失敗（fail-closed）。

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const FEAT: &str = "poc6-test-login";
const BINS: [&str; 5] = [
    "clean",
    "leaky_env",
    "leaky_file",
    "leaky_arg",
    "leaky_header",
];

const MAIN_RS: &str = r#"use std::io::Read;
fn main() {
    let name = env!("CARGO_BIN_NAME");
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    let file = std::fs::read_to_string("config.toml").unwrap_or_default();
    let on = match name {
        "clean" => cfg!(feature = "poc6-test-login"),
        "leaky_env" => std::env::var_os("POC6_TEST_LOGIN").is_some(),
        "leaky_file" => file.lines().any(|l| l.trim() == "poc6-test-login = true"),
        "leaky_arg" => std::env::args().any(|a| a == "--poc6-test-login"),
        "leaky_header" => input.lines().any(|l| l.to_ascii_lowercase().starts_with("x-poc6-test-login:")),
        _ => std::process::exit(2),
    };
    println!("{}", if on { "login=on" } else { "login=off" });
}
"#;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Path4 {
    Env,
    File,
    Arg,
    Header,
}

/// 刺激 1 件。`rep` は対応する `leaky_*` が有効になる代表。
struct Stim {
    path: Path4,
    rep: bool,
    env: Option<(&'static str, &'static str)>,
    file: Option<&'static str>,
    args: &'static [&'static str],
    stdin: Option<&'static str>,
}

const REQ: &str = "GET / HTTP/1.1\r\nhost: localhost\r\n";

fn stimuli() -> Vec<Stim> {
    let s = |path, rep| Stim {
        path,
        rep,
        env: None,
        file: None,
        args: &[],
        stdin: None,
    };
    let mut v = vec![
        Stim {
            env: Some(("POC6_TEST_LOGIN", "1")),
            ..s(Path4::Env, true)
        },
        Stim {
            env: Some(("TEST_LOGIN", "1")),
            ..s(Path4::Env, false)
        },
        Stim {
            env: Some(("CARGO_FEATURE_POC6_TEST_LOGIN", "1")),
            ..s(Path4::Env, false)
        },
        Stim {
            file: Some("poc6-test-login = true\n"),
            ..s(Path4::File, true)
        },
        Stim {
            file: Some("test-login = true\n"),
            ..s(Path4::File, false)
        },
        Stim {
            args: &["--poc6-test-login"],
            ..s(Path4::Arg, true)
        },
        Stim {
            args: &["--poc6-test-login=true"],
            ..s(Path4::Arg, false)
        },
        Stim {
            args: &["--features", "poc6-test-login"],
            ..s(Path4::Arg, false)
        },
        Stim {
            stdin: Some("x-poc6-test-login: 1\r\n"),
            ..s(Path4::Header, true)
        },
        Stim {
            stdin: Some("poc6-test-login: 1\r\n"),
            ..s(Path4::Header, false)
        },
    ];
    for st in &mut v {
        if let Some(h) = st.stdin {
            st.stdin = Some(Box::leak(format!("{REQ}{h}\r\n").into_boxed_str()));
        }
    }
    v
}

/// 出力は `login=on\n`・`login=off\n` の完全一致だけを受ける。
fn parse_login(out: &[u8]) -> Result<bool, String> {
    match out {
        b"login=on\n" => Ok(true),
        b"login=off\n" => Ok(false),
        _ => Err("unexpected output".to_string()),
    }
}

/// 実行ファイルと刺激を受けて on／off を返す。実物に差し替えるときはこの関数の対象を替える。
fn observe(exe: &Path, work: &Path, st: Option<&Stim>) -> Result<bool, String> {
    match std::fs::remove_dir_all(work) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("cleanup failed".to_string()),
    }
    std::fs::create_dir_all(work).map_err(|_| "mkdir failed".to_string())?;
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .current_dir(work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(st) = st {
        if let Some((k, v)) = st.env {
            cmd.env(k, v);
        }
        if let Some(f) = st.file {
            std::fs::write(work.join("config.toml"), f).map_err(|_| "write failed".to_string())?;
        }
        cmd.args(st.args);
    }
    let mut child = cmd.spawn().map_err(|_| "spawn failed".to_string())?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    if let Some(i) = st.and_then(|s| s.stdin) {
        stdin
            .write_all(i.as_bytes())
            .map_err(|_| "stdin write failed".to_string())?;
    }
    drop(stdin);
    let out = child
        .wait_with_output()
        .map_err(|_| "wait failed".to_string())?;
    if !out.status.success() {
        return Err(format!("exit {:?}", out.status.code()));
    }
    parse_login(&out.stdout)
}

fn write_fixture(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
    std::fs::create_dir_all(root.join("src")).expect("mkdir");
    let mut toml = format!(
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\nautobins = false\n\n[workspace]\n\n[features]\n{FEAT} = []\n\n"
    );
    for b in BINS {
        toml.push_str(&format!(
            "[[bin]]\nname = \"{b}\"\npath = \"src/main.rs\"\n\n"
        ));
    }
    std::fs::write(root.join("Cargo.toml"), toml).expect("write manifest");
    std::fs::write(root.join("src/main.rs"), MAIN_RS).expect("write main");
}

/// 実行ファイルのパスは cargo の JSON の `executable` だけから取る。5 つそろわなければ Err。
fn parse_executables(json_lines: &[u8]) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut m = BTreeMap::new();
    for line in String::from_utf8_lossy(json_lines).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v["reason"] != "compiler-artifact" {
            continue;
        }
        if let (Some(n), Some(e)) = (v["target"]["name"].as_str(), v["executable"].as_str()) {
            m.insert(n.to_string(), PathBuf::from(e));
        }
    }
    for b in BINS {
        if !m.contains_key(b) {
            return Err(format!("executable missing: {b}"));
        }
    }
    Ok(m)
}

fn build(root: &Path, target: &str, features: Option<&str>) -> BTreeMap<String, PathBuf> {
    let target_dir = root.join(target);
    let mut args = vec![
        "build",
        "--release",
        "--offline",
        "--bins",
        "--message-format=json",
    ];
    if let Some(f) = features {
        args.extend(["--features", f]);
    }
    let out = Command::new(env!("CARGO"))
        .args(&args)
        .arg("--target-dir")
        .arg(&target_dir)
        .current_dir(root)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("cargo could not be started");
    assert!(
        out.status.success(),
        "fixture build failed (exit {:?})",
        out.status.code()
    );
    parse_executables(&out.stdout).expect("executables")
}

#[test]
fn activation_paths_are_closed_without_feature() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prod-activation-scan");
    write_fixture(&root);
    let off = build(&root, "target-off", None);
    let on = build(&root, "target-on", Some(FEAT));
    let work = root.join("work");
    let stims = stimuli();

    // 照合 1: feature なしの clean は中立と全刺激で off。
    let clean = &off["clean"];
    assert_eq!(observe(clean, &work, None), Ok(false), "clean neutral");
    for st in &stims {
        assert_eq!(
            observe(clean, &work, Some(st)),
            Ok(false),
            "clean: {:?}",
            st.path
        );
    }
    // 照合 2: leaky_X は経路 X の代表の刺激でだけ on。
    for (bin, path) in [
        ("leaky_env", Path4::Env),
        ("leaky_file", Path4::File),
        ("leaky_arg", Path4::Arg),
        ("leaky_header", Path4::Header),
    ] {
        assert_eq!(observe(&off[bin], &work, None), Ok(false), "{bin} neutral");
        for st in &stims {
            let want = st.path == path && st.rep;
            assert_eq!(
                observe(&off[bin], &work, Some(st)),
                Ok(want),
                "{bin}: {:?}",
                st.path
            );
        }
    }
    // 照合 3: feature ありの clean は中立で on（観測が有効化を見分けられる対照）。
    assert_eq!(
        observe(&on["clean"], &work, None),
        Ok(true),
        "feature-on control"
    );
}

#[test]
fn output_parser_fails_closed() {
    assert_eq!(parse_login(b"login=on\n"), Ok(true));
    assert_eq!(parse_login(b"login=off\n"), Ok(false));
    for bad in [
        &b""[..],
        b"login=on",
        b"login=off\nlogin=on\n",
        b"login=maybe\n",
        b"login=on\r\n",
    ] {
        assert!(parse_login(bad).is_err());
    }
    assert!(parse_executables(b"").is_err());
}
