//! TASK-500 (3/6): 変種を面に掛ける走査の試験（AAUD-30・AAUD-31）。秘密値は全て実行時の乱数で作り、
//! JWT の形の文字列も実行時に組み立てる。失敗の文言は固定で、値・パスを assert に渡さない（SECR-23）。
#![cfg(unix)]

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    Detail, Form, ScanPlan, Surface, SurfaceKind, Unscannable, scan, scan_registry_unreadable,
};
use ring::rand::{SecureRandom, SystemRandom};

const KINDS: [SurfaceKind; 6] = [
    SurfaceKind::Log,
    SurfaceKind::ErrorSample,
    SurfaceKind::Audit,
    SurfaceKind::DbDump,
    SurfaceKind::ResultFile,
    SurfaceKind::StubStore,
];

static N: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let name = format!(
            "fandhe-scan-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            hexs(&rand(6))
        );
        let p = std::env::temp_dir().join(name);
        DirBuilder::new().mode(0o700).create(&p).expect("mkdir");
        Self(p.canonicalize().expect("canon"))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rand(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    SystemRandom::new().fill(&mut b).expect("rng");
    b
}

/// 改行を含まない乱数（生の形は行を壊さない値にする）。UTF-8 とは限らない。
fn rand_no_nl(n: usize) -> Vec<u8> {
    rand(n)
        .into_iter()
        .map(|b| if b == b'\n' || b == b'\r' { 0xa5 } else { b })
        .collect()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn stage() -> StageLabel {
    StageLabel::new("s1").unwrap()
}

fn reg_of(values: &[&[u8]]) -> ValueRegistry {
    let mut r = ValueRegistry::new();
    for v in values {
        r.record_bytes(RegistryKind::AccessToken, &stage(), v)
            .unwrap();
    }
    r
}

fn plan(kinds: &[SurfaceKind]) -> ScanPlan {
    ScanPlan {
        expected_stages: vec![stage()],
        expected_surfaces: kinds.to_vec(),
        registry_path: None,
    }
}

/// 標準と url で符号化が分かれる値（`+`・`/` を含む）。
fn value_distinct_b64() -> Vec<u8> {
    loop {
        let v = rand_no_nl(32);
        if STANDARD_NO_PAD.encode(&v) != URL_SAFE_NO_PAD.encode(&v) {
            return v;
        }
    }
}

fn bytes_line(prefix: &str, body: &[u8], suffix: &str) -> Vec<u8> {
    let mut l = prefix.as_bytes().to_vec();
    l.extend_from_slice(body);
    l.extend_from_slice(suffix.as_bytes());
    l.push(b'\n');
    l
}

fn form_text(v: &[u8], f: Form) -> Vec<u8> {
    match f {
        Form::Raw => v.to_vec(),
        Form::Base64 => STANDARD_NO_PAD.encode(v).into_bytes(),
        Form::Base64Url => URL_SAFE_NO_PAD.encode(v).into_bytes(),
        Form::Hex => hexs(v).into_bytes(),
    }
}

#[test]
fn each_form_is_found_once_on_every_surface_kind_and_only_there() {
    for kind in KINDS {
        for form in Form::ALL {
            let v = value_distinct_b64();
            let decoy = value_distinct_b64();
            let reg = reg_of(&[&v, &decoy]);
            let mut text = bytes_line("a ", b"nothing here", " z");
            text.extend(bytes_line("x=", &form_text(&v, form), ";"));
            let surfaces: Vec<Surface> = KINDS
                .iter()
                .map(|k| {
                    let body = if *k == kind {
                        text.clone()
                    } else {
                        b"clean\n".to_vec()
                    };
                    Surface::bytes(*k, body)
                })
                .collect();
            let r = scan(&reg, &plan(&KINDS), &surfaces);
            assert!(r.count_by_form(form) == 1, "own form count differs");
            for other in Form::ALL.into_iter().filter(|f| *f != form) {
                assert!(r.count_by_form(other) == 0, "other form was counted");
            }
            let hit: Vec<_> = r
                .detections
                .iter()
                .filter(|d| d.detail == Detail::Primary)
                .collect();
            assert!(hit.len() == 1 && hit[0].surface_kind == kind && hit[0].lines == 1);
            assert!(r.exit_code() == 1);
        }
    }
}

#[test]
fn clean_surfaces_give_zero_and_exit_zero() {
    let reg = reg_of(&[&rand_no_nl(32)]);
    let surfaces: Vec<Surface> = KINDS
        .iter()
        .map(|k| Surface::bytes(*k, b"nothing\n".to_vec()))
        .collect();
    let r = scan(&reg, &plan(&KINDS), &surfaces);
    assert!(r.total_matches() == 0 && r.unscannable_total() == 0 && r.exit_code() == 0);
    assert!(r.needle_count > 0 && r.bytes_scanned > 0);
}

#[test]
fn variants_shifted_decimal_decoded_and_uppercase_hex() {
    let v = value_distinct_b64();
    let reg = reg_of(&[&v]);
    let has = |r: &fandhe_auth_it_harness::secret_scan::ScanReport, f: Form, d: Detail| {
        r.detections
            .iter()
            .any(|x| x.form == f && x.detail == d && !x.wrapped)
    };
    for k in [1usize, 2] {
        let mut p = rand(k);
        p.extend_from_slice(&v);
        for (f, enc) in [
            (Form::Base64, STANDARD_NO_PAD.encode(&p)),
            (Form::Base64Url, URL_SAFE_NO_PAD.encode(&p)),
        ] {
            let s = [Surface::bytes(
                SurfaceKind::Log,
                bytes_line("t=", enc.as_bytes(), ""),
            )];
            let r = scan(&reg, &plan(&[SurfaceKind::Log]), &s);
            assert!(
                has(&r, f, Detail::Shifted(u8::try_from(k).unwrap())),
                "shift {k} not found"
            );
        }
    }
    for sep in [",", ", "] {
        let d: Vec<String> = v.iter().map(u8::to_string).collect();
        let s = [Surface::bytes(
            SurfaceKind::Log,
            bytes_line("[", d.join(sep).as_bytes(), "]"),
        )];
        let r = scan(&reg, &plan(&[SurfaceKind::Log]), &s);
        assert!(has(&r, Form::Raw, Detail::Decimal), "decimal not found");
    }
    // 大文字の 16 進。
    let up = hexs(&v).to_uppercase();
    let s = [Surface::bytes(
        SurfaceKind::Log,
        bytes_line("", up.as_bytes(), ""),
    )];
    let r = scan(&reg, &plan(&[SurfaceKind::Log]), &s);
    assert!(r.count_by_form(Form::Hex) == 1);
    // 登録した値が base64 の文字列なら、復号したバイトも探す。
    let inner = rand_no_nl(24);
    let text = STANDARD_NO_PAD.encode(&inner);
    let reg2 = reg_of(&[text.as_bytes()]);
    let s = [Surface::bytes(
        SurfaceKind::Log,
        bytes_line("k=", &inner, ""),
    )];
    let r = scan(&reg2, &plan(&[SurfaceKind::Log]), &s);
    assert!(has(&r, Form::Base64, Detail::Decoded), "decoded not found");
}

#[test]
fn counts_overlap_lines_and_duplicates() {
    let v = rand_no_nl(32);
    let reg = reg_of(&[&v, &v]);
    let mut t = bytes_line("", &v, "");
    t.pop();
    t.extend(bytes_line(" and ", &v, ""));
    t.extend(bytes_line("", &v, ""));
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::Log]),
        &[Surface::bytes(SurfaceKind::Log, t)],
    );
    // 同じ値の 2 回の登録は別の針だが、面の一致は登録ごとに数える。
    let raw: Vec<_> = r
        .detections
        .iter()
        .filter(|d| d.form == Form::Raw && d.detail == Detail::Primary)
        .collect();
    assert!(raw.len() == 2, "one detection per registration");
    assert!(raw.iter().all(|d| d.matches == 3 && d.lines == 2));
}

#[test]
fn wrapped_values_are_reported_separately_and_not_double_counted() {
    let v = value_distinct_b64();
    let reg = reg_of(&[&v]);
    let enc = STANDARD_NO_PAD.encode(&v);
    let (a, b) = enc.split_at(17);
    let mut t = format!("{a}\n{b}\n").into_bytes();
    t.extend(bytes_line("again ", enc.as_bytes(), ""));
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::Log]),
        &[Surface::bytes(SurfaceKind::Log, t)],
    );
    assert!(
        r.count_by_form(Form::Base64) == 1,
        "unwrapped copy counted once"
    );
    assert!(r.wrapped_matches() == 1, "wrapped copy counted separately");
    assert!(r.exit_code() == 1);
    // 76 桁の折り返し。
    let long = rand_no_nl(120);
    let reg = reg_of(&[&long]);
    let enc = STANDARD_NO_PAD.encode(&long);
    let wrapped: Vec<String> = enc
        .as_bytes()
        .chunks(76)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    let t = wrapped.join("\n").into_bytes();
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::Log]),
        &[Surface::bytes(SurfaceKind::Log, t)],
    );
    assert!(r.count_by_form(Form::Base64) == 0 && r.wrapped_matches() >= 1);
}

fn jwt() -> String {
    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
    let p = URL_SAFE_NO_PAD.encode(br#"{"sub":"someone"}"#);
    format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(rand(16)))
}

#[test]
fn jwt_shape_is_found_without_registry_values() {
    let reg = reg_of(&[&rand_no_nl(32)]);
    let t = jwt();
    let no_tail = t.rsplit_once('.').unwrap().0.to_owned();
    let cases = [
        t.clone(),
        format!("Bearer {t}"),
        format!("xx{t}"),
        no_tail.clone(),
        format!("a={no_tail}"),
        format!("{t}\n"),
    ];
    for c in cases {
        let r = scan(
            &reg,
            &plan(&[SurfaceKind::Audit]),
            &[Surface::bytes(SurfaceKind::Audit, c.into_bytes())],
        );
        assert!(
            r.jwt_matches() == 1 && r.exit_code() == 1,
            "jwt shape missed"
        );
    }
    // 折り返しで割れた形。
    let (a, b) = t.split_at(t.find('.').unwrap() + 2);
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::Audit]),
        &[Surface::bytes(
            SurfaceKind::Audit,
            format!("{a}\n{b}").into_bytes(),
        )],
    );
    assert!(r.jwt_matches() == 0 && r.wrapped_matches() == 1);
    // 2 区画目が違う形は数えない。
    let other = format!(
        "{}.{}",
        t.split('.').next().unwrap(),
        URL_SAFE_NO_PAD.encode(b"abc")
    );
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::Audit]),
        &[Surface::bytes(SurfaceKind::Audit, other.into_bytes())],
    );
    assert!(r.jwt_matches() == 0);
    // 登録簿を読めなくても JWT の形は調べ、一致が優先して 1。
    let r = scan_registry_unreadable(
        &plan(&[SurfaceKind::Audit]),
        &[Surface::bytes(SurfaceKind::Audit, t.into_bytes())],
    );
    assert!(r.jwt_matches() == 1 && r.exit_code() == 1);
    assert!(r.unscannable.contains_key(&Unscannable::RegistryUnreadable));
}

fn code(r: &ValueRegistry, p: &ScanPlan, s: &[Surface]) -> (i32, Vec<Unscannable>) {
    let rep = scan(r, p, s);
    (rep.exit_code(), rep.unscannable.keys().copied().collect())
}

#[test]
fn unscannable_states_are_never_zero_matches() {
    let good = reg_of(&[&rand_no_nl(32)]);
    let ok_surface = || vec![Surface::bytes(SurfaceKind::Log, b"clean\n".to_vec())];
    let p = || plan(&[SurfaceKind::Log]);
    // 登録簿。
    let (c, why) = code(&ValueRegistry::new(), &p(), &ok_surface());
    assert!(c == 2 && why.contains(&Unscannable::RegistryEmpty));
    let mut pl = p();
    pl.expected_stages.clear();
    assert!(code(&good, &pl, &ok_surface()).1 == vec![Unscannable::NoStageExpected]);
    let mut pl = p();
    pl.expected_stages.push(StageLabel::new("other").unwrap());
    assert!(code(&good, &pl, &ok_surface()).1 == vec![Unscannable::MissingStage]);
    // 短い値。
    let short = reg_of(&[&rand_no_nl(7), &rand_no_nl(32)]);
    let r = scan(&short, &p(), &ok_surface());
    assert!(r.exit_code() == 2 && r.short_values.len() == 1 && r.short_values[0].1 == 1);
    // 面の指定。
    assert!(code(&good, &p(), &[]).1.contains(&Unscannable::NoSurface));
    let mut pl = p();
    pl.expected_surfaces.clear();
    assert!(code(&good, &pl, &ok_surface()).1 == vec![Unscannable::NoSurfaceKindExpected]);
    assert!(
        code(&good, &plan(&[SurfaceKind::Audit]), &ok_surface()).1
            == vec![Unscannable::MissingSurfaceKind]
    );
    // 面の中身。
    let t = TestDir::new();
    let missing = Surface::file(SurfaceKind::Log, t.0.join("missing"));
    assert!(code(&good, &p(), &[missing]) == (2, vec![Unscannable::SurfaceUnreadable]));
    let real = t.0.join("real");
    fs::write(&real, b"clean\n").unwrap();
    let link = t.0.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(
        code(&good, &p(), &[Surface::file(SurfaceKind::Log, &link)]).1
            == vec![Unscannable::SurfaceSymlink]
    );
    assert!(
        code(&good, &p(), &[Surface::file(SurfaceKind::Log, &t.0)]).1
            == vec![Unscannable::SurfaceNotRegular]
    );
    let empty = t.0.join("empty");
    fs::write(&empty, b"").unwrap();
    assert!(
        code(&good, &p(), &[Surface::file(SurfaceKind::Log, &empty)])
            == (2, vec![Unscannable::SurfaceEmpty])
    );
    assert!(
        code(
            &good,
            &p(),
            &[Surface::file(SurfaceKind::Log, &empty).allow_empty()]
        ) == (0, vec![])
    );
    let emptydir = t.0.join("ed");
    fs::create_dir(&emptydir).unwrap();
    assert!(
        code(&good, &p(), &[Surface::dir(SurfaceKind::Log, &emptydir)]).1
            == vec![Unscannable::SurfaceEmpty]
    );
    assert!(
        code(
            &good,
            &p(),
            &[Surface::dir(SurfaceKind::Log, &emptydir).allow_empty()]
        )
        .0 == 0
    );
    for magic in [
        &[0x1f, 0x8b, 8][..],
        b"PGDMP",
        b"BZh9",
        &[0x28, 0xb5, 0x2f, 0xfd],
        b"PK\x03\x04",
        &[0xfd, b'7', b'z', b'X', b'Z', 0],
        &[4, 0x22, 0x4d, 0x18],
    ] {
        let mut body = magic.to_vec();
        body.extend(rand(64));
        let c = code(&good, &p(), &[Surface::bytes(SurfaceKind::Log, body)]);
        assert!(
            c == (2, vec![Unscannable::SurfaceCompressed]),
            "compressed not flagged"
        );
    }
    // 登録簿のファイルが面の中。
    let mut pl = p();
    pl.registry_path = Some(real.clone());
    assert!(
        code(&good, &pl, &[Surface::dir(SurfaceKind::Log, &t.0)])
            .1
            .contains(&Unscannable::RegistryFileInSurface)
    );
    assert!(
        code(&good, &pl, &[Surface::file(SurfaceKind::Log, &real)])
            .1
            .contains(&Unscannable::RegistryFileInSurface)
    );
}

#[test]
fn directory_surfaces_are_walked_and_match_beats_unscannable() {
    let t = TestDir::new();
    let v = rand_no_nl(32);
    fs::create_dir_all(t.0.join("a/b")).unwrap();
    fs::write(t.0.join("a/b/f.log"), bytes_line("k=", &v, "")).unwrap();
    fs::write(t.0.join("z.log"), b"clean\n").unwrap();
    let reg = reg_of(&[&v]);
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::StubStore]),
        &[Surface::dir(SurfaceKind::StubStore, &t.0)],
    );
    assert!(r.count_by_form(Form::Raw) == 1 && r.exit_code() == 1);
    // 検査不能が重なっても一致が優先で 1。件数は出る。
    std::os::unix::fs::symlink(t.0.join("z.log"), t.0.join("l")).unwrap();
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::StubStore]),
        &[Surface::dir(SurfaceKind::StubStore, &t.0)],
    );
    assert!(r.exit_code() == 1 && r.unscannable_total() == 1);
}

#[test]
fn reports_and_surfaces_do_not_show_values_or_paths() {
    let v = value_distinct_b64();
    let reg = reg_of(&[&v]);
    let t = TestDir::new();
    let f = t.0.join("leaky.log");
    let enc = STANDARD_NO_PAD.encode(&v);
    fs::write(&f, bytes_line("", enc.as_bytes(), "")).unwrap();
    let s = [Surface::file(SurfaceKind::Log, &f)];
    let r = scan(&reg, &plan(&[SurfaceKind::Log]), &s);
    let shown = format!("{r:?}{r:#?}{r}{:?}{:?}", s[0], plan(&[SurfaceKind::Log]));
    let path = t.0.to_string_lossy().into_owned();
    for needle in [
        hexs(&v),
        enc.clone(),
        enc[..8].to_owned(),
        hexs(&v)[..8].to_owned(),
        path,
    ] {
        assert!(!shown.contains(&needle), "output shows a secret or a path");
    }
}

#[test]
fn full_registry_against_large_surface_finishes() {
    let mut reg = ValueRegistry::new();
    let mut last = Vec::new();
    for i in 0..443usize {
        last = rand_no_nl(16 + i % 32);
        reg.record_bytes(
            RegistryKind::ALL[i % RegistryKind::ALL.len()],
            &stage(),
            &last,
        )
        .unwrap();
    }
    let mut body = Vec::new();
    while body.len() < 2_000_000 {
        body.extend(bytes_line(
            "2026-01-01 INFO request ok id=",
            &rand(12).iter().map(|b| b % 26 + b'a').collect::<Vec<_>>(),
            "",
        ));
    }
    body.extend(bytes_line("leak=", &last, ""));
    let r = scan(
        &reg,
        &plan(&[SurfaceKind::Log]),
        &[Surface::bytes(SurfaceKind::Log, body)],
    );
    assert!(r.count_by_form(Form::Raw) == 1 && r.exit_code() == 1);
}
