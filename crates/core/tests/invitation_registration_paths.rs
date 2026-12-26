//! 登録の開始の経路が `invite/start` の判定（`check_invite_value` → `decide_invite_start`）の 1 本だけであることの確認
//! （crate 内の入口 `redeem_invite_start` は `check_value_reason` と `decide_reason` を通り、印を自分で作らない）
//! （#412・`TASK-246` の 2/6。`LIFE-4`・`D-2026-10-15-23`・`THRT-25`・`AUDB-16`）。
//!
//! 読み方: 本体は HTTP の経路を持たない（`LIB-1`）。ここでの「登録の経路」は、本体の公開 API で
//! 登録の開始の印（`InviteStartAccepted`）と形の検査の印（`InviteValueChecked`）を得る道を指す。
//! 招待なしで印を得る道が 0 件であることを、ソースの走査（発見的）と型の確認（`Clone`・`Copy`・`Default` が無い）で確かめる。
//!
//! 範囲外: 本人（`users` の行）を作る経路の走査と CI は `TASK-249`（`LIFE-5`）、HTTP の経路は組込み先、
//! 実物の登録の完了の契約テストは `TASK-247`。
//!
//! 限界: 走査は文字列の照合で、マクロが生成する構造体リテラルは見えない。行頭が `//` の行だけを読み飛ばす。
//! 欄 `_private` は非公開なので、印を構造体リテラルで作れるのは `invitation` module の中だけである。
//! 数え上げは `invitation.rs` を空白を落として読み（複数行・`Self { .. }` 形も数える）、他の module には作る箇所が無いことも確かめる。〔仮想〕の確認で、spec の「確定」ではない（`ACPT-7`）。
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::collections::BTreeSet;
use std::marker::PhantomData;

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::PrincipalId;
use fandhe_auth_core::invitation::{
    InviteInvalid, InviteRecord, InviteRecordView, InviteStartAccepted, InviteUseState,
    InviteValueChecked, InviteValueFormat, check_invite_value, decide_invite_start,
};
use fandhe_auth_secret::SecretString;

// パッケージの根からの相対で実行時に読む。読めなければ panic する。
static SOURCE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    std::fs::read_to_string("src/invitation.rs").expect("src/invitation.rs を読めない")
});

/// 本番のコード（`#[cfg(test)]` より前）だけを返す。区切りがちょうど 1 つでなければ失敗する。
fn production(src: &str) -> &str {
    let marker = "#[cfg(test)]";
    assert_eq!(
        src.matches(marker).count(),
        1,
        "cfg(test) の区切りが 1 つではない"
    );
    src.split(marker).next().unwrap()
}

/// 行頭が `//` の行を除いた行を返す。
fn code_lines(src: &str) -> Vec<&str> {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect()
}

/// コメント行を除き、空白をすべて落とした文字列（複数行の構造体式・`Self { .. }` を 1 本で扱う）。
fn compact(src: &str) -> String {
    code_lines(src)
        .concat()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// 型 `name` を構造体リテラルで作る箇所（定義を除く。複数行・`Self { _private` 形を含む）の数。
/// `Self { _private` は `impl` の中の生成経路なので、型名の別名として同じ数に入れる。
fn literal_sites(src: &str, name: &str) -> usize {
    let c = compact(src);
    let lit = format!("{name}{{_private");
    let named = c.matches(&lit).count();
    let defs = c.matches(&format!("pubstruct{name}{{_private")).count();
    named - defs + c.matches("Self{_private").count()
}

/// `fn` の署名（`{` まで。複数行を連結）から (可視性, 名前, 戻り値の部分) を集める。
fn fn_signatures(src: &str) -> Vec<(String, String, String)> {
    let lines = code_lines(src);
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim_start();
        // 可視性（`pub(crate)`・`pub(super)`・`pub(in ..)` を含む）と `const`・`async`・`unsafe` を外して `fn` を見つける。
        let (v, after_vis) = if let Some(r) = t.strip_prefix("pub(crate) ") {
            ("pub(crate)", r)
        } else if t.starts_with("pub(") {
            ("pub(restricted)", t.split_once(") ").map_or("", |(_, r)| r))
        } else if let Some(r) = t.strip_prefix("pub ") {
            ("pub", r)
        } else {
            ("private", t)
        };
        let mut rest0 = after_vis;
        while let Some(r) = ["const ", "async ", "unsafe "]
            .iter()
            .find_map(|q| rest0.strip_prefix(q))
        {
            rest0 = r;
        }
        let vis = rest0.starts_with("fn ").then_some((v, "fn "));
        if let Some((v, prefix)) = vis {
            let mut sig = String::new();
            let mut j = i;
            while j < lines.len() {
                sig.push_str(lines[j].trim());
                sig.push(' ');
                if lines[j].contains('{') {
                    break;
                }
                j += 1;
            }
            let rest = &sig[sig.find(prefix).unwrap() + prefix.len()..];
            let name = rest.split(['(', '<']).next().unwrap().trim().to_string();
            let ret = sig.split("->").nth(1).unwrap_or("").to_string();
            out.push((v.to_string(), name, ret));
            i = j;
        }
        i += 1;
    }
    out
}

fn returning(sigs: &[(String, String, String)], vis: &str, ty: &str) -> BTreeSet<String> {
    sigs.iter()
        .filter(|(v, _, r)| v == vis && r.contains(ty))
        .map(|(_, n, _)| n.clone())
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| (*s).to_string()).collect()
}

// LIFE-4: 印を構造体リテラルで作る箇所は各 1 つ（0 件で素通りしないよう == 1）。
// `Self { _private }`（inherent impl の生成）は 0 件、欄の可視性は `pub(..)` も含めて非公開、
// `_private:` の出現は定義 2 + リテラル 2 の合計 4 件だけ。
#[test]
fn marker_literals_have_exactly_one_site() {
    let prod = production(SOURCE.as_str());
    assert_eq!(literal_sites(prod, "InviteStartAccepted"), 1);
    assert_eq!(literal_sites(prod, "InviteValueChecked"), 1);
    let c = compact(prod);
    assert_eq!(c.matches("Self{_private").count(), 0);
    assert_eq!(c.matches("_private:").count(), 4);
    assert!(!c.contains("pub_private"));
    assert!(!c.contains(")_private"));
}

// src/ 以下の `.rs` を再帰して集める（下位ディレクトリの module も走査の対象にする）。
fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let file = entry.unwrap().path();
        if file.is_dir() {
            rs_files(&file, out);
        } else if file.extension().is_some_and(|e| e == "rs") {
            out.push(file);
        }
    }
}

// 走査するファイル数の下限（invitation.rs を除く、この試験を書いた時点の数）。
// ディレクトリの取り違えや走査の空振りで 0 件のまま通らないための床で、緩めない。
const MIN_SCANNED_FILES: usize = 9;

// LIFE-4: 他の module には印の構造体リテラルが無い（欄が非公開なので書けないが、走査でも確かめる）。
#[test]
fn other_modules_do_not_forge_markers() {
    let dir = std::path::Path::new("src");
    let mut files = Vec::new();
    rs_files(dir, &mut files);
    assert!(
        files.iter().any(|p| p.ends_with("invitation.rs")),
        "走査した一覧に src/invitation.rs が無い（パッケージの根で動いていない）"
    );
    let mut checked = 0;
    for path in files {
        if path.ends_with("invitation.rs") {
            continue;
        }
        let c = compact(&std::fs::read_to_string(&path).unwrap());
        for name in ["InviteStartAccepted", "InviteValueChecked"] {
            assert!(
                !c.contains(&format!("{name}{{")),
                "{path:?} が {name} を作る"
            );
        }
        checked += 1;
    }
    assert!(
        checked >= MIN_SCANNED_FILES,
        "走査したファイル数が下限を下回る: {checked}"
    );
}

// LIFE-4: 印の型を持つ `const`・`static` は無い（公開定数での生成経路）。
#[test]
fn no_marker_consts_or_statics() {
    let norm = production(SOURCE.as_str())
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ");
    scan_consts(&norm);
}

fn scan_consts(norm: &str) {
    for item in norm.split(';') {
        for kw in ["const ", "static "] {
            // 同じチャンクに複数の宣言が並ぶので、出現のすべてを調べる（`const fn` はその 1 件だけ飛ばす）。
            for (pos, _) in item.match_indices(kw) {
                if item[pos..].starts_with("const fn ") {
                    continue;
                }
                let decl = item[pos..].split('=').next().unwrap();
                assert!(
                    !decl.contains("InviteStartAccepted") && !decl.contains("InviteValueChecked"),
                    "印の型の const・static: {decl}"
                );
            }
        }
    }
}

// LIFE-4: 印を返す公開の入口は 1 本ずつ。crate 内で印を返すのは `decide_reason` と、それを通る
// `redeem_invite_start` だけ（後者は `check_value_reason`・`decide_reason` を呼び、印を自分で作らない）。
#[test]
fn entry_points_are_enumerated() {
    let sigs = fn_signatures(production(SOURCE.as_str()));
    assert_eq!(
        returning(&sigs, "pub", "InviteStartAccepted"),
        set(&["decide_invite_start"])
    );
    assert_eq!(
        returning(&sigs, "pub", "InviteValueChecked"),
        set(&["check_invite_value"])
    );
    assert_eq!(
        returning(&sigs, "pub(crate)", "InviteStartAccepted"),
        set(&["decide_reason", "redeem_invite_start"])
    );
    assert_eq!(
        returning(&sigs, "pub(crate)", "InviteValueChecked"),
        set(&["check_value_reason"])
    );
    // pub(super)・pub(in ..) など crate 内の限定公開でも、印を返す余分な経路は 0 件。
    assert!(returning(&sigs, "pub(restricted)", "InviteStartAccepted").is_empty());
    assert!(returning(&sigs, "pub(restricted)", "InviteValueChecked").is_empty());
    assert!(returning(&sigs, "private", "InviteStartAccepted").is_empty());
    assert!(returning(&sigs, "private", "InviteValueChecked").is_empty());
}

// LIFE-4: 印に From・Default・Clone 等の trait 実装は無い（Debug だけ）。
#[test]
fn markers_have_only_debug_impl() {
    let prod = production(SOURCE.as_str());
    for name in ["InviteStartAccepted", "InviteValueChecked"] {
        let impls: Vec<&str> = code_lines(prod)
            .into_iter()
            .filter(|l| {
                l.trim_start().starts_with("impl")
                    && l.split_whitespace()
                        .any(|w| w == name || w == format!("{name}{{"))
            })
            .collect();
        assert_eq!(impls.len(), 1, "{name} の trait 実装の数");
        assert!(impls[0].contains("fmt::Debug"));
    }
}

// 走査器の陽性対照: 合成の入力で作る箇所・公開関数を数えられる。
#[test]
fn scanner_positive_control() {
    let name = ["Fake", "Mark"].concat();
    let synthetic = [
        format!("pub struct {name} {{\n    _private: (),\n}}\n"),
        format!("// {name} {{ _private: () }}\n"),
        format!("pub fn make() -> {name} {{\n    {name} {{ _private: () }}\n}}\n"),
        format!("pub(crate) fn inner(\n    a: u8,\n) -> Result<{name}, ()> {{\n    todo!()\n}}\n"),
        "#[cfg(test)]\nmod t {}\n".to_string(),
    ]
    .concat();
    let prod = production(&synthetic);
    assert_eq!(literal_sites(prod, &name), 1);
    // 複数行の構造体式・`Self { _private }`・公開定数・`const fn` を検出できる。
    let multi = format!("pub const BYPASS: {name} = {name} {{\n    _private: (),\n}};\n");
    assert_eq!(literal_sites(&multi, &name), 1);
    let inherent = format!(
        "impl {name} {{\n    pub fn forge() -> Self {{\n        Self {{ _private: () }}\n    }}\n}}\n"
    );
    assert_eq!(compact(&inherent).matches("Self{_private").count(), 1);
    assert_eq!(literal_sites(&inherent, &name), 1);
    let cf = fn_signatures("pub const fn mk() -> Fake {\n}\n");
    assert_eq!(cf.len(), 1);
    assert_eq!(cf[0].1, "mk");
    let sigs = fn_signatures(prod);
    assert_eq!(returning(&sigs, "pub", &name), set(&["make"]));
    assert_eq!(returning(&sigs, "pub(crate)", &name), set(&["inner"]));
}

// 負例: 限定公開（`pub(super)`・`pub(in ..)`）で印を返す関数は `pub(restricted)` として拾われる。
#[test]
fn restricted_entry_points_are_detected() {
    let src = "pub(super) fn a() -> Fake {\n}\npub(in crate::x) fn b() -> Fake {\n}\n";
    let sigs = fn_signatures(src);
    assert_eq!(
        returning(&sigs, "pub(restricted)", "Fake"),
        set(&["a", "b"])
    );
}

// 負例: `const fn` の後ろに印の型の const が並んでも見逃さない。
#[test]
#[should_panic(expected = "印の型の const・static")]
fn const_scan_sees_const_after_const_fn() {
    let norm = "const fn f() -> u8 { 0 } pub const BYPASS: InviteStartAccepted = x";
    scan_consts(norm);
}

/// autoref の特殊化: 境界を満たすときだけ `Yes` が選ばれる。
macro_rules! has_trait {
    ($t:ty, $tr:path) => {{
        struct W<T>(PhantomData<T>);
        #[allow(dead_code)]
        trait Yes {
            fn has(&self) -> bool {
                true
            }
        }
        impl<T: $tr> Yes for W<T> {}
        #[allow(dead_code)]
        trait No {
            fn has(&self) -> bool {
                false
            }
        }
        impl<T> No for &W<T> {}
        (&W::<$t>(PhantomData)).has()
    }};
}

// LIFE-4: 印は複製・既定値で得られない。陽性対照として InviteInvalid は Clone・Copy を持つ。
#[test]
fn markers_cannot_be_duplicated_or_defaulted() {
    // probe 自体の対照: 持つ型で true、持たない型で false の両方が出る。
    assert!(has_trait!(String, Clone));
    assert!(!has_trait!(String, Copy));
    assert!(has_trait!(u8, Copy));
    assert!(has_trait!(InviteInvalid, Clone));
    assert!(has_trait!(InviteInvalid, Copy));
    assert!(!has_trait!(InviteInvalid, Default));
    assert!(!has_trait!(InviteStartAccepted, Clone));
    assert!(!has_trait!(InviteStartAccepted, Copy));
    assert!(!has_trait!(InviteStartAccepted, Default));
    assert!(!has_trait!(InviteValueChecked, Clone));
    assert!(!has_trait!(InviteValueChecked, Copy));
    assert!(!has_trait!(InviteValueChecked, Default));
}

/// 前段の固定の答えを返す試験用の口（`HOST-26`）。
struct FixedGate(AttemptDecision);

impl AttemptGate for FixedGate {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        self.0
    }
}

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

// 総称の async fn は fn ポインタにできないので、同じ署名の関数から呼んで引数と戻り値の型を固定する。
async fn pinned_check<G: AttemptGate + ?Sized>(
    gate: &G,
    presented: Option<&SecretString>,
    format: &InviteValueFormat,
) -> Result<InviteValueChecked, InviteInvalid> {
    check_invite_value(gate, presented, format).await
}

// LIFE-4・HOST-26: 開始には形の検査の印が、形の検査には前段の口と招待の値が要ることを署名で固定する。
#[test]
fn signatures_are_pinned() {
    let _: fn(
        InviteValueChecked,
        &InviteRecord,
        i64,
    ) -> Result<InviteStartAccepted, InviteInvalid> = decide_invite_start;
    let format = InviteValueFormat::new(16, 64).unwrap();
    let v = value(0);
    // 陽性対照: 同じ値と書式は、許可の口では通る。
    let allow = FixedGate(AttemptDecision::Allow);
    assert!(run(pinned_check(&allow, Some(&v), &format)).is_ok());
    // 書式の通る値でも拒否になるので、拒否の理由は口である。
    let deny = FixedGate(AttemptDecision::Deny);
    assert!(run(pinned_check(&deny, Some(&v), &format)).is_err());
}

// ---- 〔モック〕: 本人・credential の作成の口の模擬（受け入れ条件 2） ----
// TODO(TASK-247): 本物の登録の完了（本人の作成・最初の credential）ができたら、この模擬を実物の契約テストに置き換える（#6264 の Invitation::redeem も参照）

#[derive(Default)]
struct FakeRegistry {
    users: usize,
    passkeys: usize,
}

impl FakeRegistry {
    /// 開始の印を値で受ける。印なしでは呼べない。
    fn create(&mut self, _accepted: InviteStartAccepted) {
        self.users += 1;
        self.passkeys += 1;
    }

    fn register(
        &mut self,
        gate: &FixedGate,
        value: Option<&SecretString>,
        record: &InviteRecord,
        now: i64,
    ) -> Result<(), InviteInvalid> {
        let format = InviteValueFormat::new(16, 64).unwrap();
        let checked = run(check_invite_value(gate, value, &format))?;
        let accepted = decide_invite_start(checked, record, now)?;
        self.create(accepted);
        Ok(())
    }
}

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// SECR-23: 固定の秘密値らしい文字列を置かず、実行時に組み立てる。
fn value(i: usize) -> SecretString {
    let len = 16 + (i % 40);
    SecretString::new(
        (0..len)
            .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
            .collect::<String>(),
    )
}

fn found(state: InviteUseState, exp: i64) -> InviteRecord {
    InviteRecord::Found(InviteRecordView::new(exp, state))
}

// LIFE-4・AUDB-16: 招待なし・不正な招待では本人も passkey も作られない。
#[test]
fn rejected_invites_create_nothing() {
    let mut reg = FakeRegistry::default();
    let now = 1_000_000_i64;
    let allow = FixedGate(AttemptDecision::Allow);
    for i in 0..100 {
        let v = value(i);
        let unused = found(InviteUseState::Unused, now + 1000);
        let _ = reg.register(&allow, None, &unused, now);
        let _ = reg.register(&allow, Some(&v), &InviteRecord::NotFound, now);
        let bad = SecretString::new("+".repeat(16 + i % 20));
        let _ = reg.register(&allow, Some(&bad), &unused, now);
        let _ = reg.register(
            &allow,
            Some(&v),
            &found(InviteUseState::Consumed, now + 1000),
            now,
        );
        let _ = reg.register(
            &allow,
            Some(&v),
            &found(InviteUseState::Revoked, now + 1000),
            now,
        );
        let _ = reg.register(&allow, Some(&v), &found(InviteUseState::Unused, now), now);
        let _ = reg.register(
            &allow,
            Some(&v),
            &found(InviteUseState::Unused, now - 1),
            now,
        );
    }
    assert_eq!(reg.users, 0);
    assert_eq!(reg.passkeys, 0);
}

// 陽性対照: 有効な招待ではちょうど 100 件作られる（常に 0 の実装では通らない）。
#[test]
fn valid_invites_create_exactly_once_each() {
    let mut reg = FakeRegistry::default();
    let now = 1_000_000_i64;
    for i in 0..100 {
        let v = value(i);
        let allow = FixedGate(AttemptDecision::Allow);
        let unused = found(InviteUseState::Unused, now + 1);
        assert!(reg.register(&allow, Some(&v), &unused, now).is_ok());
    }
    assert_eq!(reg.users, 100);
    assert_eq!(reg.passkeys, 100);
}

// HOST-26: 前段が拒否なら、有効な招待 100 件でも本人も passkey も作られない（陽性対照は上の試験）。
#[test]
fn denied_attempts_create_nothing() {
    let mut reg = FakeRegistry::default();
    let now = 1_000_000_i64;
    let deny = FixedGate(AttemptDecision::Deny);
    for i in 0..100 {
        let v = value(i);
        let unused = found(InviteUseState::Unused, now + 1);
        assert!(reg.register(&deny, Some(&v), &unused, now).is_err());
    }
    assert_eq!(reg.users, 0);
    assert_eq!(reg.passkeys, 0);
}
