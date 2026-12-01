//! 登録の開始の経路が `invite/start` の判定の 1 本だけであることの確認
//! （#412・`TASK-246` の 2/6。`LIFE-4`・`D-2026-10-15-23`・`THRT-25`・`AUDB-16`）。
//!
//! 読み方: 本体は HTTP の経路を持たない（`LIB-1`）。ここでの「登録の経路」は、本体の公開 API で
//! 登録の開始の印（`InviteStartAccepted`）と形の検査の印（`InviteValueChecked`）を得る道を指す。
//! 招待なしで印を得る道が 0 件であることを、ソースの走査（発見的）と型の確認（`Clone`・`Copy`・`Default` が無い）で確かめる。
//!
//! 範囲外: 本人（`users` の行）を作る経路の走査と CI は `TASK-249`（`LIFE-5`）、HTTP の経路は Hub の `ARUN-63`・`ARUN-64`、
//! 実物の登録の完了の契約テストは `TASK-247`。
//!
//! 限界: 走査は文字列の照合で、マクロが生成する構造体リテラルは見えない。行頭が `//` の行だけを読み飛ばす。
//! 欄 `_private` は非公開なので、印を構造体リテラルで作れるのは `invitation` module の中だけであり、
//! 数え上げは `invitation.rs` 1 ファイルで足りる。〔仮想〕の確認で、spec の「確定」ではない（`ACPT-7`）。
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::collections::BTreeSet;
use std::marker::PhantomData;

use fandhe_auth_core::invitation::{
    InviteInvalid, InviteRecord, InviteRecordView, InviteStartAccepted, InviteUseState,
    InviteValueChecked, InviteValueFormat, check_invite_value, decide_invite_start,
};
use fandhe_auth_secret::SecretString;

const SOURCE: &str = include_str!("../src/invitation.rs");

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

/// 型 `name` を構造体リテラルで作る箇所（定義の行を除く）の数。
fn literal_sites(src: &str, name: &str) -> usize {
    let lit = format!("{name} {{ _private");
    let def = format!("pub struct {name} {{");
    code_lines(src)
        .into_iter()
        .filter(|l| l.contains(&lit) && !l.contains(&def))
        .count()
}

/// `fn` の署名（`{` まで。複数行を連結）から (可視性, 名前, 戻り値の部分) を集める。
fn fn_signatures(src: &str) -> Vec<(String, String, String)> {
    let lines = code_lines(src);
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim_start();
        let vis = if t.starts_with("pub(crate) fn ") {
            Some(("pub(crate)", "pub(crate) fn "))
        } else if t.starts_with("pub fn ") {
            Some(("pub", "pub fn "))
        } else if t.starts_with("fn ") {
            Some(("private", "fn "))
        } else {
            None
        };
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
#[test]
fn marker_literals_have_exactly_one_site() {
    let prod = production(SOURCE);
    assert_eq!(literal_sites(prod, "InviteStartAccepted"), 1);
    assert_eq!(literal_sites(prod, "InviteValueChecked"), 1);
    assert_eq!(
        code_lines(prod)
            .iter()
            .filter(|l| l.contains("pub _private"))
            .count(),
        0
    );
}

// LIFE-4: 印を返す公開の入口は 1 本ずつ。crate 内の関数も 1 つずつ。
#[test]
fn entry_points_are_enumerated() {
    let sigs = fn_signatures(production(SOURCE));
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
        set(&["decide_reason"])
    );
    assert_eq!(
        returning(&sigs, "pub(crate)", "InviteValueChecked"),
        set(&["check_value_reason"])
    );
    assert!(returning(&sigs, "private", "InviteStartAccepted").is_empty());
    assert!(returning(&sigs, "private", "InviteValueChecked").is_empty());
}

// LIFE-4: 印に From・Default・Clone 等の trait 実装は無い（Debug だけ）。
#[test]
fn markers_have_only_debug_impl() {
    let prod = production(SOURCE);
    for name in ["InviteStartAccepted", "InviteValueChecked"] {
        let impls: Vec<&str> = code_lines(prod)
            .into_iter()
            .filter(|l| l.trim_start().starts_with("impl") && l.contains(&format!(" for {name}")))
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
    let sigs = fn_signatures(prod);
    assert_eq!(returning(&sigs, "pub", &name), set(&["make"]));
    assert_eq!(returning(&sigs, "pub(crate)", &name), set(&["inner"]));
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

// LIFE-4: 開始には形の検査の印が、形の検査には招待の値が要ることを署名で固定する。
#[test]
fn signatures_are_pinned() {
    let _: fn(
        InviteValueChecked,
        &InviteRecord,
        i64,
    ) -> Result<InviteStartAccepted, InviteInvalid> = decide_invite_start;
    let _: fn(
        Option<&SecretString>,
        &InviteValueFormat,
    ) -> Result<InviteValueChecked, InviteInvalid> = check_invite_value;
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
        value: Option<&SecretString>,
        record: &InviteRecord,
        now: i64,
    ) -> Result<(), InviteInvalid> {
        let format = InviteValueFormat::new(16, 64).unwrap();
        let checked = check_invite_value(value, &format)?;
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
    for i in 0..100 {
        let v = value(i);
        let unused = found(InviteUseState::Unused, now + 1000);
        let _ = reg.register(None, &unused, now);
        let _ = reg.register(Some(&v), &InviteRecord::NotFound, now);
        let bad = SecretString::new("+".repeat(16 + i % 20));
        let _ = reg.register(Some(&bad), &unused, now);
        let _ = reg.register(Some(&v), &found(InviteUseState::Consumed, now + 1000), now);
        let _ = reg.register(Some(&v), &found(InviteUseState::Revoked, now + 1000), now);
        let _ = reg.register(Some(&v), &found(InviteUseState::Unused, now), now);
        let _ = reg.register(Some(&v), &found(InviteUseState::Unused, now - 1), now);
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
        assert!(
            reg.register(Some(&v), &found(InviteUseState::Unused, now + 1), now)
                .is_ok()
        );
    }
    assert_eq!(reg.users, 100);
    assert_eq!(reg.passkeys, 100);
}
