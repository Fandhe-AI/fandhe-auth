//! `PairwiseIdStore` の型と操作の固定の列挙の確認（AUDB-72・CLM-41。名前は仮称で人の確認待ち）。
//!
//! 走査は文字列の照合で、マクロ生成は見えない。対象が 0 件・見出しが無い形は失敗にする。
//! 〔仮想〕の確認で、AUDB-72 を確定にせず（ACPT-7・CG-2）、人のセキュリティレビュー（TASK-83）の代わりにならない。

use fandhe_auth_core::db_contract::*;

#[test]
fn sub_rejects_empty_and_non_visible_ascii() {
    for bad in ["", " ", "a b", "あ", "a\n", "a\u{7f}"] {
        assert!(PairwiseSub::new(bad.to_owned()).is_none(), "{bad:?}");
    }
    assert!(PairwiseSub::new("AbC-_.123".to_owned()).is_some());
}

#[test]
fn sid_limits_length_and_charset() {
    assert!(PairwiseSid::new(String::new()).is_none());
    assert!(PairwiseSid::new("a".repeat(65)).is_none());
    assert!(PairwiseSid::new("a".repeat(64)).is_some());
    assert!(PairwiseSid::new("abcdefghijklmnopqrstuv".to_owned()).is_some());
    assert!(PairwiseSid::new("a b".to_owned()).is_none());
}

#[test]
fn kinds_match_constructors() {
    assert!(PairwiseSector::from_registered_sector(String::new()).is_none());
    assert!(SidClientId::new(String::new()).is_none());
    let r = PairwiseSector::from_registered_sector("s".into()).unwrap();
    let d = PairwiseSector::client_id_deemed("s".into()).unwrap();
    assert_eq!(r.kind(), PairwiseSectorKind::Registered);
    assert_eq!(d.kind(), PairwiseSectorKind::ClientIdDeemed);
    assert!(r != d, "同じ文字列でも区分が違えば別の鍵");
    let s = SidLineage::session(SessionLineageId::new(vec![1]).unwrap());
    let a = SidLineage::agent_registration(AgentRegistrationId::new(vec![1]).unwrap());
    assert_eq!(s.kind(), SidLineageKind::Session);
    assert_eq!(a.kind(), SidLineageKind::AgentRegistration);
    assert_eq!(s.as_bytes(), a.as_bytes());
}

#[test]
fn debug_never_shows_values() {
    const V: &str = "zzmarker";
    let sector = PairwiseSector::from_registered_sector(V.into()).unwrap();
    let sub = PairwiseSub::new(V.into()).unwrap();
    let sid = PairwiseSid::new(V.into()).unwrap();
    let client = SidClientId::new(V.into()).unwrap();
    let lineage = SidLineage::session(SessionLineageId::new(V.as_bytes().to_vec()).unwrap());
    let skey = PairwiseSubKey::new(
        PrincipalId::new(V.as_bytes().to_vec()).unwrap(),
        sector.clone(),
    );
    let sidkey = PairwiseSidKey::new(lineage, client.clone());
    let sub_obt = ObtainedSub::new(sub.clone(), ObtainOutcome::Inserted);
    let sid_obt = ObtainedSid::new(sid.clone(), ObtainOutcome::AlreadyStored);
    let all = [
        format!("{sector:?}"),
        format!("{sub:?}"),
        format!("{sid:?}"),
        format!("{client:?}"),
        format!("{skey:?}"),
        format!("{sidkey:?}"),
        format!("{sub_obt:?}"),
        format!("{sid_obt:?}"),
    ];
    for s in all {
        assert!(!s.contains(V), "{s}");
    }
}

#[test]
fn obtained_returns_stored_value() {
    let o = ObtainedSub::new(
        PairwiseSub::new("x".into()).unwrap(),
        ObtainOutcome::AlreadyStored,
    );
    assert_eq!(o.outcome(), ObtainOutcome::AlreadyStored);
    assert_eq!(o.sub().as_str(), "x");
    assert_eq!(o.into_sub().as_str(), "x");
}

// ---- 操作の固定の列挙の走査（P1〜P3） ----

const ALLOWED_OPS: [&str; 4] = [
    "obtain_pairwise_sub",
    "find_pairwise_sub",
    "obtain_pairwise_sid",
    "find_pairwise_sid",
];
const MUTATION_WORDS: [&str; 13] = [
    "update",
    "delete",
    "remove",
    "replace",
    "overwrite",
    "rotate",
    "revoke",
    "purge",
    "clear",
    "upsert",
    "set",
    "put",
    "drop",
];
const REVERSE_TYPES: [&str; 5] = [
    "principalid",
    "sessionlineageid",
    "agentregistrationid",
    "sidlineage",
    "vec<",
];

fn code(src: &str) -> String {
    let mut out = String::new();
    for l in src.lines() {
        let t = l.trim();
        if t.starts_with("//") {
            continue;
        }
        out.push_str(t);
        out.push(' ');
    }
    out.to_lowercase()
}

/// trait 本体の `(fn 名, 戻り値の型)` の列。
fn ops(src: &str) -> Result<Vec<(String, String)>, String> {
    let s = code(src);
    let a = s
        .find("pub trait pairwiseidstore")
        .ok_or("trait の見出しが無い")?;
    let body = &s[a..];
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find("fn ") {
        let after = &rest[i + 3..];
        let name_end = after.find('(').ok_or("引数の開きが無い")?;
        let name = after[..name_end].trim().to_owned();
        let end = after.find(';').ok_or("終わりが無い")?;
        let ret = after[..end].split("->").nth(1).unwrap_or("").to_owned();
        out.push((name, ret));
        rest = &after[end..];
    }
    if out.is_empty() {
        return Err("対象が 0 件".into());
    }
    Ok(out)
}

fn check(src: &str) -> Result<(), String> {
    check_with(src, &ALLOWED_OPS)
}

fn check_with(src: &str, allowed: &[&str]) -> Result<(), String> {
    let o = ops(src)?;
    let names: Vec<&str> = o.iter().map(|(n, _)| n.as_str()).collect();
    if names != allowed {
        return Err(format!("P1: 操作の列挙が違う {names:?}"));
    }
    for (n, r) in &o {
        if n.split('_').any(|w| MUTATION_WORDS.contains(&w)) {
            return Err(format!("P2: 更新・削除の語 {n}"));
        }
        if n.starts_with("find_") && REVERSE_TYPES.iter().any(|t| r.contains(t)) {
            return Err(format!("P3: 逆引き・一覧の戻り値 {n}"));
        }
    }
    Ok(())
}

fn source() -> String {
    let p = format!(
        "{}/src/db_contract/pairwise_id.rs",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(p).expect("pairwise_id.rs")
}

#[test]
fn p1_p3_scan_passes_on_real_source() {
    check(&source()).unwrap();
}

#[test]
fn scan_detects_violations() {
    let base = source();
    let extra = base.replace(
        "    fn find_pairwise_sid(",
        "    fn fifth(&self) -> impl Future<Output = ()> + Send;\n    fn find_pairwise_sid(",
    );
    assert!(check(&extra).unwrap_err().starts_with("P1"));
    let upd = base.replace("find_pairwise_sub(", "update_pairwise_sub(");
    assert!(check(&upd).unwrap_err().starts_with("P1"));
    // 列挙を保ったまま更新の語に当てると P2 だけが働く。
    let allowed = [
        "obtain_pairwise_sub",
        "update_pairwise_sub",
        "obtain_pairwise_sid",
        "find_pairwise_sid",
    ];
    assert!(check_with(&upd, &allowed).unwrap_err().starts_with("P2"));
    let rev = base.replace(
        "Result<Option<PairwiseSub>, StoreError>> + Send;",
        "Result<Option<PrincipalId>, StoreError>> + Send;",
    );
    assert!(check(&rev).unwrap_err().starts_with("P3"));
    assert!(check("// nothing").is_err());
}
