//! 墓標の台帳と復元の世代の型と、操作の固定の列挙の確認（AUDB-68・ORST-1。名前は仮称で人の確認待ち）。
//!
//! 走査は `src/db_contract.rs` と `src/db_contract/*.rs` の `//` の行と末尾の試験 module を除いた部分の文字列の照合で、
//! マクロ生成は見えない。対象が 0 件・見出しが無い形は失敗にする。
//! 〔仮想〕の確認で、AUDB-68 を確定にせず（ACPT-7・CG-2）、人のセキュリティレビュー（TASK-83）の代わりにならない。

use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerApplyError, LedgerChange, LedgerEntryError, LedgerEntryKind,
    LedgerHead, LedgerId, LedgerOperatorId, LedgerPage, LedgerReapplyBatch, LedgerReapplyReport,
    LedgerReceipt, LedgerRecord, LedgerSeq, LedgerTarget, LedgerWriterId, NewLedgerEntry,
    PrincipalId, RestoreGeneration, SigningKeyId, StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::fs;
use std::future::Future;
use std::num::NonZeroU32;
use std::task::{Context, Poll, Waker};

const LEDGER_FILE: &str = "tombstone_ledger.rs";
const GENERATION_FILE: &str = "generation.rs";
const GENERATION_OPS: [&str; 2] = ["current_generation", "advance_generation"];
const APPLIED_GENERATION_OPS: [&str; 1] = ["applied_generation"];
const LEDGER_OPS: [&str; 3] = [
    "append_ledger_entry",
    "ledger_head",
    "read_ledger_records_after",
];
const APPLICATION_OPS: [&str; 8] = [
    "register_ledger_id",
    "registered_ledger_id",
    "applied_ledger_seq",
    "reapply_ledger_records",
    "apply_ledger_mark",
    "settle_ledger_gaps",
    "confirmed_ledger_seq",
    "advance_confirmed_ledger_seq",
];
const MUTATION_WORDS: [&str; 8] = [
    "update",
    "delete",
    "remove",
    "purge",
    "set",
    "put",
    "overwrite",
    "truncate",
];
// 台帳へ書く・番号を採ることを名前にする語（`ledger`・`tombstone` を含む `fn` に当てる）。
const WRITE_WORDS: [&str; 10] = [
    "append", "write", "record", "insert", "add", "push", "allocate", "reserve", "assign", "next",
];

#[test]
fn seq_starts_at_one_and_is_ordered() {
    for bad in [i64::MIN, -1, 0] {
        assert!(LedgerSeq::new(bad).is_none(), "{bad}");
    }
    let one = LedgerSeq::new(1).unwrap();
    let max = LedgerSeq::new(i64::MAX).unwrap();
    assert_eq!((one.get(), max.get()), (1, i64::MAX));
    assert!(one < max);
}

/// 渡された記録をそのまま返す台帳。
struct Rows(Vec<LedgerRecord>);

impl TombstoneLedger for Rows {
    async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerReceipt, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn read_ledger_records_after(
        &self,
        _: Option<LedgerSeq>,
        _: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        Ok(LedgerPage::new(LedgerId::new([1; 16]), self.0.clone()))
    }
}

/// [`Rows`] と同じ台帳の ID の記録。
fn row(change: LedgerChange, n: i64, actor: Option<LedgerActor>) -> LedgerRecord {
    let seq = LedgerSeq::new(n).unwrap();
    LedgerRecord::new(LedgerId::new([1; 16]), seq, change, actor, n, None)
}

/// 外からは台帳の読み取りを通して作る。
fn batch_of(records: Vec<LedgerRecord>) -> LedgerReapplyBatch {
    let limit = NonZeroU32::new(100).unwrap();
    let ledger = Rows(records);
    let mut future = std::pin::pin!(LedgerReapplyBatch::from_ledger(&ledger, None, limit));
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(batch) => batch.unwrap(),
        Poll::Pending => panic!("the ledger does not wait"),
    }
}

#[test]
fn batch_and_report_are_usable_from_outside() {
    assert!(batch_of(Vec::new()).records().is_empty());
    let seq = LedgerSeq::new(2).unwrap();
    let report = LedgerReapplyReport::new(Some(seq), vec![seq]);
    assert_eq!(report.applied_seq(), Some(seq));
    assert_eq!(report.skipped_without_actor(), [seq]);
    let off = ConnectionId::new("c1").unwrap();
    let on = ConnectionId::new("c2").unwrap();
    let report = report.with_connection_changes(vec![off.clone()], vec![on.clone()]);
    assert_eq!(report.connections_to_disable(), [off]);
    assert_eq!(report.connections_to_reenable(), [on]);
    assert_eq!(report.applied_seq(), Some(seq));
}

/// 対象の ID がある 10 種類の変更。
fn changes() -> Vec<LedgerChange> {
    let p = PrincipalId::new(vec![1]).unwrap();
    let c = CredentialId::new(vec![2]).unwrap();
    let k = SigningKeyId::new("k1".to_string()).unwrap();
    let n = ConnectionId::new("c1").unwrap();
    vec![
        LedgerChange::credential_removal(c.clone()),
        LedgerChange::recovery_credential_removal(c),
        LedgerChange::principal_suspension(p.clone()),
        LedgerChange::principal_reactivation(p.clone()),
        LedgerChange::principal_deletion(p.clone()),
        LedgerChange::principal_api_keys_revocation(p.clone()),
        LedgerChange::contact_change(p),
        LedgerChange::signing_key_retirement(k),
        LedgerChange::connection_disable(n.clone()),
        LedgerChange::connection_reenable(n),
    ]
}

#[test]
fn only_human_actors_can_build_a_new_entry() {
    let writer = LedgerWriterId::new([1; 16]);
    let humans = [
        LedgerActor::Principal(PrincipalId::new(vec![1]).unwrap()),
        LedgerActor::Operator(LedgerOperatorId::new(vec![2]).unwrap()),
    ];
    for change in changes() {
        for actor in &humans {
            let entry = NewLedgerEntry::new(change.clone(), actor.clone(), 5, writer).unwrap();
            assert_eq!(
                (entry.kind(), entry.target()),
                (change.kind(), change.target())
            );
            assert_eq!(entry.actor(), actor);
        }
        for actor in [LedgerActor::AutomaticMark, LedgerActor::AutomaticRecord] {
            let err = NewLedgerEntry::new(change.clone(), actor, 5, writer).unwrap_err();
            assert_eq!(err, LedgerEntryError::HumanActorRequired);
        }
    }
}

#[test]
fn stored_rows_can_be_rebuilt_from_outside() {
    let records: Vec<LedgerRecord> = changes()
        .into_iter()
        .zip(1..)
        .map(|(change, n)| row(change, n, None))
        .collect();
    let batch = batch_of(records);
    assert_eq!(batch.records().len(), 10);
    for r in batch.records() {
        assert_eq!((r.actor(), r.writer()), (None, None));
        assert!(!r.kind().accepts_actor(r.actor()));
    }
}

// 追記の結果と記録の組から作った記録は、台帳の ID・番号と、渡した内容を持つ（#8234）。
#[test]
fn audb68_record_from_a_receipt_keeps_the_ledger_and_the_entry() {
    let writer = LedgerWriterId::new([1; 16]);
    let actor = LedgerActor::Principal(PrincipalId::new(vec![1]).unwrap());
    let ledger = LedgerId::new([3; 16]);
    let seq = LedgerSeq::new(9).unwrap();
    for change in changes() {
        let entry = NewLedgerEntry::new(change.clone(), actor.clone(), 5, writer).unwrap();
        let record = LedgerRecord::from_entry(LedgerReceipt::new(ledger, seq), &entry);
        assert_eq!((record.ledger(), record.seq()), (ledger, seq));
        assert_eq!((record.change(), record.at_ms()), (&change, 5));
        assert_eq!(
            (record.actor(), record.writer()),
            (Some(&actor), Some(writer))
        );
    }
}

/// 適用の誤りの文は固定の英文で、互いに違う（#8234）。
#[test]
fn ledger_apply_error_messages_are_fixed_and_distinct() {
    let texts = [
        LedgerApplyError::DifferentLedger,
        LedgerApplyError::UnregisteredLedger,
        LedgerApplyError::Store(StoreError::Unknown),
    ]
    .map(|e| {
        let e: &dyn std::error::Error = &e;
        assert!(e.source().is_none());
        e.to_string()
    });
    assert_eq!(
        texts,
        [
            "ledger does not match the registered ledger",
            "no ledger is registered",
            "ledger application failed",
        ]
    );
}

#[test]
fn audb70_mark_is_built_refused_and_rebuilt_from_outside() {
    let writer = LedgerWriterId::new([1; 16]);
    let change = LedgerChange::automatic_mark();
    assert_eq!(change.target(), &LedgerTarget::NoTarget);
    let mark = LedgerActor::AutomaticMark;
    let entry = NewLedgerEntry::new(change.clone(), mark.clone(), 5, writer).unwrap();
    assert_eq!(
        (entry.kind(), entry.target()),
        (LedgerEntryKind::Mark, &LedgerTarget::NoTarget)
    );
    assert_eq!((entry.actor(), entry.at_ms()), (&mark, 5));
    assert_eq!(entry.writer(), writer);
    let err = NewLedgerEntry::new(change.clone(), LedgerActor::AutomaticRecord, 5, writer);
    assert_eq!(err, Err(LedgerEntryError::AutomaticMarkRequired));

    let records = vec![
        row(change.clone(), 1, Some(mark)),
        row(change.clone(), 2, None),
    ];
    let batch = batch_of(records);
    let accepted: Vec<bool> = batch
        .records()
        .iter()
        .map(|r| r.kind().accepts_actor(r.actor()))
        .collect();
    assert_eq!(accepted, [true, false]);
}

fn code(src: &str) -> String {
    let body = src.split("#[cfg(test)]\nmod ").next().unwrap_or("");
    body.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `fn` の名前と署名（`;` か `{` まで）。
fn fns(code: &str) -> Vec<(String, String)> {
    code.split("fn ")
        .skip(1)
        .filter_map(|rest| {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let sig = rest.split([';', '{']).next().unwrap_or("").to_string();
            (!name.is_empty()).then_some((name, sig))
        })
        .collect()
}

fn trait_body<'a>(code: &'a str, name: &str) -> Result<&'a str, String> {
    let head = format!("pub trait {name}: Send + Sync {{");
    let rest = code
        .split_once(&head)
        .ok_or(format!("見出しが無い {name}"))?
        .1;
    Ok(rest
        .split_once("\n}")
        .ok_or(format!("閉じが無い {name}"))?
        .0)
}

/// 違反は規則の番号で始まる文字列で返す。`files` は（ファイル名, 本文）。
fn check(files: &[(String, String)]) -> Result<(), String> {
    let ledger = files
        .iter()
        .find(|(f, _)| f == LEDGER_FILE)
        .map(|(_, s)| code(s))
        .ok_or("台帳のファイルが無い".to_string())?;

    let store = fns(trait_body(&ledger, "TombstoneLedger")?);
    let app = fns(trait_body(&ledger, "LedgerApplicationStore")?);
    let names = |v: &[(String, String)]| v.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    // L2: 更新・削除の語。列挙の一致（L1）より先に見て、理由を分ける。
    for (n, _) in &store {
        if n.split('_').any(|w| MUTATION_WORDS.contains(&w)) {
            return Err(format!("L2: 更新・削除の語 {n}"));
        }
    }
    if names(&store) != LEDGER_OPS || names(&app) != APPLICATION_OPS {
        return Err(format!(
            "L1: 操作の列挙が違う TombstoneLedger={:?} LedgerApplicationStore={:?}",
            names(&store),
            names(&app)
        ));
    }
    // L3: 契約の全体で、台帳へ書く・番号を採る別の口が無い（同じ名前の 2 つ目の宣言も数える）。
    let appends = files
        .iter()
        .flat_map(|(_, s)| fns(&code(s)))
        .filter(|(n, _)| n == LEDGER_OPS[0])
        .count();
    if appends != 1 {
        return Err(format!("L3: 追記の宣言が {appends} 個"));
    }
    for (f, s) in files {
        for (n, _) in fns(&code(s)) {
            let words: Vec<&str> = n.split('_').collect();
            let about_ledger = words.iter().any(|w| ["ledger", "tombstone"].contains(w));
            if about_ledger && n != LEDGER_OPS[0] && words.iter().any(|w| WRITE_WORDS.contains(w)) {
                return Err(format!("L3: 台帳へ書く別の口 {f}: {n}"));
            }
        }
    }
    // L4: 呼び出し元が番号を指定できない。
    let args = store[0].1.split("->").next().unwrap_or("");
    if args.contains("LedgerSeq") {
        return Err("L4: 追記の引数に番号".to_string());
    }
    Ok(())
}

fn sources() -> Vec<(String, String)> {
    let root = format!("{}/src", env!("CARGO_MANIFEST_DIR"));
    let mut paths = vec![format!("{root}/db_contract.rs")];
    for e in fs::read_dir(format!("{root}/db_contract")).expect("src/db_contract") {
        let p = e.expect("entry").path();
        assert!(p.is_file(), "下位ディレクトリは走査の対象外で、見落とす");
        paths.push(p.to_str().expect("path").to_string());
    }
    paths
        .iter()
        .map(|p| {
            let name = p.rsplit('/').next().unwrap_or(p).to_string();
            (name, fs::read_to_string(p).expect("read"))
        })
        .collect()
}

/// `file` の `from` を `to` に置き換えた合成の入力。
fn mutated_in(file: &str, from: &str, to: &str) -> Vec<(String, String)> {
    let mut files = sources();
    let target = files.iter_mut().find(|(f, _)| f == file).expect("file");
    assert!(target.1.contains(from), "置き換え元が無い {from}");
    target.1 = target.1.replace(from, to);
    files
}

fn mutated(from: &str, to: &str) -> Vec<(String, String)> {
    mutated_in(LEDGER_FILE, from, to)
}

/// `generation.rs` の 2 つの trait の操作名が固定の列挙と同じか（他の trait・ファイルは見ない）。
fn check_generation(files: &[(String, String)]) -> Result<(), String> {
    let src = files
        .iter()
        .find(|(f, _)| f == GENERATION_FILE)
        .map(|(_, s)| code(s))
        .ok_or("世代のファイルが無い".to_string())?;
    for (name, ops) in [
        ("GenerationStore", &GENERATION_OPS[..]),
        ("AppliedGenerationStore", &APPLIED_GENERATION_OPS[..]),
    ] {
        let found: Vec<String> = fns(trait_body(&src, name)?)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        if found != ops {
            return Err(format!("操作の列挙が違う {name}={found:?}"));
        }
    }
    Ok(())
}

#[test]
fn generation_starts_at_one_and_is_ordered() {
    for bad in [i64::MIN, -1, 0] {
        assert!(RestoreGeneration::new(bad).is_none(), "{bad}");
    }
    let one = RestoreGeneration::new(1).unwrap();
    let max = RestoreGeneration::new(i64::MAX).unwrap();
    assert_eq!((one.get(), max.get()), (1, i64::MAX));
    assert!(one < max);
}

#[test]
fn generation_ops_are_fixed() {
    check_generation(&sources()).unwrap();
}

#[test]
fn generation_scan_detects_violations() {
    for (head, extra, name) in [
        (
            "    fn advance_generation(",
            "lower_generation",
            "GenerationStore",
        ),
        (
            "    fn advance_generation(",
            "put_generation",
            "GenerationStore",
        ),
        (
            "    fn applied_generation(",
            "sync_applied_generation",
            "AppliedGenerationStore",
        ),
    ] {
        let files = mutated_in(
            GENERATION_FILE,
            head,
            &format!("    fn {extra}(&self);\n{head}"),
        );
        let reason = check_generation(&files).expect_err("違反を検出できない");
        assert!(reason.contains(extra) && reason.contains(name), "{reason}");
    }
    assert!(check_generation(&[]).is_err());
    let empty = (GENERATION_FILE.to_string(), "// nothing".to_string());
    assert!(check_generation(&[empty]).is_err());
}

fn violation(files: &[(String, String)]) -> String {
    check(files).expect_err("違反を検出できない")
}

#[test]
fn l1_l4_scan_passes_on_real_sources() {
    check(&sources()).unwrap();
}

#[test]
fn scan_detects_violations() {
    const HEAD: &str = "    fn ledger_head(";
    let extra = mutated(HEAD, &format!("    fn fourth(&self);\n{HEAD}"));
    assert!(violation(&extra).starts_with("L1"));

    const APP_HEAD: &str = "    fn applied_ledger_seq(";
    let app_extra = mutated(APP_HEAD, &format!("    fn extra(&self);\n{APP_HEAD}"));
    let reason = violation(&app_extra);
    assert!(
        reason.starts_with("L1") && reason.contains("extra"),
        "{reason}"
    );

    let upd = mutated(HEAD, &format!("    fn update_ledger_entry(&self);\n{HEAD}"));
    assert!(violation(&upd).starts_with("L2"));

    // 別のファイルに足した口（番号だけを採る・2 つ目の追記）。
    for bad in [
        "allocate_ledger_seq",
        "record_tombstone",
        "append_ledger_entry",
    ] {
        let mut files = sources();
        files.push(("other.rs".to_string(), format!("fn {bad}(&self);\n")));
        assert!(violation(&files).starts_with("L3"), "{bad}");
    }

    let seq_arg = mutated(
        "entry: &NewLedgerEntry,",
        "entry: &NewLedgerEntry,\n        seq: LedgerSeq,",
    );
    assert!(violation(&seq_arg).starts_with("L4"));

    assert!(check(&[]).is_err());
    assert!(check(&[(LEDGER_FILE.to_string(), "// nothing".to_string())]).is_err());
}

#[test]
fn comment_lines_are_skipped_but_code_is_not() {
    let after_cfg_item = "#[cfg(test)]\nfn helper() {}\nfn allocate_ledger_seq(&self);\n";
    assert_eq!(fns(&code(after_cfg_item)).len(), 2);
    let commented = "/// fn append_ledger_entry(&self);\n";
    assert!(fns(&code(commented)).is_empty());
    let real = "    fn append_ledger_entry(&self);\n";
    assert_eq!(fns(&code(real)).len(), 1);
}
