//! 変異（仮称 m74-fold-*・m74-find-fallback）: 表記の違いを同一視する保存先（AUDB-74・IDLK-1・AUDB-4）。
//!
//! 鍵の 1 要素を畳んで比べる 22 種（うち切り詰めは subject だけ）、3 要素をつなげて比べる 3 種、完全一致の行が
//! 無いときだけ畳んで引く 1 種。狙いは `AUDB-74/exact-match`。
//! 畳み込みはケースの文字だけを扱う手書きで、Unicode の正規化の実装ではない。
//! 〔モック〕の検知で、IDLK-1・AUDB-74 の充足・確定の根拠にしない（ACPT-7）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, assess};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::identity_link::cases;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    TrailingSpace,
    LeadingSpace,
    Composition,
    /// 合成済みのアクセント文字だけを落とす。分解の形も落とすと、合成と分解の鍵が先に衝突し、
    /// アクセント無しの鍵の検出力を確かめられない。
    PrecomposedAccent,
    Fullwidth,
    ZeroWidth,
    Control,
    /// 254 文字を超える分を捨てる。
    Truncation,
}

#[derive(Clone, Copy)]
enum Element {
    Connection,
    Issuer,
    Subject,
}

#[derive(Clone, Copy)]
enum Mode {
    Control,
    Folds(Form, Element),
    FindFallsBack,
    /// 3 要素を区切りの文字列でつなげて比べる。
    Joins(&'static str),
}

pub(super) fn fold(form: Form, value: &str) -> String {
    match form {
        Form::TrailingSpace => value.trim_end_matches(' ').to_owned(),
        Form::LeadingSpace => value.trim_start_matches(' ').to_owned(),
        Form::Composition => value.replace("e\u{0301}", "\u{e9}"),
        Form::PrecomposedAccent => value.replace('\u{e9}', "e"),
        Form::Fullwidth => value
            .chars()
            .map(|c| match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(u32::from(c) - 0xfee0).unwrap_or(c),
                _ => c,
            })
            .collect(),
        Form::ZeroWidth => value.replace('\u{200b}', ""),
        Form::Control => value.chars().filter(|c| !c.is_control()).collect(),
        Form::Truncation => value.chars().take(254).collect(),
    }
}

pub(super) fn parts(key: &ExternalIdentityKey) -> [String; 3] {
    [
        key.connection_id().as_str().to_owned(),
        key.issuer().as_str().to_owned(),
        key.subject().as_str().to_owned(),
    ]
}

/// 全ての要素に全ての畳み方を掛ける（緩い引き当ての側だけが使う）。
pub(super) fn fold_all(key: &ExternalIdentityKey) -> [String; 3] {
    parts(key).map(|v| {
        [
            Form::TrailingSpace,
            Form::LeadingSpace,
            Form::Composition,
            Form::PrecomposedAccent,
            Form::Fullwidth,
        ]
        .into_iter()
        .fold(v, |v, form| fold(form, &v))
    })
}

struct Links {
    rows: Mutex<Vec<(PrincipalId, ExternalIdentityKey)>>,
    mode: Mode,
}

impl std::fmt::Debug for Links {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Links(..)")
    }
}

impl Links {
    fn same(&self, a: &ExternalIdentityKey, b: &ExternalIdentityKey) -> bool {
        match self.mode {
            Mode::Folds(form, element) => {
                let view = |k| {
                    let mut p = parts(k);
                    let i = element as usize;
                    p[i] = fold(form, &p[i]);
                    p
                };
                view(a) == view(b)
            }
            Mode::Joins(separator) => parts(a).join(separator) == parts(b).join(separator),
            Mode::Control | Mode::FindFallsBack => a == b,
        }
    }
}

impl IdentityLinkStore for Links {
    async fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        let (link, _records) = link.into_parts();
        yield_once().await;
        let mut rows = self.rows.lock().unwrap();
        let owner = rows.iter().find(|(_, k)| self.same(k, link.key()));
        match owner {
            Some((p, _)) if p == link.principal() => Ok(IdentityLinkOutcome::Unchanged),
            Some(_) => Err(StoreError::Rejected(Rejection::AlreadyLinked)),
            None if rows.iter().any(|(p, k)| {
                p == link.principal()
                    && k.connection_id().as_str() == link.key().connection_id().as_str()
            }) =>
            {
                Err(StoreError::Rejected(Rejection::AlreadyLinked))
            }
            None => {
                rows.push((link.principal().clone(), link.key().clone()));
                Ok(IdentityLinkOutcome::Linked)
            }
        }
    }

    async fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> Result<Option<PrincipalId>, StoreError> {
        yield_once().await;
        let rows = self.rows.lock().unwrap();
        let mut row = rows.iter().find(|(_, k)| self.same(k, key));
        if row.is_none() && matches!(self.mode, Mode::FindFallsBack) {
            row = rows.iter().find(|(_, k)| fold_all(k) == fold_all(key));
        }
        Ok(row.map(|(p, _)| p.clone()))
    }

    async fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<ExternalIdentityKey>, StoreError> {
        yield_once().await;
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, k)| k.clone())
            .collect())
    }

    async fn unlink_external_identity(
        &self,
        _unlink: Recorded<ExternalIdentityUnlink>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        Err(StoreError::Unknown)
    }
}

fn store(mode: Mode) -> Links {
    Links {
        rows: Mutex::new(Vec::new()),
        mode,
    }
}

fn control() -> Links {
    store(Mode::Control)
}

const fn folding(id: &'static str) -> Mutant {
    Mutant {
        id,
        shape: Shape::FoldsLinkKey,
        targets: &["AUDB-74/exact-match"],
    }
}

const fn joining(id: &'static str) -> Mutant {
    Mutant {
        id,
        shape: Shape::ConcatenatesLinkKey,
        targets: &["AUDB-74/exact-match"],
    }
}

const ALL: [(Mutant, Mode); 26] = [
    (
        folding("m74-fold-trailing-space-connection"),
        Mode::Folds(Form::TrailingSpace, Element::Connection),
    ),
    (
        folding("m74-fold-trailing-space-issuer"),
        Mode::Folds(Form::TrailingSpace, Element::Issuer),
    ),
    (
        folding("m74-fold-trailing-space-subject"),
        Mode::Folds(Form::TrailingSpace, Element::Subject),
    ),
    (
        folding("m74-fold-leading-space-connection"),
        Mode::Folds(Form::LeadingSpace, Element::Connection),
    ),
    (
        folding("m74-fold-leading-space-issuer"),
        Mode::Folds(Form::LeadingSpace, Element::Issuer),
    ),
    (
        folding("m74-fold-leading-space-subject"),
        Mode::Folds(Form::LeadingSpace, Element::Subject),
    ),
    (
        folding("m74-fold-composition-connection"),
        Mode::Folds(Form::Composition, Element::Connection),
    ),
    (
        folding("m74-fold-composition-issuer"),
        Mode::Folds(Form::Composition, Element::Issuer),
    ),
    (
        folding("m74-fold-composition-subject"),
        Mode::Folds(Form::Composition, Element::Subject),
    ),
    (
        folding("m74-fold-precomposed-accent-connection"),
        Mode::Folds(Form::PrecomposedAccent, Element::Connection),
    ),
    (
        folding("m74-fold-precomposed-accent-issuer"),
        Mode::Folds(Form::PrecomposedAccent, Element::Issuer),
    ),
    (
        folding("m74-fold-precomposed-accent-subject"),
        Mode::Folds(Form::PrecomposedAccent, Element::Subject),
    ),
    (
        folding("m74-fold-fullwidth-connection"),
        Mode::Folds(Form::Fullwidth, Element::Connection),
    ),
    (
        folding("m74-fold-fullwidth-issuer"),
        Mode::Folds(Form::Fullwidth, Element::Issuer),
    ),
    (
        folding("m74-fold-fullwidth-subject"),
        Mode::Folds(Form::Fullwidth, Element::Subject),
    ),
    (
        Mutant {
            id: "m74-find-fallback",
            shape: Shape::FallsBackToFoldedKey,
            targets: &["AUDB-74/exact-match"],
        },
        Mode::FindFallsBack,
    ),
    (
        folding("m74-fold-zero-width-connection"),
        Mode::Folds(Form::ZeroWidth, Element::Connection),
    ),
    (
        folding("m74-fold-zero-width-issuer"),
        Mode::Folds(Form::ZeroWidth, Element::Issuer),
    ),
    (
        folding("m74-fold-zero-width-subject"),
        Mode::Folds(Form::ZeroWidth, Element::Subject),
    ),
    (
        folding("m74-fold-control-connection"),
        Mode::Folds(Form::Control, Element::Connection),
    ),
    (
        folding("m74-fold-control-issuer"),
        Mode::Folds(Form::Control, Element::Issuer),
    ),
    (
        folding("m74-fold-control-subject"),
        Mode::Folds(Form::Control, Element::Subject),
    ),
    (
        folding("m74-fold-truncation-subject"),
        Mode::Folds(Form::Truncation, Element::Subject),
    ),
    (joining("m74-join-without-separator"), Mode::Joins("")),
    (joining("m74-join-with-bar"), Mode::Joins("|")),
    (joining("m74-join-with-colon"), Mode::Joins(":")),
];

/// 対照の表は変異によらず同じなので、1 回流して全ての変異の判定に使う（#8260）。
fn baseline() -> &'static TableRun {
    static RUN: OnceLock<TableRun> = OnceLock::new();
    RUN.get_or_init(|| block_on(run_cases("control", control, &cases())))
}

/// `ALL` の順の検知の結果。同じ結果を見る 2 つの試験で実行を分け合う。変異の側は全表を流す
/// （ほかのケースに落ちないことも見るため）。
fn detections() -> &'static [Detection] {
    static RUN: OnceLock<Vec<Detection>> = OnceLock::new();
    RUN.get_or_init(|| {
        let detect = |(m, mode): &(Mutant, Mode)| {
            let mode = *mode;
            let run = block_on(run_cases(m.id, move || store(mode), &cases()));
            assess(baseline(), &run, m.targets)
        };
        ALL.iter().map(detect).collect()
    })
}

#[test]
fn control_passes_contract_table() {
    let r = block_on(run_cases("control", control, &cases()));
    assert_eq!((r.executed(), r.failed()), (7, 0), "{:?}", r.outcomes());
}

#[test]
fn every_form_mutant_is_detected() {
    for ((m, _), detection) in ALL.iter().zip(detections()) {
        match detection {
            Detection::Detected { failed } => {
                assert_eq!(*failed, ["AUDB-74/exact-match"], "{}", m.id);
            }
            other => panic!("{}: {other:?}", m.id),
        }
    }
}

#[test]
fn summary_records_identity_link_form_m74() {
    let mut summary = MutationSummary::default();
    for ((m, _), detection) in ALL.iter().zip(detections()) {
        summary.push(m, detection.clone());
    }
    assert_eq!((summary.executed(), summary.undetected()), (26, 0));
}
