//! 壊した実装を差し込む枠（AUDB-2・AUDB-4・AUDB-6・LIB-13・DPOL-31）。
//!
//! 正しい実装（対照）と壊した実装に同じ契約テストを流し、壊した側で狙いのケースが不合格になれば検知とする。
//! 領域ごとの壊した実装は各領域の TASK が足し、全数の検知は TASK-627 で確かめる。
//! 不合格の理由にはケースの id と固定の文言だけを入れる（SECR-23〜27）。

use fandhe_auth_db_tests::runner::{Case, TableRun, run_cases};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// 壊し方の形（AUDB-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// 1 つの操作（消費・put）を「読んでから無条件に書く」2 操作に分ける。
    SplitReadThenWrite,
    /// ミリ秒の時刻の書き込みを秒に丸める（AUDB-36。変異 M21-2）。
    RoundsMillisToSeconds,
    /// 延長を「行を読み、期限を延ばした行全体を書き戻す」形にする（AUDB-21・AUDB-3）。
    RewritesWholeRow,
    /// 複数の文を別々の自動 commit にする。
    SeparateAutocommit,
    /// 遷移の条件付き更新から前の状態の条件を外す（AUDB-13）。
    DropsStateCondition,
    /// 照合の後の消費の更新から未消費の条件を外す（AUDB-12。認可コードの交換の文の M3-1・AUDB-10 にも使う）。
    DropsUnconsumedCondition,
    /// 期限の比較をちょうどでも有効（`<=`）にする（AUDB-9・AUDB-16）。
    InclusiveExpiry,
    /// 退役を行の物理削除にする（AUDB-24）。
    DeletesRetiredRow,
    /// 方式ごとの有効な鍵の部分一意索引を外す（AUDB-24）。
    DropsActiveIndex,
    /// 取り出しから行ロックと貸出を外し、未完了の先頭を読むだけにする（AUDB-22）。
    DropsLease,
    /// 貸出の期限が切れた行を再び取り出さない（AUDB-22）。
    SkipsExpiredReclaim,
    /// 要求 ID の一意制約と再試行の前の照会を外し、切断の後に同じ発行を再実行する（AUDB-28）。
    DropsRequestIdUniqueness,
    /// 接続の無効化でセッションは失効させ、系譜の資格情報を失効させない（AUDB-78。変異 A-C1）。
    SkipsLineageRevocation,
    /// `put` が保存のときに 1 項目を固定の値へ置き換えて落とす（AUDB-83）。
    DropsField,
    /// `list` が保存済みの登録の一部を返さない（AUDB-83）。
    DropsListedEntries,
    /// 再提示を拒否するが、最初の交換の発行物を失効させない（AUDB-10）。
    SkipsReplayRevocation,
    /// セッションの有効性の確認を交換の文から外し、前の別の読みにする（AUDB-11）。
    SeparateSessionRead,
    /// 署名カウンタの更新が WebAuthn の state を消費済みにする（AUDB-9・AUDB-45）。
    TouchesWebauthnState,
    /// 失敗の監査を業務の単位に相乗りさせ、業務の巻き戻しで一緒に消える形にする（AUDB-26。変異 M23-1）。
    AuditJoinsBusinessUnit,
    /// 一度だけの消費の条件を外し、プロセスの中のロックだけで守る（AUDB-15。変異 M7-1）。
    ProcessLocalLockOnly,
    /// 期限の比較で、渡した時刻の代わりに保存側の現在時刻を使う（AUDB-16。変異 M8-1）。
    UsesStoreClock,
    /// 別の本人に連結済みの鍵を新しい本人へ付け替える（IDLK-2・AUDB-74）。
    ReassignsLink,
    /// 連結の一意（鍵・（本人, 接続 ID）・同じ本人の同じ鍵）の条件を外し、行を重ねる（IDLK-2・IDLK-3・AUDB-74）。
    DropsLinkUniqueness,
    /// 登録状態を保存した状態でなく、credential の件数から導く（IDLK-21・IDLK-25）。
    DerivesFromCredentialCount,
    /// 最後の 1 件の失効で登録状態を未登録へ戻す（IDLK-25）。
    RevertsOnLastRevocation,
    /// credential の登録で登録状態を更新しない（IDLK-21）。
    SkipsEnrollmentUpdate,
    /// 記録の無い本人を未登録と読む（IDLK-21）。
    ReadsUnknownAsNotEnrolled,
    /// 解除が残る認証手段の判定を外す（IDLK-8。変異 m74u-skips-last-method）。
    SkipsLastMethodCheck,
    /// 解除の残る認証手段の数え方に、無効化した接続の連結も含める（IDLK-8・IDLK-10）。
    CountsInactiveConnection,
    /// 解除の残る認証手段の数え方に、失効した passkey も含める（IDLK-8）。
    CountsRevokedPasskey,
    /// 解除の残る認証手段を本人で絞らずに数える（IDLK-8）。
    CountsOtherPrincipals,
    /// 解除の残る認証手段の数え方に、有効と確認していない接続の連結も含める（IDLK-8）。
    CountsUnconfirmedConnection,
    /// 解除の排他区間の再判定が、接続の有効を見ずに残る行を数える（IDLK-8・IDLK-20）。
    RecheckCountsInactive,
    /// 解除が競合を検知すると、残る手段を数え直さずに拒否する（IDLK-8・IDLK-20）。
    RejectsOnConflict,
    /// 解除が本人を見ず、鍵だけで行を消す（THRT-25・AUDB-74）。
    UnlinksByKeyOnly,
    /// 連結が本人の有効を見ない（AUDB-74）。
    SkipsPrincipalCheck,
    /// 引き当てが無効な本人の連結を隠し、連結なしと答える（IDLK-11）。
    HidesInactivePrincipalLink,
    /// 引き当てが、答えた後に無効な本人の連結の行を消す（IDLK-2・IDLK-11）。
    DropsLinkAfterLookup,
    /// 連結済みの一覧（要約）にほかの本人の行を混ぜる（IDLK-18）。
    ListsOtherPrincipals,
    /// 連結済みの一覧（要約）の接続 ID の欄に外部の subject を載せる（IDLK-18）。
    ExposesSubjectInList,
    /// 拒否された消費でも登録状態を登録済みにする（AUDB-79）。
    UpdatesEnrollmentUnconditionally,
    /// 再発行で旧い許可を取り消さず、有効な許可が複数残る（AUDB-79）。
    KeepsOldGrantOnReissue,
    /// 許可の読み取りが `sid` の結び付きを見ない（AUDB-79）。
    FindIgnoresBinding,
    /// 入れ替えで新しい行の発行の記録を書かない（SESS-10・AUDB-2）。
    SkipsIssuanceRecord,
    /// 入れ替えで必須の 2 種別より多い記録を持つ要求を拒否する（HOST-11・AUDB-2）。
    RejectsExtraRecord,
    /// 値なしの `auth_time` を、入れ替えで旧い行の時刻や作成時刻で埋める（IDLK-24）。
    FillsAbsentAuthTime,
    /// 組ごとの一意の制約を外し、有無の確認と追加の間に割り込める形にする（AUDB-72・AUDB-2）。
    DropsPairUniqueness,
    /// 保存済みの組で、保存値でなく呼び出し元の候補を返す（AUDB-72）。
    ReturnsOwnCandidate,
    /// 保存済みの組の値を呼び出し元の候補で上書きする（AUDB-72）。
    OverwritesFirstValue,
    /// 再利用の検知で、持ち主の登録を失効させない（AUDB-55）。
    SkipsRegistrationRevocation,
    /// 再利用の検知で、同じ登録の別の系列を失効させない（AUDB-55）。
    SkipsSiblingLineages,
    /// 失効済みの再提示で、通知を重ねて書く（AUDB-55）。
    RepeatsNotice,
    /// 持ち主の無い系列の再利用で、ほかの登録まで失効させる（AUDB-55）。
    RevokesOtherRegistrations,
    /// 系列が失効済みなら、登録を見ずに返す（AUDB-55）。
    SkipsRegistrationWhenLineageRevoked,
    /// 変更の記録を、操作の成否を決める前に別の単位で確定する（AUDB-74）。
    RecordsOutsideUnit,
    /// 追記のときに追記済みの記録を書き換える（AUDB-68）。
    RewritesAppendedRecord,
    /// 保存しない追記を成功にする（AUDB-68）。
    AcksWithoutAppend,
    /// 適用済みの番号に台帳の最後の番号を返し、台帳の先行を隠す（AUDB-68）。
    HidesLedgerAhead,
    /// 再適用が一部の種類を適用せず、飛ばしたとも返さない（AUDB-68）。
    OmitsRecordSilently,
    /// 削除・復旧の完了が別の本人の状態も変える（AUDB-68）。
    ChangesOtherPrincipals,
    /// 再適用が対象の ID を切り詰める（AUDB-68）。
    TruncatesTargetId,
    /// 適用済みの記録を番号を比べずに適用し直す（AUDB-68）。
    ReappliesAppliedRecord,
    /// 再適用で適用済みの番号が戻る（AUDB-68）。
    MovesAppliedBack,
    /// 再適用が actor の判定を外すか、一部の種類にだけ掛ける（AUDB-68・ORST-13）。
    SkipsActorCheck,
    /// 飛ばした記録の番号を報告に入れない（AUDB-68・ORST-13）。
    HidesSkippedRecord,
    /// 適用済みの番号が未適用の記録を越える（AUDB-68・ORST-13）。
    AdvancesPastUnapplied,
    /// 飛ばしたと返す記録の効果を適用する（AUDB-68・ORST-13）。
    AppliesSkippedRecord,
    /// 読むときに actor の欠けを人の actor で埋める（AUDB-68・ORST-13）。
    FillsMissingActor,
    /// 記録を添えた操作が適用済みの番号を進めない（AUDB-68）。
    SkipsAppliedNumber,
    /// 拒否した操作が番号を動かすか行を残す（AUDB-68）。
    RecordsRefusedOperation,
    /// 番号は進めるが、操作の効果を落とす（AUDB-68）。
    SkipsOperationEffect,
    /// 再適用が停止・削除・失効を古い状態へ戻す（AUDB-68・ORST-5）。
    RevertsStoppedState,
    /// 再適用が失効・退役の時刻を書き直す（AUDB-68）。
    RewritesEffectTime,
    /// 再適用が記録の無い対象まで変える（AUDB-68）。
    ChangesUnrecordedTarget,
    /// 連結の鍵の 1 要素を、空白・Unicode の表記を畳んで比べる（IDLK-1・AUDB-74）。
    FoldsLinkKey,
    /// 完全一致の行が無いと、表記を畳んで引く（IDLK-1・AUDB-74）。
    FallsBackToFoldedKey,
    /// 連結の鍵の 3 要素を 1 つの文字列につなげて比べる（IDLK-1・AUDB-74）。
    ConcatenatesLinkKey,
    /// 解除だけが、鍵の表記を畳んで行を探す（IDLK-1・AUDB-74）。
    FoldsUnlinkKey,
    /// 解除が、表記だけ違う同じ本人の行も一緒に消す（IDLK-1・AUDB-74）。
    UnlinkRemovesFoldedSiblings,
    /// 置き換えで古い内容の一部か全部を残す（AUDB-83）。
    KeepsStaleField,
    /// 置き換えを欄ごとの別々の書き込みにする（AUDB-83）。
    SplitFieldWrites,
    /// 違う ID を同じ接続とみなす（AUDB-83）。
    ConfusesIds,
    /// 拒否と返しながら保存を変える（AUDB-83）。
    RejectsButWrites,
}

/// 壊した実装の記述。`targets` はこの変異を捕まえるべきケースの id（AUDB-4）。
#[derive(Debug, Clone, Copy)]
pub struct Mutant {
    pub id: &'static str,
    pub shape: Shape,
    pub targets: &'static [&'static str],
}

/// 検知の判定。合格を表す bool は置かない（AUDB-6）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection {
    /// 対照は全て合格し、狙いのケースのどれかが不合格になった。
    Detected { failed: Vec<&'static str> },
    /// 狙いのケースが全て合格した。ほかのケースだけが落ちた場合も含む。
    Undetected { failed: Vec<&'static str> },
    /// 流した件数が 0。実測なしで、検知と読まない。
    NoCases,
    /// 対照が不合格。表が壊れているので、検知と読まない。
    BaselineFailed { failed: Vec<&'static str> },
    /// 2 つの報告のケース id の並びが違う、狙いが空、または狙いが表に無い。
    Mismatched,
}

fn failed_ids(report: &TableRun) -> Vec<&'static str> {
    report
        .outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

/// 対照と変異の報告から検知を判定する。
pub fn assess(baseline: &TableRun, mutant: &TableRun, targets: &[&str]) -> Detection {
    if baseline.executed() == 0 || mutant.executed() == 0 {
        return Detection::NoCases;
    }
    let same_ids = baseline.executed() == mutant.executed()
        && baseline
            .outcomes()
            .iter()
            .zip(mutant.outcomes())
            .all(|(a, b)| a.id() == b.id());
    let targets_known = !targets.is_empty()
        && targets
            .iter()
            .all(|t| baseline.outcomes().iter().any(|o| o.id() == *t));
    if !same_ids || !targets_known {
        return Detection::Mismatched;
    }
    let base_failed = failed_ids(baseline);
    if !base_failed.is_empty() {
        return Detection::BaselineFailed {
            failed: base_failed,
        };
    }
    let failed = failed_ids(mutant);
    if failed.iter().any(|id| targets.contains(id)) {
        Detection::Detected { failed }
    } else {
        Detection::Undetected { failed }
    }
}

/// 対照と変異に同じ契約テストを流して判定する。差し替えは factory で行い、ケースごとに新しく作る。
pub async fn run_mutant<B, M>(
    baseline: (&'static str, impl Fn() -> B, &[Case<B>]),
    mutant: (&Mutant, impl Fn() -> M, &[Case<M>]),
) -> Detection {
    let base = run_cases(baseline.0, baseline.1, baseline.2).await;
    let mutated = run_cases(mutant.0.id, mutant.1, mutant.2).await;
    assess(&base, &mutated, mutant.0.targets)
}

/// 同じ変異の検知を見る複数の試験で実行を分け合う（#8260）。変異の ID ごとに 1 回だけ流す。
/// 同じ ID には同じ壊した実装と同じ表を渡すこと。対照を変異の側に差す試験には使わない。
pub struct SharedDetections(Mutex<BTreeMap<&'static str, Shared>>);

/// 分け合う 1 件。形と狙いは、同じ ID の別の変異を取り違えないための照合に使う。
struct Shared {
    shape: Shape,
    targets: &'static [&'static str],
    result: Arc<OnceLock<Detection>>,
}

impl SharedDetections {
    pub const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// `m` の結果を返す。初めての ID は `run` を呼ぶ。別の ID の実行は待たせない。
    ///
    /// # Panics
    /// 同じ ID で、形か狙いの違う変異を渡したとき。
    pub fn get(&self, m: &Mutant, run: impl FnOnce() -> Detection) -> Detection {
        let (same, cell) = {
            let mut runs = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let shared = runs.entry(m.id).or_insert_with(|| Shared {
                shape: m.shape,
                targets: m.targets,
                result: Arc::default(),
            });
            let same = shared.shape == m.shape && shared.targets == m.targets;
            (same, Arc::clone(&shared.result))
        };
        assert!(same, "{}: one ID is used for two mutants", m.id);
        cell.get_or_init(run).clone()
    }
}

/// 検知の結果を 1 行で出す（`--nocapture` で読む）。出すのは変異の ID・形・ケース id だけ（SECR-23〜27）。
pub fn report_line(mutant: &Mutant, detection: &Detection) {
    println!(
        "mutant={} shape={:?} result={detection:?}",
        mutant.id, mutant.shape
    );
}

/// 変異ごとの結果の一覧。流した件数と未検知の件数を別々に返し、0 件は実測なしとして読む。
#[derive(Debug, Default)]
pub struct MutationSummary {
    pub results: Vec<(&'static str, Shape, Detection)>,
}

impl MutationSummary {
    pub fn push(&mut self, mutant: &Mutant, detection: Detection) {
        report_line(mutant, &detection);
        self.results.push((mutant.id, mutant.shape, detection));
    }

    /// 流した変異の件数。
    pub fn executed(&self) -> usize {
        self.results.len()
    }

    /// 検知できなかった件数（`Detected` 以外の全て）。
    pub fn undetected(&self) -> usize {
        self.results
            .iter()
            .filter(|(_, _, d)| !matches!(d, Detection::Detected { .. }))
            .count()
    }
}
