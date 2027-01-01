//! 墓標の台帳の契約テストに壊した実装を差し込む（TASK-617 8/8。AUDB-68・AUDB-2・AUDB-4・AUDB-6）。
//!
//! 壊した形は `ledger_store` の `Mode`。変異 ID は仮称で人の確認待ち（spec にこの領域の変異 ID は無い。
//! ACPT-7）。〔モック〕の検知で、充足・確定・組込み先の合格に数えない。狙いが `AUDB-70` の形は載せない
//! （`ledger_fake` が見る）。不合格の理由の語まで照合し、狙いと違う理由の不合格を検知に数えない。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, assess};
use super::ledger_store::{Fake, Mode};
use fandhe_auth_db_tests::contract::{
    ledger_application, ledger_backed, ledger_effects, ledger_raw_records, tombstone_ledger,
};
use fandhe_auth_db_tests::runner::{Case, TableRun, run_cases};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    Tombstone,
    Application,
    Backed,
    Effects,
    Reapplied,
    Raw,
}

const TABLES: [Table; 6] = [
    Table::Tombstone,
    Table::Application,
    Table::Backed,
    Table::Effects,
    Table::Reapplied,
    Table::Raw,
];

impl Table {
    fn cases(self) -> Vec<Case<Fake>> {
        match self {
            Self::Tombstone => tombstone_ledger::cases(),
            Self::Application => ledger_application::cases(),
            Self::Backed => ledger_backed::cases(),
            Self::Effects => ledger_backed::effects::effect_cases(),
            Self::Reapplied => ledger_effects::cases(),
            Self::Raw => ledger_raw_records::cases(),
        }
    }

    fn run(self, name: &'static str, mode: Mode) -> TableRun {
        block_on(run_cases(name, || Fake::new(mode), &self.cases()))
    }
}

/// `AUDB-68` の部分。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// 同時の追記・採番・追記済みの記録の不変。
    A,
    /// 追記の後で止まった状態と再適用での解消。
    C,
    /// 再適用を 2 回続けて・同時に出す。
    D,
    /// 人でない actor（再適用の時点と、足された記録の読み取り）。
    E,
    /// 記録を添えた操作と適用済みの番号。
    Applied,
}

/// 不合格になる全ケースと、理由に含まれる語（表の順）。
type Expected = &'static [(&'static str, &'static str)];

struct Row {
    part: Part,
    table: Table,
    mode: Mode,
    mutant: Mutant,
    expected: Expected,
}

const fn row(
    part: Part,
    table: Table,
    mode: Mode,
    (id, shape, targets): (&'static str, Shape, &'static [&'static str]),
    expected: Expected,
) -> Row {
    Row {
        part,
        table,
        mode,
        mutant: Mutant { id, shape, targets },
        expected,
    }
}

const READ_BACK: &str = "AUDB-68/append-read-back";
const CONCURRENT: &str = "AUDB-68/concurrent-append";
const NO_LATE: &str = "AUDB-68/no-late-record";
const REFUSED_ACTOR: &str = "AUDB-68/automatic-actor-refused";
const MARK_SEQ: &str = "AUDB-70/mark-seq-increases";
const IDS: &str = "AUDB-68/accepted-ids-reapply";
const AHEAD: &str = "AUDB-68/ledger-ahead-resolves";
const TWICE: &str = "AUDB-68/reapply-twice-changes-nothing";
const RACE: &str = "AUDB-68/concurrent-reapply-once";
const NOT_APPLIED: &str = "ORST-13/automatic-actor-not-applied";
const TAKES_MARKS: &str = "AUDB-70/reapply-takes-marks";
const RAW_READ: &str = "AUDB-68/raw-record-read-as-stored";
const RAW_APPLY: &str = "ORST-13/raw-record-not-applied";
const RAW_CONFIRM: &str = "AUDB-70/raw-record-keeps-difference";
const REMOVAL_APPLIED: &str = "AUDB-68/removal-advances-applied";
const REMOVAL_ACTING: &str = "AUDB-68/removal-refused-for-acting-session";
const RECOVERY_APPLIED: &str = "AUDB-68/recovery-advances-applied";
const REMOVAL_AHEAD: &str = "AUDB-68/removal-stops-before-unapplied";
const RECOVERY_AHEAD: &str = "AUDB-68/recovery-stops-before-unapplied";
const REMOVAL_REFUSED: &str = "AUDB-68/refused-removal-keeps-numbers";
const RECOVERY_REFUSED: &str = "AUDB-68/refused-recovery-keeps-numbers";
const REMOVAL_RACE: &str = "AUDB-70/removal-races-settle";
const RECOVERY_RACE: &str = "AUDB-70/recovery-races-settle";

const REMOVAL_SESSIONS: &str = "AUDB-68/removal-revokes-sessions";
const RECOVERY_SESSIONS: &str = "AUDB-68/recovery-revokes-sessions";
const REMOVAL_INTERRUPTED: &str = "AUDB-68/interrupted-removal-changes-nothing";
const RECOVERY_INTERRUPTED: &str = "AUDB-68/interrupted-recovery-changes-nothing";
const REVOKED_REMOVAL: &str = "AUDB-68/revoked-passkey-removal-revokes-sessions";
const REFUSED_CHANGES: &str = "AUDB-68/refused-operation-changes-nothing";

const CONNECTIONS: &str = "ORST-4/connection-in-one-list";
const MARK_ADVANCES: &str = "AUDB-70/mark-advances";
const MARK_WAITS: &str = "AUDB-70/mark-waits-for-unapplied";
const MARK_REFUSES: &str = "AUDB-70/mark-refuses-others";
const MARK_REPEAT: &str = "AUDB-70/mark-repeat-keeps-number";
const MARKS_CHANGE_NOTHING: &str = "AUDB-70/reapply-marks-changes-nothing";
const CONFIRM_EQUAL: &str = "AUDB-70/confirm-when-equal";
const CONFIRM_REFUSES: &str = "AUDB-70/confirm-refuses-difference";
const APPLY_KEEPS: &str = "AUDB-70/apply-keeps-confirmed";
const GAPS_SETTLED: &str = "AUDB-70/gaps-settled-after-confirmation";
const GAPS_NEVER: &str = "AUDB-70/gaps-never-cross-unapplied";
const GAP_LATE: &str = "AUDB-70/gap-refuses-late-record";
const SETTLE_REAPPLY: &str = "AUDB-70/settle-races-reapply";
const SETTLE_MARK: &str = "AUDB-70/settle-races-mark";
const SETTLING_KEEPS: &str = "AUDB-70/settling-keeps-confirmed";

const FX_KINDS: &str = "AUDB-68/reapply-applies-each-kind";
const FX_LATEST: &str = "ORST-5/reapply-follows-latest-state";
const FX_AGAIN: &str = "AUDB-68/reapply-again-keeps-state";
const FX_RACE: &str = "AUDB-68/concurrent-reapply-keeps-state";
const FX_LATE: &str = "ORST-5/older-record-arriving-late";
const FX_SKIP: &str = "ORST-13/skipped-record-keeps-state";
const KEPT_TIME: &str = "AUDB-68/reapply-keeps-earlier-removal-time";

const CHANGED: &str = "the state or a time changed";

const RECORDS: &str = "records =";
const DROPPED: &str = "listed 0, not exactly once";
const DIFFERS: &str = "differs";
const UNEXPECTED_APPLIED: &str = "unexpected applied seq";
const MARK_COUNTED: &str = "an invalid mark was counted as applied";
const NOT_HALTED: &str = "not halted before the added records";
const NOT_SKIPPED: &str = "the record was not skipped and halted at its seq";
const NOT_IN_REPORT: &str = "added records missing from the report";
const NOT_STORED: &str = "added records not read as stored";
const MOVED_PAST: &str = "the applied seq moved past an unapplied record";
const MOVED_NUMBER: &str = "a refused operation moved a ledger number";
const LEFT_NUMBER: &str = "a refused operation left a number to be applied";
const RACE_NUMBERS: &str = "race: the ledger numbers are not the expected ones";
const BEHIND: &str = "the applied seq is not at the last contiguous record";
const NOT_REVOKED: &str = "the passkey was not revoked by the operation";
const LIVE_AFTER_REMOVAL: &str = "sessions are still live after the removal";
const LIVE_AFTER_RECOVERY: &str = "sessions are still live after the recovery";
const ROW_LEFT: &str = "unexpected confirm result";
const NUMBER_MOVED: &str = "the interrupted operation moved a ledger number";
const STATE_CHANGED: &str = "the interrupted operation changed the state";
const LATER_ROW_LEFT: &str = "the interrupted operation left a later record's number";

const NO_NOTICE: &str = "the removal recorded no notice";
const NO_RECORD: &str = "the removal recorded no change record";
const NO_RECOVERY_NOTICE: &str = "the recovery recorded no notice";
const CODES_LEFT: &str = "the recovery codes are not replaced by the new set";
const OTHER_CHANGED: &str = "another principal was changed";
const CHANGED_BY_REFUSAL: &str = "a refused operation changed the state";
const NOT_REFUSED_ACTING: &str = "an invalid acting session was not refused";

const ROWS: [Row; 112] = [
    row(
        Part::A,
        Table::Tombstone,
        Mode::AppendReturnsFixedId,
        (
            "audb68-append-returns-fixed-ledger-id",
            Shape::DropsField,
            &[READ_BACK],
        ),
        &[(READ_BACK, "append returned another ledger id")],
    ),
    row(
        Part::A,
        Table::Tombstone,
        Mode::AppendReturnsIdPerCall,
        (
            "audb68-append-returns-id-per-call",
            Shape::DropsField,
            &[READ_BACK],
        ),
        &[(READ_BACK, "append returned another ledger id")],
    ),
    row(
        Part::A,
        Table::Tombstone,
        Mode::SplitSeq,
        ("audb68-split-seq", Shape::SplitReadThenWrite, &[CONCURRENT]),
        &[(CONCURRENT, "distinct new seqs"), (NO_LATE, "out of order")],
    ),
    row(
        Part::A,
        Table::Tombstone,
        Mode::LateInsert,
        ("audb68-late-insert", Shape::SeparateAutocommit, &[NO_LATE]),
        &[(NO_LATE, "changed later")],
    ),
    row(
        Part::A,
        Table::Tombstone,
        Mode::RewritesPrevious,
        (
            "audb68-rewrites-previous",
            Shape::RewritesAppendedRecord,
            &[READ_BACK],
        ),
        &[
            (READ_BACK, DIFFERS),
            (CONCURRENT, DIFFERS),
            (MARK_SEQ, DIFFERS),
        ],
    ),
    row(
        Part::A,
        Table::Tombstone,
        Mode::LostAppend,
        ("audb68-lost-append", Shape::AcksWithoutAppend, &[READ_BACK]),
        &[
            (READ_BACK, RECORDS),
            (CONCURRENT, RECORDS),
            (NO_LATE, RECORDS),
            (REFUSED_ACTOR, "control: records ="),
            (MARK_SEQ, RECORDS),
        ],
    ),
    row(
        Part::A,
        Table::Tombstone,
        Mode::PageSkips,
        ("audb68-page-skips", Shape::DropsListedEntries, &[READ_BACK]),
        &[
            (READ_BACK, RECORDS),
            (CONCURRENT, RECORDS),
            (NO_LATE, RECORDS),
            (REFUSED_ACTOR, "control: records ="),
            (MARK_SEQ, RECORDS),
        ],
    ),
    row(
        Part::E,
        Table::Tombstone,
        Mode::DropsActor,
        ("audb68-drops-actor", Shape::DropsField, &[READ_BACK]),
        &[
            (READ_BACK, DIFFERS),
            (CONCURRENT, DIFFERS),
            (MARK_SEQ, DIFFERS),
        ],
    ),
    row(
        Part::C,
        Table::Application,
        Mode::AppliedIsLast,
        ("audb68-applied-is-last", Shape::HidesLedgerAhead, &[AHEAD]),
        &[
            (CONNECTIONS, "applied seq differs from the store"),
            (MARK_ADVANCES, UNEXPECTED_APPLIED),
            (MARK_WAITS, UNEXPECTED_APPLIED),
            (MARK_REFUSES, UNEXPECTED_APPLIED),
            (MARK_REPEAT, UNEXPECTED_APPLIED),
            (MARKS_CHANGE_NOTHING, "applied seq differs from the store"),
            (CONFIRM_EQUAL, "drain: reapply failed"),
            (CONFIRM_REFUSES, "drain: reapply failed"),
            (APPLY_KEEPS, "drain: reapply failed"),
            (AHEAD, "the applied seq moved with the append"),
            (GAPS_SETTLED, UNEXPECTED_APPLIED),
            (GAPS_NEVER, UNEXPECTED_APPLIED),
            (GAP_LATE, "drain: reapply failed"),
            (SETTLE_REAPPLY, "drain: reapply failed"),
            (SETTLE_MARK, "drain: reapply failed"),
            (SETTLING_KEEPS, "drain: reapply failed"),
            (NOT_APPLIED, "applied seq is not just before the record"),
        ],
    ),
    row(
        Part::C,
        Table::Application,
        Mode::ReapplySilentlyOmitsKind,
        ("audb68-omits-kind", Shape::OmitsRecordSilently, &[AHEAD]),
        &[
            (AHEAD, "applied seq is behind the records"),
            (NOT_APPLIED, NOT_SKIPPED),
        ],
    ),
    row(
        Part::C,
        Table::Application,
        Mode::TruncatesId,
        ("audb68-truncates-id", Shape::TruncatesTargetId, &[IDS]),
        &[(IDS, "not exactly once")],
    ),
    row(
        Part::C,
        Table::Application,
        Mode::ReapplyDropsEffect,
        (
            "audb68-drops-effect",
            Shape::SkipsOperationEffect,
            &[IDS, AHEAD],
        ),
        &[
            (IDS, DROPPED),
            (CONNECTIONS, DROPPED),
            (MARK_WAITS, DROPPED),
            (MARK_REFUSES, DROPPED),
            (TAKES_MARKS, DROPPED),
            (MARKS_CHANGE_NOTHING, DROPPED),
            (AHEAD, DROPPED),
            (TWICE, DROPPED),
            (RACE, DROPPED),
            (GAPS_NEVER, DROPPED),
            (GAP_LATE, "a refused batch changed the state"),
            (SETTLE_REAPPLY, "a refused batch changed the state"),
            (NOT_APPLIED, "the connection is not only disabled"),
        ],
    ),
    row(
        Part::D,
        Table::Application,
        Mode::ReappliesAppliedRecords,
        (
            "audb68-reapplies-applied",
            Shape::ReappliesAppliedRecord,
            &[TWICE],
        ),
        &[(CONNECTIONS, "wrong list"), (TWICE, "wrong list")],
    ),
    row(
        Part::D,
        Table::Application,
        Mode::RepeatMovesNumberBack,
        ("audb68-number-goes-back", Shape::MovesAppliedBack, &[TWICE]),
        &[
            (CONNECTIONS, "applied seq went back"),
            (MARKS_CHANGE_NOTHING, UNEXPECTED_APPLIED),
            (TWICE, "applied seq went back"),
            (RACE, "applied seq is not the last seq after the race"),
            (GAP_LATE, UNEXPECTED_APPLIED),
            (SETTLE_REAPPLY, UNEXPECTED_APPLIED),
        ],
    ),
    row(
        Part::D,
        Table::Application,
        Mode::ReapplyChecksBeforeWrite,
        (
            "audb68-check-then-write",
            Shape::SplitReadThenWrite,
            &[RACE],
        ),
        &[(RACE, "wrong list")],
    ),
    row(
        Part::D,
        Table::Application,
        Mode::ReapplyWritesStaleNumber,
        ("audb68-stale-number", Shape::SplitReadThenWrite, &[RACE]),
        &[(RACE, "applied seq is not the last seq after the race")],
    ),
    row(
        Part::E,
        Table::Application,
        Mode::AppliesAutomatic,
        (
            "audb68-applies-automatic",
            Shape::SkipsActorCheck,
            &[NOT_APPLIED],
        ),
        &[(TAKES_MARKS, MARK_COUNTED), (NOT_APPLIED, NOT_SKIPPED)],
    ),
    row(
        Part::E,
        Table::Application,
        Mode::ChecksConnectionActorOnly,
        (
            "audb68-checks-connection-only",
            Shape::SkipsActorCheck,
            &[NOT_APPLIED],
        ),
        &[(TAKES_MARKS, MARK_COUNTED), (NOT_APPLIED, NOT_SKIPPED)],
    ),
    row(
        Part::E,
        Table::Application,
        Mode::HidesSkipped,
        (
            "audb68-hides-skipped",
            Shape::HidesSkippedRecord,
            &[NOT_APPLIED],
        ),
        &[(TAKES_MARKS, MARK_COUNTED), (NOT_APPLIED, NOT_SKIPPED)],
    ),
    row(
        Part::E,
        Table::Application,
        Mode::AdvancesPastSkipped,
        (
            "audb68-passes-skipped",
            Shape::AdvancesPastUnapplied,
            &[NOT_APPLIED],
        ),
        &[(TAKES_MARKS, MARK_COUNTED), (NOT_APPLIED, NOT_SKIPPED)],
    ),
    row(
        Part::E,
        Table::Application,
        Mode::ContinuesAfterSkipped,
        (
            "audb68-continues-after-skipped",
            Shape::AdvancesPastUnapplied,
            &[NOT_APPLIED],
        ),
        &[(TAKES_MARKS, MARK_COUNTED), (NOT_APPLIED, NOT_SKIPPED)],
    ),
    row(
        Part::E,
        Table::Application,
        Mode::AppliesSkippedDisable,
        (
            "audb68-applies-skipped",
            Shape::AppliesSkippedRecord,
            &[NOT_APPLIED],
        ),
        &[(NOT_APPLIED, "the skipped connection is listed")],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::ReadFillsMissingActor,
        (
            "audb68-fills-actor",
            Shape::FillsMissingActor,
            &[RAW_READ, RAW_APPLY],
        ),
        &[
            (RAW_READ, NOT_STORED),
            (RAW_APPLY, NOT_IN_REPORT),
            (RAW_CONFIRM, NOT_IN_REPORT),
        ],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::ReadDropsRefusedRecords,
        (
            "audb68-drops-refused",
            Shape::DropsListedEntries,
            &[RAW_READ, RAW_APPLY],
        ),
        &[
            (RAW_READ, NOT_STORED),
            (RAW_APPLY, NOT_IN_REPORT),
            (RAW_CONFIRM, NOT_IN_REPORT),
        ],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::HidesSkippedAutomatic,
        (
            "audb68-hides-automatic-raw",
            Shape::HidesSkippedRecord,
            &[RAW_APPLY],
        ),
        &[(RAW_APPLY, NOT_IN_REPORT)],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::AppliesAutomatic,
        (
            "audb68-applies-automatic-raw",
            Shape::SkipsActorCheck,
            &[RAW_APPLY],
        ),
        &[(RAW_APPLY, NOT_IN_REPORT), (RAW_CONFIRM, NOT_IN_REPORT)],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::HidesSkipped,
        (
            "audb68-hides-skipped-raw",
            Shape::HidesSkippedRecord,
            &[RAW_APPLY],
        ),
        &[(RAW_APPLY, NOT_IN_REPORT), (RAW_CONFIRM, NOT_IN_REPORT)],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::AdvancesPastSkipped,
        (
            "audb68-passes-skipped-raw",
            Shape::AdvancesPastUnapplied,
            &[RAW_APPLY],
        ),
        &[(RAW_APPLY, NOT_HALTED), (RAW_CONFIRM, NOT_HALTED)],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::ContinuesAfterSkipped,
        (
            "audb68-continues-after-skipped-raw",
            Shape::AdvancesPastUnapplied,
            &[RAW_APPLY],
        ),
        &[(RAW_APPLY, NOT_HALTED)],
    ),
    row(
        Part::E,
        Table::Raw,
        Mode::AppliesSkippedDisable,
        (
            "audb68-applies-skipped-raw",
            Shape::AppliesSkippedRecord,
            &[RAW_APPLY],
        ),
        &[(RAW_APPLY, "wrong list")],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RemovalSkipsApplied,
        (
            "audb68-removal-skips-applied",
            Shape::SkipsAppliedNumber,
            &[REMOVAL_APPLIED],
        ),
        &[
            (REMOVAL_APPLIED, BEHIND),
            (REMOVAL_RACE, "race: both succeeded"),
        ],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RecoverySkipsApplied,
        (
            "audb68-recovery-skips-applied",
            Shape::SkipsAppliedNumber,
            &[RECOVERY_APPLIED],
        ),
        &[
            (RECOVERY_APPLIED, BEHIND),
            (RECOVERY_RACE, "race: both succeeded"),
        ],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RemovalJumps,
        (
            "audb68-removal-jumps",
            Shape::AdvancesPastUnapplied,
            &[REMOVAL_AHEAD],
        ),
        &[(REMOVAL_AHEAD, MOVED_PAST)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RecoveryJumps,
        (
            "audb68-recovery-jumps",
            Shape::AdvancesPastUnapplied,
            &[RECOVERY_AHEAD],
        ),
        &[(RECOVERY_AHEAD, MOVED_PAST), (RECOVERY_RACE, RACE_NUMBERS)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RefusedRemovalMoves,
        (
            "audb68-refused-removal-moves",
            Shape::RecordsRefusedOperation,
            &[REMOVAL_REFUSED],
        ),
        &[(REMOVAL_REFUSED, MOVED_NUMBER)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RefusedRecoveryMoves,
        (
            "audb68-refused-recovery-moves",
            Shape::RecordsRefusedOperation,
            &[RECOVERY_REFUSED],
        ),
        &[(RECOVERY_REFUSED, MOVED_NUMBER)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RefusedRemovalLeavesRow,
        (
            "audb68-refused-removal-leaves-row",
            Shape::RecordsRefusedOperation,
            &[REMOVAL_REFUSED],
        ),
        &[(
            REMOVAL_REFUSED,
            "after a refusal: unexpected confirm result",
        )],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RefusedRecoveryLeavesRow,
        (
            "audb68-refused-recovery-leaves-row",
            Shape::RecordsRefusedOperation,
            &[RECOVERY_REFUSED],
        ),
        &[(RECOVERY_REFUSED, LEFT_NUMBER)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RemovalKeepsPasskey,
        (
            "audb68-removal-keeps-passkey",
            Shape::SkipsOperationEffect,
            &[REMOVAL_APPLIED],
        ),
        &[
            (REMOVAL_APPLIED, NOT_REVOKED),
            (REMOVAL_AHEAD, NOT_REVOKED),
            (
                REMOVAL_ACTING,
                "the first removal did not revoke the passkey",
            ),
            (REMOVAL_RACE, NOT_REVOKED),
        ],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::RecoveryKeepsPasskey,
        (
            "audb68-recovery-keeps-passkey",
            Shape::SkipsOperationEffect,
            &[RECOVERY_APPLIED],
        ),
        &[
            (RECOVERY_APPLIED, NOT_REVOKED),
            (RECOVERY_AHEAD, NOT_REVOKED),
            (RECOVERY_RACE, NOT_REVOKED),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RemovalKeepsSessions,
        (
            "audb68-removal-keeps-sessions",
            Shape::SkipsOperationEffect,
            &[REMOVAL_SESSIONS],
        ),
        &[
            (REMOVAL_SESSIONS, LIVE_AFTER_REMOVAL),
            (REMOVAL_INTERRUPTED, LIVE_AFTER_REMOVAL),
            (REVOKED_REMOVAL, LIVE_AFTER_REMOVAL),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoveryKeepsSessions,
        (
            "audb68-recovery-keeps-sessions",
            Shape::SkipsOperationEffect,
            &[RECOVERY_SESSIONS],
        ),
        &[
            (RECOVERY_SESSIONS, LIVE_AFTER_RECOVERY),
            (RECOVERY_INTERRUPTED, LIVE_AFTER_RECOVERY),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RemovalKeepsRecoverySessions,
        (
            "audb68-removal-keeps-recovery-sessions",
            Shape::SkipsOperationEffect,
            &[REMOVAL_SESSIONS],
        ),
        &[
            (REMOVAL_SESSIONS, LIVE_AFTER_REMOVAL),
            (REMOVAL_INTERRUPTED, LIVE_AFTER_REMOVAL),
            (REVOKED_REMOVAL, LIVE_AFTER_REMOVAL),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRemovalLeavesRow,
        (
            "audb68-interrupted-removal-leaves-row",
            Shape::SeparateAutocommit,
            &[REMOVAL_INTERRUPTED],
        ),
        &[(REMOVAL_INTERRUPTED, ROW_LEFT)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRemovalMovesApplied,
        (
            "audb68-interrupted-removal-moves-applied",
            Shape::SeparateAutocommit,
            &[REMOVAL_INTERRUPTED],
        ),
        &[(REMOVAL_INTERRUPTED, NUMBER_MOVED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRemovalKeepsState,
        (
            "audb68-interrupted-removal-keeps-state",
            Shape::SeparateAutocommit,
            &[REMOVAL_INTERRUPTED],
        ),
        &[(REMOVAL_INTERRUPTED, STATE_CHANGED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRecoveryLeavesRow,
        (
            "audb68-interrupted-recovery-leaves-row",
            Shape::SeparateAutocommit,
            &[RECOVERY_INTERRUPTED],
        ),
        &[(RECOVERY_INTERRUPTED, ROW_LEFT)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRecoveryMovesApplied,
        (
            "audb68-interrupted-recovery-moves-applied",
            Shape::SeparateAutocommit,
            &[RECOVERY_INTERRUPTED],
        ),
        &[(RECOVERY_INTERRUPTED, NUMBER_MOVED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRecoveryKeepsState,
        (
            "audb68-interrupted-recovery-keeps-state",
            Shape::SeparateAutocommit,
            &[RECOVERY_INTERRUPTED],
        ),
        &[(RECOVERY_INTERRUPTED, STATE_CHANGED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRecoveryLeavesLaterRow,
        (
            "audb68-interrupted-recovery-leaves-later-row",
            Shape::SeparateAutocommit,
            &[RECOVERY_INTERRUPTED],
        ),
        &[(RECOVERY_INTERRUPTED, LATER_ROW_LEFT)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RevokedRemovalKeepsSessions,
        (
            "audb68-revoked-removal-keeps-sessions",
            Shape::SkipsOperationEffect,
            &[REVOKED_REMOVAL],
        ),
        &[(REVOKED_REMOVAL, LIVE_AFTER_REMOVAL)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RevokedRemovalRefused,
        (
            "audb68-revoked-removal-refused",
            Shape::SkipsOperationEffect,
            &[REVOKED_REMOVAL],
        ),
        &[(REVOKED_REMOVAL, "removing a revoked passkey failed")],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RevokedRemovalRepeatsNotice,
        (
            "audb68-revoked-removal-repeats-notice",
            Shape::RepeatsNotice,
            &[REVOKED_REMOVAL],
        ),
        &[(REVOKED_REMOVAL, "added a notice")],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RemovalSilent,
        (
            "audb68-removal-silent",
            Shape::SkipsOperationEffect,
            &[REMOVAL_SESSIONS],
        ),
        &[
            (REMOVAL_SESSIONS, NO_NOTICE),
            (REMOVAL_INTERRUPTED, NO_NOTICE),
            (REVOKED_REMOVAL, NO_NOTICE),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RemovalSkipsNotice,
        (
            "audb68-removal-skips-notice",
            Shape::SkipsOperationEffect,
            &[REMOVAL_SESSIONS],
        ),
        &[
            (REMOVAL_SESSIONS, NO_NOTICE),
            (REMOVAL_INTERRUPTED, NO_NOTICE),
            (REVOKED_REMOVAL, NO_NOTICE),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RemovalSkipsRecord,
        (
            "audb68-removal-skips-record",
            Shape::SkipsOperationEffect,
            &[REMOVAL_SESSIONS],
        ),
        &[
            (REMOVAL_SESSIONS, NO_RECORD),
            (REMOVAL_INTERRUPTED, NO_RECORD),
            (REVOKED_REMOVAL, NO_RECORD),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoverySilent,
        (
            "audb68-recovery-silent",
            Shape::SkipsOperationEffect,
            &[RECOVERY_SESSIONS],
        ),
        &[
            (RECOVERY_SESSIONS, NO_RECOVERY_NOTICE),
            (RECOVERY_INTERRUPTED, NO_RECOVERY_NOTICE),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoveryKeepsOldCodes,
        (
            "audb68-recovery-keeps-old-codes",
            Shape::SkipsOperationEffect,
            &[RECOVERY_SESSIONS],
        ),
        &[
            (RECOVERY_SESSIONS, CODES_LEFT),
            (RECOVERY_INTERRUPTED, CODES_LEFT),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoveryDropsNewCodes,
        (
            "audb68-recovery-drops-new-codes",
            Shape::SkipsOperationEffect,
            &[RECOVERY_SESSIONS],
        ),
        &[
            (RECOVERY_SESSIONS, CODES_LEFT),
            (RECOVERY_INTERRUPTED, CODES_LEFT),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoveryKeepsRecoverySessions,
        (
            "audb68-recovery-keeps-recovery-sessions",
            Shape::SkipsOperationEffect,
            &[RECOVERY_SESSIONS],
        ),
        &[
            (RECOVERY_SESSIONS, LIVE_AFTER_RECOVERY),
            (RECOVERY_INTERRUPTED, LIVE_AFTER_RECOVERY),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoveryKeepsNormalSessions,
        (
            "audb68-recovery-keeps-normal-sessions",
            Shape::SkipsOperationEffect,
            &[RECOVERY_SESSIONS],
        ),
        &[
            (RECOVERY_SESSIONS, LIVE_AFTER_RECOVERY),
            (RECOVERY_INTERRUPTED, LIVE_AFTER_RECOVERY),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RemovalRevokesOtherPasskeys,
        (
            "audb68-removal-revokes-other-passkeys",
            Shape::ChangesOtherPrincipals,
            &[REMOVAL_SESSIONS],
        ),
        &[
            (REMOVAL_SESSIONS, OTHER_CHANGED),
            (REVOKED_REMOVAL, OTHER_CHANGED),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RemovalEndsOtherSessions,
        (
            "audb68-removal-ends-other-sessions",
            Shape::ChangesOtherPrincipals,
            &[REMOVAL_SESSIONS],
        ),
        &[
            (REMOVAL_SESSIONS, OTHER_CHANGED),
            (REVOKED_REMOVAL, OTHER_CHANGED),
        ],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoveryRevokesOtherPasskeys,
        (
            "audb68-recovery-revokes-other-passkeys",
            Shape::ChangesOtherPrincipals,
            &[RECOVERY_SESSIONS],
        ),
        &[(RECOVERY_SESSIONS, OTHER_CHANGED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RecoveryEndsOtherSessions,
        (
            "audb68-recovery-ends-other-sessions",
            Shape::ChangesOtherPrincipals,
            &[RECOVERY_SESSIONS],
        ),
        &[(RECOVERY_SESSIONS, OTHER_CHANGED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRemovalLeavesNotice,
        (
            "audb68-interrupted-removal-leaves-notice",
            Shape::SeparateAutocommit,
            &[REMOVAL_INTERRUPTED],
        ),
        &[(REMOVAL_INTERRUPTED, STATE_CHANGED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRemovalLeavesRecord,
        (
            "audb68-interrupted-removal-leaves-record",
            Shape::SeparateAutocommit,
            &[REMOVAL_INTERRUPTED],
        ),
        &[(REMOVAL_INTERRUPTED, STATE_CHANGED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRecoveryLeavesNotice,
        (
            "audb68-interrupted-recovery-leaves-notice",
            Shape::SeparateAutocommit,
            &[RECOVERY_INTERRUPTED],
        ),
        &[(RECOVERY_INTERRUPTED, STATE_CHANGED)],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::InterruptedRecoveryLeavesRecord,
        (
            "audb68-interrupted-recovery-leaves-record",
            Shape::SeparateAutocommit,
            &[RECOVERY_INTERRUPTED],
        ),
        &[(RECOVERY_INTERRUPTED, STATE_CHANGED)],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsDropPrincipal,
        (
            "audb68-effects-drop-principal",
            Shape::SkipsOperationEffect,
            &[FX_KINDS, FX_LATEST],
        ),
        &[
            (FX_KINDS, "wrong principals 1, credentials 0, keys 0;"),
            (FX_LATEST, "wrong principals 74, credentials 0, keys 0;"),
            (FX_AGAIN, "wrong principals 8, credentials 0, keys 0;"),
            (FX_RACE, "wrong principals 8, credentials 0, keys 0;"),
            (FX_LATE, "wrong principals 1, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 1, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsDropCredential,
        (
            "audb68-effects-drop-credential",
            Shape::SkipsOperationEffect,
            &[FX_KINDS],
        ),
        &[
            (FX_KINDS, "wrong principals 0, credentials 1, keys 0;"),
            (FX_AGAIN, "wrong principals 0, credentials 6, keys 0;"),
            (FX_RACE, "wrong principals 0, credentials 6, keys 0;"),
            (FX_SKIP, "wrong principals 0, credentials 1, keys 0;"),
        ],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsDropKey,
        (
            "audb68-effects-drop-key",
            Shape::SkipsOperationEffect,
            &[FX_KINDS],
        ),
        &[
            (FX_KINDS, "wrong principals 0, credentials 0, keys 1;"),
            (FX_AGAIN, "wrong principals 0, credentials 0, keys 3;"),
            (FX_RACE, "wrong principals 0, credentials 0, keys 3;"),
            (FX_SKIP, "wrong principals 0, credentials 0, keys 1;"),
        ],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsNoApiKeys,
        (
            "audb68-effects-no-api-keys",
            Shape::SkipsOperationEffect,
            &[FX_KINDS],
        ),
        &[
            (FX_KINDS, "wrong principals 1, credentials 0, keys 0;"),
            (FX_LATEST, "wrong principals 50, credentials 0, keys 0;"),
            (FX_AGAIN, "wrong principals 6, credentials 0, keys 0;"),
            (FX_RACE, "wrong principals 6, credentials 0, keys 0;"),
            (FX_LATE, "wrong principals 1, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 1, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsApiKeysFollowLatest,
        (
            "audb68-effects-api-keys-follow-latest",
            Shape::RevertsStoppedState,
            &[FX_LATEST],
        ),
        &[
            (FX_LATEST, "wrong principals 15, credentials 0, keys 0;"),
            (FX_AGAIN, "wrong principals 4, credentials 0, keys 0;"),
            (FX_RACE, "wrong principals 4, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 1, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsRewritesStateOnRepeat,
        (
            "audb68-effects-rewrites-state",
            Shape::RevertsStoppedState,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, CHANGED),
            (FX_RACE, "wrong principals 3, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsStaleStateWrite,
        (
            "audb68-effects-stale-state-write",
            Shape::SplitReadThenWrite,
            &[FX_RACE],
        ),
        &[(FX_RACE, "wrong principals 3, credentials 0, keys 0;")],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsReactivatesDeleted,
        (
            "audb68-effects-reactivates-deleted",
            Shape::RevertsStoppedState,
            &[FX_LATEST],
        ),
        &[
            (FX_LATEST, "wrong principals 18, credentials 0, keys 0;"),
            (FX_AGAIN, "wrong principals 2, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 2, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsOlderStopWins,
        (
            "audb68-effects-older-stop-wins",
            Shape::RevertsStoppedState,
            &[FX_LATE],
        ),
        &[(FX_LATE, "wrong principals 1, credentials 0, keys 0;")],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsRewritesCredentialTime,
        (
            "audb68-effects-rewrites-credential-time",
            Shape::RewritesEffectTime,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, "wrong principals 0, credentials 2, keys 0;"),
            (FX_RACE, CHANGED),
            (FX_SKIP, "wrong principals 0, credentials 4, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsRewritesKeyTime,
        (
            "audb68-effects-rewrites-key-time",
            Shape::RewritesEffectTime,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, "wrong principals 0, credentials 0, keys 1;"),
            (FX_RACE, CHANGED),
            (FX_SKIP, "wrong principals 0, credentials 0, keys 1;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsStampsApplyTime,
        (
            "audb68-effects-stamps-apply-time",
            Shape::RewritesEffectTime,
            &[FX_KINDS],
        ),
        &[
            (FX_KINDS, "wrong principals 0, credentials 1, keys 0;"),
            (FX_AGAIN, "wrong principals 0, credentials 6, keys 3;"),
            (FX_RACE, "wrong principals 0, credentials 6, keys 3;"),
            (FX_SKIP, "wrong principals 0, credentials 1, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsTruncatesTime,
        (
            "audb68-effects-truncates-time",
            Shape::RewritesEffectTime,
            &[FX_KINDS],
        ),
        &[
            (FX_KINDS, "wrong principals 0, credentials 1, keys 0;"),
            (FX_AGAIN, "wrong principals 0, credentials 6, keys 3;"),
            (FX_RACE, "wrong principals 0, credentials 6, keys 3;"),
            (FX_SKIP, "wrong principals 0, credentials 1, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsNewerRecordMovesTime,
        (
            "audb68-effects-newer-record-moves-time",
            Shape::RewritesEffectTime,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, "wrong principals 0, credentials 2, keys 1;"),
            (FX_RACE, "wrong principals 0, credentials 2, keys 1;"),
            (FX_SKIP, "wrong principals 0, credentials 4, keys 1;"),
        ],
    ),
    row(
        Part::D,
        Table::Effects,
        Mode::EffectsReapplyMovesRemovalTime,
        (
            "audb68-effects-reapply-moves-removal-time",
            Shape::RewritesEffectTime,
            &[KEPT_TIME],
        ),
        &[(KEPT_TIME, "same record: the removal time moved")],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsLowersTime,
        (
            "audb68-effects-lowers-time",
            Shape::RewritesEffectTime,
            &[FX_AGAIN],
        ),
        &[(
            FX_AGAIN,
            "first: wrong principals 0, credentials 2, keys 1;",
        )],
    ),
    row(
        Part::D,
        Table::Effects,
        Mode::EffectsLowersTime,
        (
            "audb68-effects-lowers-removal-time",
            Shape::RewritesEffectTime,
            &[KEPT_TIME],
        ),
        &[(KEPT_TIME, "removal, earlier time: the removal time moved")],
    ),
    row(
        Part::D,
        Table::Effects,
        Mode::EffectsReapplyMovesRecoveryTime,
        (
            "audb68-effects-reapply-moves-recovery-time",
            Shape::RewritesEffectTime,
            &[KEPT_TIME],
        ),
        &[(KEPT_TIME, "recovery, same record: the removal time moved")],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsCollapsesBatchPerTarget,
        (
            "audb68-effects-collapses-batch-per-target",
            Shape::RewritesEffectTime,
            &[FX_AGAIN],
        ),
        &[(FX_AGAIN, "later call: the state or a time changed")],
    ),
    row(
        Part::E,
        Table::Reapplied,
        Mode::EffectsAppliesSkippedPrincipal,
        (
            "audb68-effects-applies-skipped-principal",
            Shape::AppliesSkippedRecord,
            &[FX_SKIP],
        ),
        &[(FX_SKIP, CHANGED)],
    ),
    row(
        Part::E,
        Table::Reapplied,
        Mode::EffectsAppliesSkippedCredential,
        (
            "audb68-effects-applies-skipped-credential",
            Shape::AppliesSkippedRecord,
            &[FX_SKIP],
        ),
        &[(FX_SKIP, CHANGED)],
    ),
    row(
        Part::E,
        Table::Reapplied,
        Mode::EffectsAppliesSkippedKey,
        (
            "audb68-effects-applies-skipped-key",
            Shape::AppliesSkippedRecord,
            &[FX_SKIP],
        ),
        &[(FX_SKIP, CHANGED)],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsChangesUnrecorded,
        (
            "audb68-effects-changes-unrecorded",
            Shape::ChangesUnrecordedTarget,
            &[FX_KINDS],
        ),
        &[
            (FX_KINDS, "wrong principals 0, credentials 2, keys 0;"),
            (FX_LATEST, "wrong principals 19, credentials 0, keys 0;"),
            (FX_AGAIN, "wrong principals 5, credentials 6, keys 3;"),
            (FX_RACE, "wrong principals 5, credentials 6, keys 3;"),
            (FX_SKIP, "wrong principals 0, credentials 1, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsApiKeysOverwrite,
        (
            "audb68-effects-api-keys-overwrite",
            Shape::RevertsStoppedState,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, CHANGED),
            (FX_RACE, "wrong principals 2, credentials 0, keys 0;"),
            (FX_LATE, "wrong principals 1, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsStateWriteClearsContact,
        (
            "audb68-effects-state-write-clears-contact",
            Shape::RewritesWholeRow,
            &[FX_AGAIN],
        ),
        &[
            (FX_LATEST, "wrong principals 4, credentials 0, keys 0;"),
            (FX_AGAIN, "wrong principals 1, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 2, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsStopsDeleted,
        (
            "audb68-effects-stops-deleted",
            Shape::RevertsStoppedState,
            &[FX_AGAIN],
        ),
        &[
            (FX_LATEST, "wrong principals 10, credentials 0, keys 0;"),
            (FX_AGAIN, "wrong principals 1, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 1, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsFirstPerKind,
        (
            "audb68-effects-first-per-kind",
            Shape::OmitsRecordSilently,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, "wrong principals 0, credentials 4, keys 2;"),
            (FX_RACE, "wrong principals 0, credentials 4, keys 2;"),
            (FX_SKIP, "wrong principals 0, credentials 2, keys 0;"),
        ],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsLastPerKind,
        (
            "audb68-effects-last-per-kind",
            Shape::OmitsRecordSilently,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, "wrong principals 0, credentials 4, keys 2;"),
            (FX_RACE, "wrong principals 0, credentials 2, keys 1;"),
            (FX_SKIP, "wrong principals 0, credentials 4, keys 1;"),
        ],
    ),
    row(
        Part::E,
        Table::Reapplied,
        Mode::EffectsPicksLatestBeforeActor,
        (
            "audb68-effects-picks-latest-before-actor",
            Shape::SkipsOperationEffect,
            &[FX_SKIP],
        ),
        &[(FX_SKIP, "wrong principals 2, credentials 0, keys 0;")],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsContactWriteReactivates,
        (
            "audb68-effects-contact-write-reactivates",
            Shape::RewritesWholeRow,
            &[FX_LATEST],
        ),
        &[
            (FX_LATEST, "wrong principals 15, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 2, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsApiKeysWriteReactivates,
        (
            "audb68-effects-api-keys-write-reactivates",
            Shape::RewritesWholeRow,
            &[FX_LATEST],
        ),
        &[
            (FX_LATEST, "wrong principals 15, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 2, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsOneApiKeysRevocation,
        (
            "audb68-effects-one-api-keys-revocation",
            Shape::OmitsRecordSilently,
            &[FX_LATEST],
        ),
        &[
            (FX_LATEST, "wrong principals 11, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 4, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::E,
        Table::Reapplied,
        Mode::EffectsPicksLatestDestructive,
        (
            "audb68-effects-picks-latest-destructive",
            Shape::SkipsOperationEffect,
            &[FX_SKIP],
        ),
        &[
            (FX_AGAIN, "wrong principals 0, credentials 2, keys 1;"),
            (FX_RACE, "wrong principals 0, credentials 2, keys 1;"),
            (FX_SKIP, "wrong principals 4, credentials 4, keys 1;"),
        ],
    ),
    row(
        Part::E,
        Table::Reapplied,
        Mode::EffectsDropsBehindSkipped,
        (
            "audb68-effects-drops-behind-skipped",
            Shape::SkipsOperationEffect,
            &[FX_SKIP],
        ),
        &[(FX_SKIP, "wrong principals 20, credentials 4, keys 1;")],
    ),
    row(
        Part::C,
        Table::Reapplied,
        Mode::EffectsTwoPerKind,
        (
            "audb68-effects-two-per-kind",
            Shape::OmitsRecordSilently,
            &[FX_AGAIN],
        ),
        &[
            (FX_AGAIN, "wrong principals 0, credentials 2, keys 1;"),
            (FX_RACE, "wrong principals 0, credentials 2, keys 1;"),
        ],
    ),
    row(
        Part::D,
        Table::Reapplied,
        Mode::EffectsDeletedApiKeysGoBack,
        (
            "audb68-effects-deleted-api-keys-go-back",
            Shape::RevertsStoppedState,
            &[FX_LATEST],
        ),
        &[
            (FX_LATEST, "wrong principals 9, credentials 0, keys 0;"),
            (FX_SKIP, "wrong principals 1, credentials 0, keys 0;"),
        ],
    ),
    row(
        Part::E,
        Table::Reapplied,
        Mode::EffectsPicksLatestConnection,
        (
            "audb68-effects-picks-latest-connection",
            Shape::SkipsOperationEffect,
            &[FX_SKIP],
        ),
        &[(
            FX_SKIP,
            "the connection list does not follow ConnectionDisable beside skipped ConnectionDisable",
        )],
    ),
    row(
        Part::Applied,
        Table::Effects,
        Mode::RefusedRemovalEndsActorSessions,
        (
            "audb68-refused-removal-ends-sessions",
            Shape::DropsStateCondition,
            &[REFUSED_CHANGES],
        ),
        &[(REFUSED_CHANGES, CHANGED_BY_REFUSAL)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::ActingIgnored,
        (
            "audb68-acting-ignored",
            Shape::DropsStateCondition,
            &[REMOVAL_ACTING],
        ),
        &[(REMOVAL_ACTING, NOT_REFUSED_ACTING)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::ActingUnstoredPasses,
        (
            "audb68-acting-unstored-passes",
            Shape::DropsStateCondition,
            &[REMOVAL_ACTING],
        ),
        &[(REMOVAL_ACTING, NOT_REFUSED_ACTING)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::ActingForeignPasses,
        (
            "audb68-acting-foreign-passes",
            Shape::DropsStateCondition,
            &[REMOVAL_ACTING],
        ),
        &[(REMOVAL_ACTING, NOT_REFUSED_ACTING)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::ActingRevokedPasses,
        (
            "audb68-acting-revoked-passes",
            Shape::DropsStateCondition,
            &[REMOVAL_ACTING],
        ),
        &[(REMOVAL_ACTING, NOT_REFUSED_ACTING)],
    ),
    row(
        Part::Applied,
        Table::Backed,
        Mode::ActingRefusalSettles,
        (
            "audb68-acting-refusal-settles",
            Shape::RecordsRefusedOperation,
            &[REMOVAL_ACTING],
        ),
        &[
            (REMOVAL_REFUSED, MOVED_NUMBER),
            (REMOVAL_ACTING, MOVED_NUMBER),
        ],
    ),
];

#[test]
fn ledger_control_passes_the_tables_and_is_undetected_as_a_mutant() {
    for (table, count) in TABLES.into_iter().zip([5, 21, 13, 7, 6, 3]) {
        let control = table.run("control", Mode::Correct);
        assert_eq!(
            (control.executed(), control.failed()),
            (count, 0),
            "{control:?}"
        );
    }
    let detection = assess(
        &Table::Tombstone.run("control", Mode::Correct),
        &Table::Tombstone.run("control", Mode::Correct),
        ROWS[0].mutant.targets,
    );
    assert_eq!(detection, Detection::Undetected { failed: vec![] });
}

#[test]
fn every_ledger_mutant_fails_exactly_the_expected_cases() {
    let controls = TABLES.map(|table| (table, table.run("control", Mode::Correct)));
    let mut summary = MutationSummary::default();
    let mut wrong = Vec::new();
    for case in &ROWS {
        let id = case.mutant.id;
        let report = case.table.run(id, case.mode);
        let failed: Vec<_> = report
            .outcomes()
            .iter()
            .filter_map(|o| o.failure().map(|why| (o.id(), why)))
            .collect();
        let matches = failed.len() == case.expected.len()
            && failed
                .iter()
                .zip(case.expected)
                .all(|((got, why), (want, word))| got == want && why.contains(word));
        if !matches {
            wrong.push(format!("{id}: {failed:?}"));
        }
        let control = controls.iter().find(|(table, _)| *table == case.table);
        let (_, control) = control.expect("control");
        summary.push(&case.mutant, assess(control, &report, case.mutant.targets));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!((summary.executed(), summary.undetected()), (ROWS.len(), 0));
}

/// ケースを足して変異が無いままになること、`AUDB-68` の部分が抜けることを落とす。
#[test]
fn every_audb68_case_and_part_has_a_ledger_mutant() {
    let targeted: BTreeSet<&str> = ROWS
        .iter()
        .flat_map(|case| case.mutant.targets.iter().copied())
        .collect();
    let missing: Vec<&str> = TABLES
        .into_iter()
        .flat_map(Table::cases)
        .map(|case| case.id)
        .filter(|id| {
            ["AUDB-68/", "ORST-5/", "ORST-13/"]
                .iter()
                .any(|p| id.starts_with(p))
        })
        // 拒否は core の型が行い、保存先を壊しても拒否の判定は落ちないので、狙いを求めない。
        .filter(|id| *id != REFUSED_ACTOR)
        .filter(|id| !targeted.contains(id))
        .collect();
    assert!(missing.is_empty(), "cases without a mutant: {missing:?}");
    let parts: BTreeSet<Part> = ROWS.iter().map(|case| case.part).collect();
    let all = [Part::A, Part::C, Part::D, Part::E, Part::Applied];
    assert_eq!(parts, BTreeSet::from(all));
    // 狙いのケースは、期待する不合格の中にある。
    for case in &ROWS {
        let expected: Vec<&str> = case.expected.iter().map(|(id, _)| *id).collect();
        let targets = case.mutant.targets;
        assert!(
            targets.iter().all(|t| expected.contains(t)),
            "{}",
            case.mutant.id
        );
    }
    let ids: BTreeSet<&str> = ROWS.iter().map(|case| case.mutant.id).collect();
    assert_eq!(ids.len(), ROWS.len(), "duplicate mutant id");
}
