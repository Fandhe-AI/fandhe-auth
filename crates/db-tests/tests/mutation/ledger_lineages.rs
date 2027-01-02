//! 記録を添えた削除・復旧の完了の、系列と `jti` の失効の表（`AUDB-18`）の変異。
//! 壊した形は、[`BASE_DETECTS`] の形を除いて系列を見ない表（`cases`・`effect_cases`）では合格し、系列の表の狙いのケースで落ちる。

use super::block_on;
use super::frame::{Mutant, MutationSummary, Shape, assess};
use super::ledger_store::{Fake, Mode};
use fandhe_auth_db_tests::contract::ledger_backed;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::BTreeSet;

const REMOVAL: &str = "AUDB-18/recorded-removal-revokes-lineages";
const KEPT: &str = "AUDB-18/recorded-removal-keeps-kept-lineages";
const RECOVERY: &str = "AUDB-18/recorded-recovery-revokes-lineages";
const AGAIN: &str = "AUDB-18/revoked-passkey-removal-revokes-lineages";
const CUT_REMOVAL: &str = "AUDB-18/interrupted-recorded-removal-keeps-lineages";
const CUT_RECOVERY: &str = "AUDB-18/interrupted-recorded-recovery-keeps-lineages";
const REVOKED_SESSION: &str = "AUDB-18/recorded-recovery-revokes-revoked-session-lineages";
const CUT_KEPT: &str = "AUDB-18/interrupted-recorded-kept-removal-keeps-lineages";
const REVOKED_AGENT: &str = "AUDB-18/recorded-recovery-revokes-revoked-registration-lineages";
const CUT_AGAIN: &str = "AUDB-18/interrupted-recorded-revoked-passkey-removal-keeps-lineages";

const REFUSED_ACTING: &str = "AUDB-18/recorded-removal-refused-for-acting-session-keeps-lineages";
const ENDED: &str = "AUDB-18/recorded-removal-revokes-revoked-session-lineages";
const KEPT_TIMES: &str = "SESS-34/recorded-removal-keeps-acting-session-times";
const UNRECORDED: &str = "AUDB-18/recovery-without-record-revokes-lineages";

const REMOVAL_OTHER_LEDGER: &str = "AUDB-68/removal-refused-for-other-ledger";
const REMOVAL_UNREGISTERED: &str = "AUDB-68/removal-refused-while-unregistered";
const RECOVERY_OTHER_LEDGER: &str = "AUDB-68/recovery-refused-for-other-ledger";
const RECOVERY_UNREGISTERED: &str = "AUDB-68/recovery-refused-while-unregistered";

/// (形, 変異の ID, 形の区分, 不合格になる全ケースと理由の語（表の順）)。
type Row = (
    Mode,
    &'static str,
    Shape,
    &'static [(&'static str, &'static str)],
);

const ROWS: [Row; 111] = [
    (
        Mode::RemovalKeepsLineages,
        "audb18-keeps-lineages",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 1: live 1, jtis without a record 1, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 1, jtis without a record 3, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 1: live 1, jtis without a record 1, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 1: live 1, jtis without a record 1, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RecoveryKeepsLineages,
        "audb18-recovery-keeps-lineages",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: live 3, jtis without a record 4, untouched changed 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 3, jtis without a record 4, untouched changed 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 3, jtis without a record 4, untouched changed 0",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a lineage is still live",
            ),
            (
                UNRECORDED,
                "live 7, jtis without a record 12, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalRevokesFirstLineageOnly,
        "audb18-first-lineage-only",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 5: live 1, jtis without a record 3, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 5: live 1, jtis without a record 3, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 5: live 1, jtis without a record 3, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalRevokesLastLineageOnly,
        "audb18-last-lineage-only",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 5: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 1, jtis without a record 2, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 5: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 5: live 2, jtis without a record 3, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RecoveryRevokesFirstLineageOnly,
        "audb18-recovery-first-lineage-only",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a lineage is still live",
            ),
            (
                UNRECORDED,
                "live 6, jtis without a record 11, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RecoveryRevokesLastLineageOnly,
        "audb18-recovery-last-lineage-only",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a lineage is still live",
            ),
            (
                UNRECORDED,
                "live 6, jtis without a record 11, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalKeepsOtherClientLineages,
        "audb18-keeps-other-client",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 5: live 1, jtis without a record 2, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 5: live 1, jtis without a record 2, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 5: live 1, jtis without a record 2, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalSkipsJtiRecords,
        "audb18-skips-jti",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 1: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 0, jtis without a record 3, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 1: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 1: live 0, jtis without a record 1, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RecoverySkipsJtiRecords,
        "audb18-recovery-skips-jti",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: live 0, jtis without a record 4, untouched changed 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 0, jtis without a record 4, untouched changed 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 0, jtis without a record 4, untouched changed 0",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a lineage is still live",
            ),
            (
                UNRECORDED,
                "live 0, jtis without a record 12, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalRecordsLatestJtiOnly,
        "audb18-latest-jti-only",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 2: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 2: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 2: live 0, jtis without a record 1, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalRecordsWithoutRevoking,
        "audb18-records-without-revoking",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 1: live 1, jtis without a record 0, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 1, jtis without a record 0, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 1: live 1, jtis without a record 0, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 1: live 1, jtis without a record 0, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RecoveryKeepsAgentLineages,
        "audb18-recovery-keeps-agent-lineages",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: live 3, jtis without a record 4, untouched changed 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 3, jtis without a record 4, untouched changed 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 3, jtis without a record 4, untouched changed 0",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a lineage is still live",
            ),
            (
                UNRECORDED,
                "live 3, jtis without a record 4, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalRevokesAgentLineages,
        "audb18-revokes-agent-lineages",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                REMOVAL,
                "operation 0, combination 0: live 0, jtis without a record 0, untouched changed 3",
            ),
            (
                KEPT,
                "operation 0, combination 0: live 0, jtis without a record 0, untouched changed 3",
            ),
            (AGAIN, "operation 0, combination 0: lineages changed 3"),
            (
                REFUSED_ACTING,
                "again true, shape 0, combination 0: lineages changed 3",
            ),
            (CUT_AGAIN, "AfterCredentialMark: lineages changed 3"),
            (
                ENDED,
                "operation 0, combination 0: live 0, jtis without a record 0, untouched changed 3",
            ),
            (KEPT_TIMES, "lineages changed 3"),
        ],
    ),
    (
        Mode::RemovalRevokesKeptLineages,
        "audb18-revokes-kept-lineages",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                KEPT,
                "operation 0, combination 1: live 0, jtis without a record 0, untouched changed 1",
            ),
            (
                AGAIN,
                "operation 1, combination 5: live 0, jtis without a record 0, untouched changed 1",
            ),
            (
                ENDED,
                "operation 1, combination 5: live 0, jtis without a record 0, untouched changed 1",
            ),
        ],
    ),
    (
        Mode::RemovalRevokesOtherPrincipalLineages,
        "audb18-other-principal",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                REMOVAL,
                "operation 0, combination 0: live 0, jtis without a record 0, untouched changed 2",
            ),
            (
                KEPT,
                "operation 0, combination 0: live 0, jtis without a record 0, untouched changed 2",
            ),
            (AGAIN, "operation 0, combination 0: lineages changed 2"),
            (
                REFUSED_ACTING,
                "again true, shape 0, combination 0: lineages changed 2",
            ),
            (CUT_AGAIN, "AfterCredentialMark: lineages changed 2"),
            (
                ENDED,
                "operation 0, combination 0: live 0, jtis without a record 0, untouched changed 2",
            ),
            (KEPT_TIMES, "lineages changed 2"),
        ],
    ),
    (
        Mode::RecoveryRevokesOtherPrincipalLineages,
        "audb18-recovery-other-principal",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                RECOVERY,
                "combination 0: live 0, jtis without a record 0, untouched changed 2",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 0, jtis without a record 0, untouched changed 2",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 0, jtis without a record 0, untouched changed 2",
            ),
            (
                UNRECORDED,
                "live 0, jtis without a record 0, untouched changed 2",
            ),
        ],
    ),
    (
        Mode::RevokedRemovalKeepsLineages,
        "audb18-revoked-passkey-keeps-lineages",
        Shape::SkipsLineageRevocation,
        &[(
            AGAIN,
            "operation 0, combination 1: live 1, jtis without a record 1, untouched changed 0",
        )],
    ),
    (
        Mode::InterruptedRemovalRevokesLineages,
        "audb18-cut-removal-revokes",
        Shape::SeparateAutocommit,
        &[
            (CUT_REMOVAL, "AfterCredentialMark: lineages changed 6"),
            (CUT_KEPT, "AfterCredentialMark: lineages changed 6"),
            (CUT_AGAIN, "AfterCredentialMark: lineages changed 6"),
        ],
    ),
    (
        Mode::InterruptedRemovalRecordsJtis,
        "audb18-cut-removal-records",
        Shape::SeparateAutocommit,
        &[
            (CUT_REMOVAL, "AfterCredentialMark: lineages changed 6"),
            (CUT_KEPT, "AfterCredentialMark: lineages changed 6"),
            (CUT_AGAIN, "AfterCredentialMark: lineages changed 6"),
        ],
    ),
    (
        Mode::InterruptedRecoveryRevokesLineages,
        "audb18-cut-recovery-revokes",
        Shape::SeparateAutocommit,
        &[(CUT_RECOVERY, "AfterMarkUsed: lineages changed 9")],
    ),
    (
        Mode::InterruptedRecoveryRecordsJtis,
        "audb18-cut-recovery-records",
        Shape::SeparateAutocommit,
        &[(CUT_RECOVERY, "AfterMarkUsed: lineages changed 9")],
    ),
    (
        Mode::RemovalDeletesRowsWithoutRecords,
        "audb18-deletes-rows-without-jti",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 1: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 0, jtis without a record 3, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 1: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 1: live 0, jtis without a record 1, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalDeletesConsumedRows,
        "audb18-deletes-consumed-rows",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 2: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 2: live 0, jtis without a record 1, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 2: live 0, jtis without a record 1, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RecoveryRevokesFirstRegistrationOnly,
        "audb18-recovery-first-registration-only",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: live 1, jtis without a record 1, untouched changed 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 1, jtis without a record 1, untouched changed 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 1, jtis without a record 1, untouched changed 0",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a lineage is still live",
            ),
            (
                UNRECORDED,
                "live 1, jtis without a record 1, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RecoveryRevokesLastRegistrationOnly,
        "audb18-recovery-last-registration-only",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: live 2, jtis without a record 3, untouched changed 0",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a lineage is still live",
            ),
            (
                UNRECORDED,
                "live 2, jtis without a record 3, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalSparesRevokedKeepLineages,
        "audb18-spares-revoked-keep",
        Shape::SkipsLineageRevocation,
        &[(
            REFUSED_ACTING,
            "again false, shape 0, combination 0: an invalid acting session was not refused",
        )],
    ),
    (
        Mode::RecoverySkipsRevokedSessionLineages,
        "audb18-recovery-skips-revoked-session",
        Shape::SkipsLineageRevocation,
        &[(
            REVOKED_SESSION,
            "combination 1: live 1, jtis without a record 1, untouched changed 0",
        )],
    ),
    (
        Mode::RemovalRevokesOneClientPerSession,
        "audb18-one-client-per-session",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 6: live 2, jtis without a record 4, untouched changed 0",
            ),
            (
                KEPT,
                "operation 0, combination 6: live 1, jtis without a record 2, untouched changed 0",
            ),
            (
                AGAIN,
                "operation 0, combination 6: live 2, jtis without a record 4, untouched changed 0",
            ),
            (
                ENDED,
                "operation 0, combination 6: live 2, jtis without a record 4, untouched changed 0",
            ),
        ],
    ),
    (
        Mode::RemovalRevokesKeptOtherClient,
        "audb18-revokes-kept-other-client",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                KEPT,
                "operation 0, combination 6: live 0, jtis without a record 0, untouched changed 1",
            ),
            (
                AGAIN,
                "operation 1, combination 6: live 0, jtis without a record 0, untouched changed 1",
            ),
            (
                ENDED,
                "operation 1, combination 6: live 0, jtis without a record 0, untouched changed 1",
            ),
        ],
    ),
    (
        Mode::RecoveryNotEnforcedOnRotation,
        "audb18-recovery-not-enforced",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: revoked lineages not refused 3, untouched lineages refused 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: revoked lineages not refused 3, untouched lineages refused 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: revoked lineages not refused 3, untouched lineages refused 0",
            ),
            (
                UNRECORDED,
                "revoked lineages not refused 3, untouched lineages refused 0",
            ),
        ],
    ),
    (
        Mode::RemovalBlocksAgentRotation,
        "audb18-blocks-agent-rotation",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                REMOVAL,
                "operation 0, combination 0: revoked lineages not refused 0, untouched lineages refused 3",
            ),
            (
                KEPT,
                "operation 0, combination 0: revoked lineages not refused 0, untouched lineages refused 3",
            ),
            (
                AGAIN,
                "operation 0, combination 0: revoked lineages not refused 0, untouched lineages refused 3",
            ),
            (
                ENDED,
                "operation 0, combination 0: revoked lineages not refused 0, untouched lineages refused 3",
            ),
        ],
    ),
    (
        Mode::RemovalForeignKeepSkipsLineages,
        "audb18-foreign-keep-skips",
        Shape::SkipsLineageRevocation,
        &[(
            REFUSED_ACTING,
            "again false, shape 0, combination 0: an invalid acting session was not refused",
        )],
    ),
    (
        Mode::InterruptedRemovalRevokesAtCommit,
        "audb18-cut-removal-at-commit",
        Shape::SeparateAutocommit,
        &[
            (CUT_REMOVAL, "BeforeCommit: lineages changed 6"),
            (CUT_KEPT, "BeforeCommit: lineages changed 6"),
            (CUT_AGAIN, "BeforeCommit: lineages changed 6"),
        ],
    ),
    (
        Mode::InterruptedRecoveryRevokesAtCommit,
        "audb18-cut-recovery-at-commit",
        Shape::SeparateAutocommit,
        &[(CUT_RECOVERY, "BeforeCommit: lineages changed 9")],
    ),
    (
        Mode::InterruptedKeptRemovalRevokes,
        "audb18-cut-kept-removal",
        Shape::SeparateAutocommit,
        &[
            (CUT_REMOVAL, "BeforeCommit: lineages changed 6"),
            (CUT_KEPT, "AfterCredentialMark: lineages changed 6"),
        ],
    ),
    (
        Mode::InterruptedAgainRemovalRevokes,
        "audb18-cut-revoked-passkey-removal",
        Shape::SeparateAutocommit,
        &[(CUT_AGAIN, "AfterCredentialMark: lineages changed 6")],
    ),
    (
        Mode::RevokedKeptRemovalKeepsLineages,
        "audb18-revoked-passkey-kept-keeps-lineages",
        Shape::SkipsLineageRevocation,
        &[
            (
                AGAIN,
                "operation 1, combination 1: live 1, jtis without a record 1, untouched changed 0",
            ),
            (
                REFUSED_ACTING,
                "again false, shape 0, combination 0: an invalid acting session was not refused",
            ),
        ],
    ),
    (
        Mode::RemovalUnknownKeepSkipsLineages,
        "audb18-unknown-keep-skips",
        Shape::SkipsLineageRevocation,
        &[(
            REFUSED_ACTING,
            "again false, shape 0, combination 0: an invalid acting session was not refused",
        )],
    ),
    (
        Mode::RecoverySkipsRevokedRegistrationLineages,
        "audb18-recovery-skips-revoked-registration",
        Shape::SkipsLineageRevocation,
        &[(
            REVOKED_AGENT,
            "combination 0: live 2, jtis without a record 3, untouched changed 0",
        )],
    ),
    (
        Mode::RemovalDeletesRecordedConsumedRows,
        "audb18-deletes-recorded-consumed-rows",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 2: consumed values not detected as reuse 1",
            ),
            (
                KEPT,
                "operation 0, combination 5: consumed values not detected as reuse 1",
            ),
            (
                AGAIN,
                "operation 0, combination 2: consumed values not detected as reuse 1",
            ),
            (
                ENDED,
                "operation 0, combination 2: consumed values not detected as reuse 1",
            ),
        ],
    ),
    (
        Mode::RecoveryForgetsConsumed,
        "audb18-recovery-forgets-consumed",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: consumed values not detected as reuse 1",
            ),
            (
                REVOKED_SESSION,
                "combination 0: consumed values not detected as reuse 1",
            ),
            (
                REVOKED_AGENT,
                "combination 0: consumed values not detected as reuse 1",
            ),
            (UNRECORDED, "consumed values not detected as reuse 5"),
        ],
    ),
    (
        Mode::InterruptedAgainKeptRemovalRevokes,
        "audb18-cut-revoked-passkey-kept-removal",
        Shape::SeparateAutocommit,
        &[(CUT_AGAIN, "AfterCredentialMark: lineages changed 6")],
    ),
    (
        Mode::RevokedRemovalWithoutKeptDoesNothing,
        "audb18-revoked-passkey-without-kept-does-nothing",
        Shape::SkipsLineageRevocation,
        &[(
            REFUSED_ACTING,
            "again false, shape 0, combination 0: an invalid acting session was not refused",
        )],
    ),
    (
        Mode::RecordedKeptRemovalKeepsSessions,
        "audb18-recorded-kept-removal-keeps-sessions",
        Shape::SkipsLineageRevocation,
        &[
            (
                KEPT,
                "operation 0, combination 0: live sessions 2, recovery sessions 1",
            ),
            (
                AGAIN,
                "operation 1, combination 0: live sessions 2, recovery sessions 1",
            ),
            (
                ENDED,
                "operation 1, combination 0: live sessions 2, recovery sessions 1",
            ),
            (KEPT_TIMES, "live sessions 2, recovery sessions 1"),
        ],
    ),
    (
        Mode::RecordedRemovalEndsKeptSession,
        "audb18-recorded-removal-ends-kept-session",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                KEPT,
                "operation 0, combination 0: live sessions 0, recovery sessions 0",
            ),
            (
                AGAIN,
                "operation 0, combination 0: a removal with nothing to revoke added a notice",
            ),
            (
                ENDED,
                "operation 1, combination 0: live sessions 0, recovery sessions 0",
            ),
            (KEPT_TIMES, "live sessions 0, recovery sessions 0"),
        ],
    ),
    (
        Mode::RecordedRemovalKeepsWrongSession,
        "audb18-recorded-removal-keeps-wrong-session",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                KEPT,
                "operation 0, combination 1: revoked lineages not refused 0, untouched lineages refused 1",
            ),
            (AGAIN, "removal failed"),
            (
                ENDED,
                "operation 1, combination 5: revoked lineages not refused 0, untouched lineages refused 1",
            ),
        ],
    ),
    (
        Mode::InterruptedKeptRemovalEndsSessions,
        "audb18-cut-kept-removal-ends-sessions",
        Shape::SeparateAutocommit,
        &[
            (
                CUT_REMOVAL,
                "BeforeCommit: live sessions 0, recovery sessions 0",
            ),
            (
                CUT_KEPT,
                "AfterCredentialMark: live sessions 0, recovery sessions 0",
            ),
            (
                CUT_AGAIN,
                "AfterCredentialMark: live sessions 0, recovery sessions 0",
            ),
        ],
    ),
    (
        Mode::LineageRevocationForgetsConsumed,
        "audb18-lineage-revocation-forgets-consumed",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 4: consumed values not detected as reuse 1",
            ),
            (
                KEPT,
                "operation 0, combination 4: consumed values not detected as reuse 1",
            ),
            (
                RECOVERY,
                "combination 4: consumed values not detected as reuse 1",
            ),
            (
                AGAIN,
                "operation 0, combination 4: consumed values not detected as reuse 1",
            ),
            (
                REVOKED_SESSION,
                "combination 4: consumed values not detected as reuse 1",
            ),
            (
                ENDED,
                "operation 0, combination 4: consumed values not detected as reuse 1",
            ),
            (
                REVOKED_AGENT,
                "combination 4: consumed values not detected as reuse 1",
            ),
            (UNRECORDED, "consumed values not detected as reuse 2"),
        ],
    ),
    (
        Mode::RecordedKeptRemovalKeepsPasskey,
        "audb18-recorded-kept-removal-keeps-passkey",
        Shape::SkipsLineageRevocation,
        &[
            (KEPT, "operation 0, combination 0: valid passkeys 2"),
            (ENDED, "operation 1, combination 0: valid passkeys 2"),
        ],
    ),
    (
        Mode::RecordedKeptRemovalSkipsApplied,
        "audb18-recorded-kept-removal-skips-applied",
        Shape::SeparateAutocommit,
        &[
            (
                KEPT,
                "operation 0, combination 0: the applied seq is not at the last contiguous record",
            ),
            (
                AGAIN,
                "operation 1, combination 0: the applied seq is not at the last contiguous record",
            ),
            (
                ENDED,
                "operation 1, combination 0: the applied seq is not at the last contiguous record",
            ),
            (
                REMOVAL_OTHER_LEDGER,
                "the applied seq is not at the last contiguous record",
            ),
            (
                REMOVAL_UNREGISTERED,
                "the applied seq is not at the last contiguous record",
            ),
            (
                "AUDB-68/removal-refused-without-record",
                "the applied seq is not at the last contiguous record",
            ),
        ],
    ),
    (
        Mode::RecordedKeptRemovalConfirms,
        "audb18-recorded-kept-removal-confirms",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                KEPT,
                "operation 0, combination 0: the operation moved the confirmed seq",
            ),
            (
                AGAIN,
                "operation 1, combination 0: the operation moved the confirmed seq",
            ),
            (
                ENDED,
                "operation 1, combination 0: the operation moved the confirmed seq",
            ),
        ],
    ),
    (
        Mode::RecordedKeptRemovalSkipsNotice,
        "audb18-recorded-kept-removal-skips-notice",
        Shape::SeparateAutocommit,
        &[
            (
                KEPT,
                "operation 0, combination 0: notice added false, record added true",
            ),
            (
                AGAIN,
                "operation 1, combination 0: notice added false, record added true",
            ),
            (
                ENDED,
                "operation 1, combination 0: notice added false, record added true",
            ),
        ],
    ),
    (
        Mode::RecordedKeptRemovalSkipsRecord,
        "audb18-recorded-kept-removal-skips-record",
        Shape::SeparateAutocommit,
        &[
            (
                KEPT,
                "operation 0, combination 0: notice added true, record added false",
            ),
            (
                AGAIN,
                "operation 1, combination 0: notice added true, record added false",
            ),
            (
                ENDED,
                "operation 1, combination 0: notice added true, record added false",
            ),
        ],
    ),
    (
        Mode::InterruptedKeptRemovalRevokesPasskey,
        "audb18-cut-kept-removal-revokes-passkey",
        Shape::SeparateAutocommit,
        &[
            (
                CUT_REMOVAL,
                "BeforeCommit: the interrupted operation changed the state",
            ),
            (
                CUT_KEPT,
                "AfterCredentialMark: the interrupted operation changed the state",
            ),
        ],
    ),
    (
        Mode::RecoveryWithRevokedHolderKeepsPasskeys,
        "audb18-recovery-revoked-holder-keeps-passkeys",
        Shape::SkipsLineageRevocation,
        &[
            (
                REVOKED_SESSION,
                "combination 0: the old passkeys are not replaced by the new one",
            ),
            (
                REVOKED_AGENT,
                "combination 0: the old passkeys are not replaced by the new one",
            ),
        ],
    ),
    (
        Mode::RecordedKeptRemovalRepeatsNotice,
        "audb18-recorded-kept-removal-repeats-notice",
        Shape::SeparateAutocommit,
        &[(
            AGAIN,
            "operation 0, combination 0: a removal with nothing to revoke added a notice",
        )],
    ),
    (
        Mode::InterruptedUnkeptRemovalEndsSessions,
        "audb18-cut-unkept-removal-ends-sessions",
        Shape::SeparateAutocommit,
        &[
            (
                CUT_REMOVAL,
                "BeforeCommit: live sessions 0, recovery sessions 0",
            ),
            (
                CUT_AGAIN,
                "BeforeCommit: live sessions 0, recovery sessions 0",
            ),
        ],
    ),
    (
        Mode::InterruptedRevokedHolderRecoveryEndsSessions,
        "audb18-cut-revoked-holder-recovery-ends-sessions",
        Shape::SeparateAutocommit,
        &[(
            CUT_RECOVERY,
            "BeforeCommit: live sessions 0, recovery sessions 0",
        )],
    ),
    (
        Mode::RemovalIgnoresLedgerId,
        "audb68-removal-ignores-ledger-id",
        Shape::DropsStateCondition,
        &[
            (
                REMOVAL_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
            (
                REMOVAL_UNREGISTERED,
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::RecoveryIgnoresLedgerId,
        "audb68-recovery-ignores-ledger-id",
        Shape::DropsStateCondition,
        &[
            (
                RECOVERY_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
            (
                RECOVERY_UNREGISTERED,
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::RecordedUnregisteredPasses,
        "audb68-recorded-unregistered-passes",
        Shape::DropsStateCondition,
        &[
            (
                REMOVAL_UNREGISTERED,
                "not refused with the expected rejection",
            ),
            (
                RECOVERY_UNREGISTERED,
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::RecordedSkipsDoneNumber,
        "audb68-recorded-skips-done-number",
        Shape::DropsStateCondition,
        &[
            (REMOVAL_OTHER_LEDGER, "an applied number was not checked"),
            (RECOVERY_OTHER_LEDGER, "an applied number was not checked"),
        ],
    ),
    (
        Mode::RecoverySkipsDoneNumber,
        "audb68-recovery-skips-done-number",
        Shape::DropsStateCondition,
        &[(RECOVERY_OTHER_LEDGER, "an applied number was not checked")],
    ),
    (
        Mode::RecordedRefusalLeavesRow,
        "audb68-refusal-leaves-row",
        Shape::SeparateAutocommit,
        &[
            (
                REMOVAL_OTHER_LEDGER,
                "after a refusal: unexpected confirm result",
            ),
            (
                REMOVAL_UNREGISTERED,
                "after a refusal: unexpected confirm result",
            ),
            (
                RECOVERY_OTHER_LEDGER,
                "after a refusal: unexpected confirm result",
            ),
            (
                RECOVERY_UNREGISTERED,
                "after a refusal: unexpected confirm result",
            ),
        ],
    ),
    (
        Mode::RecordedRefusalRevokes,
        "audb68-refusal-revokes",
        Shape::SeparateAutocommit,
        &[
            (REMOVAL_OTHER_LEDGER, "the state changed"),
            (REMOVAL_UNREGISTERED, "the state changed"),
            (RECOVERY_OTHER_LEDGER, "the state changed"),
            (RECOVERY_UNREGISTERED, "the state changed"),
        ],
    ),
    (
        Mode::RecordedRefusalMovesApplied,
        "audb68-refusal-moves-applied",
        Shape::SeparateAutocommit,
        &[
            (
                REMOVAL_OTHER_LEDGER,
                "a number or the registered id changed",
            ),
            (
                REMOVAL_UNREGISTERED,
                "a number or the registered id changed",
            ),
            (
                RECOVERY_OTHER_LEDGER,
                "a number or the registered id changed",
            ),
            (
                RECOVERY_UNREGISTERED,
                "a number or the registered id changed",
            ),
        ],
    ),
    (
        Mode::RecordedRefusalConfirms,
        "audb68-refusal-confirms",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                REMOVAL_OTHER_LEDGER,
                "a number or the registered id changed",
            ),
            (
                REMOVAL_UNREGISTERED,
                "a number or the registered id changed",
            ),
            (
                RECOVERY_OTHER_LEDGER,
                "a number or the registered id changed",
            ),
            (
                RECOVERY_UNREGISTERED,
                "a number or the registered id changed",
            ),
        ],
    ),
    (
        Mode::RecordedRefusesAsConsumed,
        "audb68-refuses-as-consumed",
        Shape::DropsStateCondition,
        &[
            (
                REMOVAL_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
            (
                RECOVERY_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::RecordedRefusesAsUnknown,
        "audb68-refuses-as-unknown",
        Shape::DropsStateCondition,
        &[
            (
                REMOVAL_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
            (
                RECOVERY_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::RecordedSwapsRefusals,
        "audb68-swaps-refusals",
        Shape::DropsStateCondition,
        &[
            (
                REMOVAL_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
            (
                REMOVAL_UNREGISTERED,
                "not refused with the expected rejection",
            ),
            (
                RECOVERY_OTHER_LEDGER,
                "not refused with the expected rejection",
            ),
            (
                RECOVERY_UNREGISTERED,
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedPasses,
        "audb68-unrecorded-passes",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedRemovalPasses,
        "audb68-unrecorded-removal-passes",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedRecoveryPasses,
        "audb68-unrecorded-recovery-passes",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/recovery-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusalRevokes,
        "audb68-unrecorded-refusal-revokes",
        Shape::RecordsRefusedOperation,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "the state changed",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "the state changed",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusalRevokesLineages,
        "audb68-unrecorded-refusal-revokes-lineages",
        Shape::RecordsRefusedOperation,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "lineages changed 6",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "lineages changed 6",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusalUsesRecoverySession,
        "audb68-unrecorded-refusal-uses-recovery-session",
        Shape::RecordsRefusedOperation,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "the state changed",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusalNotifies,
        "audb68-unrecorded-refusal-notifies",
        Shape::RecordsRefusedOperation,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "the state changed",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "the state changed",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusalRecords,
        "audb68-unrecorded-refusal-records",
        Shape::RecordsRefusedOperation,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "the state changed",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "the state changed",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "the state changed",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusalMovesApplied,
        "audb68-unrecorded-refusal-moves-applied",
        Shape::RecordsRefusedOperation,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "a number or the registered id changed",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "a number or the registered id changed",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a number or the registered id changed",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "a number or the registered id changed",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "a number or the registered id changed",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusalConfirms,
        "audb68-unrecorded-refusal-confirms",
        Shape::ChangesUnrecordedTarget,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "a number or the registered id changed",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "a number or the registered id changed",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "a number or the registered id changed",
            ),
        ],
    ),
    (
        Mode::UnrecordedNoneAsZero,
        "audb68-unrecorded-none-as-zero",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/recovery-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "the operation was refused",
            ),
            (UNRECORDED, "the operation was refused"),
        ],
    ),
    (
        Mode::ZeroStatedRefused,
        "audb68-unrecorded-zero-stated-refused",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/recovery-without-record-needs-zero-stated",
            "a recovery stating zero passkeys failed",
        )],
    ),
    (
        Mode::ZeroStatedTrusted,
        "audb68-unrecorded-zero-stated-trusted",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/recovery-stating-zero-refused-with-old-passkeys",
            "the recovery succeeded",
        )],
    ),
    (
        Mode::UnrecordedRefusedWhileUnregistered,
        "audb68-unrecorded-refused-while-unregistered",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "the operation was refused",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "the operation was refused",
            ),
            (UNRECORDED, "the operation was refused"),
        ],
    ),
    (
        Mode::UnrecordedRefusesAsDifferent,
        "audb68-unrecorded-refuses-as-different",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusesAsUnregistered,
        "audb68-unrecorded-refuses-as-unregistered",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedRefusesAsConsumed,
        "audb68-unrecorded-refuses-as-consumed",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-refused-without-record",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedTargetCheckedFirst,
        "audb68-unrecorded-target-checked-first",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/removal-refused-without-record",
            "not refused with the expected rejection",
        )],
    ),
    (
        Mode::UnrecordedKeptRemovalPasses,
        "audb68-unrecorded-kept-removal-passes",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-refused-without-record",
                "removal without a record: not refused with the expected rejection",
            ),
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "removal without a record while unregistered: not refused with the expected rejection",
            ),
            (
                "AUDB-68/refused-without-record-when-ledger-id-unreadable",
                "without a record while the ledger id is unreadable: the operation succeeded",
            ),
        ],
    ),
    (
        Mode::UnrecordedPassesBeforeFirstApplied,
        "audb68-unrecorded-passes-before-first-applied",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedRemembersUnregistered,
        "audb68-unrecorded-remembers-unregistered",
        Shape::DropsStateCondition,
        &[
            (
                "AUDB-68/removal-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
            (
                "AUDB-68/recovery-without-record-while-unregistered",
                "not refused with the expected rejection",
            ),
        ],
    ),
    (
        Mode::UnrecordedForeignTargetConsumed,
        "audb68-unrecorded-foreign-target-consumed",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/removal-refused-without-record",
            "not refused with the expected rejection",
        )],
    ),
    (
        Mode::ZeroStatedKeepsSessions,
        "audb68-unrecorded-zero-keeps-sessions",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/recovery-without-record-needs-zero-stated",
            "sessions are still live after the recovery",
        )],
    ),
    (
        Mode::ZeroStatedKeepsLineages,
        "audb68-unrecorded-zero-keeps-lineages",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/recovery-without-record-needs-zero-stated",
            "a lineage is still live",
        )],
    ),
    (
        Mode::ZeroStatedSkipsNotice,
        "audb68-unrecorded-zero-skips-notice",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/recovery-without-record-needs-zero-stated",
            "the recovery recorded no notice",
        )],
    ),
    (
        Mode::ZeroStatedConfirms,
        "audb68-unrecorded-zero-confirms",
        Shape::ChangesUnrecordedTarget,
        &[(
            "AUDB-68/recovery-without-record-needs-zero-stated",
            "a ledger number changed",
        )],
    ),
    (
        Mode::UnreadablePasses,
        "audb68-unrecorded-unreadable-passes",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/refused-without-record-when-ledger-id-unreadable",
            "the operation succeeded",
        )],
    ),
    (
        Mode::UnreadableRejects,
        "audb68-unrecorded-unreadable-rejects",
        Shape::DropsStateCondition,
        &[(
            "AUDB-68/refused-without-record-when-ledger-id-unreadable",
            "the failure was reported as a rejection",
        )],
    ),
    (
        Mode::UnreadableRevokes,
        "audb68-unrecorded-unreadable-revokes",
        Shape::RecordsRefusedOperation,
        &[(
            "AUDB-68/refused-without-record-when-ledger-id-unreadable",
            "the state changed",
        )],
    ),
    (
        Mode::RemovalSkipsRevokedSessionLineages,
        "audb18-removal-skips-revoked-session",
        Shape::SkipsLineageRevocation,
        &[(
            ENDED,
            "operation 0, combination 1: live 1, jtis without a record 1, untouched changed 0",
        )],
    ),
    (
        Mode::LineageNoticeOncePerOperation,
        "audb18-lineage-notice-once-per-operation",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 5: lineage notices missing 2, extra 0",
            ),
            (
                KEPT,
                "operation 0, combination 5: lineage notices missing 1, extra 0",
            ),
            (
                RECOVERY,
                "combination 0: lineage notices missing 2, extra 0",
            ),
            (
                AGAIN,
                "operation 0, combination 5: lineage notices missing 2, extra 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: lineage notices missing 2, extra 0",
            ),
            (
                ENDED,
                "operation 0, combination 5: lineage notices missing 2, extra 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: lineage notices missing 2, extra 0",
            ),
            (UNRECORDED, "lineage notices missing 8, extra 0"),
        ],
    ),
    (
        Mode::LineageNoticeTwicePerLineage,
        "audb18-lineage-notice-twice",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 1: lineage notices missing 0, extra 1",
            ),
            (
                KEPT,
                "operation 0, combination 5: lineage notices missing 0, extra 2",
            ),
            (
                RECOVERY,
                "combination 0: lineage notices missing 0, extra 3",
            ),
            (
                AGAIN,
                "operation 0, combination 1: lineage notices missing 0, extra 1",
            ),
            (
                REVOKED_SESSION,
                "combination 0: lineage notices missing 0, extra 3",
            ),
            (
                ENDED,
                "operation 0, combination 1: lineage notices missing 0, extra 1",
            ),
            (
                REVOKED_AGENT,
                "combination 0: lineage notices missing 0, extra 3",
            ),
            (UNRECORDED, "lineage notices missing 0, extra 9"),
        ],
    ),
    (
        Mode::LineageNoticePerJti,
        "audb18-lineage-notice-per-jti",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 2: lineage notices missing 0, extra 1",
            ),
            (
                KEPT,
                "operation 0, combination 5: lineage notices missing 0, extra 1",
            ),
            (
                RECOVERY,
                "combination 0: lineage notices missing 0, extra 1",
            ),
            (
                AGAIN,
                "operation 0, combination 2: lineage notices missing 0, extra 1",
            ),
            (
                REVOKED_SESSION,
                "combination 0: lineage notices missing 0, extra 1",
            ),
            (
                ENDED,
                "operation 0, combination 2: lineage notices missing 0, extra 1",
            ),
            (
                REVOKED_AGENT,
                "combination 0: lineage notices missing 0, extra 1",
            ),
            (UNRECORDED, "lineage notices missing 0, extra 3"),
        ],
    ),
    (
        Mode::LineageNoticeForRevokedToo,
        "audb18-lineage-notice-for-revoked",
        Shape::SkipsLineageRevocation,
        &[
            (
                REMOVAL,
                "operation 0, combination 4: lineage notices missing 0, extra 1",
            ),
            (
                KEPT,
                "operation 0, combination 6: lineage notices missing 0, extra 1",
            ),
            (
                RECOVERY,
                "combination 4: lineage notices missing 0, extra 1",
            ),
            (
                AGAIN,
                "operation 0, combination 4: lineage notices missing 0, extra 1",
            ),
            (
                REVOKED_SESSION,
                "combination 4: lineage notices missing 0, extra 1",
            ),
            (
                ENDED,
                "operation 0, combination 4: lineage notices missing 0, extra 1",
            ),
            (
                REVOKED_AGENT,
                "combination 4: lineage notices missing 0, extra 1",
            ),
            (UNRECORDED, "lineage notices missing 0, extra 2"),
        ],
    ),
    (
        Mode::RecoveryDropsRegistrationLineageNotices,
        "audb18-recovery-drops-registration-notices",
        Shape::SkipsLineageRevocation,
        &[
            (
                RECOVERY,
                "combination 0: lineage notices missing 3, extra 0",
            ),
            (
                REVOKED_SESSION,
                "combination 0: lineage notices missing 3, extra 0",
            ),
            (
                REVOKED_AGENT,
                "combination 0: lineage notices missing 3, extra 0",
            ),
            (UNRECORDED, "lineage notices missing 3, extra 0"),
        ],
    ),
    (
        Mode::LineageNoticeSkipsRevokedSession,
        "audb18-lineage-notice-skips-revoked-session",
        Shape::SkipsLineageRevocation,
        &[
            (
                REVOKED_SESSION,
                "combination 1: lineage notices missing 1, extra 0",
            ),
            (
                ENDED,
                "operation 0, combination 1: lineage notices missing 1, extra 0",
            ),
        ],
    ),
    (
        Mode::RecordedRemovalChangesKeptCreation,
        "audb18-removal-changes-kept-creation",
        Shape::SkipsLineageRevocation,
        &[(KEPT_TIMES, "the kept session times changed")],
    ),
    (
        Mode::RecordedRemovalChangesKeptExpiry,
        "audb18-removal-changes-kept-expiry",
        Shape::SkipsLineageRevocation,
        &[(KEPT_TIMES, "the kept session times changed")],
    ),
    (
        Mode::UnrecordedRecoveryForgetsConsumed,
        "audb18-unrecorded-recovery-forgets-consumed",
        Shape::SkipsLineageRevocation,
        &[(UNRECORDED, "consumed values not detected as reuse 5")],
    ),
    (
        Mode::UnrecordedRecoveryDropsLineageNotices,
        "audb18-unrecorded-recovery-drops-notices",
        Shape::SkipsLineageRevocation,
        &[(UNRECORDED, "lineage notices missing 9, extra 0")],
    ),
    (
        Mode::UnrecordedRecoveryDoublesLineageNotices,
        "audb18-unrecorded-recovery-doubles-notices",
        Shape::SkipsLineageRevocation,
        &[(UNRECORDED, "lineage notices missing 0, extra 9")],
    ),
];

fn lineage_table(name: &'static str, mode: Mode) -> TableRun {
    block_on(run_cases(
        name,
        || Fake::new(mode),
        &ledger_backed::lineages::lineage_cases(),
    ))
}

/// 記録と `keep_session` の両方があるときだけ壊れる形のうち、基本の表（[`ledger_backed::cases`]）も落とすものと、
/// 落ちるケース。
const BASE_DETECTS: [(&str, &[&str]); 3] = [
    (
        "audb18-recorded-kept-removal-keeps-passkey",
        &[
            "AUDB-68/removal-advances-applied",
            "AUDB-68/removal-stops-before-unapplied",
            "AUDB-70/removal-races-settle",
        ],
    ),
    (
        "audb18-recorded-kept-removal-skips-applied",
        &[
            "AUDB-68/removal-advances-applied",
            "AUDB-70/removal-races-settle",
        ],
    ),
    (
        "audb18-recorded-kept-removal-confirms",
        &[
            "AUDB-70/removal-keeps-confirmed",
            "AUDB-70/removal-races-settle",
        ],
    ),
];

/// 効果の表（`effect_cases`）だけが見分ける形。残した操作中のセッションで 2 回目を削除するため落ちる（`SESS-38`）。
const EFFECT_DETECTS: [(&str, &[&str]); 3] = [
    (
        "audb18-recorded-kept-removal-repeats-notice",
        &["AUDB-68/revoked-passkey-removal-revokes-sessions"],
    ),
    (
        "audb18-recorded-removal-ends-kept-session",
        &["AUDB-68/revoked-passkey-removal-revokes-sessions"],
    ),
    (
        "audb18-recorded-kept-removal-skips-applied",
        &["AUDB-68/revoked-passkey-removal-revokes-sessions"],
    ),
];

/// 系列を足す前からある表は、[`BASE_DETECTS`]・[`EFFECT_DETECTS`] の形を除いて、壊した形を見分けない。
#[test]
fn lineage_mutants_pass_the_tables_without_lineages() {
    let mut detected = 0;
    for (mode, id, ..) in ROWS {
        let base = BASE_DETECTS.iter().find(|(known, _)| *known == id);
        detected += usize::from(base.is_some());
        let expected: &[&str] = base.map_or(&[], |(_, cases)| cases);
        let effects = EFFECT_DETECTS.iter().find(|(known, _)| *known == id);
        for (cases, expected) in [
            (ledger_backed::cases(), expected),
            (
                ledger_backed::effects::effect_cases(),
                effects.map_or(&[], |(_, cases)| cases),
            ),
        ] {
            let run = block_on(run_cases(id, || Fake::new(mode), &cases));
            assert!(run.executed() > 0, "{id}");
            let failed: Vec<_> = run
                .outcomes()
                .iter()
                .filter(|o| o.failure().is_some())
                .map(|o| o.id())
                .collect();
            assert_eq!(failed, expected, "{id}: {run:?}");
        }
    }
    assert_eq!(detected, BASE_DETECTS.len());
}

#[test]
fn every_lineage_mutant_fails_exactly_the_expected_cases() {
    let control = lineage_table("control", Mode::Correct);
    assert_eq!(
        (control.executed(), control.failed()),
        (25, 0),
        "{control:?}"
    );
    let mut summary = MutationSummary::default();
    let mut wrong = Vec::new();
    let mut targeted = BTreeSet::new();
    for (mode, id, shape, expected) in ROWS {
        let targets: Vec<&'static str> = expected.iter().map(|(case, _)| *case).collect();
        targeted.extend(targets.iter().copied());
        let report = lineage_table(id, mode);
        let failed: Vec<_> = report
            .outcomes()
            .iter()
            .filter_map(|o| o.failure().map(|why| (o.id(), why)))
            .collect();
        let matches = failed.len() == expected.len()
            && failed
                .iter()
                .zip(expected)
                .all(|((got, why), (want, word))| got == want && why.ends_with(word));
        if !matches {
            wrong.push(format!("{id}: {failed:?}"));
        }
        let detection = assess(&control, &report, &targets);
        let mutant = Mutant {
            id,
            shape,
            targets: Vec::leak(targets),
        };
        summary.push(&mutant, detection);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!((summary.executed(), summary.undetected()), (ROWS.len(), 0));
    let cases: BTreeSet<&str> = control.outcomes().iter().map(|o| o.id()).collect();
    assert_eq!(targeted, cases, "a case without a mutant");
}
