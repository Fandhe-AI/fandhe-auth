//! 契約ケースの対照表（TASK-325）。破る向きごとに、不合格になるケースと理由を固定する。

use super::super::cases::{NOT_MARKED, NOT_STORED};
use super::subject::{Fault, Subject};
use super::{failed_without_overlap, in_parallel};

/// 不合格のケースと理由は完全一致で比べる（全件が落ちる壊れ方や、別の検査で落ちる形を通さない）。
/// 何度も現れる（ケース名, 理由）。
type Failed = (&'static str, &'static str);
const ACROSS: Failed = (
    "calls across instances",
    "a sequential call did not match the contract model",
);
const SEQUENTIAL_CALLS: Failed = (
    "sequential calls",
    "a sequential call did not match the contract model",
);
const PAUSED_START: Failed = (
    "interleaved begin",
    "a sequential call did not match the contract model",
);
const INTERLEAVED_RELEASE: Failed = (
    "interleaved release",
    "a sequential call did not match the contract model",
);
const INTERLEAVED_STORE: Failed = (
    "interleaved store",
    "the calls match no single point for the paused call",
);
const START_IS_UNIQUE: Failed = (
    "begin is unique",
    "concurrent begins did not yield exactly one mark",
);
const PAUSED_START_2: Failed = (
    "interleaved begin",
    "the calls match no single point for the paused call",
);
/// 読み戻した refresh が表に無い値のとき（どの行でも同じ理由）。
const UNKNOWN_REFRESH: &str = "read back a refresh that the case never wrote";
const UNKNOWN_ACCESS: &str = "read back an access token that the case never wrote";
const HELD_REFUSED: Failed = (
    "held revoke",
    "a store refused while held changed the revoked record",
);
const HELD_REVOCATION_HIDDEN: Failed = (
    "held revoke",
    "a revocation made while held was not visible before unlock",
);
const START_PER_KEY: Failed = ("begin per key", "begin returned the refresh of another key");

/// 理由の文言は検査の行ごとに違うので、行を足したら、その行で落ちる `Fault` を足す。
#[test]
fn control_the_contract_cases_catch_broken_stores() {
    let table: [(Fault, &[(&str, &str)]); 104] = [
        (
            Fault::NoExclusion,
            &[
                (
                    "exclusion",
                    "a second acquire completed while the exclusion was held",
                ),
                (
                    "shared exclusion",
                    "two instances held the exclusion at once",
                ),
            ],
        ),
        (
            Fault::WaitGivesUp,
            &[
                (
                    "exclusion",
                    "a second acquire completed while the exclusion was held",
                ),
                (
                    "shared exclusion",
                    "two instances held the exclusion at once",
                ),
            ],
        ),
        (
            Fault::GuardNeverReleases,
            &[
                (
                    "exclusion",
                    "the waiting acquire did not complete after the drop",
                ),
                ("generation", "acquire did not complete after the drop"),
                ("marks persist", "the exclusion could not be taken again"),
                (
                    "shared exclusion",
                    "another instance could not take the released exclusion",
                ),
                ("unwinding", "unwinding did not release the exclusion"),
            ],
        ),
        (
            Fault::AcquireReadsGenerationBeforeWaiting,
            &[
                (
                    "exclusion",
                    "the waiting acquire returned the generation from before the wait",
                ),
                (
                    "shared exclusion",
                    "another instance took the exclusion with an old generation",
                ),
            ],
        ),
        (
            Fault::AcquireReturnsFirstGeneration,
            &[
                (
                    "exclusion",
                    "the waiting acquire returned the generation from before the wait",
                ),
                ("generation", "acquire saw another generation"),
                (
                    "generation per key",
                    "acquire returned the generation of another key",
                ),
                (
                    "shared exclusion",
                    "another instance took the exclusion with an old generation",
                ),
            ],
        ),
        (
            Fault::AcquireIgnoringKey,
            &[(
                "generation per key",
                "acquire returned the generation of another key",
            )],
        ),
        (
            Fault::GenerationIgnoringKey,
            &[(
                "generation per key",
                "the generation of another key was read",
            )],
        ),
        (
            Fault::GenerationHiddenUntilUnlock,
            &[
                ("generation", "the new generation was not visible"),
                (
                    "held store",
                    "a generation stored by the holder was not visible",
                ),
                HELD_REVOCATION_HIDDEN,
            ],
        ),
        (
            Fault::RevocationGenerationHiddenWhileHeld,
            &[HELD_REVOCATION_HIDDEN],
        ),
        (
            Fault::BeginAlwaysUnresolved,
            &[
                ("exclusion", NOT_MARKED),
                START_IS_UNIQUE,
                ("begin order", NOT_MARKED),
                ("begin value", NOT_MARKED),
                ("release", NOT_MARKED),
                ("mark numbers", NOT_MARKED),
                ("store is unique", NOT_MARKED),
                ("refused store", NOT_MARKED),
                ("generation", NOT_MARKED),
                ("marks persist", NOT_MARKED),
                ("begin per key", NOT_MARKED),
                ("release per key", NOT_MARKED),
                ("store per key", NOT_MARKED),
                ("generation per key", NOT_MARKED),
                ("marks over time", NOT_MARKED),
                ("shared exclusion", NOT_MARKED),
                ("shared mark", NOT_MARKED),
                ("unwinding", NOT_MARKED),
                ("held mark", NOT_MARKED),
                ("held store", NOT_MARKED),
                ("held revoke", NOT_MARKED),
                ("held mark over time", NOT_MARKED),
                PAUSED_START,
                ("interleaved store", NOT_MARKED),
                SEQUENTIAL_CALLS,
                ACROSS,
                ("interleaved release", NOT_MARKED),
            ],
        ),
        (Fault::SplitBegin, &[START_IS_UNIQUE, PAUSED_START_2]),
        (
            Fault::UnresolvedBeforeSuperseded,
            &[
                ("begin order", "another generation was not superseded"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
            ],
        ),
        (
            Fault::SupersededBeforeMissing,
            &[
                (
                    "begin order",
                    "a revoked record was not missing for the old generation",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
            ],
        ),
        (
            Fault::BeginIgnoringRevocation,
            &[
                (
                    "begin order",
                    "a revoked record was not missing for its own generation",
                ),
                ("interleaved begin", "a mark number was reused"),
                SEQUENTIAL_CALLS,
                ACROSS,
                ("interleaved release", "a mark number was reused"),
            ],
        ),
        (
            Fault::SupersededBeginClearsMark,
            &[
                ("begin order", "a superseded begin cleared the mark"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
            ],
        ),
        (
            Fault::AlteredRefresh,
            &[
                ("begin value", "begin returned another refresh"),
                START_PER_KEY,
                (
                    "held store",
                    "a refresh stored by the holder was not visible",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StaleRefresh,
            &[
                (
                    "begin value",
                    "begin after a store returned another refresh",
                ),
                START_PER_KEY,
                (
                    "held store",
                    "a refresh stored by the holder was not visible",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RefreshCachedAcrossLogin,
            &[
                (
                    "begin value",
                    "begin after a new login returned another refresh",
                ),
                (
                    "held store",
                    "a refresh stored by the holder was not visible",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::BeginIgnoringKey,
            &[
                START_PER_KEY,
                ("release per key", NOT_MARKED),
                ("store per key", NOT_MARKED),
                ("absent key", "a key that never existed was not missing"),
            ],
        ),
        (
            Fault::BeginMarksEveryKey,
            &[
                ("begin per key", "begin placed a mark on another key"),
                ("release per key", NOT_MARKED),
                ("store per key", NOT_MARKED),
            ],
        ),
        (
            Fault::NumbersRestartPerGeneration,
            &[
                ("mark numbers", "a mark number was reused"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                ("interleaved release", "a mark number was reused"),
            ],
        ),
        (
            Fault::ReleaseDoesNothing,
            &[
                (
                    "release",
                    "a matching release did not clear the mark for the next begin",
                ),
                ("mark numbers", "no mark could be placed after a release"),
                (
                    "release per key",
                    "a release did not clear the mark of its own key",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::ReleaseIgnoringNumber,
            &[
                ("release", "a release with another number cleared the mark"),
                ("mark numbers", "a repeated release cleared a later mark"),
                (
                    "interleaved begin",
                    "a repeated release cleared the current mark",
                ),
                SEQUENTIAL_CALLS,
                ACROSS,
                (
                    "interleaved release",
                    "a repeated release cleared the current mark",
                ),
            ],
        ),
        (
            Fault::ReleaseIgnoringNumberAfterLogin,
            &[
                (
                    "mark numbers",
                    "an old number cleared the mark of a later generation",
                ),
                (
                    "interleaved begin",
                    "a repeated release cleared the current mark",
                ),
                SEQUENTIAL_CALLS,
                ACROSS,
                (
                    "interleaved release",
                    "a repeated release cleared the current mark",
                ),
            ],
        ),
        (
            Fault::ReleaseIgnoringGeneration,
            &[(
                "release",
                "a release for another generation cleared the mark",
            )],
        ),
        (
            Fault::ReleaseIgnoringKey,
            &[(
                "release per key",
                "a release cleared the mark of another key",
            )],
        ),
        (
            Fault::SplitRelease,
            &[(
                "interleaved release",
                "the calls match no single point for the paused call",
            )],
        ),
        (
            Fault::ReleaseRewritesRecord,
            &[
                ("release", "a release changed the record"),
                ("mark numbers", "no mark could be placed after a release"),
                (
                    "release per key",
                    "a release did not clear the mark of its own key",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::ReleaseOnUnlock,
            &[
                (
                    "marks persist",
                    "taking the exclusion again cleared the mark",
                ),
                ("unwinding", "unwinding removed the mark placed before it"),
            ],
        ),
        (
            Fault::ReleaseOnAcquire,
            &[
                (
                    "marks persist",
                    "taking the exclusion again cleared the mark",
                ),
                ("unwinding", "unwinding removed the mark placed before it"),
            ],
        ),
        (
            Fault::MarkExpiresAfterUses,
            &[("marks persist", "the mark did not outlive the exclusion")],
        ),
        (
            Fault::StoreIgnoringGeneration,
            &[
                ("store is unique", "a repeated store was accepted"),
                ("refused store", "another generation was accepted"),
                SEQUENTIAL_CALLS,
                ACROSS,
            ],
        ),
        (
            Fault::StoreIgnoringGenerationWhileMarked,
            &[
                ("store is unique", "a late store was accepted"),
                ("refused store", "another generation was accepted"),
                SEQUENTIAL_CALLS,
                ACROSS,
            ],
        ),
        (
            Fault::StoreRefusedWhileMarked,
            &[
                ("exclusion", NOT_STORED),
                ("begin value", NOT_STORED),
                ("mark numbers", NOT_STORED),
                ("store is unique", NOT_STORED),
                ("generation", NOT_STORED),
                ("store per key", NOT_STORED),
                ("generation per key", NOT_STORED),
                ("shared exclusion", NOT_STORED),
                ("held store", NOT_STORED),
                PAUSED_START,
                ("interleaved store", NOT_STORED),
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StoreIgnoringRevocation,
            &[
                (
                    "refused store",
                    "a store for the generation of a revoked record was accepted",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StoreRevivesRevoked,
            &[
                (
                    "refused store",
                    "a store for the old generation of a revoked record was accepted",
                ),
                (
                    "held revoke",
                    "a store was accepted after another instance revoked the record",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StoreIgnoringKey,
            &[
                ("begin per key", NOT_STORED),
                ("store per key", "a store changed the record of another key"),
                (
                    "generation per key",
                    "setup: the generations of the two keys are equal",
                ),
            ],
        ),
        (
            Fault::StoreClearsEveryMark,
            &[("store per key", "a store cleared the mark of another key")],
        ),
        (
            Fault::StoreKeepsMark,
            &[
                ("begin value", "no mark could be placed after a store"),
                ("mark numbers", "a store left the mark in place"),
                ("store is unique", "the store did not clear the mark"),
                PAUSED_START,
                ("interleaved store", NOT_MARKED),
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StoreWritesOldRefresh,
            &[
                (
                    "exclusion",
                    "a store made while held was not complete after the drop",
                ),
                ("begin value", "the store did not write the new refresh"),
                (
                    "store is unique",
                    "repeated stores did not advance the record once",
                ),
                START_PER_KEY,
                (
                    "store per key",
                    "a store did not write the record of its own key",
                ),
                (
                    "shared exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "held store",
                    "a refresh stored by the holder was not visible",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StoreReportsWithoutWriting,
            &[
                (
                    "exclusion",
                    "a store made while held was not complete after the drop",
                ),
                ("begin value", "the store did not write the new refresh"),
                ("mark numbers", "a store left the mark in place"),
                ("store is unique", "a repeated store was accepted"),
                ("generation", "the new generation was not visible"),
                ("begin per key", NOT_MARKED),
                (
                    "store per key",
                    "a store did not write the record of its own key",
                ),
                (
                    "generation per key",
                    "setup: the generations of the two keys are equal",
                ),
                (
                    "shared exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "held store",
                    "a generation stored by the holder was not visible",
                ),
                PAUSED_START,
                ("interleaved store", NOT_MARKED),
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::SplitStore,
            &[
                (
                    "store is unique",
                    "concurrent stores were not accepted once",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::SplitStoreHidesTheSecondWrite,
            &[
                (
                    "store is unique",
                    "concurrent stores did not keep only the winning tokens",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::LosingStoreRestoresMark,
            &[
                ("store is unique", "concurrent stores left a mark in place"),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::RefusedStoreClearsMark,
            &[
                ("store is unique", "a late store cleared the mark"),
                ("refused store", "a refused store cleared the mark"),
                SEQUENTIAL_CALLS,
                ACROSS,
            ],
        ),
        (
            Fault::RefusedStoreWrites,
            &[
                (
                    "store is unique",
                    "repeated stores did not advance the record once",
                ),
                ("refused store", "a refused store wrote"),
                HELD_REFUSED,
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RefusedStoreRevivesRevoked,
            &[
                ("refused store", "a refused store changed a revoked record"),
                HELD_REFUSED,
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RefusalAsError,
            &[
                ("store is unique", "store failed"),
                ("refused store", "store failed"),
                ("held revoke", "store failed"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RevokeLeavesRecordValid,
            &[
                (
                    "begin order",
                    "a revoked record was not missing for the old generation",
                ),
                ("refused store", "the revocation was not recorded"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RevokeKeepsGeneration,
            &[
                ("generation", "revocation did not advance"),
                HELD_REVOCATION_HIDDEN,
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::LoginKeepsGeneration,
            &[
                ("generation", "a new login did not advance"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::LoginKeepsMark,
            &[
                ("begin value", "no mark could be placed after a login"),
                ("mark numbers", "a new login left the mark in place"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::LoginKeepsRefresh,
            &[
                ("begin value", "the new login did not write its tokens"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::BeginNeverMarks,
            &[
                START_IS_UNIQUE,
                ("begin order", "a superseded begin cleared the mark"),
                (
                    "release",
                    "a release for another generation cleared the mark",
                ),
                ("mark numbers", "a repeated release cleared a later mark"),
                ("store is unique", "a late store cleared the mark"),
                ("refused store", "a refused store cleared the mark"),
                (
                    "marks persist",
                    "taking the exclusion again cleared the mark",
                ),
                (
                    "release per key",
                    "a release cleared the mark of another key",
                ),
                ("store per key", "a store cleared the mark of another key"),
                ("marks over time", "the passage of time cleared the mark"),
                ("shared mark", "another instance did not see the mark"),
                ("unwinding", "unwinding removed the mark placed before it"),
                ("held mark", "a mark placed by the holder was not visible"),
                ("held mark over time", "a held mark was lost as time passed"),
                ("interleaved begin", "a mark number was reused"),
                SEQUENTIAL_CALLS,
                ACROSS,
                ("interleaved release", "a mark number was reused"),
            ],
        ),
        (Fault::BeginChecksRecordBeforeWaiting, &[PAUSED_START_2]),
        (
            Fault::BeginInsertsAbsentKey,
            &[("absent key", "a key that never existed was not missing")],
        ),
        (
            Fault::MarkExpiresWithTime,
            &[
                ("marks over time", "the passage of time cleared the mark"),
                ("held mark over time", "a held mark was lost as time passed"),
            ],
        ),
        (
            Fault::RecordPerInstance,
            &[
                (
                    "begin is unique",
                    "concurrent begins did not yield exactly one mark",
                ),
                (
                    "shared exclusion",
                    "two instances held the exclusion at once",
                ),
                ("shared mark", "another instance did not see the mark"),
                (
                    "shared generation",
                    "another instance did not see the new generation",
                ),
                ("held mark", "a mark placed by the holder was not visible"),
                (
                    "held store",
                    "a generation stored by the holder was not visible",
                ),
                HELD_REVOCATION_HIDDEN,
                ("held mark over time", "a held mark was lost as time passed"),
                ("interleaved begin", "a mark number was reused"),
                SEQUENTIAL_CALLS,
                ACROSS,
                ("interleaved release", "a mark number was reused"),
            ],
        ),
        (
            Fault::UnwindingRollsBackMark,
            &[("unwinding", "unwinding removed the mark placed before it")],
        ),
        (
            Fault::LeaseExpiryDropsMark,
            &[("held mark over time", "a held mark was lost as time passed")],
        ),
        (
            Fault::GuardKeptOnPanic,
            &[("unwinding", "unwinding did not release the exclusion")],
        ),
        (Fault::StoreClearsMarkBeforeWriting, &[INTERLEAVED_STORE]),
        (Fault::StoreClearsMarkAfterWriting, &[INTERLEAVED_STORE]),
        (
            Fault::StoreWritesRefreshAfterGeneration,
            &[
                (
                    "exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "store is unique",
                    "repeated stores did not advance the record once",
                ),
                ("begin per key", NOT_MARKED),
                (
                    "store per key",
                    "a store did not write the record of its own key",
                ),
                (
                    "shared exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "held store",
                    "the record stored by the holder was not visible",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (Fault::StoreClearsMarkAgainLater, &[INTERLEAVED_STORE]),
        (
            Fault::StoreInsertsAbsentKey,
            &[(
                "absent key",
                "a store for a key that never existed was accepted",
            )],
        ),
        (
            Fault::RefusedStoreInsertsAbsentKey,
            &[("absent key", "a refused store created a record")],
        ),
        (Fault::BeginReadsRefreshAfterWaiting, &[PAUSED_START_2]),
        (
            Fault::StoreRechecksOnlyPresence,
            &[
                (
                    "store is unique",
                    "concurrent stores were not accepted once",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::BeginTakesNumberEarly,
            &[("interleaved begin", "a mark number was reused")],
        ),
        (
            Fault::BeginMarksAfterCheck,
            &[START_IS_UNIQUE, PAUSED_START_2],
        ),
        (
            Fault::SplitReleaseAfterWaiting,
            &[(
                "interleaved release",
                "the calls match no single point for the paused call",
            )],
        ),
        (
            Fault::SplitReleaseRechecksGeneration,
            &[(
                "interleaved release",
                "the calls match no single point for the paused call",
            )],
        ),
        (
            Fault::StoreBumpsAfterRefresh,
            &[
                (
                    "store is unique",
                    "concurrent stores were not accepted once",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::BeginIgnoringGeneration,
            &[
                ("begin order", "another generation was not superseded"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
            ],
        ),
        (
            Fault::RefusedStoreWritesAccessTokenOverErased,
            &[
                ("refused store", UNKNOWN_REFRESH),
                ("held revoke", UNKNOWN_REFRESH),
                ("interleaved begin", UNKNOWN_REFRESH),
                ("sequential calls", UNKNOWN_REFRESH),
                ("calls across instances", UNKNOWN_REFRESH),
                ("interleaved release", UNKNOWN_REFRESH),
            ],
        ),
        (
            Fault::RevokedReleaseWritesOtherRefresh,
            &[PAUSED_START, SEQUENTIAL_CALLS, ACROSS, INTERLEAVED_RELEASE],
        ),
        (
            Fault::StaleReleaseRestoresErasedRefresh,
            &[PAUSED_START, SEQUENTIAL_CALLS, ACROSS, INTERLEAVED_RELEASE],
        ),
        (
            Fault::StaleReleaseRestoresErasedTokens,
            &[PAUSED_START, SEQUENTIAL_CALLS, ACROSS, INTERLEAVED_RELEASE],
        ),
        (
            Fault::RevokedBeginWritesOtherRefresh,
            &[PAUSED_START, SEQUENTIAL_CALLS, ACROSS, INTERLEAVED_RELEASE],
        ),
        (
            Fault::RevokedRefusedStoreWritesOtherRefresh,
            &[
                ("refused store", "a refused store changed a revoked record"),
                HELD_REFUSED,
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RefusedStoreWritesInvalidRowForAbsentKey,
            &[(
                "absent key",
                "a refused store wrote to a key that never existed",
            )],
        ),
        (
            Fault::StoreKeepsOldAccessToken,
            &[
                (
                    "exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "begin value",
                    "the store did not write the new access token",
                ),
                (
                    "store is unique",
                    "repeated stores did not advance the record once",
                ),
                (
                    "store per key",
                    "a store did not write the record of its own key",
                ),
                (
                    "shared exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "held store",
                    "the record stored by the holder was not visible",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StoreDropsAccessToken,
            &[
                (
                    "exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "begin value",
                    "the store did not write the new access token",
                ),
                (
                    "store is unique",
                    "repeated stores did not advance the record once",
                ),
                (
                    "store per key",
                    "a store did not write the record of its own key",
                ),
                (
                    "shared exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "held store",
                    "the record stored by the holder was not visible",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::StoreWritesRefreshAsAccessToken,
            &[
                ("exclusion", UNKNOWN_ACCESS),
                ("begin value", UNKNOWN_ACCESS),
                ("store is unique", UNKNOWN_ACCESS),
                ("store per key", UNKNOWN_ACCESS),
                ("generation per key", UNKNOWN_ACCESS),
                ("shared exclusion", UNKNOWN_ACCESS),
                ("shared generation", UNKNOWN_ACCESS),
                ("held store", UNKNOWN_ACCESS),
                ("interleaved begin", UNKNOWN_ACCESS),
                ("sequential calls", UNKNOWN_ACCESS),
                ("calls across instances", UNKNOWN_ACCESS),
                ("interleaved release", UNKNOWN_ACCESS),
            ],
        ),
        (
            Fault::RefusedStoreWritesAccessToken,
            &[
                (
                    "store is unique",
                    "concurrent stores did not keep only the winning tokens",
                ),
                ("refused store", "a refused store wrote"),
                HELD_REFUSED,
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RevokedRefusedStoreWritesAccessToken,
            &[
                ("refused store", "a refused store changed a revoked record"),
                HELD_REFUSED,
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::ReleaseWritesAccessToken,
            &[
                ("release", "a release changed the record"),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::BeginErasesAccessToken,
            &[
                ("begin is unique", "concurrent begins changed the record"),
                ("begin value", "a begin changed the record"),
                (
                    "held store",
                    "the record stored by the holder was not visible",
                ),
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::WaitTimesOutWithError,
            &[
                (
                    "exclusion",
                    "a waiting acquire failed while the exclusion was held",
                ),
                (
                    "shared exclusion",
                    "a waiting acquire failed while the exclusion was held",
                ),
            ],
        ),
        (
            Fault::StoreDropsAccessTokenWhileHeld,
            &[
                (
                    "exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "shared exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "held store",
                    "the record stored by the holder was not visible",
                ),
            ],
        ),
        (
            Fault::AccessTokenRolledBackOnRelease,
            &[
                (
                    "exclusion",
                    "a store made while held was not complete after the drop",
                ),
                (
                    "shared exclusion",
                    "a store made while held was not complete after the drop",
                ),
            ],
        ),
        (
            Fault::LosingStoreWritesAccessToken,
            &[
                (
                    "store is unique",
                    "concurrent stores did not keep only the winning tokens",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::LaterCallsEraseRevokedTokens,
            &[PAUSED_START, SEQUENTIAL_CALLS, ACROSS, INTERLEAVED_RELEASE],
        ),
        (
            Fault::RevokedRefusedStoreErasesTokens,
            &[
                ("refused store", "a refused store changed a revoked record"),
                HELD_REFUSED,
                PAUSED_START,
                SEQUENTIAL_CALLS,
                ACROSS,
                INTERLEAVED_RELEASE,
            ],
        ),
        (
            Fault::RepeatedRevocationErasesWithoutAdvancing,
            &[PAUSED_START, SEQUENTIAL_CALLS, ACROSS, INTERLEAVED_RELEASE],
        ),
        (
            Fault::HeldRevokedRefusedStoreWritesAccessToken,
            &[HELD_REFUSED],
        ),
        (
            Fault::LosingBeginClearsMarkAndFails,
            &[(
                "begin is unique",
                "no mark remained after concurrent begins",
            )],
        ),
        (
            Fault::BeginStopsMarkingAfterContention,
            &[
                (
                    "begin is unique",
                    "no mark remained after concurrent begins",
                ),
                ("interleaved begin", "a mark number was reused"),
            ],
        ),
        (
            Fault::ContendedStoresWriteAndFail,
            &[
                (
                    "store is unique",
                    "concurrent stores did not keep only the winning tokens",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::FailingBeginWritesRefresh,
            &[
                ("begin is unique", "concurrent begins changed the record"),
                PAUSED_START_2,
            ],
        ),
        (
            Fault::FailingBeginWritesAccessToken,
            &[
                ("begin is unique", "concurrent begins changed the record"),
                PAUSED_START_2,
            ],
        ),
        (
            Fault::ContendedStoresClearMarkAndFail,
            &[
                (
                    "store is unique",
                    "failed concurrent stores cleared the mark",
                ),
                INTERLEAVED_STORE,
            ],
        ),
        (
            Fault::RefusesAlthoughNothingWasWritten,
            &[
                (
                    "store is unique",
                    "a concurrent store was refused although nothing was written",
                ),
                INTERLEAVED_STORE,
            ],
        ),
    ];
    let got = in_parallel(&table, |&(fault, _)| {
        failed_without_overlap(move |a, b| Subject::new(Some(fault), a, b))
    });
    for ((fault, expected), got) in table.iter().zip(got) {
        assert_eq!(got, *expected, "{fault:?}");
    }
}
