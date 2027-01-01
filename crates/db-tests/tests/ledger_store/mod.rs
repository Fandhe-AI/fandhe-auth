//! 台帳の契約ケースに渡す試験専用の偽の実装と、壊した形の切り替え（`AUDB-68`・`AUDB-70`）。
//!
//! `ledger_fake` と変異の枠（`mutation`）が共有する。メモリ実装（TASK-716）でも DB の実装でもなく、
//! `tests/` の中だけに置く。

pub(crate) mod effects;
pub(crate) mod invitations;
pub(crate) mod lineages;

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialRevocation, LeasedOutboxNotice, LedgerActor,
    LedgerApplicationStore, LedgerApplyError, LedgerChange, LedgerEntryKind, LedgerGapSettlement,
    LedgerHead, LedgerId, LedgerIdRegistration, LedgerOperatorId, LedgerPage, LedgerReapplyBatch,
    LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq, LedgerSeqMatch, LedgerTarget,
    LedgerTip, LedgerWriterId, NewLedgerEntry, OutboxEntryId, OutboxSenderId, PrincipalId,
    PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RecoveryCompletion,
    RecoveryFlowStore, RecoveryStart, Rejection, RevocationStore, SessionId, SessionRevocation,
    StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_db_tests::contract::ledger_backed::{UnusableSession, UnusableSessionSeed};
use fandhe_auth_db_tests::contract::ledger_raw_records::LedgerRawAppend;
use fandhe_auth_db_tests::contract::ledger_settlement::{
    LedgerSettlementEntry, LedgerSettlementReadBack, LedgerSettlementRecordFailure,
};
use fandhe_auth_db_tests::contract::recovery_flow::{
    CompleteInjection, RecoveryFlowInterruptedComplete, RecoveryFlowReadBack, RecoveryFlowSeed,
    RecoveryObservation, RecoverySeedPlan,
};
use fandhe_auth_db_tests::contract::revocation::principal_injection::{
    PrincipalInterruptedRevoke, PrincipalRevokeInjection,
};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

/// 偽の台帳の ID。作るたびに乱数で決める。
pub(crate) struct Identity(pub(crate) LedgerId);

impl Default for Identity {
    fn default() -> Self {
        let mut bytes = [0; 16];
        for half in bytes.chunks_mut(8) {
            half.copy_from_slice(&RandomState::new().hash_one(0u8).to_le_bytes());
        }
        Self(LedgerId::new(bytes))
    }
}

/// 一度だけ `Pending` を返してから進む future（並行の割り込みを起こす）。
pub(crate) struct YieldOnce(pub(crate) bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Mode {
    Correct,
    /// 欠番を作る正しい形。
    Gaps,
    /// 長い ID・NUL を含む ID の追記だけを拒む（合格にする形）。
    RefusesUnusualAppend,
    /// 最後の番号の読みと追記を 2 往復に分ける。
    SplitSeq,
    /// 番号を先に採り、後で記録を足す。
    LateInsert,
    /// 追記のときに直前の記録を書き換える。
    RewritesPrevious,
    /// actor を落として保存する。
    DropsActor,
    /// 2 件以上のページで 2 件目を抜かす。
    PageSkips,
    /// 一部の追記を保存せずに `Ok` で返す。
    LostAppend,
    /// 最後の番号を 1 件古く返す。
    StaleLastSeq,
    /// 最後の番号に、記録の無い次の採番の値を返す。
    CounterLastSeq,
    /// 読むたびに違う台帳の ID を返す。
    IdPerRead,
    /// 記録の読みで、先頭の読みと違う台帳の ID を返す。
    PageOtherId,
    /// 台帳の ID の登録が、前の値を書き換える。
    RegisterOverwrites,
    /// 違う ID の登録に `Registered` を返す（値は変えない）。
    RegisterAcceptsOther,
    /// 同じ ID の 2 回目の登録を拒む。
    RegisterRefusesSame,
    /// 登録した ID を読むと、常に未登録を返す。
    RegisteredIsNone,
    /// 登録を「読む」と「書く」の 2 往復に分ける。
    RegisterReadsBeforeWriting,
    /// 再適用が台帳の ID を照らさない。
    ReapplyIgnoresLedgerId,
    /// 欠番の記録が台帳の ID を照らさない。
    SettleIgnoresLedgerId,
    /// 番号の比較が台帳の ID を照らさない。
    ConfirmIgnoresLedgerId,
    /// 未登録を一致として通す。
    UnregisteredPasses,
    /// 空の並びと欠番は台帳の ID を照らさない。
    EmptySkipsLedgerId,
    /// 再適用が、書いた後で台帳の ID の誤りを返す。
    ReapplyWritesThenRefusesId,
    /// 番号の比較が、違う台帳に「一致せず」を返す。
    OtherLedgerIsUnmatched,
    /// 番号の比較が、違う台帳を拒みながら確かめた番号を進める。
    OtherLedgerConfirms,
    /// 追記の後で台帳の ID が変わる。
    IdChangesAfterAppend,
    /// どの台帳も同じ ID を返す。
    SharedId,
    /// 長い ID・NUL を含む ID の再適用を失敗にする。
    ReapplyFailsOnUnusual,
    /// 接続の ID を切り詰めて適用する。
    TruncatesId,
    /// 適用済みの記録の接続を一覧に入れない。
    OmitsApplied,
    /// 接続を両方の一覧に入れる。
    BothLists,
    /// 並びの記録の種類だけで一覧を作る。
    ListsByRecordKind,
    /// 自動の actor・actor なしの記録を適用する。
    AppliesAutomatic,
    /// 飛ばした番号を返さない。
    HidesSkipped,
    /// 飛ばした番号を越えて進める。
    AdvancesPastSkipped,
    /// 飛ばした後も止まらず、後続の記録で番号を進める。
    ContinuesAfterSkipped,
    /// actor の判定を接続の記録にだけ掛ける。
    ChecksConnectionActorOnly,
    /// 飛ばした接続の無効化を適用して一覧に入れる（番号は止める）。
    AppliesSkippedDisable,
    /// 欠番の操作が、証拠の範囲の次の番号まで済みにする。
    SettlesPastProof,
    /// 欠番の操作が、証拠の最後まで一気に進める。
    SettleJumpsToLast,
    /// 欠番の操作が何もせず `Ok` を返す。
    SettleNoop,
    /// 欠番の監査の記録を残さない。
    SettleRecordsNothing,
    /// 別の担当を記録する。
    SettleRecordsOtherOperator,
    /// 別の時刻を記録する。
    SettleRecordsOtherTime,
    /// 番号を落として記録する。
    SettleRecordsDropsNumbers,
    /// 同じ欠番の 2 回目を記録しない。
    SettleRecordsOnce,
    /// 記録の失敗を無視して番号を進める。
    SettleIgnoresRecordFailure,
    /// 拒否の確かめの前に記録を残す。
    SettleRecordsBeforeRefusing,
    /// 番号を先に確定し、記録の失敗で `Err` を返す。
    SettleWritesBeforeRecordFailure,
    /// 後から来た記録を、区分を見ずに適用済みとして飛ばす。
    LateRecordPasses,
    /// 再適用が、適用済みの番号以下の記録を区分を見ずに飛ばす。
    LateRecordPassesBelowApplied,
    /// 印の操作が、適用済みの番号以下の印を区分を見ずに成功にする。
    MarkPassesBelowApplied,
    /// 欠番の操作が、適用済みの番号以下の番号の区分を見ずに成功にする。
    SettlePassesBelowApplied,
    /// 記録を添えた削除が、適用済みの番号より後ろの欠番を見ずに成功にする。
    RemovalPassesGapAboveApplied,
    /// 再適用が、欠番でぶつかると並びの passkey を失効させて拒む。
    ReapplyRevokesThenRefuses,
    /// 再適用が、欠番でぶつかると接続の状態だけを変えて拒む。
    ReapplyChangesConnectionsThenRefuses,
    /// 再適用が、欠番でぶつかると確かめた番号だけを動かして拒む。
    ReapplyRefusalConfirms,
    /// 印の操作が、欠番でぶつかると確かめた番号だけを動かして拒む。
    MarkRefusalConfirms,
    /// 欠番の操作が、食い違うと確かめた番号だけを動かして拒む。
    SettleRefusalConfirms,
    /// 欠番の操作が、適用済みの番号を欠番で上書きして進める。
    SettleOverwritesApplied,
    /// 欠番の操作が、食い違いのない番号を書いてから拒む。
    SettleWritesBeforeRefusing,
    /// 欠番の操作が確かめた番号も進める。
    SettleConfirms,
    /// 通常の操作が、欠番の番号の記録を黙って通す。
    LateOperationPasses,
    /// 通常の操作が、欠番の番号の記録を拒む前に passkey を失効させる。
    LateOperationWritesThenRefuses,
    /// 通常の操作が、欠番の番号の記録を拒むが、残りの記録の番号の行を残す。
    LateOperationLeavesRow,
    /// 再適用が区分を先に読んでから譲り、後で書く。重なった番号の効果は書かない。
    ReapplyReadsBeforeWriting,
    /// 欠番の操作が区分を先に読んでから譲り、後で書く。重なった番号は何もしない。
    SettleReadsBeforeWriting,
    /// 印の操作が区分を先に読んでから譲り、後で書く。重なった番号は何もしない。
    MarkReadsBeforeWriting,
    /// 記録を添えた削除が区分を先に読んでから譲り、後で書く。
    RemovalReadsBeforeWriting,
    /// 記録を添えた復旧の完了が区分を先に読んでから譲り、後で書く。
    RecoveryReadsBeforeWriting,
    /// 再適用が区分を先に調べて譲り、手前から書いて欠番でぶつかると、手前を残して拒む。
    ReapplyKeepsFrontAfterReading,
    /// 再適用が調べずに手前から書き、欠番でぶつかると、手前を残して拒む。
    ReapplyKeepsFront,
    /// 復旧の完了が区分を先に調べて譲り、欠番でぶつかると、手前の番号の行を残して拒む。
    RecoveryKeepsFrontAfterReading,
    /// 再適用が後ろの番号から書き、欠番でぶつかると、後ろを残して拒む。
    ReapplyKeepsBack,
    /// 復旧の完了が調べて譲らずに、欠番でぶつかると、手前の番号の行を残して拒む。
    RecoveryKeepsFront,
    /// 復旧の完了が、欠番でぶつかると、後ろの番号の行を残して拒む。
    RecoveryKeepsBack,
    /// 欠番の操作が手前の番号から書き、ぶつかると、手前の行を残して拒む。
    SettleKeepsFront,
    /// 欠番の番号の記録を添えた操作を拒むが、確かめた番号を進める。
    LateOperationConfirms,
    /// 印の番号まで一気に進める。
    MarkAdvancesToMax,
    /// 印の操作が種類と actor を見ない。
    MarkIgnoresKind,
    /// 印の操作が何もせず `Ok` を返す。
    MarkNoop,
    /// 印の操作が記録済みの番号の書き手の違いを見ない。
    MarkIgnoresWriter,
    /// 再適用が印を拒んで並び全体を失敗にする。
    ReapplyRefusesMark,
    /// 再適用が並びの先の記録済みの番号へ進まない。
    ReapplyStopsAtBatch,
    /// 再適用が記録済みの最大の番号へ飛ぶ。
    ReapplyJumpsToMax,
    /// 再適用が未適用の記録を済みと記録するだけで、効果を落とす。
    ReapplyDropsEffect,
    /// 印の actor が自動の記録でも受ける（人でない actor を受ける）。
    MarkAcceptsAnyAutomatic,
    /// 印の追記が番号を使わず、今の最後の番号を返す。
    MarkReusesSeq,
    /// 印だけ actor を落として保存する。
    MarkStoredWithoutActor,
    /// 印の再適用が全接続を無効にする。
    ReapplyMarkDisablesConnections,
    /// 印の操作が全接続を無効にする。
    MarkOpDisablesConnections,
    /// 印の操作が、未適用の番号の初回の適用でだけ全接続を無効にする。
    MarkOpDisablesOnFirstApply,
    /// 印だけの並びで、適用済みの番号を並びの最後の番号に置き換える。
    ReapplyOldMarksGoBack,
    /// 確かめる操作が何もせず、今の確かめた番号を返す。
    ConfirmNoop,
    /// 一致を見ずに、渡された番号をそのまま入れる。
    ConfirmTakesAnyNumber,
    /// 一致でなく、適用済みの番号以下なら進める。
    ConfirmAtOrBelowApplied,
    /// 古い番号で確かめた番号を戻す。
    ConfirmGoesBack,
    /// 確かめた番号が渡された番号と等しければ、一致と返す（過去の一致を今回の一致にする）。
    MatchedByConfirmed,
    /// 適用済みの番号を確かめた番号として返す。
    ConfirmedIsApplied,
    /// 印の適用で確かめた番号も進める。
    MarkConfirms,
    /// 再適用で確かめた番号も進める。
    ReapplyConfirms,
    /// 比べた後に、適用済みの番号を記録済みの最大へ進める（未適用の記録を越える）。
    ConfirmJumpsToMax,
    /// 記録を添えた削除が確かめた番号も進める。
    RemovalConfirms,
    /// 記録を添えた復旧の完了が確かめた番号も進める。
    RecoveryConfirms,
    /// 削除が、未確認のときだけ確かめた番号も進める。
    RemovalConfirmsFromNone,
    /// 削除が、確認済みのときだけ確かめた番号も進める。
    RemovalConfirmsFromSome,
    /// 復旧の完了が、未確認のときだけ確かめた番号も進める。
    RecoveryConfirmsFromNone,
    /// 復旧の完了が、確認済みのときだけ確かめた番号も進める。
    RecoveryConfirmsFromSome,
    /// 記録を添えた削除が適用済みの番号を進めない。
    RemovalSkipsApplied,
    /// 記録を添えた復旧の完了が適用済みの番号を進めない。
    RecoverySkipsApplied,
    /// 拒否した削除が適用済みの番号を進める。
    RefusedRemovalMoves,
    /// 拒否した復旧の完了が適用済みの番号を進める。
    RefusedRecoveryMoves,
    /// 拒否した削除が、済みの番号の行だけを残す。
    RefusedRemovalLeavesRow,
    /// 拒否した復旧の完了が、済みの番号の行だけを残す。
    RefusedRecoveryLeavesRow,
    /// 削除が、未適用の記録を越えて記録の番号へ飛ぶ。
    RemovalJumps,
    /// 復旧の完了が、未適用の記録を越えて記録の番号へ飛ぶ。
    RecoveryJumps,
    /// 削除が番号を進めるだけで、passkey を失効させない。
    RemovalKeepsPasskey,
    /// 復旧の完了が番号を進めるだけで、旧い passkey を失効させない。
    RecoveryKeepsPasskey,
    /// 削除が passkey の失効と番号は扱うが、セッションを失効させない。
    RemovalKeepsSessions,
    /// 復旧の完了が passkey と番号は扱うが、セッションを失効させない。
    RecoveryKeepsSessions,
    /// 削除が通常のスコープのセッションだけを失効させ、復旧のスコープを残す。
    RemovalKeepsRecoverySessions,
    /// 途中で失敗した削除が、番号の行だけを残す。
    InterruptedRemovalLeavesRow,
    /// 途中で失敗した削除が、適用済みの番号だけを動かす。
    InterruptedRemovalMovesApplied,
    /// 途中で失敗した削除が、状態の更新だけを残す。
    InterruptedRemovalKeepsState,
    /// 途中で失敗した復旧の完了が、番号の行だけを残す。
    InterruptedRecoveryLeavesRow,
    /// 途中で失敗した復旧の完了が、適用済みの番号だけを動かす。
    InterruptedRecoveryMovesApplied,
    /// 途中で失敗した復旧の完了が、状態の更新だけを残す。
    InterruptedRecoveryKeepsState,
    /// 途中で失敗した復旧の完了が、2 件目の番号の行だけを残す。
    InterruptedRecoveryLeavesLaterRow,
    /// 失効済みの passkey の削除が、番号だけ進めてセッションを残す。
    RevokedRemovalKeepsSessions,
    /// 失効済みの passkey の記録つきの削除を拒否する。
    RevokedRemovalRefused,
    /// 失効させるものが無い削除が通知を重ねる。
    RevokedRemovalRepeatsNotice,
    /// 適用済みの番号として台帳の最後の番号を返す（台帳の先行が見えない）。
    AppliedIsLast,
    /// 再適用が連絡先の変更を済みにせず、飛ばしたとも返さない（先行が解消しない）。
    ReapplySilentlyOmitsKind,
    /// 呼んだ時に読んだ番号を基に、他の呼び出しが進めた番号を並びの最後の番号へ書き戻す。
    ReapplyWritesStaleNumber,
    /// 呼んだ時に読んだ「適用した番号」で未適用かを決め、番号を比べずに接続の状態を書く。
    ReapplyChecksBeforeWrite,
    /// 適用済みの記録も、番号を比べずに接続の状態へ書き直す。
    ReappliesAppliedRecords,
    /// 並びの全部が適用済みなら、適用済みの番号を並びの最後の番号に置き換える。
    RepeatMovesNumberBack,
    /// 読むときに actor の欠けを人の actor に写す。
    ReadFillsMissingActor,
    /// 再適用が受けない actor の記録を、読み取りから黙って落とす。
    ReadDropsRefusedRecords,
    /// 自動の actor の記録は適用しないが、番号を返さない（actor なしだけ返す）。
    HidesSkippedAutomatic,
    /// 正しい形。最初の確かめる操作だけ `Retryable` を返す。
    RetriesConfirmOnce,
    /// 削除が失効の通知も変更の記録も書かない。
    RemovalSilent,
    /// 削除が失効の通知だけを書かない。
    RemovalSkipsNotice,
    /// 削除が変更の記録だけを書かない。
    RemovalSkipsRecord,
    /// 復旧の完了が失効の通知も変更の記録も書かない。
    RecoverySilent,
    /// 復旧の完了が旧いコードを使えるまま残す。
    RecoveryKeepsOldCodes,
    /// 復旧の完了が新しいコードを保存しない。
    RecoveryDropsNewCodes,
    /// 削除が別の本人の passkey も失効させる。
    RemovalRevokesOtherPasskeys,
    /// 削除が別の本人のセッションも失効させる。
    RemovalEndsOtherSessions,
    /// 復旧の完了が別の本人の passkey も失効させる。
    RecoveryRevokesOtherPasskeys,
    /// 復旧の完了が別の本人のセッションも失効させる。
    RecoveryEndsOtherSessions,
    /// 復旧の完了が復旧セッションだけを残す。
    RecoveryKeepsRecoverySessions,
    /// 復旧の完了が通常のセッションだけを残す。
    RecoveryKeepsNormalSessions,
    /// 途中で失敗した削除が、通知だけを残す。
    InterruptedRemovalLeavesNotice,
    /// 途中で失敗した削除が、変更の記録だけを残す。
    InterruptedRemovalLeavesRecord,
    /// 途中で失敗した復旧の完了が、通知だけを残す。
    InterruptedRecoveryLeavesNotice,
    /// 途中で失敗した復旧の完了が、変更の記録だけを残す。
    InterruptedRecoveryLeavesRecord,
    /// 番号と接続だけを進め、本人の効果を落とす。
    EffectsDropPrincipal,
    /// 同じく、資格情報の効果を落とす。
    EffectsDropCredential,
    /// 同じく、鍵の効果を落とす。
    EffectsDropKey,
    /// 停止・削除が API Key の失効を残さない。
    EffectsNoApiKeys,
    /// 再開が API Key の失効を消す。
    EffectsApiKeysFollowLatest,
    /// 適用済みの停止・再開を書き直す。
    EffectsRewritesStateOnRepeat,
    /// 同時の呼び出しが先に適用した停止・再開を、番号を比べずに書く。
    EffectsStaleStateWrite,
    /// 削除の後の再開で戻る。
    EffectsReactivatesDeleted,
    /// 後から届いた古い停止で戻る。
    EffectsOlderStopWins,
    /// 失効の時刻を適用のたびに書き直す。
    EffectsRewritesCredentialTime,
    /// 退役の時刻を適用のたびに書き直す。
    EffectsRewritesKeyTime,
    /// 失効・退役の時刻に、記録の時刻でなく適用した時刻（固定の値）を書く。
    EffectsStampsApplyTime,
    /// 失効・退役の時刻を秒へ丸める。
    EffectsTruncatesTime,
    /// 同じ対象の後の番号の記録で、時刻を書き直す。
    EffectsNewerRecordMovesTime,
    /// 番号で重複を除いた上で、時刻の小さい記録が後から適用されたら、小さい方を残す。
    EffectsLowersTime,
    /// 通常の削除が置いた失効の時刻を、再適用で書き直す。
    EffectsReapplyMovesRemovalTime,
    /// 復旧の完了が置いた失効の時刻を、再適用で書き直す。
    EffectsReapplyMovesRecoveryTime,
    /// 1 回の並びを credential と鍵ごとに番号が最小の 1 件へ畳み、番号で重複を除かずに時刻を上書きする（通常の操作の時刻は残す）。
    EffectsCollapsesBatchPerTarget,
    /// 対照。番号の順に届かない記録では、番号が最小の記録の時刻に合わせる（契約は未定）。
    EffectsAlignsToOldestRecord,
    /// 飛ばしたと報告しながら本人へ適用する。
    EffectsAppliesSkippedPrincipal,
    /// 同じく、資格情報へ適用する。
    EffectsAppliesSkippedCredential,
    /// 同じく、鍵へ適用する。
    EffectsAppliesSkippedKey,
    /// 記録の無い対象まで変える。
    EffectsChangesUnrecorded,
    /// API Key の失効の番号を、最大を取らずに上書きする。
    EffectsApiKeysOverwrite,
    /// 停止・再開の書き込みが連絡先の再確認の印を消す。
    EffectsStateWriteClearsContact,
    /// 削除の後の停止で停止中に変える。
    EffectsStopsDeleted,
    /// 1 回の並びで、資格情報・鍵の記録を種類ごとに最初の 1 件だけ書く。
    EffectsFirstPerKind,
    /// 同じく、最後の 1 件だけ書く。
    EffectsLastPerKind,
    /// 番号が最大の停止・再開を選んでから actor を見て飛ばし、手前の停止を落とす。
    EffectsPicksLatestBeforeActor,
    /// 連絡先の変更の書き込みが行全体を上書きし、停止・削除を有効に戻す。
    EffectsContactWriteReactivates,
    /// API Key のまとめての失効の書き込みが、同じく停止・削除を有効に戻す。
    EffectsApiKeysWriteReactivates,
    /// 1 回の並びで、API Key のまとめての失効を最初の 1 件だけ書く。
    EffectsOneApiKeysRevocation,
    /// passkey・鍵・削除だけ、対象の番号が最大の記録を選んでから actor を見て、手前を落とす。
    EffectsPicksLatestDestructive,
    /// 飛ばした記録より後ろの記録を、効果を書かずに済みにする。
    EffectsDropsBehindSkipped,
    /// 1 回の並びで、資格情報・鍵の記録を種類ごとに 2 つの対象までしか書かない。
    EffectsTwoPerKind,
    /// 削除を終端として、後の API Key のまとめての失効を無視する（正しい形の対照）。
    EffectsIgnoresRevocationAfterDeletion,
    /// 削除の後の API Key のまとめての失効で、失効の番号を消す。
    EffectsDeletedApiKeysGoBack,
    /// 接続で、番号が最大の記録を選んでから actor を見る。
    EffectsPicksLatestConnection,
    /// 削除が系列を失効させない。
    RemovalKeepsLineages,
    /// 復旧の完了が系列を失効させない。
    RecoveryKeepsLineages,
    /// 削除が最初の系列だけ失効させる。
    RemovalRevokesFirstLineageOnly,
    /// 削除が最後の系列だけ失効させる。
    RemovalRevokesLastLineageOnly,
    /// 復旧の完了が最初の系列だけ失効させる。
    RecoveryRevokesFirstLineageOnly,
    /// 復旧の完了が最後の系列だけ失効させる。
    RecoveryRevokesLastLineageOnly,
    /// 削除が別の発行先の系列を残す。
    RemovalKeepsOtherClientLineages,
    /// 削除が `jti` を記録しない。
    RemovalSkipsJtiRecords,
    /// 復旧の完了が `jti` を記録しない。
    RecoverySkipsJtiRecords,
    /// 削除が最後の `jti` だけ記録する。
    RemovalRecordsLatestJtiOnly,
    /// 削除が `jti` を記録するだけで系列を失効させない。
    RemovalRecordsWithoutRevoking,
    /// 復旧の完了が登録の系列を残す。
    RecoveryKeepsAgentLineages,
    /// 削除が登録の系列も失効させる。
    RemovalRevokesAgentLineages,
    /// 削除が残すセッションの系列も失効させる。
    RemovalRevokesKeptLineages,
    /// 削除が別の本人の系列も失効させる。
    RemovalRevokesOtherPrincipalLineages,
    /// 復旧の完了が別の本人の系列も失効させる。
    RecoveryRevokesOtherPrincipalLineages,
    /// 失効済みの passkey の削除が系列を失効させない。
    RevokedRemovalKeepsLineages,
    /// 失効済みの passkey の削除が、`keep_session` があると系列を失効させない。
    RevokedKeptRemovalKeepsLineages,
    /// 保存先に無い `keep_session` を渡された削除が、系列を失効させない。
    RemovalUnknownKeepSkipsLineages,
    /// 復旧の完了が失効済みの登録の系列を残す。
    RecoverySkipsRevokedRegistrationLineages,
    /// 削除が `jti` を記録した後で消費済みの行を消す。
    RemovalDeletesRecordedConsumedRows,
    /// 復旧の完了の失効が消費済みの印を失う。
    RecoveryForgetsConsumed,
    /// 途中で止めた、失効済みの passkey の `keep_session` つきの削除が系列の失効を残す。
    InterruptedAgainKeptRemovalRevokes,
    /// 失効のときに記録した後で未消費の行を消す（正しい形の対照）。
    LineagesDeleteUnconsumedRows,
    /// 失効済みの passkey の削除が、残す対象にならない `keep_session` を受けると、番号だけ済みにする。
    RevokedRemovalWithoutKeptDoesNothing,
    /// 記録と `keep_session` がある削除が系列だけ失効させ、ほかのセッションは有効なまま。
    RecordedKeptRemovalKeepsSessions,
    /// 記録つきの削除が残すセッションまで失効させる。
    RecordedRemovalEndsKeptSession,
    /// 記録つきの削除が、残すセッションでない 1 件を残す。
    RecordedRemovalKeepsWrongSession,
    /// 途中で止めた `keep_session` つきの削除がセッションの失効を残す。
    InterruptedKeptRemovalEndsSessions,
    /// 系列 1 本の失効が消費済みの行を消す。
    LineageRevocationForgetsConsumed,
    /// 記録と `keep_session` を付けた削除が passkey を失効させない。
    RecordedKeptRemovalKeepsPasskey,
    /// 記録と `keep_session` を付けた削除が適用済みの番号を進めない。
    RecordedKeptRemovalSkipsApplied,
    /// 記録と `keep_session` を付けた削除が確かめた番号を進める。
    RecordedKeptRemovalConfirms,
    /// 記録と `keep_session` を付けた削除が通知を書かない。
    RecordedKeptRemovalSkipsNotice,
    /// 記録と `keep_session` を付けた削除が変更の記録を書かない。
    RecordedKeptRemovalSkipsRecord,
    /// 失効させるものの無い、記録と `keep_session` を付けた削除が通知を足す。
    RecordedKeptRemovalRepeatsNotice,
    /// 途中で止めた `keep_session` つきの削除が passkey の失効を残す。
    InterruptedKeptRemovalRevokesPasskey,
    /// 失効済みのセッションか登録がある復旧の完了が旧い passkey を残す。
    RecoveryWithRevokedHolderKeepsPasskeys,
    /// 記録と `keep_session` を付けた削除が、同じ本人の別の passkey を失効させる。
    RecordedKeptRemovalRevokesWrongPasskey,
    /// 記録と `keep_session` を付けた削除が、別の本人の passkey を受け付ける。
    RecordedKeptRemovalAcceptsForeign,
    /// 記録があり `keep_session` が別の本人の有効なセッションのとき、別の本人の passkey を受け付ける。
    RecordedForeignKeepRemovalAcceptsForeign,
    /// 記録があり `keep_session` が削除の対象の持ち主の有効なセッションのとき、その passkey の削除を受け付ける。
    RecordedOwnerKeepRemovalAcceptsForeign,
    /// 記録と `keep_session` を付けた削除が、どこにも無い passkey を受け付ける。
    RecordedKeptRemovalAcceptsMissing,
    /// 記録と `keep_session` を付けた削除が、未適用の記録を越えて記録の番号へ飛ぶ。
    RecordedKeptRemovalJumps,
    /// 記録と `keep_session` を付けた削除が、欠番で済みにした番号を受け付ける。
    RecordedKeptRemovalPassesSettled,
    /// 記録と `keep_session` を付けた削除が、確認済みのときだけ確かめた番号を進める。
    RecordedKeptRemovalConfirmsFromSome,
    /// 失効済みの passkey の削除が、新しく失効させた分の通知を書かない。
    RevokedRemovalSkipsNotice,
    /// 失効済みの passkey の削除が、新しく失効させた分の変更の記録を書かない。
    RevokedRemovalSkipsRecord,
    /// 復旧の完了が変更の記録だけを書かない。
    RecoverySkipsRecord,
    /// 復旧の完了が旧い passkey の 1 件を残し、新しい passkey を失効させる。
    RecoveryRevokesNewPasskey,
    /// 途中で止めた、残す対象にならない `keep_session` の削除がセッションの失効を残す。
    InterruptedUnkeptRemovalEndsSessions,
    /// 途中で止めた、失効済みのセッションか登録がある復旧の完了がセッションの失効を残す。
    InterruptedRevokedHolderRecoveryEndsSessions,
    /// 記録があり `keep_session` が保存先に無い値のときだけ、passkey を失効させない。
    RecordedUnknownKeepRemovalKeepsPasskey,
    /// 記録があり `keep_session` が保存先に無い値のときだけ、別の本人の passkey を受け付ける。
    RecordedUnknownKeepRemovalAcceptsForeign,
    /// 手前に未適用の記録があると、削除が何も書かずに `Ok`。
    RemovalIgnoresBehindUnapplied,
    /// 手前に未適用の記録があると、復旧の完了が何も書かずに `Ok`。
    RecoveryIgnoresBehindUnapplied,
    /// 手前に未適用の記録があると、削除・復旧がセッションを失効させない。
    BehindUnappliedKeepsSessions,
    /// 手前に未適用の記録があると、削除・復旧が変更の記録を書かない。
    BehindUnappliedSkipsRecord,
    /// 拒否する削除が、本人のセッションを失効させる。
    RefusedRemovalEndsActorSessions,
    /// 拒否する削除が、対象の持ち主のセッションを失効させる。
    RefusedRemovalEndsTargetSessions,
    /// 拒否する削除が通知を書く。
    RefusedRemovalNotifies,
    /// 拒否する削除が変更の記録を書く。
    RefusedRemovalRecords,
    /// 拒否する復旧の完了が、本人のセッションを失効させる。
    RefusedRecoveryEndsSessions,
    /// 拒否する復旧の完了が通知を書く。
    RefusedRecoveryNotifies,
    /// 欠番の番号で拒む削除が、本人のセッションを失効させる。
    SettledRemovalEndsSessions,
    /// 欠番の番号で拒む復旧の完了が通知を書く。
    SettledRecoveryNotifies,
    /// 手前に未適用の記録があると、削除が系列を失効させない。
    BehindRemovalKeepsLineages,
    /// 手前に未適用の記録があると、復旧の完了が系列を失効させない。
    BehindRecoveryKeepsLineages,
    /// 手前に未適用の記録があると、削除が `jti` を記録しない。
    BehindRemovalSkipsJtiRecords,
    /// 手前に未適用の記録があると、復旧の完了が `jti` を記録しない。
    BehindRecoverySkipsJtiRecords,
    /// 手前に未適用の記録があり `keep_session` が有効なとき、削除がほかのセッションを残す。
    BehindKeptRemovalKeepsSessions,
    /// 手前に未適用の記録があり `keep_session` が有効なとき、削除が通知を書かない。
    BehindKeptRemovalSkipsNotice,
    /// 手前に未適用の記録があり `keep_session` が有効なとき、削除が変更の記録を書かない。
    BehindKeptRemovalSkipsRecord,
    /// 欠番の番号で拒む削除が、本人の系列を失効させる。
    SettledRemovalRevokesLineages,
    /// 欠番の番号で拒む削除が、有効な `keep_session` のときだけ本人のセッションを失効させる。
    SettledKeptRemovalEndsSessions,
    /// 途中で止めた削除が系列の失効を残す。
    InterruptedRemovalRevokesLineages,
    /// 途中で止めた削除が `jti` の記録を残す。
    InterruptedRemovalRecordsJtis,
    /// 途中で止めた復旧の完了が系列の失効を残す。
    InterruptedRecoveryRevokesLineages,
    /// 途中で止めた復旧の完了が `jti` の記録を残す。
    InterruptedRecoveryRecordsJtis,
    /// 系列を逆順に失効させる（正しい形の対照）。
    LineagesReversed,
    /// 操作と読み出しが 1 回おきに `Retryable` を返す（正しい形の対照）。
    LineagesRetryEveryOther,
    /// 削除が系列の行を消し、`jti` を記録しない。
    RemovalDeletesRowsWithoutRecords,
    /// 削除が消費済みの行を消し、残りだけ記録する。
    RemovalDeletesConsumedRows,
    /// 復旧の完了が最初の登録の系列だけ失効させる。
    RecoveryRevokesFirstRegistrationOnly,
    /// 復旧の完了が最後の登録の系列だけ失効させる。
    RecoveryRevokesLastRegistrationOnly,
    /// 削除が失効済みの `keep_session` の系列も残す。
    RemovalSparesRevokedKeepLineages,
    /// 復旧の完了が失効済みのセッションの系列を残す。
    RecoverySkipsRevokedSessionLineages,
    /// 削除が、`keep_session` に渡していない失効済みのセッションの系列を残す。
    RemovalSkipsRevokedSessionLineages,
    RecordedRemovalChangesKeptCreation,
    RecordedRemovalChangesKeptExpiry,
    UnrecordedRecoveryForgetsConsumed,
    UnrecordedRecoveryDropsLineageNotices,
    UnrecordedRecoveryDoublesLineageNotices,
    /// 失効させた系列の通知を、1 回の操作で 1 件だけ書く。
    LineageNoticeOncePerOperation,
    /// 失効させた系列の通知を 2 件書く。
    LineageNoticeTwicePerLineage,
    /// 失効させた系列の通知を `jti` の数だけ書く。
    LineageNoticePerJti,
    /// 失効済みだった系列にも通知を書く。
    LineageNoticeForRevokedToo,
    /// 登録の系列の通知を書かない。
    RecoveryDropsRegistrationLineageNotices,
    /// 失効済みのセッションの系列は、失効させるが通知を書かない。
    LineageNoticeSkipsRevokedSession,
    /// 削除がセッションごとに 1 つの発行先の系列だけ失効させる。
    RemovalRevokesOneClientPerSession,
    /// 削除が残すセッションの 2 つ目の発行先の系列を失効させる。
    RemovalRevokesKeptOtherClient,
    /// 復旧の完了が失効を読み戻しにだけ出し、回転は通す。
    RecoveryNotEnforcedOnRotation,
    /// 削除の後に登録の系列の回転を拒む。
    RemovalBlocksAgentRotation,
    /// 別の本人の `keep_session` を渡した削除が系列を残す。
    RemovalForeignKeepSkipsLineages,
    /// コミットの直前で止めた削除だけが系列の失効を残す。
    InterruptedRemovalRevokesAtCommit,
    /// コミットの直前で止めた復旧の完了だけが系列の失効を残す。
    InterruptedRecoveryRevokesAtCommit,
    /// `keep_session` つきの削除を止めると系列の失効が残る。
    InterruptedKeptRemovalRevokes,
    /// 失効済みの passkey の削除を止めると系列の失効が残る。
    InterruptedAgainRemovalRevokes,
    /// 印の適用が台帳の ID を照らさない。
    MarkIgnoresLedgerId,
    /// 記録を添えた削除が台帳の ID を照らさない。
    RemovalIgnoresLedgerId,
    /// 記録を添えた復旧の完了が台帳の ID を照らさない。
    RecoveryIgnoresLedgerId,
    /// 印と記録を添えた操作が、未登録を一致として通す。
    RecordedUnregisteredPasses,
    /// 適用済みの番号の記録は、台帳の ID を照らさない。
    RecordedSkipsDoneNumber,
    /// 適用済みの番号の記録は、復旧の完了だけ台帳の ID を照らさない。
    RecoverySkipsDoneNumber,
    /// 台帳の ID で拒みながら、番号の行を残す。
    RecordedRefusalLeavesRow,
    /// 台帳の ID で拒みながら、本人の passkey とセッションを失効させる。
    RecordedRefusalRevokes,
    /// 台帳の ID で拒みながら、適用済みの番号を動かす。
    RecordedRefusalMovesApplied,
    /// 台帳の ID で拒みながら、確かめた番号を動かす。
    RecordedRefusalConfirms,
    /// 違う ID に `AlreadyConsumed` を返す。
    RecordedRefusesAsConsumed,
    /// 違う ID に `Unknown` を返す。
    RecordedRefusesAsUnknown,
    /// 未登録と違う ID の拒否を取り違える。
    RecordedSwapsRefusals,
    /// 登録した DB でも、記録を示さない削除と復旧の完了を通す。
    UnrecordedPasses,
    /// 登録した DB でも、記録を添えない削除を通す。
    UnrecordedRemovalPasses,
    /// 登録した DB でも、記録を示さない復旧の完了を通す。
    UnrecordedRecoveryPasses,
    /// 記録が無いと拒みながら、本人の passkey とセッションを失効させる。
    UnrecordedRefusalRevokes,
    /// 記録が無いと拒みながら、本人の系列を失効させる。
    UnrecordedRefusalRevokesLineages,
    /// 記録が無いと拒みながら、復旧セッションを使う。
    UnrecordedRefusalUsesRecoverySession,
    /// 記録が無いと拒みながら、通知を足す。
    UnrecordedRefusalNotifies,
    /// 記録が無いと拒みながら、変更の記録を足す。
    UnrecordedRefusalRecords,
    /// 記録が無いと拒みながら、適用済みの番号を動かす。
    UnrecordedRefusalMovesApplied,
    /// 記録が無いと拒みながら、確かめた番号を動かす。
    UnrecordedRefusalConfirms,
    /// 記録を示さない復旧の完了を、0 件と示したものと同じに扱う。
    UnrecordedNoneAsZero,
    /// 0 件と示した復旧の完了も拒む。
    ZeroStatedRefused,
    /// 0 件と示されたら、残る passkey があっても失効させて通す。
    ZeroStatedTrusted,
    /// 未登録の DB でも、記録を示さない操作を拒む。
    UnrecordedRefusedWhileUnregistered,
    /// 記録が無い拒否に、違う台帳の種類を返す。
    UnrecordedRefusesAsDifferent,
    /// 記録が無い拒否に、未登録の種類を返す。
    UnrecordedRefusesAsUnregistered,
    /// 記録が無い拒否に、消費済みの種類を返す。
    UnrecordedRefusesAsConsumed,
    /// 記録を添えない削除で、対象の確かめを先にする。
    UnrecordedTargetCheckedFirst,
    /// `keep_session` を渡した記録なしの削除だけを通す。
    UnrecordedKeptRemovalPasses,
    /// 削除が操作中のセッションの条件を見ない。
    ActingIgnored,
    /// 保存先に無い操作中のセッションを通す。
    ActingUnstoredPasses,
    /// 別の本人の有効なセッションを通す。
    ActingForeignPasses,
    /// 失効済みの本人のセッションを通す。
    ActingRevokedPasses,
    /// 記録つきの削除だけ、操作中の絶対期限・無操作の期限・スコープのどれか 1 つを見ない。
    RecordedRemovalSkipsExpiry,
    RecordedRemovalSkipsIdle,
    RecordedRemovalSkipsScope,
    /// 使えないセッションの準備が、保存せずに ID だけを返す。
    UnusableSeedSkipsStore,
    /// 同じ形を、復旧のスコープの準備だけで行う。
    UnusableRecoverySeedSkipsStore,
    /// 操作中のセッションで拒んだ削除が、記録の番号を済みにする。
    ActingRefusalSettles,
    /// 同じく、本人のセッションを失効させる。
    ActingRefusalEndsSessions,
    /// 同じく、本人の系列を失効させる。
    ActingRefusalRevokesLineages,
    /// 同じく、通知を書く。
    ActingRefusalNotifies,
    /// 登録済みかを適用済みの番号の有無で見て、番号が無ければ記録なしの操作を通す。
    UnrecordedPassesBeforeFirstApplied,
    /// 未登録を覚えて、登録の後も記録なしの操作を通す。
    UnrecordedRemembersUnregistered,
    /// 記録を添えない削除で、別の本人の passkey のときだけ消費済みを返す。
    UnrecordedForeignTargetConsumed,
    /// 対象を理由にした記録つきの拒否に、記録が要るという種類を返す。
    TargetRefusalSaysRecordRequired,
    /// 欠番と競合した削除は、番号を記録して成功を返し passkey を失効させない。再適用は済んだ番号でも失効を当て直す。
    RacedRemovalKeepsPasskey,
    /// 同じ形の復旧の完了。
    RacedRecoveryKeepsPasskey,
    /// 再適用が済んだ番号でも passkey の失効を当て直す（正しい形の対照）。
    ReapplyRevokesAppliedAgain,
    /// 0 件と示した復旧が、通常のセッションを残す。
    ZeroStatedKeepsSessions,
    /// 0 件と示した復旧が、系列を残す。
    ZeroStatedKeepsLineages,
    /// 0 件と示した復旧が、通知を足さない。
    ZeroStatedSkipsNotice,
    /// 0 件と示した復旧が、確かめた番号を動かす。
    ZeroStatedConfirms,
    /// ID を読めないときに、記録なしの操作を通す。
    UnreadablePasses,
    /// ID を読めないときに、記録が要るという拒否を返す。
    UnreadableRejects,
    /// ID を読めないときに、失敗を返しながら本人の passkey とセッションを失効させる。
    UnreadableRevokes,
    /// 追記の戻りの台帳の ID が、固定の別の値。
    AppendReturnsFixedId,
    /// 追記の戻りの台帳の ID が、毎回違う。
    AppendReturnsIdPerCall,
}

#[derive(Clone, Copy, PartialEq)]
enum Disposition {
    Applied,
    Gap,
}

#[derive(Default)]
pub(crate) struct State {
    identity: Identity,
    /// この DB に登録した台帳の ID。
    registered: Option<LedgerId>,
    /// 登録の前の DB を一度でも見たか。
    seen_unregistered: bool,
    /// 台帳の ID を読めない状態（試験の準備）。
    pub(crate) unreadable: bool,
    /// 呼ばれて、まだ書いていない欠番の番号。
    settling: BTreeSet<i64>,
    /// 台帳の ID を読んだ回数。
    id_reads: u8,
    records: Vec<LedgerRecord>,
    /// 欠番の操作の監査の記録。
    settlements: Vec<LedgerSettlementEntry>,
    counter: i64,
    applied: i64,
    confirmed: i64,
    /// 済みの番号の区分と書き手の ID。
    done: BTreeMap<i64, (Disposition, Option<LedgerWriterId>)>,
    connections: BTreeMap<String, (bool, i64)>,
    confirm_retried: bool,
    /// 本人ごとの passkey（`true` は失効）。
    credentials: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, bool>>,
    /// 本人ごとの有効な（通常, 復旧）セッションの数。
    sessions: BTreeMap<Vec<u8>, (usize, usize)>,
    /// 本人ごとの未使用の復旧コードの数。
    codes: BTreeMap<Vec<u8>, usize>,
    /// 失効の通知と変更の記録の件数。
    notices: usize,
    change_records: usize,
    /// 途中の失敗の注入が呼ばれた位置（削除, 復旧の完了）。
    pub(crate) removal_points: BTreeSet<String>,
    pub(crate) recovery_points: BTreeSet<String>,
    /// 台帳の再適用が残す状態（`effects`）。
    effects: effects::Effects,
    lineages: lineages::Lineages,
}

impl State {
    /// 記録済みの番号が続く所まで進める（欠番は越えない）。
    fn follow(&mut self) {
        while self.done.contains_key(&(self.applied + 1)) {
            self.applied += 1;
        }
    }

    /// `mode` が返す確かめた番号。
    fn confirmed_as(&self, mode: Mode) -> Option<LedgerSeq> {
        let value = match mode {
            Mode::ConfirmedIsApplied => self.applied,
            _ => self.confirmed,
        };
        LedgerSeq::new(value)
    }

    /// 通常の操作の記録を適用済みにする。
    pub(crate) fn mark_done(&mut self, records: &[LedgerRecord]) {
        self.leave_rows(records);
        self.follow();
    }

    /// 済みの番号の行だけを足す（適用済みの番号は動かさない）。
    fn leave_rows(&mut self, records: &[LedgerRecord]) {
        for record in records {
            self.done
                .entry(record.seq().get())
                .or_insert((Disposition::Applied, record.writer()));
        }
    }

    /// 番号の行を残さず、適用済みの番号だけを記録の番号まで動かす。
    pub(crate) fn move_applied(&mut self, records: &[LedgerRecord]) {
        for record in records {
            self.applied = self.applied.max(record.seq().get());
        }
    }

    /// 欠番の操作の監査の記録を 1 件足す。
    fn record_settlement(&mut self, mode: Mode, settlement: &LedgerGapSettlement) {
        let mut entry = LedgerSettlementEntry::new(
            settlement.operator().clone(),
            settlement.at_ms(),
            settlement.ledger(),
            settlement.numbers().to_vec(),
        );
        match mode {
            Mode::SettleRecordsNothing => return,
            Mode::SettleRecordsOnce => {
                if self.settlements.iter().any(|e| e.numbers == entry.numbers) {
                    return;
                }
            }
            Mode::SettleRecordsOtherOperator => {
                entry.operator = LedgerOperatorId::new(vec![0]).expect("operator");
            }
            Mode::SettleRecordsOtherTime => entry.at_ms += 1,
            Mode::SettleRecordsDropsNumbers => entry.numbers.clear(),
            _ => {}
        }
        self.settlements.push(entry);
    }

    /// 欠番でない区分で記録済みの番号があるか。
    fn other_than_gap(&self, seqs: &[i64]) -> bool {
        seqs.iter()
            .any(|seq| self.done.get(seq).is_some_and(|d| d.0 != Disposition::Gap))
    }

    /// 欠番と記録済みの番号か。
    fn other_than_applied(&self, seq: i64) -> bool {
        self.done
            .get(&seq)
            .is_some_and(|d| d.0 != Disposition::Applied)
    }

    /// 欠番と記録した番号の適用すべき記録が並びにあるか。
    fn late(&self, batch: &LedgerReapplyBatch) -> bool {
        self.late_after(batch, 0)
    }

    /// `floor` より後の番号に限った [`Self::late`]。
    fn late_after(&self, batch: &LedgerReapplyBatch, floor: i64) -> bool {
        batch.records().iter().any(|r| {
            let stored = self.done.get(&r.seq().get());
            r.seq().get() > floor
                && r.kind().accepts_actor(r.actor())
                && stored.is_some_and(|(d, _)| *d != Disposition::Applied)
        })
    }

    /// 欠番と記録した番号の記録が混じるか。通常の操作は書く前に拒む。
    fn settled(&self, records: &[LedgerRecord]) -> bool {
        records.iter().any(|r| {
            let stored = self.done.get(&r.seq().get());
            stored.is_some_and(|d| d.0 == Disposition::Gap)
        })
    }

    /// 成功した通常の操作の後の番号。`removal` は削除か復旧の完了か。
    fn after_operation(&mut self, mode: Mode, records: &[LedgerRecord], removal: bool) {
        let skips = match mode {
            Mode::RemovalSkipsApplied => removal,
            Mode::RecoverySkipsApplied => !removal,
            _ => false,
        };
        if !skips {
            self.mark_done(records);
        }
        let jumps = match mode {
            Mode::RemovalJumps => removal,
            Mode::RecoveryJumps => !removal,
            _ => false,
        };
        if jumps && let Some(last) = records.last() {
            self.applied = self.applied.max(last.seq().get());
        }
        let none = self.confirmed == 0;
        let confirms = match mode {
            Mode::RemovalConfirms => removal,
            Mode::RecoveryConfirms => !removal,
            Mode::RemovalConfirmsFromNone => removal && none,
            Mode::RemovalConfirmsFromSome => removal && !none,
            Mode::RecoveryConfirmsFromNone => !removal && none,
            Mode::RecoveryConfirmsFromSome => !removal && !none,
            _ => false,
        };
        if confirms {
            self.confirmed = self.applied;
        }
    }

    /// 本人の全セッション（`kept` なら残す 1 件を除く）を失効させ、失効させたものがあったかを返す。
    fn end_sessions(&mut self, principal: &[u8], kept: bool) -> bool {
        let kept = usize::from(kept);
        self.sessions
            .get_mut(principal)
            .is_some_and(|(normal, recovery)| {
                let ended = *normal + *recovery > kept;
                (*normal, *recovery) = ((*normal).min(kept), 0);
                ended
            })
    }

    /// 本人の通常のセッションだけを失効させ、あったかを返す。
    fn end_normal_sessions(&mut self, principal: &[u8], kept: bool) -> bool {
        let kept = usize::from(kept);
        self.sessions.get_mut(principal).is_some_and(|(normal, _)| {
            let ended = *normal > kept;
            *normal = (*normal).min(kept);
            ended
        })
    }

    /// 本人の復旧のスコープのセッションだけを失効させる。
    fn end_recovery_sessions(&mut self, principal: &[u8]) {
        if let Some((_, recovery)) = self.sessions.get_mut(principal) {
            *recovery = 0;
        }
    }

    /// 失効の通知と変更の記録を 1 件ずつ足す。`removal` は削除か復旧の完了か。
    fn notify(&mut self, mode: Mode, removal: bool) {
        let silent = match mode {
            Mode::RemovalSilent => removal,
            Mode::RecoverySilent => !removal,
            _ => false,
        };
        if !silent && !(removal && mode == Mode::RemovalSkipsNotice) {
            self.notices += 1;
        }
        let skips_record = if removal {
            mode == Mode::RemovalSkipsRecord
        } else {
            mode == Mode::RecoverySkipsRecord
        };
        if !silent && !skips_record {
            self.change_records += 1;
        }
    }

    /// `principal` 以外の本人の状態にも効果を広げる壊した形。
    fn spill(&mut self, mode: Mode, principal: &[u8], removal: bool) {
        let (passkeys, sessions) = if removal {
            (
                Mode::RemovalRevokesOtherPasskeys,
                Mode::RemovalEndsOtherSessions,
            )
        } else {
            (
                Mode::RecoveryRevokesOtherPasskeys,
                Mode::RecoveryEndsOtherSessions,
            )
        };
        if mode == passkeys {
            for (other, own) in &mut self.credentials {
                if other != principal {
                    own.values_mut().for_each(|revoked| *revoked = true);
                }
            }
        }
        if mode == sessions {
            self.sessions.retain(|other, _| other == principal);
        }
    }

    fn disable_all(&mut self) {
        for connection in self.connections.values_mut() {
            connection.0 = true;
        }
    }
}

/// [`Mode::MarkAcceptsAnyAutomatic`] が受けてしまう印。
fn automatic_mark_record(record: &LedgerRecord) -> bool {
    record.kind() == LedgerEntryKind::Mark
        && matches!(
            record.actor(),
            Some(LedgerActor::AutomaticMark | LedgerActor::AutomaticRecord)
        )
}

impl LedgerSettlementReadBack for Fake {
    async fn read_ledger_settlements(&self) -> Result<Vec<LedgerSettlementEntry>, StoreError> {
        Ok(self.state().settlements.clone())
    }
}

impl LedgerSettlementRecordFailure for Fake {
    async fn settle_ledger_gaps_failing_record(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        self.settle(settlement, true).await
    }
}

pub(crate) struct Fake(pub(crate) Mode, pub(crate) Arc<Mutex<State>>);

impl Fake {
    pub(crate) fn new(mode: Mode) -> Self {
        Self(mode, Arc::default())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.1.lock().expect("lock")
    }

    /// この読みで返す台帳の ID。
    fn ledger_id(&self, state: &mut State) -> LedgerId {
        let mut bytes = state.identity.0.to_bytes();
        match self.0 {
            Mode::SharedId => bytes = [7; 16],
            Mode::IdPerRead => {
                state.id_reads = state.id_reads.wrapping_add(1);
                bytes[0] ^= state.id_reads;
            }
            Mode::IdChangesAfterAppend => bytes[0] ^= state.records.len().to_le_bytes()[0],
            _ => {}
        }
        LedgerId::new(bytes)
    }

    /// 欠番の記録。`record_fails` は監査の記録の保存だけの失敗。
    async fn settle(
        &self,
        gaps: &LedgerGapSettlement,
        record_fails: bool,
    ) -> Result<(), LedgerApplyError> {
        if self.0 == Mode::SettleRecordsBeforeRefusing {
            self.state().record_settlement(self.0, gaps);
        }
        let numbers: Vec<i64> = gaps.numbers().iter().map(|s| s.get()).collect();
        self.state().settling.extend(numbers.iter().copied());
        YieldOnce(false).await;
        self.state().settling.retain(|seq| !numbers.contains(seq));
        if self.0 != Mode::SettleIgnoresLedgerId {
            self.check_ledger(&self.state(), gaps.ledger(), gaps.numbers().is_empty())?;
        }
        if self.0 == Mode::SettleNoop {
            return Ok(());
        }
        let mut seqs: Vec<i64> = gaps.numbers().iter().map(|s| s.get()).collect();
        if self.0 == Mode::SettlesPastProof {
            seqs.push(gaps.through().map_or(0, LedgerSeq::get) + 1);
        }
        if self.0 == Mode::SettleReadsBeforeWriting {
            if self.state().other_than_gap(&seqs) {
                return Err(LedgerApplyError::Store(StoreError::Unknown));
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        if self.0 == Mode::SettleReadsBeforeWriting {
            seqs.retain(|seq| !state.done.contains_key(seq));
        }
        if self.0 == Mode::SettleKeepsFront {
            for &seq in &seqs {
                if state.other_than_gap(&[seq]) {
                    return Err(LedgerApplyError::Store(StoreError::Unknown));
                }
                state.done.insert(seq, (Disposition::Gap, None));
            }
        }
        if self.0 == Mode::SettlePassesBelowApplied {
            let applied = state.applied;
            seqs.retain(|&seq| seq > applied);
        }
        let other = state.other_than_gap(&seqs);
        if other && self.0 != Mode::SettleOverwritesApplied {
            if self.0 == Mode::SettleWritesBeforeRefusing {
                for &seq in &seqs {
                    state.done.entry(seq).or_insert((Disposition::Gap, None));
                }
            }
            if self.0 == Mode::SettleRefusalConfirms {
                state.confirmed = state.applied;
            }
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        // 記録と番号は 1 つの単位なので、記録の失敗は番号を書く前に抜ける（巻き戻しと同じ）。
        if record_fails
            && !matches!(
                self.0,
                Mode::SettleIgnoresRecordFailure | Mode::SettleWritesBeforeRecordFailure
            )
        {
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        for &seq in &seqs {
            state.done.insert(seq, (Disposition::Gap, None));
        }
        if self.0 == Mode::SettleJumpsToLast {
            let last = seqs.last().copied().unwrap_or(0);
            state.applied = state.applied.max(last);
        }
        state.follow();
        if self.0 == Mode::SettleConfirms {
            state.confirmed = state.applied;
        }
        if !record_fails && self.0 != Mode::SettleRecordsBeforeRefusing {
            state.record_settlement(self.0, gaps);
        }
        if record_fails && self.0 == Mode::SettleWritesBeforeRecordFailure {
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        Ok(())
    }
}

fn unusual(target: &LedgerTarget) -> bool {
    let bytes = match target {
        LedgerTarget::Principal(id) => id.as_bytes(),
        LedgerTarget::Credential(id) => id.as_bytes(),
        LedgerTarget::SigningKey(id) => id.as_str().as_bytes(),
        LedgerTarget::Connection(id) => id.as_str().as_bytes(),
        LedgerTarget::NoTarget => return false,
        _ => return true,
    };
    bytes.len() > 200 || bytes.contains(&0)
}

/// 欠けた actor を人の actor にした記録。
fn filled(record: &LedgerRecord) -> Result<LedgerRecord, StoreError> {
    let id = PrincipalId::new(b"filled".to_vec()).ok_or(StoreError::Unknown)?;
    let change = change_from(record.kind(), record.target().clone())?;
    let actor = Some(LedgerActor::Principal(id));
    Ok(LedgerRecord::new(
        record.ledger(),
        record.seq(),
        change,
        actor,
        record.at_ms(),
        record.writer(),
    ))
}

pub(crate) fn change_of(entry: &NewLedgerEntry) -> Result<LedgerChange, StoreError> {
    change_from(entry.kind(), entry.target().clone())
}

fn change_from(kind: LedgerEntryKind, target: LedgerTarget) -> Result<LedgerChange, StoreError> {
    use LedgerEntryKind as K;
    use LedgerTarget as T;
    Ok(match (kind, target) {
        (K::CredentialRemoval, T::Credential(id)) => LedgerChange::credential_removal(id),
        (K::RecoveryCredentialRemoval, T::Credential(id)) => {
            LedgerChange::recovery_credential_removal(id)
        }
        (K::PrincipalSuspension, T::Principal(id)) => LedgerChange::principal_suspension(id),
        (K::PrincipalReactivation, T::Principal(id)) => LedgerChange::principal_reactivation(id),
        (K::PrincipalDeletion, T::Principal(id)) => LedgerChange::principal_deletion(id),
        (K::PrincipalApiKeysRevocation, T::Principal(id)) => {
            LedgerChange::principal_api_keys_revocation(id)
        }
        (K::ContactChange, T::Principal(id)) => LedgerChange::contact_change(id),
        (K::SigningKeyRetirement, T::SigningKey(id)) => LedgerChange::signing_key_retirement(id),
        (K::ConnectionDisable, T::Connection(id)) => LedgerChange::connection_disable(id),
        (K::ConnectionReenable, T::Connection(id)) => LedgerChange::connection_reenable(id),
        (K::Mark, T::NoTarget) => LedgerChange::automatic_mark(),
        _ => return Err(StoreError::Unknown),
    })
}

/// 記録の台帳の ID だけを差し替える。
pub(crate) fn retag(ledger: LedgerId, record: &LedgerRecord) -> LedgerRecord {
    LedgerRecord::new(
        ledger,
        record.seq(),
        record.change().clone(),
        record.actor().cloned(),
        record.at_ms(),
        record.writer(),
    )
}

impl Fake {
    /// 追記の戻り。台帳の ID は先頭と同じ値（壊した形だけ別の値）。
    fn receipt(&self, seq: LedgerSeq) -> LedgerReceipt {
        let mut state = self.state();
        let id = match self.0 {
            Mode::AppendReturnsFixedId => LedgerId::new([3; 16]),
            Mode::AppendReturnsIdPerCall => {
                state.id_reads = state.id_reads.wrapping_add(1);
                let mut bytes = state.identity.0.to_bytes();
                bytes[1] ^= state.id_reads | 0x80;
                LedgerId::new(bytes)
            }
            _ => self.ledger_id(&mut state),
        };
        LedgerReceipt::new(id, seq)
    }

    /// 印と記録を添えた操作の台帳の ID の照合。何も書く前に呼ぶ。`principal` は操作の本人。
    fn check_recorded(
        &self,
        state: &mut State,
        records: &[LedgerRecord],
        site: Mode,
        principal: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let done = records
            .iter()
            .all(|r| state.done.contains_key(&r.seq().get()));
        let skips_done = self.0 == Mode::RecordedSkipsDoneNumber
            || (self.0 == Mode::RecoverySkipsDoneNumber && site == Mode::RecoveryIgnoresLedgerId);
        if records.is_empty() || self.0 == site || (skips_done && done) {
            return Ok(());
        }
        let refusal = match state.registered {
            None if self.0 == Mode::RecordedUnregisteredPasses => return Ok(()),
            None => Rejection::UnregisteredLedger,
            Some(id) if records.iter().any(|r| r.ledger() != id) => Rejection::DifferentLedger,
            Some(_) => return Ok(()),
        };
        match self.0 {
            Mode::RecordedRefusalLeavesRow => state.leave_rows(records),
            Mode::RecordedRefusalMovesApplied => state.move_applied(records),
            Mode::RecordedRefusalConfirms => {
                state.confirmed = records.iter().map(|r| r.seq().get()).max().unwrap_or(0);
            }
            Mode::RecordedRefusalRevokes => {
                if let Some(principal) = principal {
                    if let Some(own) = state.credentials.get_mut(principal) {
                        own.values_mut().for_each(|revoked| *revoked = true);
                    }
                    state.end_sessions(principal, false);
                }
            }
            _ => {}
        }
        Err(match self.0 {
            Mode::RecordedRefusesAsConsumed if refusal == Rejection::DifferentLedger => {
                StoreError::Rejected(Rejection::AlreadyConsumed)
            }
            Mode::RecordedRefusesAsUnknown if refusal == Rejection::DifferentLedger => {
                StoreError::Unknown
            }
            Mode::RecordedSwapsRefusals if refusal == Rejection::DifferentLedger => {
                StoreError::Rejected(Rejection::UnregisteredLedger)
            }
            Mode::RecordedSwapsRefusals => StoreError::Rejected(Rejection::DifferentLedger),
            _ => StoreError::Rejected(refusal),
        })
    }

    /// 記録を示さない削除（`recovery` が偽）と復旧の完了の扱い。何も書く前に呼ぶ。
    fn check_unrecorded(
        &self,
        state: &mut State,
        principal: &[u8],
        recovery: bool,
    ) -> Result<(), StoreError> {
        let required = StoreError::Rejected(Rejection::LedgerRecordRequired);
        if state.unreadable {
            return match self.0 {
                Mode::UnreadablePasses => Ok(()),
                Mode::UnreadableRejects => Err(required),
                mode => {
                    if mode == Mode::UnreadableRevokes {
                        if let Some(own) = state.credentials.get_mut(principal) {
                            own.values_mut().for_each(|revoked| *revoked = true);
                        }
                        state.end_sessions(principal, false);
                    }
                    Err(StoreError::Unknown)
                }
            };
        }
        if self.0 == Mode::UnrecordedRemembersUnregistered && state.seen_unregistered {
            return Ok(());
        }
        if state.registered.is_none() {
            state.seen_unregistered = true;
            return match self.0 {
                Mode::UnrecordedRefusedWhileUnregistered => Err(required),
                _ => Ok(()),
            };
        }
        let passes = match self.0 {
            Mode::UnrecordedPasses => true,
            Mode::UnrecordedRemovalPasses => !recovery,
            Mode::UnrecordedRecoveryPasses | Mode::UnrecordedNoneAsZero => recovery,
            _ => false,
        };
        if passes || (self.0 == Mode::UnrecordedPassesBeforeFirstApplied && state.applied == 0) {
            return Ok(());
        }
        match self.0 {
            Mode::UnrecordedRefusalRevokes => {
                if let Some(own) = state.credentials.get_mut(principal) {
                    own.values_mut().for_each(|revoked| *revoked = true);
                }
                state.end_sessions(principal, false);
            }
            Mode::UnrecordedRefusalRevokesLineages => {
                state
                    .lineages
                    .removal(Mode::Correct, principal, None, false);
            }
            Mode::UnrecordedRefusalUsesRecoverySession => state.end_recovery_sessions(principal),
            Mode::UnrecordedRefusalNotifies => state.notices += 1,
            Mode::UnrecordedRefusalRecords => state.change_records += 1,
            Mode::UnrecordedRefusalMovesApplied => state.applied += 1,
            Mode::UnrecordedRefusalConfirms => state.confirmed = state.applied,
            _ => {}
        }
        Err(match self.0 {
            Mode::UnrecordedRefusesAsDifferent => StoreError::Rejected(Rejection::DifferentLedger),
            Mode::UnrecordedRefusesAsUnregistered => {
                StoreError::Rejected(Rejection::UnregisteredLedger)
            }
            Mode::UnrecordedRefusesAsConsumed => REFUSED,
            _ => required,
        })
    }
}

impl TombstoneLedger for Fake {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::RefusesUnusualAppend && unusual(entry.target()) {
            return Err(StoreError::Unknown);
        }
        let change = change_of(entry)?;
        // ロックは receipt も取るので、番号を読んだ文で手放す。
        let last = self.state().records.last().map(LedgerRecord::seq);
        if self.0 == Mode::MarkReusesSeq
            && entry.kind() == LedgerEntryKind::Mark
            && let Some(last) = last
        {
            return Ok(self.receipt(last));
        }
        let seq = if self.0 == Mode::SplitSeq {
            let seq = self.state().records.last().map_or(0, |r| r.seq().get()) + 1;
            YieldOnce(false).await;
            seq
        } else {
            let mut state = self.state();
            state.counter += if self.0 == Mode::Gaps { 3 } else { 1 };
            state.counter
        };
        if self.0 == Mode::LateInsert {
            // 奇数の番号を遅らせ、大きい番号を先に入れる。
            for _ in 0..1 + 2 * (seq % 2) {
                YieldOnce(false).await;
            }
        }
        let number = LedgerSeq::new(seq).ok_or(StoreError::Unknown)?;
        let dropped = self.0 == Mode::DropsActor
            || (self.0 == Mode::MarkStoredWithoutActor && entry.kind() == LedgerEntryKind::Mark);
        let actor = (!dropped).then(|| entry.actor().clone());
        let ledger = self.state().identity.0;
        let record = LedgerRecord::new(
            ledger,
            number,
            change,
            actor,
            entry.at_ms(),
            Some(entry.writer()),
        );
        let mut state = self.state();
        if self.0 == Mode::LostAppend && seq % 5 == 0 {
            drop(state);
            return Ok(self.receipt(number));
        }
        if self.0 == Mode::RewritesPrevious
            && let Some(previous) = state.records.last_mut()
        {
            *previous = LedgerRecord::new(
                previous.ledger(),
                previous.seq(),
                change_of(entry)?,
                previous.actor().cloned(),
                previous.at_ms(),
                previous.writer(),
            );
        }
        let at = state.records.partition_point(|r| r.seq() <= number);
        state.records.insert(at, record);
        drop(state);
        Ok(self.receipt(number))
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        YieldOnce(false).await;
        let mut state = self.state();
        let id = self.ledger_id(&mut state);
        let last = state.records.last().map(LedgerRecord::seq);
        let last = match self.0 {
            Mode::StaleLastSeq => state.records.iter().rev().nth(1).map(LedgerRecord::seq),
            Mode::CounterLastSeq => last.and_then(|_| LedgerSeq::new(state.counter + 1)),
            _ => last,
        };
        Ok(LedgerHead::new(id, last))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        YieldOnce(false).await;
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let mut page: Vec<LedgerRecord> = self
            .state()
            .records
            .iter()
            .filter(|r| Some(r.seq()) > after)
            .take(limit)
            .cloned()
            .collect();
        if self.0 == Mode::PageSkips && page.len() > 1 {
            page.remove(1);
        }
        if self.0 == Mode::ReadDropsRefusedRecords {
            page.retain(|r| r.kind().accepts_actor(r.actor()));
        }
        if self.0 == Mode::ReadFillsMissingActor {
            for r in page.iter_mut().filter(|r| r.actor().is_none()) {
                *r = filled(r)?;
            }
        }
        let mut id = self.ledger_id(&mut self.state());
        if self.0 == Mode::PageOtherId {
            let mut bytes = id.to_bytes();
            bytes[0] ^= 1;
            id = LedgerId::new(bytes);
        }
        let page = page.iter().map(|r| retag(id, r)).collect();
        Ok(LedgerPage::new(id, page))
    }
}

impl LedgerRawAppend for Fake {
    async fn append_raw_ledger_record(
        &self,
        change: &LedgerChange,
        actor: Option<&LedgerActor>,
        at_ms: i64,
        writer: Option<LedgerWriterId>,
    ) -> Result<LedgerSeq, StoreError> {
        YieldOnce(false).await;
        let mut state = self.state();
        state.counter += if self.0 == Mode::Gaps { 3 } else { 1 };
        let seq = LedgerSeq::new(state.counter).ok_or(StoreError::Unknown)?;
        let ledger = state.identity.0;
        let record = LedgerRecord::new(ledger, seq, change.clone(), actor.cloned(), at_ms, writer);
        state.records.push(record);
        Ok(seq)
    }
}

impl Fake {
    /// 台帳の ID の照合。何も書く前に呼ぶ。
    fn check_ledger(
        &self,
        state: &State,
        ledger: LedgerId,
        empty: bool,
    ) -> Result<(), LedgerApplyError> {
        if self.0 == Mode::EmptySkipsLedgerId && empty {
            return Ok(());
        }
        match state.registered {
            None if self.0 == Mode::UnregisteredPasses => Ok(()),
            None => Err(LedgerApplyError::UnregisteredLedger),
            Some(registered) if registered != ledger => Err(LedgerApplyError::DifferentLedger),
            Some(_) => Ok(()),
        }
    }
}

impl Fake {
    /// 台帳の ID を照らした後の印の適用。
    async fn mark(&self, mark: &LedgerRecord) -> Result<(), StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::MarkNoop {
            return Ok(());
        }
        let refused =
            mark.kind() != LedgerEntryKind::Mark || !mark.kind().accepts_actor(mark.actor());
        let any_automatic = self.0 == Mode::MarkAcceptsAnyAutomatic && automatic_mark_record(mark);
        if refused && !any_automatic && self.0 != Mode::MarkIgnoresKind {
            return Err(StoreError::Unknown);
        }
        let seq = mark.seq().get();
        let reads_first = self.0 == Mode::MarkReadsBeforeWriting;
        if reads_first {
            if self.state().other_than_applied(seq) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        if self.0 == Mode::MarkPassesBelowApplied && seq <= state.applied {
            return Ok(());
        }
        let fresh = !state.done.contains_key(&seq);
        let entry = (Disposition::Applied, mark.writer());
        let (stored_as, stored) = *state.done.entry(seq).or_insert(entry);
        if stored_as == Disposition::Applied {
            if stored != mark.writer() && self.0 != Mode::MarkIgnoresWriter {
                return Err(StoreError::Unknown);
            }
        } else if self.0 != Mode::LateRecordPasses && !reads_first {
            if self.0 == Mode::MarkRefusalConfirms {
                state.confirmed = state.applied;
            }
            return Err(StoreError::Unknown);
        }
        if self.0 == Mode::MarkAdvancesToMax {
            state.applied = state.applied.max(seq);
        }
        if self.0 == Mode::MarkOpDisablesConnections
            || (self.0 == Mode::MarkOpDisablesOnFirstApply && fresh)
        {
            state.disable_all();
        }
        state.follow();
        if self.0 == Mode::MarkConfirms {
            state.confirmed = state.applied;
        }
        Ok(())
    }
}

impl LedgerApplicationStore for Fake {
    async fn register_ledger_id(&self, id: LedgerId) -> Result<LedgerIdRegistration, StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::RegisterReadsBeforeWriting {
            let read = self.state().registered;
            YieldOnce(false).await;
            if read.is_none() {
                self.state().registered = Some(id);
                return Ok(LedgerIdRegistration::Registered);
            }
        }
        let mut state = self.state();
        match state.registered {
            None => {
                state.registered = Some(id);
                Ok(LedgerIdRegistration::Registered)
            }
            Some(_) if self.0 == Mode::RegisterOverwrites => {
                state.registered = Some(id);
                Ok(LedgerIdRegistration::Registered)
            }
            Some(registered) if registered == id && self.0 != Mode::RegisterRefusesSame => {
                Ok(LedgerIdRegistration::Registered)
            }
            Some(_) if self.0 == Mode::RegisterAcceptsOther => Ok(LedgerIdRegistration::Registered),
            Some(_) => Ok(LedgerIdRegistration::DifferentLedger),
        }
    }

    async fn registered_ledger_id(&self) -> Result<Option<LedgerId>, StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::RegisteredIsNone {
            return Ok(None);
        }
        Ok(self.state().registered)
    }

    async fn applied_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        YieldOnce(false).await;
        let state = self.state();
        if self.0 == Mode::AppliedIsLast {
            return Ok(state.records.last().map(LedgerRecord::seq));
        }
        Ok(LedgerSeq::new(state.applied))
    }

    async fn apply_ledger_mark(&self, mark: &LedgerRecord) -> Result<(), LedgerApplyError> {
        let checked = {
            let mut state = self.state();
            let records = std::slice::from_ref(mark);
            self.check_recorded(&mut state, records, Mode::MarkIgnoresLedgerId, None)
        };
        checked.map_err(|e| match e {
            StoreError::Rejected(Rejection::DifferentLedger) => LedgerApplyError::DifferentLedger,
            StoreError::Rejected(Rejection::UnregisteredLedger) => {
                LedgerApplyError::UnregisteredLedger
            }
            e => LedgerApplyError::Store(e),
        })?;
        self.mark(mark).await.map_err(LedgerApplyError::Store)
    }
    async fn confirmed_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        YieldOnce(false).await;
        Ok(self.state().confirmed_as(self.0))
    }

    async fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> Result<LedgerSeqMatch, StoreError> {
        YieldOnce(false).await;
        let last = tip.last().get();
        let mut state = self.state();
        if self.0 != Mode::ConfirmIgnoresLedgerId {
            match self.check_ledger(&state, tip.ledger(), false) {
                Ok(()) => {}
                Err(LedgerApplyError::UnregisteredLedger) => {
                    return Ok(LedgerSeqMatch::UnregisteredLedger);
                }
                Err(_) if self.0 == Mode::OtherLedgerIsUnmatched => {
                    return Ok(LedgerSeqMatch::Unmatched {
                        confirmed: state.confirmed_as(self.0),
                    });
                }
                Err(_) => {
                    if self.0 == Mode::OtherLedgerConfirms {
                        state.follow();
                        state.confirmed = state.applied;
                    }
                    return Ok(LedgerSeqMatch::DifferentLedger);
                }
            }
        }
        if self.0 == Mode::RetriesConfirmOnce && !state.confirm_retried {
            state.confirm_retried = true;
            return Err(StoreError::Retryable);
        }
        if self.0 == Mode::ConfirmNoop {
            return Ok(LedgerSeqMatch::Unmatched {
                confirmed: state.confirmed_as(self.0),
            });
        }
        state.follow();
        let advance = match self.0 {
            Mode::ConfirmTakesAnyNumber => true,
            Mode::ConfirmAtOrBelowApplied => last <= state.applied && last > state.confirmed,
            Mode::ConfirmGoesBack => last == state.applied || last < state.confirmed,
            _ => last == state.applied && last > state.confirmed,
        };
        if advance {
            state.confirmed = last;
        }
        let matched = match self.0 {
            Mode::ConfirmTakesAnyNumber => true,
            Mode::ConfirmAtOrBelowApplied => last <= state.applied,
            Mode::MatchedByConfirmed => last == state.confirmed,
            _ => last == state.applied,
        };
        if self.0 == Mode::ConfirmJumpsToMax {
            let max = state.done.keys().next_back().copied().unwrap_or(0);
            state.applied = state.applied.max(max);
        }
        Ok(if matched {
            LedgerSeqMatch::Matched
        } else {
            LedgerSeqMatch::Unmatched {
                confirmed: state.confirmed_as(self.0),
            }
        })
    }

    async fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        self.settle(settlement, false).await
    }

    async fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> Result<LedgerReapplyReport, LedgerApplyError> {
        // 壊した形が使う、割り込みの前の読み。ロックはここで放す。
        let (read_applied, read_done) = {
            let state = self.state();
            let done: BTreeSet<i64> = state.done.keys().copied().collect();
            (state.applied, done)
        };
        YieldOnce(false).await;
        let id_refusal = match self.0 {
            Mode::ReapplyIgnoresLedgerId => Ok(()),
            _ => self.check_ledger(&self.state(), batch.ledger(), batch.records().is_empty()),
        };
        if self.0 != Mode::ReapplyWritesThenRefusesId {
            id_refusal?;
        }
        if self.0 == Mode::ReapplyFailsOnUnusual
            && batch.records().iter().any(|r| unusual(r.target()))
        {
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        if self.0 == Mode::ReapplyRefusesMark
            && batch
                .records()
                .iter()
                .any(|r| r.kind() == LedgerEntryKind::Mark)
        {
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        if matches!(
            self.0,
            Mode::ReapplyReadsBeforeWriting | Mode::ReapplyKeepsFrontAfterReading
        ) {
            if self.state().late(batch) {
                return Err(LedgerApplyError::Store(StoreError::Unknown));
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        let checks = !matches!(
            self.0,
            Mode::LateRecordPasses
                | Mode::ReapplyReadsBeforeWriting
                | Mode::ReapplyKeepsFrontAfterReading
                | Mode::ReapplyKeepsFront
        );
        if self.0 == Mode::ReapplyKeepsBack && state.late(batch) {
            let back = batch
                .records()
                .iter()
                .rev()
                .take_while(|r| !state.other_than_applied(r.seq().get()));
            let back: Vec<LedgerRecord> = back.cloned().collect();
            state.leave_rows(&back);
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        let below = if self.0 == Mode::LateRecordPassesBelowApplied {
            state.applied
        } else {
            0
        };
        if checks && state.late_after(batch, below) {
            if self.0 == Mode::ReapplyRefusalConfirms {
                state.confirmed = state.applied;
            }
            if self.0 == Mode::ReapplyChangesConnectionsThenRefuses {
                for record in batch.records() {
                    let LedgerTarget::Connection(id) = record.target() else {
                        continue;
                    };
                    let disabled = record.kind() == LedgerEntryKind::ConnectionDisable;
                    let next = (disabled, record.seq().get());
                    state.connections.insert(id.as_str().to_owned(), next);
                }
            }
            if self.0 == Mode::ReapplyRevokesThenRefuses {
                for record in batch.records() {
                    let LedgerTarget::Credential(id) = record.target() else {
                        continue;
                    };
                    for own in state.credentials.values_mut() {
                        if let Some(revoked) = own.get_mut(id.as_bytes()) {
                            *revoked = true;
                        }
                    }
                }
            }
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        if batch.after().map_or(0, LedgerSeq::get) > state.applied {
            return Err(LedgerApplyError::Store(StoreError::Unknown));
        }
        let applied_at_start = state.applied;
        let repeated = batch
            .records()
            .iter()
            .all(|r| state.done.contains_key(&r.seq().get()));
        let mut skipped = Vec::new();
        let mut listed = BTreeMap::new();
        let mut halted = false;
        for record in batch.records() {
            let seq = record.seq().get();
            if seq <= below {
                if let LedgerTarget::Connection(id) = record.target()
                    && state.connections.contains_key(id.as_str())
                {
                    listed.insert((id.as_str().to_owned(), 0), false);
                }
                continue;
            }
            // 書き込みは状態へ直接入るので、ここで抜けると手前の分が残る。
            if matches!(
                self.0,
                Mode::ReapplyKeepsFrontAfterReading | Mode::ReapplyKeepsFront
            ) && state.other_than_applied(seq)
            {
                return Err(LedgerApplyError::Store(StoreError::Unknown));
            }
            if self.0 == Mode::ReapplySilentlyOmitsKind
                && record.kind() == LedgerEntryKind::ContactChange
            {
                continue;
            }
            let unchecked_kind = self.0 == Mode::ChecksConnectionActorOnly
                && !matches!(record.target(), LedgerTarget::Connection(_));
            let accepted = self.0 == Mode::AppliesAutomatic
                || unchecked_kind
                || (self.0 == Mode::MarkAcceptsAnyAutomatic && automatic_mark_record(record))
                || record.kind().accepts_actor(record.actor());
            if !accepted {
                if !(self.0 == Mode::HidesSkippedAutomatic && record.actor().is_some()) {
                    skipped.push(record.seq());
                }
                effects::apply_skipped(&mut state, self.0, record);
                if self.0 == Mode::AppliesSkippedDisable
                    && record.kind() == LedgerEntryKind::ConnectionDisable
                    && let LedgerTarget::Connection(id) = record.target()
                {
                    let key = id.as_str().to_owned();
                    state.connections.insert(key.clone(), (true, seq));
                    listed.insert((key, 0), false);
                }
                if self.0 == Mode::AdvancesPastSkipped {
                    state.applied = state.applied.max(seq);
                } else if self.0 != Mode::ContinuesAfterSkipped {
                    halted |= seq > state.applied;
                }
                continue;
            }
            if matches!(
                self.0,
                Mode::RacedRemovalKeepsPasskey
                    | Mode::RacedRecoveryKeepsPasskey
                    | Mode::ReapplyRevokesAppliedAgain
            ) && let LedgerTarget::Credential(id) = record.target()
            {
                for own in state.credentials.values_mut() {
                    if let Some(revoked) = own.get_mut(id.as_bytes()) {
                        *revoked = true;
                    }
                }
            }
            let fresh = !state.done.contains_key(&seq);
            let entry = (Disposition::Applied, record.writer());
            state.done.entry(seq).or_insert(entry);
            if !halted {
                state.applied = state.applied.max(seq);
            }
            effects::apply(
                &mut state,
                self.0,
                batch.records(),
                record,
                fresh,
                halted,
                &read_done,
            );
            if self.0 == Mode::ReapplyReadsBeforeWriting && !fresh {
                if let LedgerTarget::Connection(id) = record.target() {
                    listed.insert((id.as_str().to_owned(), 0), false);
                }
                continue;
            }
            if self.0 == Mode::ReapplyDropsEffect {
                continue;
            }
            if self.0 == Mode::ReapplyMarkDisablesConnections
                && record.kind() == LedgerEntryKind::Mark
            {
                state.disable_all();
            }
            let LedgerTarget::Connection(id) = record.target() else {
                continue;
            };
            if self.0 == Mode::EffectsPicksLatestConnection
                && batch
                    .records()
                    .iter()
                    .any(|r| r.seq() > record.seq() && r.target() == record.target())
            {
                continue;
            }
            let mut key = id.as_str().to_owned();
            if self.0 == Mode::TruncatesId {
                key.truncate(64);
            }
            let disabled = record.kind() == LedgerEntryKind::ConnectionDisable;
            let current = state
                .connections
                .entry(key.clone())
                .or_insert((disabled, seq));
            let write = match self.0 {
                Mode::ReapplyChecksBeforeWrite => !read_done.contains(&seq),
                Mode::ReappliesAppliedRecords => !fresh || seq > current.1,
                _ => seq > current.1,
            };
            if write {
                *current = (disabled, seq);
            }
            if self.0 == Mode::ListsByRecordKind {
                listed.insert((key, seq), disabled);
            } else if fresh || self.0 != Mode::OmitsApplied {
                listed.insert((key, 0), false);
            }
        }
        if !halted && self.0 != Mode::ReapplyStopsAtBatch {
            state.follow();
        }
        if !halted && self.0 == Mode::ReapplyJumpsToMax {
            let max = state.done.keys().next_back().copied().unwrap_or(0);
            state.applied = state.applied.max(max);
        }
        if self.0 == Mode::ReapplyOldMarksGoBack
            && batch
                .records()
                .iter()
                .all(|r| r.kind() == LedgerEntryKind::Mark)
            && let Some(last) = batch.records().last()
        {
            state.applied = last.seq().get();
        }
        if let Some(last) = batch.records().last().map(|r| r.seq().get())
            && ((self.0 == Mode::ReapplyWritesStaleNumber
                && applied_at_start != read_applied
                && read_applied < last)
                || (self.0 == Mode::RepeatMovesNumberBack && repeated))
        {
            state.applied = last;
        }
        let mut off = Vec::new();
        let mut on = Vec::new();
        for ((key, seq), by_kind) in listed {
            let disabled = if seq > 0 {
                by_kind
            } else {
                state
                    .connections
                    .get(&key)
                    .ok_or(LedgerApplyError::Store(StoreError::Unknown))?
                    .0
            };
            let id =
                ConnectionId::new(key).map_err(|_| LedgerApplyError::Store(StoreError::Unknown))?;
            if self.0 == Mode::BothLists {
                off.push(id.clone());
                on.push(id);
            } else if disabled {
                off.push(id);
            } else {
                on.push(id);
            }
        }
        if self.0 == Mode::HidesSkipped {
            skipped.clear();
        }
        if self.0 == Mode::ReapplyConfirms {
            state.confirmed = state.applied;
        }
        // `ReapplyWritesThenRefusesId` だけがここで誤りを持つ。
        id_refusal?;
        let applied = LedgerSeq::new(state.applied);
        Ok(LedgerReapplyReport::new(applied, skipped).with_connection_changes(off, on))
    }
}

const REFUSED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);

/// 記録を添えた削除と復旧の完了だけを持つ。ほかの失効の操作はこの試験で呼ばない。
impl RevocationStore for Fake {
    async fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: std::num::NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn complete_outbox_notice(&self, _: &OutboxEntryId, _: i64) -> Result<bool, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let (change, _) = revocation.into_parts();
        let records: Vec<LedgerRecord> = change.ledger_entry().into_iter().cloned().collect();
        let reads_first = self.0 == Mode::RemovalReadsBeforeWriting;
        if reads_first {
            if self.state().settled(&records) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        if state.lineages.busy(self.0) {
            return Err(StoreError::Retryable);
        }
        let principal = Some(change.principal().as_bytes());
        self.check_recorded(
            &mut state,
            &records,
            Mode::RemovalIgnoresLedgerId,
            principal,
        )?;
        if records.is_empty() {
            let owned = state
                .credentials
                .get(change.principal().as_bytes())
                .is_some_and(|own| own.contains_key(change.credential_id().as_bytes()));
            if self.0 == Mode::UnrecordedTargetCheckedFirst && !owned {
                return Err(REFUSED);
            }
            let foreign = !owned
                && state
                    .credentials
                    .values()
                    .any(|own| own.contains_key(change.credential_id().as_bytes()));
            if self.0 == Mode::UnrecordedForeignTargetConsumed && foreign {
                return Err(REFUSED);
            }
            if !(self.0 == Mode::UnrecordedKeptRemovalPasses && change.keep_session().is_some()) {
                self.check_unrecorded(&mut state, change.principal().as_bytes(), false)?;
            }
        }
        let above = self.0 == Mode::RemovalPassesGapAboveApplied
            && records.iter().all(|r| r.seq().get() > state.applied);
        let principal = change.principal().as_bytes();
        let keep_value = change.keep_session().map(SessionId::expose);
        let live_keep = keep_value.is_some_and(|id| state.lineages.live_session(id, principal));
        let unknown_keep = keep_value.is_some_and(|id| !state.lineages.known_session(id));
        let recorded_keep = !records.is_empty() && keep_value.is_some();
        // 有効な `keep_session` を渡したときだけ壊れる形（保存先に無い値では壊れない）。
        let recorded_live = !records.is_empty() && live_keep;
        let recorded_unknown = !records.is_empty() && unknown_keep;
        let behind = records
            .first()
            .is_some_and(|r| r.seq().get() > state.applied + 1);
        let passes = self.0 == Mode::LateOperationPasses
            || (recorded_live && self.0 == Mode::RecordedKeptRemovalPassesSettled);
        if state.settled(&records) && !passes && !reads_first && !above {
            if self.0 == Mode::LateOperationWritesThenRefuses
                && let Some(own) = state.credentials.get_mut(change.principal().as_bytes())
                && let Some(revoked) = own.get_mut(change.credential_id().as_bytes())
            {
                *revoked = true;
            }
            if self.0 == Mode::LateOperationConfirms {
                state.confirmed = state.applied;
            }
            if self.0 == Mode::SettledRemovalEndsSessions
                || (live_keep && self.0 == Mode::SettledKeptRemovalEndsSessions)
            {
                state.end_sessions(principal, false);
            }
            if self.0 == Mode::SettledRemovalRevokesLineages {
                state
                    .lineages
                    .removal(Mode::Correct, principal, None, false);
            }
            return Err(StoreError::Unknown);
        }
        // 操作中のセッションの条件（`SESS-38`）。失効・本人の違い・保存先に無い値は、何も変えずに拒む。
        let acting = change.acting().session().expose();
        let unfit = state.lineages.unfit(acting, change.at_ms());
        let skipped = !records.is_empty()
            && matches!(
                (self.0, unfit),
                (
                    Mode::RecordedRemovalSkipsExpiry,
                    Some(lineages::Unfit::Expired(_))
                ) | (
                    Mode::RecordedRemovalSkipsIdle,
                    Some(lineages::Unfit::Idle(_))
                ) | (
                    Mode::RecordedRemovalSkipsScope,
                    Some(lineages::Unfit::Scope)
                )
            );
        if !state.lineages.live_session(acting, principal) || (unfit.is_some() && !skipped) {
            let known = state.lineages.known_session(acting);
            let kept_given = keep_value.is_some();
            // 残す指定の値が無効なときの扱いを壊す形は、条件を見ない形でもある。
            // 系列の扱いだけを壊す形は、系列を持つ本人でだけ現れる。
            let lineage_only = matches!(
                self.0,
                Mode::RemovalSparesRevokedKeepLineages
                    | Mode::RevokedKeptRemovalKeepsLineages
                    | Mode::RemovalUnknownKeepSkipsLineages
                    | Mode::RemovalForeignKeepSkipsLineages
                    | Mode::RevokedRemovalWithoutKeptDoesNothing
            ) && state.lineages.has_lineages(principal);
            let other = matches!(
                self.0,
                Mode::RecordedForeignKeepRemovalAcceptsForeign
                    | Mode::RecordedOwnerKeepRemovalAcceptsForeign
                    | Mode::RecordedUnknownKeepRemovalAcceptsForeign
                    | Mode::RecordedUnknownKeepRemovalKeepsPasskey
            );
            let skips = kept_given && (lineage_only || other);
            let passes = match self.0 {
                Mode::ActingIgnored => true,
                Mode::ActingUnstoredPasses => !known,
                Mode::ActingForeignPasses => known && !state.lineages.revoked_session(acting),
                Mode::ActingRevokedPasses => state.lineages.own_session(acting, principal),
                _ => skips,
            };
            if !passes {
                match self.0 {
                    Mode::ActingRefusalSettles => state.mark_done(&records),
                    Mode::ActingRefusalEndsSessions => {
                        state.end_sessions(principal, false);
                    }
                    Mode::ActingRefusalRevokesLineages => {
                        state
                            .lineages
                            .removal(Mode::Correct, principal, None, false);
                    }
                    Mode::ActingRefusalNotifies => state.notices += 1,
                    _ => {}
                }
                return Err(REFUSED);
            }
        }
        let target = change.credential_id().as_bytes();
        let elsewhere = state
            .credentials
            .values()
            .any(|own| own.contains_key(target));
        let holder = state
            .credentials
            .iter()
            .find(|(_, own)| own.contains_key(target))
            .map(|(owner, _)| owner.clone());
        let accepts = match self.0 {
            Mode::RecordedKeptRemovalAcceptsForeign => recorded_live && elsewhere,
            Mode::RecordedKeptRemovalAcceptsMissing => recorded_live && !elsewhere,
            Mode::RecordedForeignKeepRemovalAcceptsForeign => {
                !records.is_empty()
                    && !live_keep
                    && !unknown_keep
                    && keep_value.is_some()
                    && elsewhere
            }
            Mode::RecordedOwnerKeepRemovalAcceptsForeign => {
                !records.is_empty()
                    && holder.as_deref().is_some_and(|owner| {
                        owner != principal
                            && keep_value.is_some_and(|id| state.lineages.live_session(id, owner))
                    })
            }
            Mode::RecordedUnknownKeepRemovalAcceptsForeign => recorded_unknown && elsewhere,
            _ => false,
        };
        let wrong = (recorded_live && self.0 == Mode::RecordedKeptRemovalRevokesWrongPasskey)
            .then(|| state.credentials.get(change.principal().as_bytes()))
            .flatten()
            .and_then(|own| {
                own.iter()
                    .find(|(id, gone)| id.as_slice() != target && !**gone)
            })
            .map(|(id, _)| id.clone());
        let raced = records
            .iter()
            .any(|r| state.settling.contains(&r.seq().get()));
        let owned = state
            .credentials
            .get_mut(change.principal().as_bytes())
            .and_then(|own| own.get_mut(wrong.as_deref().unwrap_or(target)));
        let Some(revoked) = owned else {
            if self.0 == Mode::RefusedRemovalMoves {
                state.mark_done(&records);
            }
            if self.0 == Mode::RefusedRemovalLeavesRow {
                state.leave_rows(&records);
            }
            if accepts {
                state.mark_done(&records);
                return Ok(());
            }
            match self.0 {
                Mode::RefusedRemovalEndsActorSessions => {
                    state.end_sessions(principal, false);
                }
                Mode::RefusedRemovalEndsTargetSessions => {
                    if let Some(holder) = holder {
                        state.end_sessions(&holder, false);
                    }
                }
                Mode::RefusedRemovalNotifies => state.notices += 1,
                Mode::RefusedRemovalRecords => state.change_records += 1,
                _ => {}
            }
            if self.0 == Mode::TargetRefusalSaysRecordRequired && !records.is_empty() {
                return Err(StoreError::Rejected(Rejection::LedgerRecordRequired));
            }
            return Err(REFUSED);
        };
        // 失効済みへの記録なしの削除は拒否する。記録があれば番号を済みにして成功する。
        let again = *revoked;
        if again && (records.is_empty() || self.0 == Mode::RevokedRemovalRefused) {
            return Err(REFUSED);
        }
        if behind && self.0 == Mode::RemovalIgnoresBehindUnapplied {
            return Ok(());
        }
        let stays = (raced && self.0 == Mode::RacedRemovalKeepsPasskey)
            || (recorded_keep && self.0 == Mode::RecordedKeptRemovalKeepsPasskey)
            || (recorded_unknown && self.0 == Mode::RecordedUnknownKeepRemovalKeepsPasskey);
        if !stays {
            // 失効済みは戻さない（この形は「失効させない」だけを壊す）。
            *revoked = again || self.0 != Mode::RemovalKeepsPasskey;
        }
        let keep = keep_value;
        // 残すのは、本人の未失効の `keep_session` の 1 件だけ（`RevocationStore` の doc）。
        let kept = live_keep;
        if self.0 == Mode::RevokedRemovalWithoutKeptDoesNothing && again && keep.is_some() && !kept
        {
            state.after_operation(self.0, &records, true);
            return Ok(());
        }
        // 記録と `keep_session` の両方があるときだけ壊す形は、記録なしの同じ形に読み替える。
        let effect = match self.0 {
            Mode::RecordedKeptRemovalSkipsApplied if recorded_keep => Mode::RemovalSkipsApplied,
            Mode::RecordedKeptRemovalConfirms if recorded_keep => Mode::RemovalConfirms,
            Mode::RecordedKeptRemovalSkipsNotice if recorded_keep => Mode::RemovalSkipsNotice,
            Mode::RecordedKeptRemovalSkipsRecord if recorded_keep => Mode::RemovalSkipsRecord,
            Mode::RecordedKeptRemovalJumps if recorded_live => Mode::RemovalJumps,
            Mode::RecordedKeptRemovalConfirmsFromSome if recorded_live => {
                Mode::RemovalConfirmsFromSome
            }
            Mode::RevokedRemovalSkipsNotice if again => Mode::RemovalSkipsNotice,
            Mode::RevokedRemovalSkipsRecord if again => Mode::RemovalSkipsRecord,
            Mode::BehindUnappliedSkipsRecord if behind => Mode::RemovalSkipsRecord,
            Mode::BehindKeptRemovalSkipsNotice if behind && live_keep => Mode::RemovalSkipsNotice,
            Mode::BehindKeptRemovalSkipsRecord if behind && live_keep => Mode::RemovalSkipsRecord,
            mode => mode,
        };
        let keeps = self.0 == Mode::RemovalKeepsSessions
            || (again && self.0 == Mode::RevokedRemovalKeepsSessions)
            || (recorded_keep && self.0 == Mode::RecordedKeptRemovalKeepsSessions)
            || (behind && self.0 == Mode::BehindUnappliedKeepsSessions)
            || (behind && live_keep && self.0 == Mode::BehindKeptRemovalKeepsSessions);
        let spared = kept && self.0 != Mode::RecordedRemovalEndsKeptSession;
        let ended = !keeps
            && if self.0 == Mode::RemovalKeepsRecoverySessions {
                state.end_normal_sessions(principal, spared)
            } else {
                state.end_sessions(principal, spared)
            };
        let written = match self.0 {
            Mode::BehindRemovalKeepsLineages if behind => Mode::RemovalKeepsLineages,
            Mode::BehindRemovalSkipsJtiRecords if behind => Mode::RemovalSkipsJtiRecords,
            Mode::UnrecordedRecoveryDropsLineageNotices
            | Mode::UnrecordedRecoveryDoublesLineageNotices => Mode::Correct,
            mode => mode,
        };
        state.lineages.removal(written, principal, keep, again);
        let gone = !stays && self.0 != Mode::RemovalKeepsPasskey;
        let removed = wrong.as_deref().unwrap_or(target);
        state
            .effects
            .removed(removed, gone.then_some(change.at_ms()), false);
        let repeats = self.0 == Mode::RevokedRemovalRepeatsNotice
            || (recorded_keep && self.0 == Mode::RecordedKeptRemovalRepeatsNotice);
        if !again || ended || repeats {
            state.notify(effect, true);
        }
        state.spill(self.0, principal, true);
        state.after_operation(effect, &records, true);
        Ok(())
    }
}

impl RecoveryFlowStore for Fake {
    /// 復旧セッションの条件はこの表の対象でないので、数だけを持つ。
    async fn start_recovery(&self, start: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        let (start, _) = start.into_parts();
        let principal = start.code().principal().as_bytes().to_vec();
        self.state().sessions.entry(principal).or_default().1 += 1;
        Ok(())
    }
    async fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let (completion, _) = completion.into_parts();
        // 記録を示さない（`None`）と 0 件と示した（`Some` の空）を分ける。
        let stated = completion.ledger_records().is_some();
        let records = completion.ledger_records().unwrap_or_default().to_vec();
        let reads_first = matches!(
            self.0,
            Mode::RecoveryReadsBeforeWriting | Mode::RecoveryKeepsFrontAfterReading
        );
        if reads_first {
            if self.state().settled(&records) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        if state.lineages.busy(self.0) {
            return Err(StoreError::Retryable);
        }
        let principal = Some(completion.credential().principal().as_bytes());
        self.check_recorded(
            &mut state,
            &records,
            Mode::RecoveryIgnoresLedgerId,
            principal,
        )?;
        let principal = completion.credential().principal().as_bytes();
        if !stated {
            self.check_unrecorded(&mut state, principal, true)?;
        } else if records.is_empty()
            && self.0 == Mode::ZeroStatedRefused
            && state.registered.is_some()
        {
            return Err(StoreError::Rejected(Rejection::LedgerRecordRequired));
        }
        let late = state.settled(&records) && self.0 != Mode::LateOperationPasses && !reads_first;
        let writes_late = self.0 == Mode::LateOperationWritesThenRefuses;
        if matches!(
            self.0,
            Mode::RecoveryKeepsFrontAfterReading | Mode::RecoveryKeepsFront
        ) && state.settled(&records)
        {
            let front = records
                .iter()
                .take_while(|r| !state.other_than_applied(r.seq().get()))
                .count();
            state.leave_rows(&records[..front]);
            return Err(StoreError::Unknown);
        }
        if self.0 == Mode::RecoveryKeepsBack && state.settled(&records) {
            let back: Vec<LedgerRecord> = records
                .iter()
                .rev()
                .take_while(|r| !state.other_than_applied(r.seq().get()))
                .cloned()
                .collect();
            state.leave_rows(&back);
            return Err(StoreError::Unknown);
        }
        if late && self.0 == Mode::LateOperationConfirms {
            state.confirmed = state.applied;
        }
        if late && self.0 == Mode::LateOperationLeavesRow {
            state.leave_rows(&records);
        }
        if late && !writes_late {
            if self.0 == Mode::SettledRecoveryNotifies {
                state.notices += 1;
            }
            return Err(StoreError::Unknown);
        }
        let behind = records
            .first()
            .is_some_and(|r| r.seq().get() > state.applied + 1);
        let own = state
            .credentials
            .entry(completion.credential().principal().as_bytes().to_vec())
            .or_default();
        if late {
            own.values_mut().for_each(|revoked| *revoked = true);
            return Err(StoreError::Unknown);
        }
        // 記録を示さない呼び出し（未登録の DB だけがここへ来る）は、記録の網羅を見ない。
        let trusted = (!stated && self.0 != Mode::UnrecordedNoneAsZero)
            || (records.is_empty() && self.0 == Mode::ZeroStatedTrusted);
        let covered = trusted
            || own.iter().filter(|(_, revoked)| !**revoked).all(|(id, _)| {
                records.iter().any(|r| {
                    matches!(r.target(), LedgerTarget::Credential(t) if t.as_bytes() == id.as_slice())
                })
            });
        if !covered {
            if self.0 == Mode::RefusedRecoveryMoves {
                state.mark_done(&records);
            }
            if self.0 == Mode::RefusedRecoveryLeavesRow {
                state.leave_rows(&records);
            }
            if self.0 == Mode::RefusedRecoveryEndsSessions {
                state.end_sessions(completion.credential().principal().as_bytes(), false);
            }
            if self.0 == Mode::RefusedRecoveryNotifies {
                state.notices += 1;
            }
            if self.0 == Mode::TargetRefusalSaysRecordRequired {
                return Err(StoreError::Rejected(Rejection::LedgerRecordRequired));
            }
            return Err(REFUSED);
        }
        if behind && self.0 == Mode::RecoveryIgnoresBehindUnapplied {
            return Ok(());
        }
        let spares = self.0 == Mode::RecoveryWithRevokedHolderKeepsPasskeys
            && state
                .lineages
                .holds_revoked(completion.credential().principal().as_bytes());
        let raced = records
            .iter()
            .any(|r| state.settling.contains(&r.seq().get()));
        let zero = stated && records.is_empty();
        let own = state
            .credentials
            .entry(completion.credential().principal().as_bytes().to_vec())
            .or_default();
        let keeps_old = (raced && self.0 == Mode::RacedRecoveryKeepsPasskey)
            || self.0 == Mode::RecoveryKeepsPasskey;
        let old: Vec<Vec<u8>> = own
            .iter()
            .filter(|(_, revoked)| !**revoked)
            .map(|(id, _)| id.clone())
            .collect();
        if !keeps_old && !spares {
            own.values_mut().for_each(|revoked| *revoked = true);
        }
        own.insert(
            completion.credential().credential_id().as_bytes().to_vec(),
            false,
        );
        if self.0 == Mode::RecoveryRevokesNewPasskey {
            let new = completion.credential().credential_id().as_bytes();
            if let Some(revoked) = own.get_mut(new) {
                *revoked = true;
            }
            if let Some((_, revoked)) = own.iter_mut().find(|(id, _)| id.as_slice() != new) {
                *revoked = false;
            }
        }
        let at_ms = (!keeps_old && !spares).then_some(completion.at_ms());
        for id in old {
            state.effects.removed(&id, at_ms, true);
        }
        let principal = completion.credential().principal().as_bytes();
        match self.0 {
            Mode::RecoveryKeepsSessions => {}
            Mode::BehindUnappliedKeepsSessions if behind => {}
            Mode::RecoveryKeepsRecoverySessions => {
                state.end_normal_sessions(principal, false);
            }
            Mode::RecoveryKeepsNormalSessions => state.end_recovery_sessions(principal),
            Mode::ZeroStatedKeepsSessions if zero => state.end_recovery_sessions(principal),
            _ => {
                state.end_sessions(principal, false);
            }
        }
        let codes = state.codes.entry(principal.to_vec()).or_default();
        *codes = match self.0 {
            Mode::RecoveryKeepsOldCodes => *codes + completion.codes().len(),
            Mode::RecoveryDropsNewCodes => 0,
            _ => completion.codes().len(),
        };
        let written = match self.0 {
            Mode::BehindRecoveryKeepsLineages if behind => Mode::RecoveryKeepsLineages,
            Mode::BehindRecoverySkipsJtiRecords if behind => Mode::RecoverySkipsJtiRecords,
            mode => mode,
        };
        if !(zero && self.0 == Mode::ZeroStatedKeepsLineages) {
            // 記録を示さない完了だけを壊す形は、記録つきの同じ形に読み替える。
            let written = match written {
                Mode::UnrecordedRecoveryForgetsConsumed if !stated => Mode::RecoveryForgetsConsumed,
                Mode::UnrecordedRecoveryDropsLineageNotices
                | Mode::UnrecordedRecoveryDoublesLineageNotices
                    if stated =>
                {
                    Mode::Correct
                }
                mode => mode,
            };
            state.lineages.recovery(written, principal);
        }
        let effect = match self.0 {
            Mode::ZeroStatedSkipsNotice if zero => Mode::RecoverySilent,
            Mode::BehindUnappliedSkipsRecord if behind => Mode::RecoverySkipsRecord,
            mode => mode,
        };
        state.notify(effect, false);
        state.spill(self.0, principal, false);
        state.after_operation(self.0, &records, false);
        if zero && self.0 == Mode::ZeroStatedConfirms {
            state.confirmed = state.applied;
        }
        Ok(())
    }
}

impl UnusableSessionSeed for Fake {
    fn seed_unusable_session(
        &self,
        who: &PrincipalId,
        kind: UnusableSession,
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionId, StoreError>> + Send {
        let unfit = match kind {
            UnusableSession::AbsoluteExpiry => Some(lineages::Unfit::Expired(at_ms)),
            UnusableSession::IdleExpiry => Some(lineages::Unfit::Idle(at_ms)),
            UnusableSession::RecoveryScope => Some(lineages::Unfit::Scope),
            _ => None,
        };
        let seeded = unfit.ok_or(StoreError::Unknown).and_then(|unfit| {
            let value = RandomState::new().hash_one(at_ms);
            let id = SessionId::new(format!("{value:016x}")).ok_or(StoreError::Unknown)?;
            let recovery = kind == UnusableSession::RecoveryScope;
            let skipped = self.0 == Mode::UnusableSeedSkipsStore
                || (recovery && self.0 == Mode::UnusableRecoverySeedSkipsStore);
            if !skipped {
                let mut state = self.1.lock().expect("state");
                state.lineages.unusable(&id, who.as_bytes(), unfit);
                if recovery {
                    state.sessions.entry(who.as_bytes().to_vec()).or_default().1 += 1;
                }
            }
            Ok(id)
        });
        std::future::ready(seeded)
    }
}

impl RecoveryFlowSeed for Fake {
    async fn seed_recovery_flow(&self, plan: RecoverySeedPlan) -> Result<(), StoreError> {
        let principal = plan.principal.as_bytes().to_vec();
        let mut state = self.state();
        let own = state.credentials.entry(principal.clone()).or_default();
        for credential in &plan.credentials {
            own.entry(credential.as_bytes().to_vec()).or_insert(false);
        }
        *state.codes.entry(principal.clone()).or_default() += plan.codes.len();
        state.lineages.session(&plan.other_session, &principal);
        state.sessions.entry(principal).or_default().0 += 1;
        Ok(())
    }
}

impl RecoveryFlowReadBack for Fake {
    async fn observe_recovery(
        &self,
        principal: &PrincipalId,
    ) -> Result<RecoveryObservation, StoreError> {
        let state = self.state();
        let key = principal.as_bytes();
        let own = state.credentials.get(key);
        let (normal, recovery) = state.sessions.get(key).copied().unwrap_or_default();
        Ok(RecoveryObservation {
            valid_credentials: own.map_or(0, |c| c.values().filter(|r| !**r).count()),
            credential_rows: own.map_or(0, BTreeMap::len),
            unused_codes: state.codes.get(key).copied().unwrap_or_default(),
            consumed_codes: 0,
            revoked_codes: 0,
            active_other_sessions: normal,
            active_recovery_sessions: recovery,
            notices: state.notices,
            records: state.change_records,
        })
    }
}

/// 注入の位置は控えるだけで、結果は変えない。正しい形は何も残さず、壊した形だけが一部を残す。
impl RecoveryFlowInterruptedComplete for Fake {
    async fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: CompleteInjection,
    ) -> Result<(), StoreError> {
        let (completion, _) = completion.into_parts();
        let records = completion.ledger_records().unwrap_or_default();
        let principal = completion.credential().principal().as_bytes();
        let mut state = self.state();
        state.recovery_points.insert(format!("{at:?}"));
        let cut = lineages::Cut {
            removal: false,
            at_commit: matches!(at, CompleteInjection::BeforeCommit),
            keep: false,
            again: false,
        };
        state.lineages.interrupted(self.0, principal, cut);
        if self.0 == Mode::InterruptedRevokedHolderRecoveryEndsSessions
            && state.lineages.holds_revoked(principal)
        {
            state.end_sessions(principal, false);
        }
        match self.0 {
            Mode::InterruptedRecoveryLeavesNotice => state.notices += 1,
            Mode::InterruptedRecoveryLeavesRecord => state.change_records += 1,
            Mode::InterruptedRecoveryLeavesRow => state.leave_rows(records),
            Mode::InterruptedRecoveryLeavesLaterRow => {
                state.leave_rows(records.get(1..).unwrap_or_default());
            }
            Mode::InterruptedRecoveryMovesApplied => state.move_applied(records),
            Mode::InterruptedRecoveryKeepsState => {
                if let Some(own) = state.credentials.get_mut(principal) {
                    own.values_mut().for_each(|revoked| *revoked = true);
                }
                state.end_sessions(principal, false);
            }
            _ => {}
        }
        Err(StoreError::Unknown)
    }
}

/// この表が呼ぶのは認証手段の失効の注入だけ。
impl PrincipalInterruptedRevoke for Fake {
    async fn revoke_principal_interrupted(
        &self,
        _: Recorded<PrincipalRevocation>,
        _: PrincipalRevokeInjection,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_principal_sessions_interrupted(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
        _: PrincipalRevokeInjection,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_credential_interrupted(
        &self,
        revocation: Recorded<CredentialRevocation>,
        at: PrincipalRevokeInjection,
    ) -> Result<(), StoreError> {
        let (change, _) = revocation.into_parts();
        let records: Vec<LedgerRecord> = change.ledger_entry().into_iter().cloned().collect();
        let principal = change.principal().as_bytes();
        let mut state = self.state();
        state.removal_points.insert(format!("{at:?}"));
        let again = state
            .credentials
            .get(principal)
            .and_then(|own| own.get(change.credential_id().as_bytes()))
            .copied()
            .unwrap_or_default();
        let cut = lineages::Cut {
            removal: true,
            at_commit: matches!(at, PrincipalRevokeInjection::BeforeCommit),
            keep: change.keep_session().is_some(),
            again,
        };
        state.lineages.interrupted(self.0, principal, cut);
        let unkept = change
            .keep_session()
            .is_some_and(|id| !state.lineages.live_session(id.expose(), principal));
        if self.0 == Mode::InterruptedUnkeptRemovalEndsSessions && unkept {
            state.end_sessions(principal, false);
        }
        match self.0 {
            Mode::InterruptedKeptRemovalEndsSessions if change.keep_session().is_some() => {
                state.end_sessions(principal, false);
            }
            Mode::InterruptedKeptRemovalRevokesPasskey if change.keep_session().is_some() => {
                if let Some(own) = state.credentials.get_mut(principal)
                    && let Some(revoked) = own.get_mut(change.credential_id().as_bytes())
                {
                    *revoked = true;
                }
            }
            Mode::InterruptedRemovalLeavesNotice => state.notices += 1,
            Mode::InterruptedRemovalLeavesRecord => state.change_records += 1,
            Mode::InterruptedRemovalLeavesRow => state.leave_rows(&records),
            Mode::InterruptedRemovalMovesApplied => state.move_applied(&records),
            Mode::InterruptedRemovalKeepsState => {
                if let Some(own) = state.credentials.get_mut(principal)
                    && let Some(revoked) = own.get_mut(change.credential_id().as_bytes())
                {
                    *revoked = true;
                }
                state.end_sessions(principal, false);
            }
            _ => {}
        }
        Err(StoreError::Unknown)
    }
}
