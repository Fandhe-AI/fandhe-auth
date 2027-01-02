//! 台帳へ書く経路の 1 つの入口（`AUDB-68`・`ORST-9`・`ORST-12`。名前・置き場は仮称で人の確認待ち。crate 内）。
//!
//! 順序は [`write_ledger_first`] だけが決める: 判定 → 台帳の ID の照合 → 台帳へ追記 → DB の更新。
//! 台帳へ追記する呼び出しと、台帳の記録を伴う DB の操作は、本番ではこの module だけに置く
//! （`tests/ledger_write_paths_scan.rs` が走査する）。
//!
//! adapter-pg の試験がこの file をそのまま取り込むので、`crate::` の参照は `db_contract` だけにする。
//! 試験の module は隣の `ledger_append_tests` に置く。

use std::convert::Infallible;
use std::future::Future;

use crate::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, CredentialStore, LedgerActor, LedgerApplicationStore, LedgerApplyError,
    LedgerChange, LedgerEntryError, LedgerId, LedgerRecord, LedgerSeq, LedgerWriterId,
    NewCredential, NewLedgerEntry, NewRecoveryCode, PrincipalDeletion, PrincipalId,
    PrincipalResumption, PrincipalState, PrincipalStateStore, PrincipalSuspension, Recorded,
    RecoveryCompletion, RecoveryFlowStore, Rejection, RevocationStore, SessionId, SessionScope,
    SessionStore, StoreError, StoredCredential, TombstoneLedger, is_listed_transition,
};

/// 失敗した段。ID・値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LedgerWriteError<R> {
    /// 判定の拒否。台帳も DB も呼んでいない（読み取りを除く）。
    Refused(R),
    /// 台帳へ書けなかった（actor の拒否、台帳の ID の拒否と読み取りの失敗を含む）。DB は更新していない。
    /// 台帳の ID が追記の戻りで違った場合は、書けた記録が台帳に残る。
    Ledger(StoreError),
    /// 台帳に書けた後の DB の更新の失敗。台帳が先行する（`ORST-10`）。この module の入口で再適用が反映するのは
    /// 旧い passkey の失効と、本人の停止・再開・削除（停止と削除は API Key・PAT の失効の番号を含む）で、
    /// セッションの失効と新しい passkey の登録は反映しない。TODO(#8324)・TODO(#1582)
    Update(StoreError),
}

/// 入口の判定の拒否。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntranceRefusal {
    /// 理由は区別しない（`THRT-25`）。
    Denied,
    /// 削除の入口で、操作中のセッションが失効・期限切れか、通常のスコープでない。credential を読む前に分かる。
    SessionInvalid,
    /// 判定の読み取りの失敗。通さない（`AUDB-28`）。
    Read(StoreError),
}

/// 1 回の操作の台帳の書き先・適用先の DB・時刻（UTC ミリ秒）・書き手の ID。
pub(crate) struct LedgerWrite<'a, L, A> {
    pub(crate) ledger: &'a L,
    /// 登録した台帳の ID を読み、印を適用する口。
    pub(crate) application: &'a A,
    pub(crate) at_ms: i64,
    pub(crate) writer: LedgerWriterId,
}

/// 台帳先行の書き手（`ORST-9`）。
///
/// - 前提: `actor` が認証済みであること、`judge` が本人と対象を確かめることは呼び出し元が保証する。
/// - `judge` が `Err` なら何も書かない。actor の規則に 1 件でも反すれば 1 件も追記しない（`AUDB-30`）。
/// - 追記する記録があれば、追記の前に、DB に登録した台帳の ID と台帳の先頭の ID を毎回読んで照らす（控えない）。
///   違う・未登録・読めなければ 1 件も追記しない。追記の戻りの ID が登録した ID と違えば、続きの追記と `update` を
///   しない。記録が 0 件なら読まない。DB の側の照合はこれで省かない（読みと追記の間の入れ替わりは防げない）。
/// - 追記が 1 件でも失敗したら `update` を呼ばない。再試行・補償の削除はしない（`AUDB-28`）。
/// - `update` は、追記した記録を番号順に受けて 1 回だけ呼ばれる。
pub(crate) async fn write_ledger_first<L, A, R, T, J, U, F>(
    write: LedgerWrite<'_, L, A>,
    actor: Option<LedgerActor>,
    judge: J,
    update: U,
) -> Result<T, LedgerWriteError<R>>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    J: Future<Output = Result<Vec<LedgerChange>, R>>,
    U: FnOnce(Vec<LedgerRecord>) -> F,
    F: Future<Output = Result<T, StoreError>>,
{
    let LedgerWrite {
        ledger,
        application,
        at_ms,
        writer,
    } = write;
    let changes = judge.await.map_err(LedgerWriteError::Refused)?;
    let mut entries = Vec::with_capacity(changes.len());
    for change in changes {
        let actor = actor
            .clone()
            .ok_or(LedgerEntryError::HumanActorRequired)
            .map_err(refused)
            .map_err(LedgerWriteError::Ledger)?;
        let entry = NewLedgerEntry::new(change, actor, at_ms, writer)
            .map_err(refused)
            .map_err(LedgerWriteError::Ledger)?;
        entries.push(entry);
    }
    let mut records = Vec::with_capacity(entries.len());
    if !entries.is_empty() {
        let registered = check_before_append(ledger, application)
            .await
            .map_err(LedgerWriteError::Ledger)?;
        for entry in entries {
            let receipt = ledger
                .append_ledger_entry(&entry)
                .await
                .map_err(LedgerWriteError::Ledger)?;
            if receipt.ledger() != registered {
                return Err(LedgerWriteError::Ledger(StoreError::Rejected(
                    Rejection::DifferentLedger,
                )));
            }
            records.push(LedgerRecord::from_entry(receipt, &entry));
        }
    }
    update(records).await.map_err(LedgerWriteError::Update)
}

/// 追記の前の照合。台帳の ID と DB に登録した ID が同じなら、登録した ID を返す。
async fn check_before_append<L, A>(ledger: &L, application: &A) -> Result<LedgerId, StoreError>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
{
    let Some(registered) = application.registered_ledger_id().await? else {
        return Err(StoreError::Rejected(Rejection::UnregisteredLedger));
    };
    if ledger.ledger_head().await?.ledger() != registered {
        return Err(StoreError::Rejected(Rejection::DifferentLedger));
    }
    Ok(registered)
}

/// 印の適用の誤りを、入口の誤りの型にする。知らない種類は成否不明にする。
///
/// この file は別の crate にも取り込まれるので、`match` でなく `if let` と `==` で書く
/// （`non_exhaustive` の型の `_` の腕が、core では余り、取り込み先では要る）。
fn apply_failure(error: LedgerApplyError) -> StoreError {
    if let LedgerApplyError::Store(e) = error {
        e
    } else if error == LedgerApplyError::DifferentLedger {
        StoreError::Rejected(Rejection::DifferentLedger)
    } else if error == LedgerApplyError::UnregisteredLedger {
        StoreError::Rejected(Rejection::UnregisteredLedger)
    } else {
        StoreError::Unknown
    }
}

/// 自動の印を 1 件追記して通し番号を 1 つ使い、DB に適用済みと記録する入口（`AUDB-70`・`ORST-21`）。
///
/// - 前提（呼び出し元の義務）: `AuthConfig::ledger_mark_interval` ごとに 1 回呼ぶ（検査を通した設定）。
///   `Err` を握りつぶさず、`Unknown` をそのまま繰り返さない（`AUDB-28`）。
/// - 変更と actor は固定で、呼び出し元は指定できない。
/// - [`LedgerWriteError::Ledger`] は追記の段の失敗で、DB を更新していない（追記の戻りの ID が違えば記録は残る）。
///   [`LedgerWriteError::Update`] は台帳だけが
///   先行した失敗で、このサービスが見た失敗として扱う（`ORST-13`）。
/// - `Ok` は適用済みの番号が返した番号に達したことを示さない。達したかは
///   [`LedgerApplicationStore::applied_ledger_seq`] で見る。
/// - [`LedgerWriteError::Update`] の後に呼び直すと別の印が増え、元の番号は未適用のまま。呼び直しでは
///   解消しない（失敗した番号を返す形は TODO(#2128)）。
/// - 追記の結果が分からないときの読み直しは無い。TODO(#2128)
pub(crate) async fn append_automatic_mark<L, A>(
    write: LedgerWrite<'_, L, A>,
) -> Result<LedgerSeq, LedgerWriteError<Infallible>>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
{
    let judge = async { Ok(vec![LedgerChange::automatic_mark()]) };
    let actor = Some(LedgerActor::AutomaticMark);
    let application = write.application;
    write_ledger_first(write, actor, judge, |mut records| async move {
        let record = records.pop().ok_or(StoreError::Unknown)?;
        application
            .apply_ledger_mark(&record)
            .await
            .map_err(apply_failure)?;
        Ok(record.seq())
    })
    .await
}

/// passkey の削除の入口。本人と actor は `acting` からだけ取る。時刻も `acting` の時刻を使う（`write.at_ms` は読まない）。
///
/// - 前提（呼び出し元の義務）: 直近の再認証（`SESS-38`）と CSRF の確認を済ませる。ここでは確かめない。
///   本番の呼び出し元は `passkey_delete` の `delete_passkey_with_session`（再認証を確かめる削除の入口）だけにする。
/// - 拒否: 通常のスコープの有効なセッションでなければ [`EntranceRefusal::SessionInvalid`]。
///   本人の passkey でなければ [`EntranceRefusal::Denied`]（他の本人と未知は区別しない）。
/// - 操作中のセッションの条件: 追記の前に確かめ、DB の更新も同じ操作の中で [`ActingSessionCondition`] を確かめる
///   （`D-2026-12-26-1` の (3)(l)）。追記の後に DB が拒否すると [`LedgerWriteError::Update`] で、記録は台帳に残る。
///   「同じ本人」は、`acting` が照会の結果であること（呼び出し元の義務）と DB の更新で確かめる。
/// - **外へつながない**: 同じ本人の 2 つのセッションからの並行の削除では、後の削除が追記の後に DB で拒否されうる。
///   適用済みの番号が記録の手前で止まり、再適用まで台帳が先になる（`ORST-10` では全体の発行が止まる）。
///   1 人の利用者が繰り返し起こせるので、発行の停止をつなぐ前に扱いを決める。TODO(#1573)
/// - 操作中（`acting`）のセッションを残し、本人の他の全セッションを失効させる（`SESS-34`・検討中）。
/// - **外へつながない**: 最後の 1 つの保護（`AUDB-66`）が無く、passkey が 1 件の本人の単発の削除も通る。
///   拒否は追記の前に要る。DB の側だけの拒否では記録が台帳に残り（拒否された操作の記録は 0 件の期待を
///   満たせない）、再適用で最後の passkey が消えうる。TODO(#2238)
/// - **外へつながない**: 追記の後に DB の更新が失敗し、再適用が passkey を失効させると、本人の他のセッションと
///   refresh の系列は残る（再適用は印だけ。`SESS-33`）。以後の再試行は本人の一覧に無いので
///   [`EntranceRefusal::Denied`] で、残りの失効に届かない。TODO(#8324)
/// - **外へつながない**: 台帳の ID が違う・未登録・読めない間は削除を拒むが、ログインと発行はまだ止まらない。
///   盗まれた passkey を消せないまま、その passkey でログインできる状態になりうる。止める仕組み（`TASK-549`）が
///   入るまで入口をつながない（`D-2026-12-31-2` の (3)(b)）。TODO(#1573)
pub(crate) async fn remove_credential_ledger_first<L, A, S, C, R>(
    write: LedgerWrite<'_, L, A>,
    sessions: &S,
    credentials: &C,
    revocations: &R,
    acting: ActingSessionCondition,
    credential_id: CredentialId,
) -> Result<(), LedgerWriteError<EntranceRefusal>>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    S: SessionStore,
    C: CredentialStore,
    R: RevocationStore,
{
    // 追記の前の確認・台帳の記録・DB の確認の時刻を 1 つにする。
    let at_ms = acting.at_ms();
    let write = LedgerWrite { at_ms, ..write };
    let holder = AuthenticatedSession::new(acting.session().clone(), acting.principal().clone());
    let holder = &holder;
    let principal = holder.principal();
    let target = credential_id.clone();
    let judge = async move {
        if !in_scope(sessions, holder, at_ms, SessionScope::Standard).await? {
            return Err(EntranceRefusal::SessionInvalid);
        }
        let owned = passkeys_of(credentials, holder).await?;
        if !owned.iter().any(|c| *c.credential_id() == target) {
            return Err(EntranceRefusal::Denied);
        }
        Ok(vec![LedgerChange::credential_removal(target)])
    };
    let actor = Some(LedgerActor::Principal(principal.clone()));
    write_ledger_first(write, actor, judge, |mut records| async move {
        let record = records.pop().ok_or(StoreError::Unknown)?;
        let change = CredentialRevocation::new(acting, credential_id, ActingSessionAfter::Keep)
            .with_ledger_entry(record)
            .ok_or(StoreError::Unknown)?;
        revocations
            .revoke_credential_with_notice(Recorded::new(change, ChangeKind::Revocation))
            .await
    })
    .await
}

/// 復旧の完了の入口。完了の入力のセッションは `holder` のもので組み立てる。
///
/// - 前提（呼び出し元の義務）: 新しい passkey の登録の検証と CSRF の確認を済ませる。
/// - 拒否: 別の本人の passkey、空か重複のコードの組、本人の未失効の passkey と同じ ID、復旧のスコープでない
///   セッションは区別せず [`EntranceRefusal::Denied`]。
/// - **外へつながない**: 次の場合は追記の前に拒否できず、追記の後に DB が拒否して、旧い passkey の削除の
///   記録だけが残る。再適用で旧い passkey が失効し、新しい passkey は登録されない。TODO(#1582)
///   - 新しい passkey の ID が、本人の失効済みの ID か他の本人の ID。
///   - 判定と DB の更新の間に復旧セッションが失効する（例: 並行の passkey の削除は、その操作中を除く本人の
///     全セッションを失効させる）。このセッションでは再試行できず、消費した復旧コードは戻らないので、未使用の別のコードで
///     開始し直せなければ passkey が 0 件のままになる。
///   - 判定と DB の更新の間に passkey が追加される（記録の無い passkey があるので拒否する。`ORST-16`）。
/// - 旧い passkey 1 件につき 1 記録。途中の追記の失敗では、書けた記録が台帳に残る。TODO(#1582)
/// - 再適用は旧い passkey の印だけで、セッションは失効させない。復旧セッションが有効な間の再試行は
///   旧い passkey が 0 件でも通って失効まで行うが、通るまでセッションは残る。TODO(#8324)
/// - **外へつながない**: 台帳の ID が違う・未登録・読めない間は、旧い passkey が残る人の復旧の完了を拒む（0 件なら
///   照らさずに通る）が、ログインと発行はまだ止まらない。
///   盗まれた passkey を消せないまま、その passkey でログインできる状態になりうる。止める仕組み（`TASK-549`）が
///   入るまで入口をつながない（`D-2026-12-31-2` の (3)(b)）。TODO(#1573)
pub(crate) async fn complete_recovery_ledger_first<L, A, S, C, F>(
    write: LedgerWrite<'_, L, A>,
    sessions: &S,
    credentials: &C,
    flow: &F,
    holder: &AuthenticatedSession,
    credential: NewCredential,
    codes: Vec<NewRecoveryCode>,
) -> Result<(), LedgerWriteError<EntranceRefusal>>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    S: SessionStore,
    C: CredentialStore,
    F: RecoveryFlowStore,
{
    let at_ms = write.at_ms;
    let owner = credential.principal().clone();
    let new_id = credential.credential_id().clone();
    let completion = RecoveryCompletion::new(holder.session().clone(), credential, codes, at_ms)
        .ok_or(LedgerWriteError::Refused(EntranceRefusal::Denied))?;
    let judge = async move {
        if owner != *holder.principal() {
            return Err(EntranceRefusal::Denied);
        }
        // 一覧を読んでからセッションを確かめる。逆にすると、間に成立した別の完了の新しい passkey を
        // 旧い passkey として台帳に書き、再適用で消してしまう。
        let old = passkeys_of(credentials, holder).await?;
        let scope = SessionScope::RecoveryPasskeyRegistration;
        if !in_scope(sessions, holder, at_ms, scope).await? {
            return Err(EntranceRefusal::Denied);
        }
        if old.iter().any(|c| *c.credential_id() == new_id) {
            return Err(EntranceRefusal::Denied);
        }
        Ok(old
            .iter()
            .map(|c| LedgerChange::recovery_credential_removal(c.credential_id().clone()))
            .collect())
    };
    let actor = Some(LedgerActor::Principal(holder.principal().clone()));
    write_ledger_first(write, actor, judge, |records| async move {
        let completion = completion
            .with_ledger_records(records)
            .ok_or(StoreError::Unknown)?;
        // 完了は旧いものの失効と、新しいコード・passkey の発行の両方を記録する（`HOST-11`）。
        let recorded =
            Recorded::new(completion, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
        flow.complete_recovery(recorded).await
    })
    .await
}

/// 停止の入口。操作者は `acting` の本人で、台帳へ先に書く。
///
/// - 前提（呼び出し元の義務）: 組込み先の認可・再認証の鮮度・人の確認・CSRF の確認を済ませる。ここでは確かめない。
///   本番の呼び出し元は `principal_state_change` の入口だけにする。
/// - 拒否: 操作中のセッションが通常のスコープで有効でなければ [`EntranceRefusal::SessionInvalid`]。操作者が有効な
///   本人でない・対象がいない・遷移が表に無い・`acting` の時刻が `write.at_ms` と違う場合は区別せず
///   [`EntranceRefusal::Denied`]。どれも追記しない（`LIFE-50`）。
/// - [`LedgerWriteError::Update`] は台帳に記録が残った失敗で、記録は再適用で反映されうる。ここでは再試行も
///   補償もしない。DB が拒否した再開の記録が、再適用で停止を取り消す余地がある。TODO(#2122)・TODO(#8324)・TODO(#8325)
/// - **外へつながない**: セッションの失効とログインの拒否を伴わない。TODO(#2328)
pub(crate) async fn suspend_principal_ledger_first<L, A, S, P>(
    write: LedgerWrite<'_, L, A>,
    sessions: &S,
    states: &P,
    acting: ActingSessionCondition,
    target: PrincipalId,
) -> Result<(), LedgerWriteError<EntranceRefusal>>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    S: SessionStore,
    P: PrincipalStateStore,
{
    let at_ms = write.at_ms;
    let actor = acting.principal().clone();
    let current = acting.session().clone();
    let acted_at_ms = acting.at_ms();
    // 判定で読んだ版。更新の入力に渡す。
    let version = std::sync::OnceLock::new();
    let judge = async {
        let by = (&actor, &current, acted_at_ms);
        let to = PrincipalState::Suspended;
        let read = transition_source(sessions, states, by, &target, to, at_ms).await?;
        version.get_or_init(|| read);
        Ok(vec![LedgerChange::principal_suspension(target.clone())])
    };
    let target_id = target.clone();
    let version = &version;
    write_ledger_first(
        write,
        Some(LedgerActor::Principal(actor.clone())),
        judge,
        |mut records| async move {
            let record = records.pop().ok_or(StoreError::Unknown)?;
            let expected = version.get().copied().ok_or(StoreError::Unknown)?;
            let change = PrincipalSuspension::new(target_id, expected, acting)
                .with_ledger_entry(record)
                .ok_or(StoreError::Unknown)?;
            // 停止は API Key・PAT のまとめての失効を兼ねる（`HOST-11`）。
            let recorded =
                Recorded::new(change, ChangeKind::Suspension).with_kind(ChangeKind::Revocation);
            states.suspend_principal(recorded).await
        },
    )
    .await
}

/// 再開の入口。前提・拒否・台帳の扱いは [`suspend_principal_ledger_first`] と同じ。
///
/// - **外へつながない**: 追記の後に DB が拒否した再開の記録は、番号が最後の停止より大きければ、再適用で
///   停止を取り消す。停止中の本人への停止は拒否されるので、停止だけでは上書きできない。
///   TODO(#2122)・TODO(#8324)・TODO(#8325)
pub(crate) async fn resume_principal_ledger_first<L, A, S, P>(
    write: LedgerWrite<'_, L, A>,
    sessions: &S,
    states: &P,
    acting: ActingSessionCondition,
    target: PrincipalId,
) -> Result<(), LedgerWriteError<EntranceRefusal>>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    S: SessionStore,
    P: PrincipalStateStore,
{
    let at_ms = write.at_ms;
    let actor = acting.principal().clone();
    let current = acting.session().clone();
    let acted_at_ms = acting.at_ms();
    let version = std::sync::OnceLock::new();
    let judge = async {
        let by = (&actor, &current, acted_at_ms);
        let to = PrincipalState::Active;
        let read = transition_source(sessions, states, by, &target, to, at_ms).await?;
        version.get_or_init(|| read);
        Ok(vec![LedgerChange::principal_reactivation(target.clone())])
    };
    let target_id = target.clone();
    let version = &version;
    write_ledger_first(
        write,
        Some(LedgerActor::Principal(actor.clone())),
        judge,
        |mut records| async move {
            let record = records.pop().ok_or(StoreError::Unknown)?;
            let expected = version.get().copied().ok_or(StoreError::Unknown)?;
            let change = PrincipalResumption::new(target_id, expected, acting)
                .with_ledger_entry(record)
                .ok_or(StoreError::Unknown)?;
            let recorded = Recorded::new(change, ChangeKind::Resumption);
            states.resume_principal(recorded).await
        },
    )
    .await
}

/// 削除の入口。前提・拒否・台帳の扱いは [`suspend_principal_ledger_first`] と同じで、変更元は有効か停止中。
///
/// - 本番の呼び出し元は `principal_state_change` の 2 つの入口（管理者・本人）だけにする。
/// - 操作者と対象が同じ（本人の削除）なら、対象として読み直した状態も有効なときだけ通す。
/// - **外へつながない**: 削除は戻せない。追記の後に DB が拒否した削除の記録も、再適用で効く。
///   TODO(#2122)・TODO(#8324)・TODO(#8325)
pub(crate) async fn delete_principal_ledger_first<L, A, S, P>(
    write: LedgerWrite<'_, L, A>,
    sessions: &S,
    states: &P,
    acting: ActingSessionCondition,
    target: PrincipalId,
) -> Result<(), LedgerWriteError<EntranceRefusal>>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    S: SessionStore,
    P: PrincipalStateStore,
{
    let at_ms = write.at_ms;
    let actor = acting.principal().clone();
    let current = acting.session().clone();
    let acted_at_ms = acting.at_ms();
    let version = std::sync::OnceLock::new();
    let judge = async {
        let by = (&actor, &current, acted_at_ms);
        let to = PrincipalState::Deleted;
        let read = transition_source(sessions, states, by, &target, to, at_ms).await?;
        version.get_or_init(|| read);
        Ok(vec![LedgerChange::principal_deletion(target.clone())])
    };
    let target_id = target.clone();
    let version = &version;
    write_ledger_first(
        write,
        Some(LedgerActor::Principal(actor.clone())),
        judge,
        |mut records| async move {
            let record = records.pop().ok_or(StoreError::Unknown)?;
            let expected = version.get().copied().ok_or(StoreError::Unknown)?;
            let change = PrincipalDeletion::new(target_id, expected, acting)
                .with_ledger_entry(record)
                .ok_or(StoreError::Unknown)?;
            // 削除も API Key・PAT のまとめての失効を兼ねる（`HOST-11`）。
            let recorded =
                Recorded::new(change, ChangeKind::Deletion).with_kind(ChangeKind::Revocation);
            states.delete_principal(recorded).await
        },
    )
    .await
}

/// 停止・再開・削除の判定。操作中のセッション、操作者の状態、対象の状態と遷移の表の順に見て、対象の版を返す。
async fn transition_source<S, P>(
    sessions: &S,
    states: &P,
    (actor, session, acted_at_ms): (&PrincipalId, &SessionId, i64),
    target: &PrincipalId,
    to: PrincipalState,
    at_ms: i64,
) -> Result<Option<LedgerSeq>, EntranceRefusal>
where
    S: SessionStore,
    P: PrincipalStateStore,
{
    if acted_at_ms != at_ms {
        return Err(EntranceRefusal::Denied);
    }
    let auth = sessions
        .session_authentication(session, at_ms)
        .await
        .map_err(EntranceRefusal::Read)?;
    if auth.and_then(|a| a.scope()) != Some(SessionScope::Standard) {
        return Err(EntranceRefusal::SessionInvalid);
    }
    let own = states
        .principal_state(actor)
        .await
        .map_err(EntranceRefusal::Read)?;
    // 停止はセッションをまだ失効させないので、停止中の管理者をここで止める。
    if own.map(|s| s.state()) != Some(PrincipalState::Active) {
        return Err(EntranceRefusal::Denied);
    }
    let found = states
        .principal_state(target)
        .await
        .map_err(EntranceRefusal::Read)?
        .ok_or(EntranceRefusal::Denied)?;
    // 自分が対象のときは、2 回の読みの間の停止を表の「停止→削除」で通さない。
    if actor == target && found.state() != PrincipalState::Active {
        return Err(EntranceRefusal::Denied);
    }
    if !is_listed_transition(found.state(), to) {
        return Err(EntranceRefusal::Denied);
    }
    Ok(found.version())
}

/// 有効なセッションの保存済みのスコープが `want` のときだけ真。失効と未保存は偽（`AUDB-49`・`LIFE-29`）。
pub(crate) async fn in_scope<S: SessionStore>(
    sessions: &S,
    holder: &AuthenticatedSession,
    now_ms: i64,
    want: SessionScope,
) -> Result<bool, EntranceRefusal> {
    let auth = sessions
        .session_authentication(holder.session(), now_ms)
        .await
        .map_err(EntranceRefusal::Read)?;
    Ok(auth.and_then(|a| a.scope()) == Some(want))
}

pub(crate) async fn passkeys_of<C: CredentialStore>(
    credentials: &C,
    holder: &AuthenticatedSession,
) -> Result<Vec<StoredCredential>, EntranceRefusal> {
    credentials
        .list_credentials(holder.principal())
        .await
        .map_err(EntranceRefusal::Read)
}

/// 組み立ての拒否を契約の結果にする。種類によらず actor の拒否。
/// 別の crate から取り込むと網羅の `match` が書けないので、列挙子の追加で build を止める `match` は型の定義の側に置く。
pub(crate) fn refused(_: LedgerEntryError) -> StoreError {
    StoreError::Rejected(Rejection::ActorNotAccepted)
}
