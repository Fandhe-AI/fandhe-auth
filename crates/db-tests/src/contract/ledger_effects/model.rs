//! 対象の種の用意・読み返し・適用した記録から作る期待。

use super::{LedgerEffectReadBack, LedgerEffectSeed, LedgerPrincipalEffects, LedgerPrincipalState};
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerChange, LedgerEntryKind, LedgerRecord, LedgerSeq, LedgerTarget,
    PrincipalId, SigningKeyId, StoreError,
};
use std::future::Future;

/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;

/// 見る対象。各並びの先頭は記録を作らない対照で、credential の持ち主も本人の対照。
pub(super) struct Targets {
    principals: Vec<PrincipalId>,
    credentials: Vec<CredentialId>,
    keys: Vec<SigningKeyId>,
}

/// ある時点の読み返し。
#[derive(PartialEq, Eq)]
pub(super) struct Snapshot {
    principals: Vec<LedgerPrincipalEffects>,
    credentials: Vec<Option<i64>>,
    keys: Vec<Option<i64>>,
}

/// 失効・退役の時刻の期待（`D-2026-12-31-3` の (3)(r)）。
#[derive(Debug, Clone, Copy)]
pub(super) enum Times {
    /// 対象の記録が番号の順に届く: 番号が最小の記録の `at_ms`。
    First,
    /// 番号の順に届かない: どの記録の時刻にするかは未定なので、対象の記録のどれかの `at_ms`。
    AnyRecord,
}

fn time_matches(
    history: &[LedgerRecord],
    times: Times,
    target: &LedgerTarget,
    got: Option<i64>,
) -> bool {
    let own = || history.iter().filter(|r| r.target() == target);
    match times {
        Times::First => got == own().min_by_key(|r| r.seq()).map(LedgerRecord::at_ms),
        Times::AnyRecord => match got {
            Some(got) => own().any(|r| r.at_ms() == got),
            None => own().next().is_none(),
        },
    }
}

/// `Retryable` だけを上限つきでやり直す。
pub(in crate::contract) async fn retrying<T, F, Fut>(what: &str, mut call: F) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, StoreError>>,
{
    for _ in 0..RETRIES {
        match call().await {
            Ok(value) => return Ok(value),
            Err(StoreError::Retryable) => crate::contract::yield_once().await,
            Err(_) => return Err(format!("{what} failed")),
        }
    }
    Err(format!("{what} retries exhausted"))
}

fn add<T: PartialEq + Clone>(list: &mut Vec<T>, id: &T) {
    if !list.contains(id) {
        list.push(id.clone());
    }
}

/// `changes` の対象と対照を全部置き、置いた直後が全て有効であることを確かめる。
pub(super) async fn seed<S: LedgerEffectSeed + LedgerEffectReadBack>(
    store: &S,
    tag: &str,
    changes: &[LedgerChange],
) -> Result<Targets, String> {
    let control = format!("{tag}-control");
    let mut targets = Targets {
        principals: vec![PrincipalId::new(control.clone().into_bytes()).ok_or("principal id")?],
        credentials: vec![CredentialId::new(control.clone().into_bytes()).ok_or("credential id")?],
        keys: vec![SigningKeyId::new(control).ok_or("key id")?],
    };
    for change in changes {
        match change.target() {
            LedgerTarget::Principal(id) => add(&mut targets.principals, id),
            LedgerTarget::Credential(id) => add(&mut targets.credentials, id),
            LedgerTarget::SigningKey(id) => add(&mut targets.keys, id),
            _ => {}
        }
    }
    for id in &targets.principals {
        retrying("seed principal", || store.seed_active_principal(id)).await?;
    }
    let owner = targets.principals.first().ok_or("owner")?;
    for id in &targets.credentials {
        retrying("seed credential", || {
            store.seed_active_credential(owner, id)
        })
        .await?;
    }
    for id in &targets.keys {
        retrying("seed signing key", || store.seed_unretired_signing_key(id)).await?;
    }
    expect(store, &targets, &[], "seeded").await?;
    Ok(targets)
}

pub(super) async fn read<S: LedgerEffectReadBack>(
    store: &S,
    targets: &Targets,
) -> Result<Snapshot, String> {
    let mut snapshot = Snapshot {
        principals: Vec::new(),
        credentials: Vec::new(),
        keys: Vec::new(),
    };
    for id in &targets.principals {
        let read = retrying("read principal", || store.read_ledger_principal_effects(id)).await?;
        snapshot.principals.push(read);
    }
    for id in &targets.credentials {
        let read = retrying("read credential", || {
            store.read_ledger_credential_revoked_at(id)
        })
        .await?;
        snapshot.credentials.push(read);
    }
    for id in &targets.keys {
        let read = retrying("read signing key", || {
            store.read_ledger_signing_key_retired_at(id)
        })
        .await?;
        snapshot.keys.push(read);
    }
    Ok(snapshot)
}

/// 契約の規則だけで畳み込む参照の計算（`history` は適用した記録。保存先の書き方は写さない）。
///
/// - 削除があれば番号の前後によらず削除済み。無ければ停止・再開の番号が最大の方（ORST-5）。
/// - API Key の失効は、停止・削除・まとめての失効の番号の最大。再開で消さない。
/// - 連絡先の変更があれば再確認が要る。
fn principal_after(history: &[LedgerRecord], id: &PrincipalId) -> LedgerPrincipalEffects {
    use LedgerEntryKind as K;
    let own: Vec<&LedgerRecord> = history
        .iter()
        .filter(|r| matches!(r.target(), LedgerTarget::Principal(p) if p == id))
        .collect();
    let latest = |kinds: &[K]| {
        own.iter()
            .filter(|r| kinds.contains(&r.kind()))
            .max_by_key(|r| r.seq())
    };
    let state = if latest(&[K::PrincipalDeletion]).is_some() {
        LedgerPrincipalState::Deleted
    } else {
        match latest(&[K::PrincipalSuspension, K::PrincipalReactivation]) {
            Some(r) if r.kind() == K::PrincipalSuspension => LedgerPrincipalState::Suspended,
            _ => LedgerPrincipalState::Active,
        }
    };
    let revoking = [
        K::PrincipalSuspension,
        K::PrincipalDeletion,
        K::PrincipalApiKeysRevocation,
    ];
    LedgerPrincipalEffects {
        state,
        api_keys_revoked_through: latest(&revoking).map(|r| r.seq()),
        contact_needs_reconfirmation: latest(&[K::ContactChange]).is_some(),
    }
}

/// 失効の番号の下限。最初の削除より後の API Key のまとめての失効は、番号を進める契約の文が無いので
/// 数えない（削除を終端にする保存先も通す。#8304）。
fn api_keys_floor(history: &[LedgerRecord], id: &PrincipalId) -> Option<LedgerSeq> {
    use LedgerEntryKind as K;
    let own = || {
        history
            .iter()
            .filter(|r| matches!(r.target(), LedgerTarget::Principal(p) if p == id))
    };
    let deleted = own()
        .filter(|r| r.kind() == K::PrincipalDeletion)
        .map(LedgerRecord::seq)
        .min();
    own()
        .filter(|r| match r.kind() {
            K::PrincipalSuspension | K::PrincipalDeletion => true,
            K::PrincipalApiKeysRevocation => deleted.is_none_or(|d| r.seq() < d),
            _ => false,
        })
        .map(LedgerRecord::seq)
        .max()
}

/// 参照の計算と読み返しの一致。
///
/// - 失効の番号は `floor` 以上、参照の計算の値以下。2 つは削除の後のまとめての失効があるときだけ違う。
/// - 削除済みの本人の連絡先の印は、契約の文から決まらないので比べない。
fn matches_reference(
    want: LedgerPrincipalEffects,
    floor: Option<LedgerSeq>,
    got: LedgerPrincipalEffects,
) -> bool {
    want.state == got.state
        && (floor..=want.api_keys_revoked_through).contains(&got.api_keys_revoked_through)
        && (want.state == LedgerPrincipalState::Deleted
            || want.contact_needs_reconfirmation == got.contact_needs_reconfirmation)
}

/// `shown` のうち対象に効く記録の種類の並び（ID は出さない）。
fn kinds_of(shown: &[LedgerRecord], on: impl Fn(&LedgerTarget) -> bool) -> String {
    let kinds: Vec<String> = shown
        .iter()
        .filter(|r| on(r.target()))
        .map(|r| {
            let skipped = if r.kind().accepts_actor(r.actor()) {
                ""
            } else {
                "(skipped)"
            };
            format!("{:?}{skipped}", r.kind())
        })
        .collect();
    if kinds.is_empty() {
        "no record".to_owned()
    } else {
        kinds.join(" > ")
    }
}

/// 読み返しが `history` の後の状態に合うことを確かめ、読んだ値を返す。
pub(super) async fn expect<S: LedgerEffectReadBack>(
    store: &S,
    targets: &Targets,
    history: &[LedgerRecord],
    ctx: &str,
) -> Result<Snapshot, String> {
    expect_shown(store, targets, history, history, Times::First, ctx).await
}

/// [`expect`] と同じ。失敗の文には、最初に違った対象の `shown` の種類の並びを出す。
pub(super) async fn expect_shown<S: LedgerEffectReadBack>(
    store: &S,
    targets: &Targets,
    history: &[LedgerRecord],
    shown: &[LedgerRecord],
    times: Times,
    ctx: &str,
) -> Result<Snapshot, String> {
    let snapshot = read(store, targets).await?;
    let principals: Vec<&PrincipalId> = targets
        .principals
        .iter()
        .zip(&snapshot.principals)
        .filter(|(id, got)| {
            let want = principal_after(history, id);
            !matches_reference(want, api_keys_floor(history, id), **got)
        })
        .map(|(id, _)| id)
        .collect();
    let credentials: Vec<&CredentialId> = targets
        .credentials
        .iter()
        .zip(&snapshot.credentials)
        .filter(|(id, got)| {
            let target = LedgerTarget::Credential((*id).clone());
            !time_matches(history, times, &target, **got)
        })
        .map(|(id, _)| id)
        .collect();
    let keys: Vec<&SigningKeyId> = targets
        .keys
        .iter()
        .zip(&snapshot.keys)
        .filter(|(id, got)| {
            let target = LedgerTarget::SigningKey((*id).clone());
            !time_matches(history, times, &target, **got)
        })
        .map(|(id, _)| id)
        .collect();
    let first = if let Some(id) = principals.first() {
        kinds_of(
            shown,
            |t| matches!(t, LedgerTarget::Principal(p) if p == *id),
        )
    } else if let Some(id) = credentials.first() {
        kinds_of(
            shown,
            |t| matches!(t, LedgerTarget::Credential(c) if c == *id),
        )
    } else if let Some(id) = keys.first() {
        kinds_of(
            shown,
            |t| matches!(t, LedgerTarget::SigningKey(k) if k == *id),
        )
    } else {
        return Ok(snapshot);
    };
    Err(format!(
        "{ctx}: wrong principals {}, credentials {}, keys {}; first on {first}",
        principals.len(),
        credentials.len(),
        keys.len()
    ))
}

/// 前の読み返しから、状態も時刻も変わらないことを確かめる。
pub(super) async fn expect_same<S: LedgerEffectReadBack>(
    store: &S,
    targets: &Targets,
    before: &Snapshot,
    ctx: &str,
) -> Result<(), String> {
    if read(store, targets).await? == *before {
        Ok(())
    } else {
        Err(format!("{ctx}: the state or a time changed"))
    }
}
