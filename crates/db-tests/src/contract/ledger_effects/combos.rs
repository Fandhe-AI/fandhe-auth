//! 種類の組み合わせを機械的に作る。組ごとに対象を分け、期待は [`super::model`] の参照の計算から出す。

use fandhe_auth_core::db_contract::{CredentialId, LedgerChange, PrincipalId, SigningKeyId};
use fandhe_auth_core::external_login::ConnectionId;

/// 本人に効く種類。
const PRINCIPAL: [fn(PrincipalId) -> LedgerChange; 5] = [
    LedgerChange::principal_suspension,
    LedgerChange::principal_reactivation,
    LedgerChange::principal_deletion,
    LedgerChange::principal_api_keys_revocation,
    LedgerChange::contact_change,
];
/// 3 つ組の先頭にする種類（停止・削除）。
const FIRST_OF_THREE: [usize; 2] = [0, 2];
const CREDENTIAL: [fn(CredentialId) -> LedgerChange; 2] = [
    LedgerChange::credential_removal,
    LedgerChange::recovery_credential_removal,
];
const CONNECTION: [fn(ConnectionId) -> LedgerChange; 2] = [
    LedgerChange::connection_disable,
    LedgerChange::connection_reenable,
];

fn principal(name: String) -> Result<PrincipalId, String> {
    PrincipalId::new(name.into_bytes()).ok_or_else(|| "principal id".to_owned())
}

/// 本人 1 人ごとの記録の列。順序つきの 2 つ組の全部と、停止・削除で始まる 3 つ組の全部。
pub(super) fn principal_sequences(tag: &str) -> Result<Vec<Vec<LedgerChange>>, String> {
    let n = PRINCIPAL.len();
    let pairs = (0..n).flat_map(|a| (0..n).map(move |b| vec![a, b]));
    let triples = FIRST_OF_THREE
        .into_iter()
        .flat_map(|a| (0..n).flat_map(move |b| (0..n).map(move |c| vec![a, b, c])));
    pairs
        .chain(triples)
        .enumerate()
        .map(|(at, kinds)| {
            let id = principal(format!("{tag}-s{at}"))?;
            Ok(kinds
                .into_iter()
                .map(|kind| PRINCIPAL[kind](id.clone()))
                .collect())
        })
        .collect()
}

/// 同じ対象に効く 2 件の組の全部。組ごとに対象を分ける。ID の型がある種類と接続だけ。
pub(super) fn same_target_pairs(tag: &str) -> Result<Vec<(LedgerChange, LedgerChange)>, String> {
    let mut pairs = Vec::new();
    for (a, first) in PRINCIPAL.iter().enumerate() {
        for (b, second) in PRINCIPAL.iter().enumerate() {
            let id = principal(format!("{tag}-p{a}{b}"))?;
            pairs.push((first(id.clone()), second(id)));
        }
    }
    for (a, first) in CREDENTIAL.iter().enumerate() {
        for (b, second) in CREDENTIAL.iter().enumerate() {
            let id = CredentialId::new(format!("{tag}-c{a}{b}").into_bytes());
            let id = id.ok_or("credential id")?;
            pairs.push((first(id.clone()), second(id)));
        }
    }
    let key = SigningKeyId::new(format!("{tag}-k")).ok_or("key id")?;
    pairs.push((
        LedgerChange::signing_key_retirement(key.clone()),
        LedgerChange::signing_key_retirement(key),
    ));
    for (a, first) in CONNECTION.iter().enumerate() {
        for (b, second) in CONNECTION.iter().enumerate() {
            let id = ConnectionId::new(format!("{tag}-n{a}{b}")).map_err(|_| "connection id")?;
            pairs.push((first(id.clone()), second(id)));
        }
    }
    Ok(pairs)
}
