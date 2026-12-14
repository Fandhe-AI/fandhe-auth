//! 領域「署名鍵」の契約テストの本体（TASK-600。ADB-17 の登録の部分は 2/6）。
//!
//! 戻り値だけで判定する。退役行が残ることの確認と同時の切替は #795・#797・#798。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;

// TODO(TASK-600): 残りのケースは #795（退役した kid の登録の拒否）・#797（切替の並行）・#798（変異）。
/// 署名鍵の契約のケース表。
pub fn cases<S: SigningKeyStore>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-17/register",
        run: register_unique_kid::<S>,
    }]
}

fn key(kid: &str, alg: SigningAlg) -> Result<NewSigningKey, String> {
    let kid = SigningKeyId::new(kid.to_owned()).ok_or("kid")?;
    Ok(NewSigningKey::new(kid, alg))
}

/// ADB-17（AUDB-24）の登録の部分: 新しい kid は登録でき、同じ kid は方式によらず「登録済み」になる。
/// 待機の kid への切替も「登録済み」で、有効な鍵にならない。
/// `Retryable`・`Unknown`・ほかの拒否は不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn register_unique_kid<S: SigningKeyStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const ALREADY: Result<(), StoreError> =
            Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        let first = key("adb17-register-a", SigningAlg::Es256)?;
        let other_alg = key("adb17-register-a", SigningAlg::Rs256)?;
        if store.register_signing_key(&first).await != Ok(()) {
            return Err("first registration was not accepted".into());
        }
        if store.register_signing_key(&first).await != ALREADY {
            return Err("same kid and alg was not AlreadyRegistered".into());
        }
        if store.register_signing_key(&other_alg).await != ALREADY {
            return Err("same kid with another alg was not AlreadyRegistered".into());
        }
        if store.switch_active_signing_key(&first, 1).await != ALREADY {
            return Err("switch to a standby kid was not AlreadyRegistered".into());
        }
        match store.active_signing_keys(SigningAlg::Es256).await {
            Ok(v) if !v.contains(first.kid()) => Ok(()),
            Ok(_) => Err("standby kid became active".into()),
            Err(_) => Err("active_signing_keys failed".into()),
        }
    })
}
