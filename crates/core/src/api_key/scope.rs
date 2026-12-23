//! scope と付与者の現在の権限の照合（`AMTH-19`・`HOST-14`・`HOST-15`）。
//!
//! 組込み先の認可は権限の一覧を返さないので、scope の要素ごとに 1 回問う。`Allow` 以外は全て拒否する。
//! 検査を通した値は [`GrantedScope`]（発行）と [`CurrentScope`]（使用）で、この module だけが作れる。
//! scope の文字列は誤り・`Debug`・記録に載せない（`SECR-23`）。名前・形は仮称で人の確認待ち（`ACPT-7`）。
//! 件数・長さ・字種の上限は未定（TASK-767 で決める。決める人は利用者）のため、問う回数の上限は無い。

use core::fmt;

use super::flow::principal_ref;
use super::store::{ApiKeyId, ApiKeyRecord, ApiKeyScope};
use crate::db_contract::PrincipalId;
use crate::host_authorizer::{
    ActorId, AdminAction, AdminDenyReason, HostAuthorizer, ResourceId, authorize_admin_action,
};

/// scope の拒否の内部の分類。監査にだけ使う（外向きは 1 種類。`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeRefusal {
    /// 要る scope がキーの scope の外。
    NotInKey,
    /// 組込み先が許可しなかった。
    Host(AdminDenyReason),
}

/// 発行の検査を通った付与者と scope の組。別の本人のキーへ流用できないように分けずに渡す。
pub(crate) struct GrantedScope {
    grantor: PrincipalId,
    scope: ApiKeyScope,
}

impl GrantedScope {
    /// 保存の 1 件を組み立てるための分解。
    pub(super) fn into_parts(self) -> (PrincipalId, ApiKeyScope) {
        (self.grantor, self.scope)
    }
}

impl fmt::Debug for GrantedScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantedScope(..)")
    }
}

/// 使用時の再判定を通った行と scope の組。別のキーの行と組み合わせられないように分けずに渡す。
/// scope は呼び出しで要るとした要素だけを持つ。
pub(crate) struct CurrentScope {
    record: ApiKeyRecord,
    scope: ApiKeyScope,
}

impl CurrentScope {
    /// 認証結果の型（`principal`）へ渡すための分解。
    pub(super) fn into_parts(self) -> (ApiKeyRecord, ApiKeyScope) {
        (self.record, self.scope)
    }
}

impl fmt::Debug for CurrentScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CurrentScope(..)")
    }
}

/// `requested` の全ての要素を `grantor` が今持つかを問う。
///
/// - 戻り値: 全て許可のときだけ、要求どおりの scope。超えた分を除いた発行はしない。
/// - エラー: 最初の不許可で全体を拒否し、以降は問わない。
pub(crate) async fn check_grant<H: HostAuthorizer>(
    host: &H,
    grantor: PrincipalId,
    requested: ApiKeyScope,
) -> Result<GrantedScope, ScopeRefusal> {
    ask_all(host, &grantor, &requested).await?;
    Ok(GrantedScope {
        grantor,
        scope: requested,
    })
}

/// 使用時の再判定。付与者（キーの持ち主）の権限が減っていれば拒否する。結果はキャッシュしない。
///
/// - 前提: `record` は照合を通った行。
/// - 戻り値: `record` を束ねた値。
/// - エラー: `required` がキーの scope の外なら、組込み先に問わず `NotInKey`。拒否には記録に使うキーの内部 ID を添える。
pub(crate) async fn recheck_for_use<H: HostAuthorizer>(
    host: &H,
    record: ApiKeyRecord,
    required: ApiKeyScope,
) -> Result<CurrentScope, (ScopeRefusal, ApiKeyId)> {
    if !required.items().is_subset(record.scope().items()) {
        return Err((ScopeRefusal::NotInKey, record.into_parts().0));
    }
    if let Err(e) = ask_all(host, record.owner(), &required).await {
        return Err((e, record.into_parts().0));
    }
    Ok(CurrentScope {
        record,
        scope: required,
    })
}

async fn ask_all<H: HostAuthorizer>(
    host: &H,
    grantor: &PrincipalId,
    scope: &ApiKeyScope,
) -> Result<(), ScopeRefusal> {
    // 識別子を作れないときは拒否に倒す（`HOST-15`）。
    let failed = ScopeRefusal::Host(AdminDenyReason::Failed);
    let actor = ActorId::new(principal_ref(grantor)).map_err(|_| failed)?;
    for item in scope.items() {
        let resource = ResourceId::new(item.as_str()).map_err(|_| failed)?;
        let _ = authorize_admin_action(host, &actor, AdminAction::DelegateApiKeyScope, &resource)
            .await
            .map_err(|e| ScopeRefusal::Host(e.reason()))?;
    }
    Ok(())
}
