//! 認証セッションの値の生成と保存用ハッシュ（`SESS-2`・`SECR-1`・`SECR-34`）。
//!
//! 保存に回すのは `SessionValueHash` だけで、平文は発行の戻り値から 1 回だけ move で渡す。
//! 乱数は `Rng`、SHA-256 は口で受け、暗号を自作しない（`DPOL-47`・`LIB-21`・`HOST-2`）。
//! 未決: 値・`SessionId`・系譜 ID の関係（`TASK-213`）、ハッシュ化の置き場の食い違い（`SESS-2` の追記は本体）。
//! 完了で旧い値を終わらせて新しい値を渡す入口は `complete_login_session`（TASK-218 1/6。`SESS-10`）。
//! 要求ごとの照会の入口は `authenticate_presented_session`（TASK-213 4/8。`SESS-9`）。
//! 「認証なし」に当てる状態コードの指示は `SessionAuthError::unauthenticated_status`（`SESS-5`・`SESS-27`・`SESS-44`）。
//! 再認証の時刻の記録の入口は `record_passkey_reauthentication`（TASK-213 5/8。`SESS-13`）。
//! 引き継ぐ再認証で値を替える入口は `reauthenticate_session`（TASK-219 1/8。`SESS-12`）。
//! 絶対期限の長さの検査と期限の計算は `lifetime`（TASK-223。`SESS-18`）。
//! 無操作の期限で数える操作の定義は `operation`（TASK-224。`SESS-19`）。
//! 要求の認証と時刻の更新をまとめた入口は `authenticate_and_touch`（TASK-224 5/8。`SESS-20`）。
//! 復旧で入ったセッションは引き継ぐ形の対象外で、保存先の書き込みが通常のスコープだけを受ける（`SESS-12` の (6)・`LIFE-29`）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。型を置いただけで `SESS-2`・`SECR-34` を満たしたことにはならない（`ACPT-7`）。

pub(crate) mod authenticate_and_touch;
pub(crate) mod lifetime;
pub(crate) mod operation;

use std::time::Duration;

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, Recorded, Rejection,
    SessionHandle, SessionLineageId, SessionReauthentication, SessionRecord, SessionRecordError,
    SessionRenewal, SessionStore, SessionValueHash, StoreError,
};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::keyless_hash::{HighEntropyKind, KeylessSha256Hash};
use crate::ports::{Rng, RngError};

use self::lifetime::SessionAbsoluteLifetime;

/// 乱数部のバイト数。仮の値で決める人は利用者（spec が定めるのは 128 ビット以上まで。`SECR-34`）。
// TODO(TASK-213): 長さは仮の値。人の決定待ち。
const SESSION_VALUE_RANDOM_BYTES: usize = 32;
/// 符号化した文字数（パディングなしの base64url）。
const SESSION_VALUE_CHARS: usize =
    SESSION_VALUE_RANDOM_BYTES.div_ceil(3) * 4 - (3 - SESSION_VALUE_RANDOM_BYTES % 3) % 3;

const _: () = assert!(SESSION_VALUE_RANDOM_BYTES * 8 >= 128);
const _: () = assert!(SESSION_VALUE_CHARS == 43);

/// 発行したセッション値。平文は `take_plaintext` で 1 回だけ渡し、保存に回すのは `hash`・`into_hash` の形だけ。
/// `Clone`・`PartialEq`・`Display` を持たず、`Debug` は固定の文字列（`SECR-10`・`SECR-11`）。
pub(crate) struct IssuedSessionValue {
    plaintext: Option<SecretString>,
    hash: SessionValueHash,
}

// SECR-23: 値を出さない固定の文字列。
impl fmt::Debug for IssuedSessionValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedSessionValue(..)")
    }
}

impl IssuedSessionValue {
    /// Cookie に載せる平文を 1 回だけ move で渡す。2 回目以降は `None`。
    pub(crate) fn take_plaintext(&mut self) -> Option<SecretString> {
        self.plaintext.take()
    }

    /// 保存してよい唯一の形。
    pub(crate) fn hash(&self) -> &SessionValueHash {
        &self.hash
    }

    /// 保存の形だけを取り出す。
    pub(crate) fn into_hash(self) -> SessionValueHash {
        self.hash
    }
}

/// 新しいセッション値を発行する。`Rng` の失敗はそのまま返し、値もハッシュも作らない（`HOST-2`）。
///
/// # Errors
///
/// `rng` の失敗。
pub(crate) fn issue_session_value(
    rng: &dyn Rng,
    sha: &dyn Sha256Port,
) -> Result<IssuedSessionValue, RngError> {
    let mut buf = [0u8; SESSION_VALUE_RANDOM_BYTES];
    // 失敗したらバッファは符号化せず捨てる（`HOST-2`）。作業用の `buf`（失敗時の途中まで埋まった分も含む）は消去しない
    // （`zeroize` の採否は未定で、最善努力の範囲外。`delivered_code.rs` と同じ扱い）。消去されるのは符号化後の `SecretString` だけ（`SECR-22`）。
    rng.fill(&mut buf)?;
    let plaintext = SecretString::new(base64url::encode(&buf));
    // 非空の値なので `None` にならない。到達しない分岐は値を作らず失敗に畳む（fail-closed）。
    let Some(hash) = session_value_hash(&plaintext, sha) else {
        return Err(RngError::Unavailable);
    };
    Ok(IssuedSessionValue {
        plaintext: Some(plaintext),
        hash,
    })
}

/// 値の全体を 1 回だけ鍵なしの SHA-256 にかけた保存の形。発行も提示（照会）もこの 1 経路を通す。空の値は `None`。
pub(crate) fn session_value_hash(
    value: &SecretString,
    sha: &dyn Sha256Port,
) -> Option<SessionValueHash> {
    KeylessSha256Hash::of(HighEntropyKind::Session, value, sha)
        .map(|h| SessionValueHash::new(*h.as_bytes()))
}

/// ログイン直後のセッション作成の失敗。値は持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionCreateError {
    /// 期限の時刻を表せない（桁あふれ）。乱数もストアも使わずに拒否する（fail-closed）。
    ExpiryOverflow,
    /// 行の時刻の検査の拒否。ストアは呼ばない（`SESS-18`）。
    InvalidTimes(SessionRecordError),
    /// 乱数の失敗。ストアは呼ばない（`HOST-2`）。
    Random(RngError),
    /// 新しい行の保存（旧いセッションがあれば失効を含む）の拒否・失敗。再試行しない（`AUDB-28`・`AUDB-30`）。
    Store(StoreError),
}

/// 確立のときに passkey の UV を伴う認証があったか（仮称。`SESS-13`・`IDLK-24`）。既定値は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveAuthentication {
    /// UV を伴う assertion を検証した。`auth_time` は完了時刻。
    Verified,
    /// 無い（外部ログインだけなど。`IDLK-17`）。`auth_time` は持たない。
    Absent,
}

/// セッションを確立する完了 1 件の入力。時刻は UTC ミリ秒で、呼び出し側が渡す（`AUDB-16`）。
pub(crate) struct CompletedLogin {
    pub(crate) lineage: SessionLineageId,
    pub(crate) principal: PrincipalId,
    pub(crate) completed_at_ms: i64,
    /// 行を作る時点の現在の時刻。組込み先の時計の口から取り、`completed_at_ms` を使い回さない（`HOST-1`）。
    pub(crate) now_ms: i64,
    /// 鮮度の起点を持つか。呼び出し側が必ず指定する。
    pub(crate) active_authentication: ActiveAuthentication,
    /// 検査済みの S_max。期限の時刻は受けず、`completed_at_ms` から計算する（`SESS-18`）。
    /// 完了ごとにその時点の設定から作って渡す。設定の変更は後に作るセッションだけに当たる（`SESS-24`）。
    pub(crate) lifetime: SessionAbsoluteLifetime,
    /// 無操作の期限。完了ごとにその時点の設定（`AuthConfig::session_idle_timeout`）から渡し、行へ書く（`SESS-19`・`SESS-24`）。
    pub(crate) idle_timeout: Duration,
}

/// 保存する行と、保存に成功したときだけ渡す平文を作る。ストアは呼ばない。
fn prepare_session(
    rng: &dyn Rng,
    sha: &dyn Sha256Port,
    login: CompletedLogin,
) -> Result<(SessionRecord, SecretString), SessionCreateError> {
    let expires_at_ms = login
        .lifetime
        .expires_at_ms(login.completed_at_ms)
        .ok_or(SessionCreateError::ExpiryOverflow)?;
    let mut issued = issue_session_value(rng, sha).map_err(SessionCreateError::Random)?;
    // 平文は 1 回だけ取り出せる。到達しない `None` は値を作らず失敗に畳む（fail-closed）。
    let plaintext = issued
        .take_plaintext()
        .ok_or(SessionCreateError::Random(RngError::Unavailable))?;
    // 識別子は値の後に引く。値やハッシュから導出しない（`SESS-29`）。
    let handle = SessionHandle::generate(rng).map_err(SessionCreateError::Random)?;
    let construct = match login.active_authentication {
        ActiveAuthentication::Verified => SessionRecord::at_login,
        ActiveAuthentication::Absent => SessionRecord::at_login_without_active_auth,
    };
    let record = construct(
        login.lineage,
        login.principal,
        issued.into_hash(),
        login.completed_at_ms,
        expires_at_ms,
        login.idle_timeout,
        login.now_ms,
    )
    .map_err(SessionCreateError::InvalidTimes)?
    .with_handle(handle);
    Ok((record, plaintext))
}

/// 行を `Issuance` の記録とともに保存する。
async fn store_session<S: SessionStore>(
    store: &S,
    record: SessionRecord,
) -> Result<(), SessionCreateError> {
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(SessionCreateError::Store)
}

/// 提示された旧いセッションを終わらせ、新しいセッション値を渡す（`SESS-10`・`SESS-11`）。
///
/// - 前提: セッションを確立する完了だけで呼ぶ。招待の登録と再招待の完了は作らない（`IRUI-6`・`LIFE-60`）。再認証には使わない（`reauthenticate_session`。`SESS-12`）。
/// - 原子性: 提示値があれば、旧い行の失効と新しい行の保存を `rotate_session_with_notice` の 1 操作で行う（`AUDB-2`）。
///   提示値が無ければ `insert_session` で保存だけを行う。
/// - 戻り値: 新しい平文。提示値からは作らない。失敗したら渡さない（成否不明で行が残っても値を誰も持たない）。
/// - エラー: 失敗の区別は内部用で、外向きの理由を分けない（`THRT-25`）。
/// - 未決: 名前と置き場（`LIB-15`）。置いただけで `SESS-10` を満たしたことにはならない（`ACPT-7`）。
///
/// # Errors
///
/// 期限の桁あふれ・乱数の失敗・行の時刻の拒否・ストアの失敗。
pub(crate) async fn complete_login_session<S: SessionStore>(
    store: &S,
    rng: &dyn Rng,
    sha: &dyn Sha256Port,
    presented: Option<&PresentedSession>,
    login: CompletedLogin,
) -> Result<SecretString, SessionCreateError> {
    // 乱数と期限の失敗では旧いセッションを残すため、ストアより先に作る。
    let (record, plaintext) = prepare_session(rng, sha, login)?;
    match presented {
        Some(presented) => {
            let change =
                Recorded::new(record, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
            store
                .rotate_session_with_notice(presented, change)
                .await
                .map_err(SessionCreateError::Store)?;
        }
        None => store_session(store, record).await?,
    }
    Ok(plaintext)
}

/// 要求ごとのセッション認証の失敗。値を持たない（`SECR-23`）。外向きの拒否は 1 種類に畳むのが呼び出し側の義務（`THRT-25`）。
/// 呼び出し側は `Missing` と `Invalid` をどちらも「認証なし」として同じに扱う（`Store` は含めない。`SESS-18`・`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAuthError {
    /// 値が提示されていない。ストアは呼ばない。
    Missing,
    /// 未知・失効済み・期限切れ・本人なし（区別しない。`THRT-25`）。
    Invalid,
    /// ストアの失敗。認証済みとして扱わず、再試行しない（`AUDB-28`・`AUDB-30`）。
    Store(StoreError),
}

/// 認証が要る経路の種類。組込み先が経路の定義で固定し、要求の内容（ヘッダなど）から選ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRouteKind {
    Api,
    Page,
}

impl SessionAuthError {
    /// 「認証なし」の要求に当てる状態コード（`SESS-5`・`SESS-27`・`SESS-28`・`SESS-44`）。応答を返す実行は組込み先。
    ///
    /// 保存先の失敗は「認証なし」と扱わず `None`。`None` を成功と読まない（応答の形は `AVLB-22`）。
    // TODO(TASK-217): `screen_access` の `SessionState`・`AccessDecision` との関係（まとめるか変換するか）を決める。
    #[must_use]
    pub(crate) const fn unauthenticated_status(self, route: SessionRouteKind) -> Option<u16> {
        match self {
            Self::Missing | Self::Invalid => Some(match route {
                SessionRouteKind::Api => 401,
                SessionRouteKind::Page => 303,
            }),
            Self::Store(_) => None,
        }
    }
}

/// 提示された値で、要求ごとに DB の行を引いて認証する（`SESS-2`・`SESS-9`・`AUDB-59`）。
///
/// - 前提: 呼び出し側は要求ごとに呼び、結果をキャッシュしない。値の形だけで有効と判断しない。
/// - 戻り値: 行が引けたときだけ `Ok`。スコープは保証しないので、重要な操作は `session_authentication` で確かめる（`LIFE-29`）。
/// - 期限: 有効なのは `now_ms < expires_at` かつ `now_ms < last_active_at + 行の無操作の期限` の間だけで、ちょうどは期限切れ。
///   判定は保存先の契約が持ち、この入口は時計を読まない（`SESS-18`・`SESS-19`・`AUDB-16`）。
/// - 未決: ハッシュ化の置き場、値と `SessionId` の関係（TASK-213・TASK-504）、名前と置き場（`LIB-15`）。
///   置いただけで `SESS-2`・`SESS-9` を満たしたことにはならない（`ACPT-7`）。
///
/// # Errors
///
/// 未提示・該当なし・ストアの失敗。
pub(crate) async fn authenticate_presented_session<S: SessionStore>(
    store: &S,
    presented: Option<&PresentedSession>,
    now_ms: i64,
) -> Result<AuthenticatedSession, SessionAuthError> {
    let presented = presented.ok_or(SessionAuthError::Missing)?;
    match store.authenticate_session(presented, now_ms).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(SessionAuthError::Invalid),
        Err(e) => Err(SessionAuthError::Store(e)),
    }
}

/// 再認証の失敗。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionReauthError {
    /// 未知・失効済み・期限切れ・復旧セッション・スコープ未保存（区別しない。`THRT-25`）。
    /// 引き継げないので、呼び出し側は新しいログインを求める（`SESS-12` の (6)）。
    Invalid,
    /// 新しい値の乱数の失敗。ストアは呼ばない（`HOST-2`）。
    Random(RngError),
    /// ストアの失敗。更新済みと読まず、再試行しない（`AUDB-28`・`AUDB-30`）。
    Store(StoreError),
}

/// 再認証の完了時刻を記録し、`auth_time` だけを新しくする。作成時刻と絶対期限は変えない（`SESS-13`・`SESS-18`）。
///
/// - 前提: UV を伴う assertion の検証の後にだけ、その完了時刻を渡して呼ぶ（`PKEY-7`）。AI・自動処理が呼ぶ経路を作らない（`HAPR-1`・`HAPR-3`）。
///   検証した credential の本人が `session` の本人（`session.principal()`）と一致することは呼び出し側が確かめる（この関数は確かめない。`TASK-194`）。
/// - 呼ばない場面: 最初の passkey の登録（`PKEY-42`・`IDLK-24`）と外部ログインの step-up（`IDLK-5`・`IDLK-17`）。
/// - 不変: 値は回転しない（回転は `reauthenticate_session`）。通常のスコープ以外は保存先が同じ操作の中で拒否し、
///   何も書かない（`LIFE-29`・`AUDB-2`）。
/// - 未決: 記録の種別（`Issuance` は仮置き。追跡先は未定で決める人は利用者）、名前と置き場（`LIB-15`）。置いただけで `SESS-13` を満たしたことにはならない（`ACPT-7`）。
///
/// # Errors
///
/// 該当なし・通常のスコープでない・ストアの失敗。
pub(crate) async fn record_passkey_reauthentication<S: SessionStore>(
    store: &S,
    session: &AuthenticatedSession,
    verified_at_ms: i64,
) -> Result<(), SessionReauthError> {
    let reauth = SessionReauthentication::new(session.session().clone(), verified_at_ms);
    match store
        .record_session_reauthentication(Recorded::new(reauth, ChangeKind::Issuance))
        .await
    {
        Ok(()) => Ok(()),
        Err(StoreError::Rejected(Rejection::Expired)) => Err(SessionReauthError::Invalid),
        Err(e) => Err(SessionReauthError::Store(e)),
    }
}

/// 引き継ぐ再認証のきっかけ（仮称。`SESS-12`）。要求の評価は呼び出し側が行う（`TASK-281`・`TASK-339`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReauthTrigger {
    /// `max_age=0` による再認証。
    MaxAgeZero,
    /// 認可要求の `prompt=login` による再認証。
    LoginRequested,
}

/// 引き継ぐ再認証の入口。新しいセッションを作らず、同じ行の値と `auth_time` を替える（`SESS-12`）。
///
/// - 前提: UV を伴う assertion の検証の後にだけ呼ぶ（`PKEY-7`）。本人の一致は呼び出し側が確かめる。AI・自動処理が呼ぶ経路を作らない（`HAPR-1`・`HAPR-3`）。
/// - 戻り値: 保存に成功したときだけ新しい平文。失敗・未対応の保存先では値を渡さず、再試行しない。
/// - スコープ: 保存先が保存済みの通常のスコープだけを入れ替える（`LIFE-29`）。ログインの完了は保存しないので、呼び出し側が先に保存する。
/// - 記録: 同じ単位で `ChangeKind::Reauthentication` を 1 件渡す（`SESS-12`・`HOST-11`）。
/// - 未決: 値と `SessionId` の関係（`TASK-213`）、名前と置き場（`LIB-15`）。置いただけで `SESS-12` を満たしたことにはならない（`ACPT-7`）。
///
/// # Errors
///
/// 乱数の失敗・該当なし・通常のスコープでない・ストアの失敗。
pub(crate) async fn reauthenticate_session<S: SessionStore>(
    store: &S,
    rng: &dyn Rng,
    sha: &dyn Sha256Port,
    trigger: ReauthTrigger,
    presented: &PresentedSession,
    verified_at_ms: i64,
) -> Result<SecretString, SessionReauthError> {
    // ワイルドカードを置かない。きっかけが増えたら扱いを決めるまでコンパイルを止める。
    match trigger {
        ReauthTrigger::MaxAgeZero | ReauthTrigger::LoginRequested => {}
    }
    let mut issued = issue_session_value(rng, sha).map_err(SessionReauthError::Random)?;
    // 到達しない `None` は値を作らず失敗に畳む（fail-closed）。
    let plaintext = issued
        .take_plaintext()
        .ok_or(SessionReauthError::Random(RngError::Unavailable))?;
    let renewal = SessionRenewal::new(issued.into_hash(), verified_at_ms);
    match store
        .renew_session_value(
            presented,
            Recorded::new(renewal, ChangeKind::Reauthentication),
        )
        .await
    {
        Ok(()) => Ok(plaintext),
        Err(StoreError::Rejected(Rejection::Expired)) => Err(SessionReauthError::Invalid),
        Err(e) => Err(SessionReauthError::Store(e)),
    }
}

/// 値を発行し、ハッシュだけを `insert_session` で保存し、成功したときだけ平文を返す（`SESS-2`・`SESS-13`・`HOST-11`）。
///
/// - 試験専用（提示値の無い発行と保存の確認）。提示された旧い値を終わらせないので、完了の入口は `complete_login_session`。
/// - 戻り値: Cookie に載せる平文。ストアが失敗したら返さず捨てる。成否不明（`Unknown`）で行が残っても、値を誰も持たず使えない。
/// - 記録の種別は `Issuance`。スコープは保存しない（`assign_session_scope` の範囲）。
/// - 現在の時刻: 時計の口を持たない試験の経路なので `created_at_ms` を使い回す。未来の作成時刻の拒否（`SESS-18`）はこの経路では働かず、完了の入口の試験で確かめる。
///
/// # Errors
///
/// 期限の桁あふれ・乱数の失敗・ストアの失敗。
#[cfg(test)]
async fn create_login_session<S: SessionStore>(
    store: &S,
    rng: &dyn Rng,
    sha: &dyn Sha256Port,
    lineage: SessionLineageId,
    principal: PrincipalId,
    created_at_ms: i64,
    lifetime: SessionAbsoluteLifetime,
) -> Result<SecretString, SessionCreateError> {
    let login = CompletedLogin {
        lineage,
        principal,
        completed_at_ms: created_at_ms,
        now_ms: created_at_ms,
        active_authentication: ActiveAuthentication::Verified,
        lifetime,
        idle_timeout: crate::auth_config::AuthConfig::new().session_idle_timeout(),
    };
    let (record, plaintext) = prepare_session(rng, sha, login)?;
    store_session(store, record).await?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod authenticate_and_touch_tests;

#[cfg(test)]
pub(crate) mod completion_tests;

#[cfg(test)]
pub(crate) mod rejection_tests;

#[cfg(test)]
pub(crate) mod recovery_rejection_tests;

#[cfg(test)]
mod fixation_tests;

#[cfg(test)]
mod reauth_tests;

#[cfg(test)]
mod lifetime_tests;

#[cfg(test)]
mod operation_tests;

#[cfg(test)]
mod expiry_boundary_tests;

#[cfg(test)]
mod reauth_expiry_tests;

#[cfg(test)]
mod config_change_tests;

#[cfg(test)]
mod clock_skew_tests;

#[cfg(test)]
mod unauthenticated_status_tests;
