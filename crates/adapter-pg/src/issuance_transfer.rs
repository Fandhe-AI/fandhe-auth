//! 発行の記録が保存先に届いてから成功を返す参照実装（試験専用。`AAUD-11`・`AAUD-9`。名前は仮称）。
//!
//! - 業務の commit が成功した後、自分の記録の ID と中身を保存先が受け取るまで成功を返さない。
//!   位置や順序では判定しないので、復元で連番が戻っても古い記録を自分の分と読まない。
//! - 上限の超過・恒久的な誤りは `Unknown`。送り直すのは記録の追記だけで、発行の操作は繰り返さない。
//! - 後送りは追記 1 件ごとに同じ上限で打ち切る。応答の無い保存先と、記録の読み取りの一時的な失敗は `Retryable`。
//! - 保存先の停止中は発行も失敗する。残った記録は [`IssuanceRecordTransfer`] を呼ぶまで届かない。
//! - [`PgAuthCodeStore`]・[`PgTokenStore`] を直接使う形は、記録を同じ DB だけに置く構成（`AAUD-9`）で、ここを通らない。
//!
//! 実際の保存先への接続は持たない（`LIB-1`）。義務と限界は `docs/records/task-483-transfer-await.md` の 2/6。

use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use fandhe_auth_core::auth_config::ValidConfig;
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeStore, AuthCodeValue,
    IssuanceRecordTransfer, IssuedTokenSet, NewAuthCode, PrincipalId, Recorded,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, StoreError, TokenStore,
};
use sqlx::{PgPool, Postgres, Transaction};

use crate::recovery_code::classify_sqlx;
use crate::{PgAuthCodeStore, PgTokenStore};

/// 保存先に届かないときの送り直しの間隔。
const RESEND_INTERVAL: Duration = Duration::from_millis(100);
/// 後送りで 1 回に読む行数。
const PAGE: i64 = 500;

/// 写しの列と、系列から本人を引く結合。本人は系列の持ち主（認証セッションか登録）から引く。
/// 全て `LEFT JOIN` にして、引けない行も返す（黙って落とさない）。
macro_rules! copy_select {
    ($from:literal, $filter:literal) => {
        concat!(
            "SELECT r.record_id::text, r.at_ms, COALESCE(p.principal_id, a.principal_id), ",
            "l.client_id, l.lineage_uid::text FROM ",
            $from,
            " LEFT JOIN refresh_lineage_owners o ON o.lineage_id = l.lineage_id ",
            "LEFT JOIN session_principals p ON p.session_row_id = o.session_row_id ",
            "LEFT JOIN agent_registrations a ON a.registration_id = o.agent_registration_id ",
            "WHERE r.kind = 'issuance' AND ",
            $filter,
        )
    };
}

/// 交換の記録から系列への結合と、回転の記録から系列への結合で、条件だけを変えて 2 文ずつ作る。
macro_rules! exchange_copy {
    ($filter:literal) => {
        copy_select!(
            "auth_code_change_records r \
            LEFT JOIN auth_code_issued_tokens i ON i.code_sha256 = r.code_sha256 \
            LEFT JOIN refresh_lineages l ON l.lineage_id = i.lineage_id",
            $filter
        )
    };
}
macro_rules! rotation_copy {
    ($filter:literal) => {
        copy_select!(
            "refresh_change_records r LEFT JOIN refresh_lineages l ON l.lineage_id = r.lineage_id",
            $filter
        )
    };
}

const ONE_EXCHANGE: &str = exchange_copy!("r.record_id = $1::uuid");
const ONE_ROTATION: &str = rotation_copy!("r.record_id = $1::uuid");
const PENDING_EXCHANGE: &str =
    exchange_copy!("($1::uuid IS NULL OR r.record_id > $1::uuid) ORDER BY r.record_id LIMIT $2");
const PENDING_ROTATION: &str =
    rotation_copy!("($1::uuid IS NULL OR r.record_id > $1::uuid) ORDER BY r.record_id LIMIT $2");

/// 写しの `SELECT` の 1 行（記録の ID・時刻・本人・クライアント・系列の ID）。
type CopyRow = (
    String,
    i64,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<String>,
);

/// 記録を書いた経路。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceRoute {
    /// 認可コードの交換。
    Exchange,
    /// refresh の回転。
    Rotation,
}

/// 保存先へ送る発行の記録の写し。ハッシュとトークンは持たない（`SECR-23`・`AAUD-30`）。
/// 業務の DB が無くても、どの本人・クライアント・系列の発行かを読めるように 3 つの ID を持つ（`AAUD-11`）。
#[derive(Clone, PartialEq, Eq)]
pub struct IssuanceRecordCopy {
    record_id: String,
    route: IssuanceRoute,
    at_ms: i64,
    principal: PrincipalId,
    client: AuthCodeClientId,
    lineage: String,
}

impl IssuanceRecordCopy {
    /// 3 つの ID のどれかが無いか空なら `None`（欠けた写しは作らない）。
    fn from_row(route: IssuanceRoute, row: CopyRow) -> Option<Self> {
        let (record_id, at_ms, principal, client, lineage) = row;
        Some(Self {
            record_id,
            route,
            at_ms,
            principal: PrincipalId::new(principal?)?,
            client: AuthCodeClientId::new(client?)?,
            lineage: lineage.filter(|l| !l.is_empty())?,
        })
    }

    /// 記録の ID（業務の行と同じ `INSERT` で採った乱数の値）。
    #[must_use]
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// 経路。
    #[must_use]
    pub fn route(&self) -> IssuanceRoute {
        self.route
    }

    /// 事象の時刻（UTC ミリ秒）。
    #[must_use]
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }

    /// 本人の内部 ID。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// クライアントの内部 ID（保存済みの系列の値）。
    #[must_use]
    pub fn client(&self) -> &AuthCodeClientId {
        &self.client
    }

    /// トークンの系列の ID（UUID の文字列）。復元の後の別の系列に使い回されない。
    #[must_use]
    pub fn lineage(&self) -> &str {
        &self.lineage
    }
}

/// 発行のトランザクションの中で、書いたばかりの記録の写しを読む。作れなければ `Unknown`。
pub(crate) async fn read_copy(
    tx: &mut Transaction<'_, Postgres>,
    route: IssuanceRoute,
    record_id: &str,
) -> Result<IssuanceRecordCopy, StoreError> {
    let sql = match route {
        IssuanceRoute::Exchange => ONE_EXCHANGE,
        IssuanceRoute::Rotation => ONE_ROTATION,
    };
    let row: Option<CopyRow> = sqlx::query_as(sql)
        .bind(record_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    row.and_then(|row| IssuanceRecordCopy::from_row(route, row))
        .ok_or(StoreError::Unknown)
}

impl fmt::Debug for IssuanceRecordCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuanceRecordCopy")
    }
}

/// 保存先の失敗。詳細は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceSinkError {
    /// 一時的に届かない。
    Unavailable,
    /// 同じ ID で中身が違う。上書きしない。
    Conflict,
    /// そのほかの失敗。
    Internal,
}

/// 追記だけの保存先。更新・削除・読み取りの口は置かない。
///
/// `append` は、記録を保存し終えたときだけ `Ok`。同じ ID・同じ中身は書かずに `Ok`、
/// 同じ ID で中身が違えば `Conflict`。実装は待つ間 `Pending` を返す（スレッドを止めると上限が効かない）。
pub trait IssuanceRecordSink: Send + Sync {
    /// 1 件を追記する。
    fn append(
        &self,
        record: &IssuanceRecordCopy,
    ) -> impl Future<Output = Result<(), IssuanceSinkError>> + Send;
}

/// 認可コードの交換と refresh の回転で、記録の転送の完了を待つ参照実装。
///
/// 系列の持ち主の本人を引けない発行は、commit の前に `Unknown` で失敗する。
///
/// 要求 ID つきの発行は記録を受けないので経路に入れず、`IssuanceStore` を実装しない。
///
/// `Unknown` は commit 済みかもしれない。呼び出し元は渡したトークンを捨て、端末へ返さない。
/// 同じコード・refresh で呼び直すと再提示になり、系列（登録が持ち主なら登録も）が失効する。
/// 呼び直さない場合、使われない refresh は期限か失効まで DB に残る。
///
/// ```compile_fail
/// use fandhe_auth_adapter_pg::{IssuanceRecordSink, PgTransferredIssuance};
/// use fandhe_auth_core::db_contract::IssuanceStore;
/// fn requires<T: IssuanceStore>() {}
/// fn f<K: IssuanceRecordSink, S: Send + Sync>() {
///     requires::<PgTransferredIssuance<K, S>>();
/// }
/// ```
///
/// ```
/// use fandhe_auth_adapter_pg::PgIssuanceStore;
/// use fandhe_auth_core::db_contract::IssuanceStore;
/// fn requires<T: IssuanceStore>() {}
/// requires::<PgIssuanceStore>();
/// ```
pub struct PgTransferredIssuance<K, S> {
    pool: PgPool,
    auth_codes: PgAuthCodeStore,
    tokens: PgTokenStore,
    sink: K,
    limit: Duration,
    sleep: S,
}

impl<K, S, SFut> PgTransferredIssuance<K, S>
where
    K: IssuanceRecordSink,
    S: Fn(Duration) -> SFut + Send + Sync,
    SFut: Future<Output = ()> + Send,
{
    /// 検査を通った設定の上限を使う。`sleep` は渡した時間だけ待つ future を返す。
    #[must_use]
    pub fn new(pool: PgPool, sink: K, config: &ValidConfig, sleep: S) -> Self {
        Self {
            auth_codes: PgAuthCodeStore::new(pool.clone()),
            tokens: PgTokenStore::new(pool.clone()),
            pool,
            sink,
            limit: config.config().issuance_transfer_wait(),
            sleep,
        }
    }

    /// 1 つの経路の発行の記録を全件送る。飛ばした失敗は `failed` に残す。
    async fn backfill(
        &self,
        sql: &'static str,
        route: IssuanceRoute,
        failed: &mut bool,
    ) -> Result<(), StoreError> {
        let mut after: Option<String> = None;
        loop {
            let rows: Vec<CopyRow> = sqlx::query_as(sql)
                .bind(after.as_deref())
                .bind(PAGE)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| {
                    // 飛ばした失敗がある後は、呼び直せば解けるものに見せない。
                    if *failed {
                        StoreError::Unknown
                    } else {
                        classify_sqlx(&e)
                    }
                })?;
            let Some((last, ..)) = rows.last() else {
                return Ok(());
            };
            after = Some(last.clone());
            let read = rows.len();
            let records: Vec<IssuanceRecordCopy> = rows
                .into_iter()
                .filter_map(|row| IssuanceRecordCopy::from_row(route, row))
                .collect();
            // 写しを作れない行は送らず、失敗として残す。
            *failed |= records.len() != read;
            send_records(
                &self.sink,
                records.into_iter(),
                self.limit,
                &self.sleep,
                failed,
            )
            .await?;
        }
    }
}

/// 後送りで記録を順に送る。`Conflict` と `Internal` は飛ばして `failed` に残し、`Unavailable` はそこで返す。
async fn send_records<K, S, SFut>(
    sink: &K,
    records: impl Iterator<Item = IssuanceRecordCopy> + Send,
    limit: Duration,
    sleep: &S,
    failed: &mut bool,
) -> Result<(), StoreError>
where
    K: IssuanceRecordSink,
    S: Fn(Duration) -> SFut + Send + Sync,
    SFut: Future<Output = ()> + Send,
{
    for record in records {
        match append_within(sink, &record, limit, sleep).await {
            Ok(()) => {}
            Err(IssuanceSinkError::Conflict | IssuanceSinkError::Internal) => *failed = true,
            Err(IssuanceSinkError::Unavailable) if !*failed => return Err(StoreError::Retryable),
            Err(IssuanceSinkError::Unavailable) => return Err(StoreError::Unknown),
        }
    }
    Ok(())
}

/// 1 件の追記を `limit` で打ち切る。応答が無ければ `Unavailable`。同じ回に両方済めば受け取りを採る。
async fn append_within<K, S, SFut>(
    sink: &K,
    record: &IssuanceRecordCopy,
    limit: Duration,
    sleep: &S,
) -> Result<(), IssuanceSinkError>
where
    K: IssuanceRecordSink,
    S: Fn(Duration) -> SFut + Send + Sync,
    SFut: Future<Output = ()> + Send,
{
    let mut send = pin!(sink.append(record));
    let mut deadline = pin!(sleep(limit));
    poll_fn(|cx| {
        if let Poll::Ready(sent) = send.as_mut().poll(cx) {
            return Poll::Ready(sent);
        }
        deadline
            .as_mut()
            .poll(cx)
            .map(|()| Err(IssuanceSinkError::Unavailable))
    })
    .await
}

/// `records` を全て保存先が受け取るまで待つ。`limit` を過ぎたら、受け取りと同時でも `Unknown`。
async fn await_receipt<K, S, SFut>(
    sink: &K,
    records: &[IssuanceRecordCopy],
    limit: Duration,
    sleep: &S,
) -> Result<(), StoreError>
where
    K: IssuanceRecordSink,
    S: Fn(Duration) -> SFut + Send + Sync,
    SFut: Future<Output = ()> + Send,
{
    if records.is_empty() {
        return Err(StoreError::Unknown);
    }
    let mut send = pin!(async {
        for record in records {
            loop {
                match sink.append(record).await {
                    Ok(()) => break,
                    Err(IssuanceSinkError::Unavailable) => sleep(RESEND_INTERVAL).await,
                    Err(IssuanceSinkError::Conflict | IssuanceSinkError::Internal) => {
                        return Err(StoreError::Unknown);
                    }
                }
            }
        }
        Ok(())
    });
    let mut deadline = pin!(sleep(limit));
    // 期限を先に見て、送り終えた後にもう一度見る（両方済んでいれば失敗に倒す）。
    poll_fn(|cx| {
        if deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(StoreError::Unknown));
        }
        let Poll::Ready(sent) = send.as_mut().poll(cx) else {
            return Poll::Pending;
        };
        if deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(StoreError::Unknown));
        }
        Poll::Ready(sent)
    })
    .await
}

impl<K, S> fmt::Debug for PgTransferredIssuance<K, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgTransferredIssuance")
    }
}

impl<K, S, SFut> AuthCodeStore for PgTransferredIssuance<K, S>
where
    K: IssuanceRecordSink,
    S: Fn(Duration) -> SFut + Send + Sync,
    SFut: Future<Output = ()> + Send,
{
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.auth_codes.issue_auth_code(code)
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let exchange = self
            .auth_codes
            .exchange_recorded(code, presented, now_ms, issued);
        async move {
            // commit の誤り・拒否はここで返り、保存先に触れない。
            let (grant, records) = exchange.await?;
            await_receipt(&self.sink, &records, self.limit, &self.sleep).await?;
            Ok(grant)
        }
    }
}

impl<K, S, SFut> TokenStore for PgTransferredIssuance<K, S>
where
    K: IssuanceRecordSink,
    S: Fn(Duration) -> SFut + Send + Sync,
    SFut: Future<Output = ()> + Send,
{
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let rotate = self.tokens.rotate_recorded(rotation);
        async move {
            let (outcome, records) = rotate.await?;
            // 再利用の検知は発行が無いので待たない（失効を保存先の停止で妨げない）。
            if !matches!(outcome, RefreshRotationOutcome::ReuseDetected) {
                await_receipt(&self.sink, &records, self.limit, &self.sleep).await?;
            }
            Ok(outcome)
        }
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.tokens.revoke_refresh_lineage(revocation)
    }
}

impl<K, S, SFut> IssuanceRecordTransfer for PgTransferredIssuance<K, S>
where
    K: IssuanceRecordSink,
    S: Fn(Duration) -> SFut + Send + Sync,
    SFut: Future<Output = ()> + Send,
{
    /// 2 つの記録の表の発行の行を全件読んで送る。行に印を付けず、消さない（呼ぶたびに全件を読む）。
    /// 写しを作れない行・食い違いがあれば、残りを送ってから `Unknown`（原因の行が残る間は呼び直しても同じ）。
    async fn transfer_pending_issuance_records(&self) -> Result<(), StoreError> {
        let mut failed = false;
        self.backfill(PENDING_EXCHANGE, IssuanceRoute::Exchange, &mut failed)
            .await?;
        self.backfill(PENDING_ROTATION, IssuanceRoute::Rotation, &mut failed)
            .await?;
        if failed {
            return Err(StoreError::Unknown);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Waker};

    /// 台本どおりに答える保存先。台本が尽きたら最後の答えを繰り返す。
    struct Scripted {
        answers: Vec<Result<(), IssuanceSinkError>>,
        calls: AtomicUsize,
        /// この回数目の追記の中で期限を過ぎさせる（0 は過ぎさせない）。
        expire_on: usize,
        expired: AtomicBool,
    }

    impl Scripted {
        fn new(answers: &[Result<(), IssuanceSinkError>], expire_on: usize) -> Self {
            Self {
                answers: answers.to_vec(),
                calls: AtomicUsize::new(0),
                expire_on,
                expired: AtomicBool::new(false),
            }
        }
    }

    impl IssuanceRecordSink for Scripted {
        fn append(
            &self,
            _: &IssuanceRecordCopy,
        ) -> impl Future<Output = Result<(), IssuanceSinkError>> + Send {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.expire_on {
                self.expired.store(true, Ordering::SeqCst);
            }
            let answer = self.answers[(n - 1).min(self.answers.len() - 1)];
            std::future::ready(answer)
        }
    }

    /// 実際には待たない。上限の future は `expired` を見て、送り直しの待ちは 1 回だけ譲る。
    fn run(sink: &Scripted) -> Result<(), StoreError> {
        let sleep = |d: Duration| {
            let mut yielded = false;
            poll_fn(move |_| {
                let done = if d == RESEND_INTERVAL {
                    std::mem::replace(&mut yielded, true)
                } else {
                    sink.expired.load(Ordering::SeqCst)
                };
                if done { Poll::Ready(()) } else { Poll::Pending }
            })
        };
        let records = [record("id-marker", IssuanceRoute::Exchange, 1)];
        let mut wait = pin!(await_receipt(
            sink,
            &records,
            Duration::from_secs(5),
            &sleep
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..100 {
            if let Poll::Ready(result) = wait.as_mut().poll(&mut cx) {
                return result;
            }
        }
        panic!("wait did not finish");
    }

    fn row(id: &str, at_ms: i64) -> CopyRow {
        (
            id.to_owned(),
            at_ms,
            Some(b"principal-marker".to_vec()),
            Some(b"client-marker".to_vec()),
            Some("lineage-marker".to_owned()),
        )
    }

    fn record(id: &str, route: IssuanceRoute, at_ms: i64) -> IssuanceRecordCopy {
        IssuanceRecordCopy::from_row(route, row(id, at_ms)).expect("copy")
    }

    const UNAVAILABLE: Result<(), IssuanceSinkError> = Err(IssuanceSinkError::Unavailable);

    #[test]
    fn aaud11_receipt_is_success_also_after_a_transient_failure() {
        assert_eq!(run(&Scripted::new(&[Ok(())], 0)), Ok(()));
        let sink = Scripted::new(&[UNAVAILABLE, Ok(())], 0);
        assert_eq!(run(&sink), Ok(()));
        assert_eq!(sink.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn aaud11_receipt_at_or_after_the_limit_is_unknown() {
        assert_eq!(run(&Scripted::new(&[Ok(())], 1)), Err(StoreError::Unknown));
    }

    #[test]
    fn aaud11_nothing_is_appended_after_the_limit() {
        let sink = Scripted::new(&[UNAVAILABLE], 3);
        assert_eq!(run(&sink), Err(StoreError::Unknown));
        assert_eq!(sink.calls.load(Ordering::SeqCst), 3);

        let expired = Scripted::new(&[Ok(())], 0);
        expired.expired.store(true, Ordering::SeqCst);
        assert_eq!(run(&expired), Err(StoreError::Unknown));
        assert_eq!(expired.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn aaud11_permanent_failure_stops_at_once() {
        for error in [IssuanceSinkError::Conflict, IssuanceSinkError::Internal] {
            let sink = Scripted::new(&[Err(error)], 0);
            assert_eq!(run(&sink), Err(StoreError::Unknown));
            assert_eq!(sink.calls.load(Ordering::SeqCst), 1);
        }
    }

    /// 応答しない保存先。
    struct Silent;

    impl IssuanceRecordSink for Silent {
        fn append(
            &self,
            _: &IssuanceRecordCopy,
        ) -> impl Future<Output = Result<(), IssuanceSinkError>> + Send {
            std::future::pending()
        }
    }

    #[test]
    fn aaud11_backfill_append_to_a_silent_sink_is_cut_off_at_the_limit() {
        let record = record("id-marker", IssuanceRoute::Exchange, 1);
        let expired = |_| std::future::ready(());
        let mut append = pin!(append_within(
            &Silent,
            &record,
            Duration::from_secs(5),
            &expired
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            append.as_mut().poll(&mut cx),
            Poll::Ready(Err(IssuanceSinkError::Unavailable))
        );
    }

    /// 応答しない接続先への pool で、接続の枠の時間切れを起こす（Docker は要らない）。
    #[tokio::test(flavor = "multi_thread")]
    async fn aaud11_audb5_backfill_read_timeout_is_retryable_unless_a_failure_was_skipped() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy_with(
                sqlx::postgres::PgConnectOptions::new_without_pgpass()
                    .host("127.0.0.1")
                    .port(port),
            );
        let minute = Duration::from_secs(60);
        let config = fandhe_auth_core::auth_config::AuthConfig::new()
            .with_max_partition(minute)
            .with_first_passkey_grant_ttl(minute * 10)
            .with_status_probe_interval(minute)
            .with_status_snapshot_max_age(minute * 2)
            .with_external_login_flow_ttl(minute * 5)
            .with_outbox_lease(minute)
            .with_rp_iat_future_tolerance(minute)
            .with_client_assertion_max_lifetime(minute)
            .validate()
            .expect("config");
        let store = PgTransferredIssuance::new(pool, Silent, &config, |_| std::future::ready(()));
        for (seen, expected) in [(false, StoreError::Retryable), (true, StoreError::Unknown)] {
            let mut failed = seen;
            let result = store
                .backfill(PENDING_EXCHANGE, IssuanceRoute::Exchange, &mut failed)
                .await;
            assert_eq!(result, Err(expected));
        }
    }

    /// 3 件を後送りの送り方で流し、(返り, 飛ばした失敗の有無, 追記の回数) を返す。
    fn send_three(
        answers: &[Result<(), IssuanceSinkError>],
    ) -> (Result<(), StoreError>, bool, usize) {
        let sink = Scripted::new(answers, 0);
        let pending = |_| std::future::pending::<()>();
        let records = ["a", "b", "c"]
            .into_iter()
            .map(|id| record(id, IssuanceRoute::Exchange, 1));
        let mut failed = false;
        let result = {
            let mut send = pin!(send_records(
                &sink,
                records,
                Duration::from_secs(5),
                &pending,
                &mut failed
            ));
            match send.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(result) => result,
                Poll::Pending => panic!("send did not finish"),
            }
        };
        (result, failed, sink.calls.load(Ordering::SeqCst))
    }

    #[test]
    fn aaud11_backfill_skips_permanent_failures_and_stops_when_unavailable() {
        for error in [IssuanceSinkError::Conflict, IssuanceSinkError::Internal] {
            assert_eq!(send_three(&[Err(error), Ok(())]), (Ok(()), true, 3));
            assert_eq!(
                send_three(&[Err(error), UNAVAILABLE]),
                (Err(StoreError::Unknown), true, 2)
            );
        }
        assert_eq!(
            send_three(&[UNAVAILABLE]),
            (Err(StoreError::Retryable), false, 1)
        );
    }

    #[test]
    fn secr23_record_copy_debug_is_fixed() {
        let copy = record("id-marker", IssuanceRoute::Rotation, 7);
        assert_eq!(
            format!("{copy:?} {copy:#?}"),
            "IssuanceRecordCopy IssuanceRecordCopy"
        );
    }

    #[test]
    fn aaud11_copy_is_not_built_when_an_id_is_missing_or_empty() {
        let route = IssuanceRoute::Exchange;
        assert!(IssuanceRecordCopy::from_row(route, row("a", 1)).is_some());
        for principal in [None, Some(Vec::new())] {
            let mut r = row("a", 1);
            r.2 = principal;
            assert!(IssuanceRecordCopy::from_row(route, r).is_none());
        }
        for client in [None, Some(Vec::new())] {
            let mut r = row("a", 1);
            r.3 = client;
            assert!(IssuanceRecordCopy::from_row(route, r).is_none());
        }
        for lineage in [None, Some(String::new())] {
            let mut r = row("a", 1);
            r.4 = lineage;
            assert!(IssuanceRecordCopy::from_row(route, r).is_none());
        }
    }

    #[test]
    fn audb16_copy_statements_use_no_db_clock() {
        for sql in [
            ONE_EXCHANGE,
            ONE_ROTATION,
            PENDING_EXCHANGE,
            PENDING_ROTATION,
        ] {
            assert!(!sql.to_lowercase().contains("now()"));
            assert!(sql.contains("r.kind = 'issuance'"));
        }
    }
}
