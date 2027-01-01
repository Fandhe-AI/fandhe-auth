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
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuanceRecordTransfer,
    IssuedTokenSet, NewAuthCode, Recorded, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, StoreError, TokenStore,
};
use sqlx::PgPool;

use crate::recovery_code::classify_sqlx;
use crate::{PgAuthCodeStore, PgTokenStore};

/// 保存先に届かないときの送り直しの間隔。
const RESEND_INTERVAL: Duration = Duration::from_millis(100);
/// 後送りで 1 回に読む行数。
const PAGE: i64 = 500;

const PENDING_EXCHANGE: &str = "SELECT record_id::text AS id, at_ms FROM auth_code_change_records \
    WHERE kind = 'issuance' AND ($1::uuid IS NULL OR record_id > $1::uuid) \
    ORDER BY record_id LIMIT $2";
const PENDING_ROTATION: &str = "SELECT record_id::text AS id, at_ms FROM refresh_change_records \
    WHERE kind = 'issuance' AND ($1::uuid IS NULL OR record_id > $1::uuid) \
    ORDER BY record_id LIMIT $2";

/// 記録を書いた経路。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceRoute {
    /// 認可コードの交換。
    Exchange,
    /// refresh の回転。
    Rotation,
}

/// 保存先へ送る発行の記録の写し。ハッシュとトークンは持たない（`SECR-23`・`AAUD-30`）。
/// 到達を照らす印だけで、`AAUD-2` の項目は持たない（限界は記録の 2/6）。
#[derive(Clone, PartialEq, Eq)]
pub struct IssuanceRecordCopy {
    record_id: String,
    route: IssuanceRoute,
    at_ms: i64,
}

impl IssuanceRecordCopy {
    pub(crate) fn new(record_id: String, route: IssuanceRoute, at_ms: i64) -> Self {
        Self {
            record_id,
            route,
            at_ms,
        }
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
            let rows: Vec<(String, i64)> = sqlx::query_as(sql)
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
            let Some((last, _)) = rows.last() else {
                return Ok(());
            };
            after = Some(last.clone());
            let records = rows
                .into_iter()
                .map(|(id, at_ms)| IssuanceRecordCopy::new(id, route, at_ms));
            send_records(&self.sink, records, self.limit, &self.sleep, failed).await?;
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
        let records = [IssuanceRecordCopy::new(
            "id-marker".to_owned(),
            IssuanceRoute::Exchange,
            1,
        )];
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
        let record = IssuanceRecordCopy::new("id-marker".to_owned(), IssuanceRoute::Exchange, 1);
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
            .map(|id| IssuanceRecordCopy::new(id.to_owned(), IssuanceRoute::Exchange, 1));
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
        let copy = IssuanceRecordCopy::new("id-marker".to_owned(), IssuanceRoute::Rotation, 7);
        assert_eq!(
            format!("{copy:?} {copy:#?}"),
            "IssuanceRecordCopy IssuanceRecordCopy"
        );
    }
}
