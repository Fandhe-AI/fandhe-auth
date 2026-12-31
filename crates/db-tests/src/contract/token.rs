//! 領域「refresh とアクセストークン」の契約テストの本体（TASK-594。回転は 2/6、失敗の注入と連鎖は 3/6、再利用の検知は 5/6〔#781〕）。
//!
//! 判定は戻り値と、試験専用の読み返し（`RefreshReuseReadBack`。契約の操作ではない）で行う。不合格の理由は段の名前だけで、値・jti を出さない（SECR-23〜27）。
//! 再利用で登録も同じ単位で失効する表は [`agent_reuse`]（AUDB-55。TASK-622 2/6）。
//! 同じ refresh の同時の提示の枠は [`concurrent`]（AUDB-19。TASK-595 1/8）。
//! 失効・期限切れのセッションが持ち主の系列の回転の拒否は [`session_validity`]（AUDB-48。TASK-609 7/8）。
//! 引き継ぐ再認証の値の入れ替えの後の refresh と発行済みトークンの表は [`session_renewal`]（SESS-12。TASK-219 3/8）。
//! セッションの失効の前後で発行物を比べる表は [`session_revoked_tokens`]（SESS-30。TASK-232 1/4・2/4・3/4）。
//! 持ち主が通常のスコープでない系列の回転の拒否は [`session_scope`]（LIFE-29。TASK-232 残り）。
//! 認可コードの交換で始まる系列の表は [`exchange_lineage`]（AUDB-10・AUDB-18。TASK-594）。
//! 交換したクライアントが失効の通知の宛先に残る表は [`exchange_lineage::notice`]（SESS-31・RVPG-1。TASK-389）。
//! 発行先のクライアントだけが回転・失効できる表は [`client_binding`]（OPRV-53。TASK-286）。
//! 失効の操作の後の再利用の判定の表は [`revoked_reuse`]（AUDB-18・OPRV-44。TASK-617）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeGrantId, ChangeKind, NewRefresh, PresentedRefresh, Recorded,
    RefreshJti, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection,
    StoreError, TokenStore,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

pub mod agent_reuse;
pub mod client_binding;
pub mod concurrent;
pub mod exchange_lineage;
pub mod revoked_reuse;
pub mod session_idle;
pub mod session_renewal;
pub mod session_revoked_tokens;
pub mod session_scope;
pub mod session_validity;

/// 回転のケースごとの jti の印。同じ表を使うケースどうしで衝突させない。
const TAG_ROTATE: u8 = 0xC1;
const TAG_REJECT: u8 = 0xC2;
/// 失敗の注入の印（注入点ごと）と、5 回の連鎖の印。
const TAG_CHAIN: u8 = 0xC6;
/// 再利用の検知の印。
const TAG_REUSE: u8 = 0xC7;
/// 系列の失効の印。
const TAG_LINEAGE: u8 = 0xC8;
/// 注入の試行回数（点ごと。AUDB-17）。
const ATTEMPTS: u32 = 100;
/// 連鎖の回数（AUDB-17）。
const CHAIN_LEN: u8 = 5;

/// 表の共通の系列の発行先（秘密でない固定の値）。大小の違う値を作れるように大小を混ぜる。
const CLIENT: &[u8] = b"Token-Contract-Client";

fn client_of(bytes: &[u8]) -> Result<AuthCodeClientId, String> {
    AuthCodeClientId::new(bytes.to_vec()).ok_or_else(|| "client id".to_owned())
}

/// [`CLIENT`] の ID。
pub(crate) fn client() -> Result<AuthCodeClientId, String> {
    client_of(CLIENT)
}

/// [`test_grant`](crate::contract::auth_code::test_grant) の番号 `client` のコードに結び付くクライアント。
fn grant_client(client: u8) -> Result<AuthCodeClientId, String> {
    let id = AuthCodeGrantId::new(vec![client; 16]).ok_or("grant id")?;
    let grant = crate::contract::auth_code::test_grant(id, client).ok_or("grant")?;
    Ok(grant.client().clone())
}

/// 失敗を注入する位置（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateInjection {
    /// 旧いものの消費の後。
    AfterConsume,
    /// 新しいものの発行の後。
    AfterIssue,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

const POINTS: [(RotateInjection, u8); 3] = [
    (RotateInjection::AfterConsume, 0xC3),
    (RotateInjection::AfterIssue, 0xC4),
    (RotateInjection::BeforeCommit, 0xC5),
];

/// 試験専用の注入つきの回転（仮称）。契約の操作と同じ文の並びを同じトランザクションで流し、
/// `at` の位置で失敗させて commit しない。文を写した別の経路で代えない。既定の実装は置かない（HOST-23）。
/// 注入は回転の成立の経路だけに掛かる（再利用の経路は `reuse_cases`）。
pub trait RefreshInterruptedRotate: Send + Sync {
    /// `at` で失敗させる回転。成功を返さず、全てを無かったことにする。
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send;
}

/// 試験の準備専用の登録（仮称・人の確認待ち）。
///
/// 新しい系列を始め、未消費の refresh を 1 件置く。契約の操作ではない（最初の発行は TASK-589）。既定の実装は置かない（HOST-23）。
/// 置く系列は回転できること（持ち主がセッションなら未失効・期限内・通常のスコープ）。
/// 無操作の期限（`SESS-19`）も、ケースが回転に使う全ての時刻で内にすること（時刻は準備では渡らないので、
/// `last_active_at` を refresh の期限に置くなど）。
pub trait RefreshSeed: Send + Sync {
    /// `client` を発行先とする新しい系列を始め、未消費の refresh を 1 件保存する。
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 読み返しの結果（件数だけ。jti・値を持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshReuseEffects {
    /// 渡した jti のうち保存されている refresh の件数。
    pub stored: usize,
    /// そのうち有効なもの（未消費・系列が未失効・`now_ms` < 期限）の件数。
    pub active: usize,
    /// 渡した jti のうち失効の記録が 1 件以上ある jti の件数（jti ごとに数え、重複を数えない）。
    pub revoked_records: usize,
}

/// 試験専用の読み返し（仮称・人の確認待ち）。観測専用で、契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 入力は jti だけで、平文・ハッシュを渡さない（SECR-16・SECR-23）。成否不明は `Err` にし、合格に数えない（AUDB-28）。
/// 参照実装・偽の実装での合格は、組込み先の合格でも `AUDB-18` の確定でもない（ACPT-7）。
pub trait RefreshReuseReadBack: Send + Sync {
    /// `jtis` の保存・有効・失効の記録の件数を数える。
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send;
}

/// refresh とアクセストークンの契約のケース表。この表は 0 件のまま残す。
/// 準備・読み返しの trait 境界が要るケースは別の表（`rotation_cases`・`injection_cases`・`reuse_cases`）に置く。
/// ここへ移すと表の型が変わり、`contract_domains` が 0 件を確かめている。0 件は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: TokenStore>() -> Vec<Case<S>> {
    Vec::new()
}

/// refresh の回転の契約のケース表。[0] 正常系の回転、[1] 一様の拒否と境界（どちらも AUDB-17）。
pub fn rotation_cases<S: TokenStore + RefreshSeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-9/rotate",
            run: rotate_twice::<S>,
        },
        Case {
            id: "ADB-9/reject-uniform",
            run: reject_uniform::<S>,
        },
    ]
}

/// refresh の再利用の検知の契約のケース表。[0] 消費済みの再提示 100 回（ADB-10・AUDB-18）。0 件を合格と読まない（AUDB-6）。
/// 変異 M10-1 の検知は `tests/mutation/token_m9_m10.rs`。
pub fn reuse_cases<S: TokenStore + RefreshSeed + RefreshReuseReadBack>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-10/reuse",
        run: reuse_detected::<S>,
    }]
}

/// 系列の失効の契約のケース表（TASK-609 4/8。AUDB-48・OPRV-53）。[0] 系列 1 本の失効の口（仮置き）。0 件を合格と読まない（AUDB-6）。
/// 失効・期限切れのセッションに属する系列の回転の拒否は [`session_validity::session_validity_cases`]（7/8）で確かめ、ここでは確かめない。
pub fn lineage_revocation_cases<S: TokenStore + RefreshSeed + RefreshReuseReadBack>() -> Vec<Case<S>>
{
    vec![Case {
        id: "AUDB-48/lineage-revoke",
        run: lineage_revoked::<S>,
    }]
}

/// refresh の失敗の注入と連鎖の契約のケース表。[0] 注入 3 点を各 100 回、[1] 5 回の連鎖（どちらも AUDB-17）。
/// 0 件を合格と読まない（AUDB-6）。再利用の契約テストは `reuse_cases`、変異 M9-1 の検知は `tests/mutation/token_m9_m10.rs`。
pub fn injection_cases<S: TokenStore + RefreshSeed + RefreshInterruptedRotate>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-9/injection",
            run: failure_injection::<S>,
        },
        Case {
            id: "ADB-9/chain",
            run: chain_five::<S>,
        },
    ]
}

/// 実行時に生成する値（SECR-26・SECR-27）。ソースにコミットしない。
/// 印・番号とプロセス内の乱数鍵（`RandomState`）から決まる疑似の値で、暗号用の乱数ではない（試験専用）。
fn runtime_secret(tag: u8, n: u8, attempt: u32) -> SecretString {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_u8(n);
        h.write_u32(attempt);
        h.write_u64(salt);
        h.finish()
    };
    SecretString::new(format!("{:016x}{:016x}", part(1), part(2)))
}

/// 値と jti の組。`n` ごとに別の値・別の jti。
struct Refresh {
    plain: SecretString,
    jti: Vec<u8>,
}

impl Refresh {
    fn new(tag: u8, n: u8) -> Self {
        Self {
            plain: runtime_secret(tag, n, 0),
            jti: vec![tag, n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        }
    }

    /// 試行番号つき。同じ DB で試行どうし・ケースどうしの jti が重ならない。
    fn numbered(tag: u8, role: u8, attempt: u32) -> Self {
        let mut jti = vec![tag, role, 0, 0];
        jti.extend_from_slice(&attempt.to_be_bytes());
        jti.extend_from_slice(&[0; 8]);
        Self {
            plain: runtime_secret(tag, role, attempt),
            jti,
        }
    }

    fn issue(&self, expires_at_ms: i64) -> Result<NewRefresh, String> {
        let jti = RefreshJti::new(self.jti.clone()).ok_or("jti")?;
        NewRefresh::new(
            jti,
            SecretString::new(self.plain.expose().to_owned()),
            expires_at_ms,
        )
        .ok_or_else(|| "new refresh".to_owned())
    }

    fn present(&self) -> Result<PresentedRefresh, String> {
        PresentedRefresh::new(SecretString::new(self.plain.expose().to_owned()))
            .ok_or_else(|| "presented refresh".to_owned())
    }
}

/// 回転 1 件を、発行と失効の両方の種別を付けて渡す（`TokenStore::rotate_refresh` の記録の規約）。発行先は [`CLIENT`]。
fn recorded(
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<Recorded<RefreshRotation>, String> {
    recorded_as(&client()?, from, to, to_expires_at_ms, now_ms)
}

/// [`recorded`] と同じで、提示するクライアントを指定する。
fn recorded_as(
    client: &AuthCodeClientId,
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<Recorded<RefreshRotation>, String> {
    let next = to.issue(to_expires_at_ms)?;
    let rotation =
        RefreshRotation::new(from.present()?, client.clone(), next, now_ms).ok_or("rotation")?;
    Ok(Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation))
}

fn rotate<'a, S: TokenStore>(
    store: &'a S,
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<
    impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send + use<'a, S>,
    String,
> {
    Ok(store.rotate_refresh(recorded(from, to, to_expires_at_ms, now_ms)?))
}

/// [`rotate`] と同じで、提示するクライアントを指定する。
fn rotate_as<'a, S: TokenStore>(
    store: &'a S,
    client: &AuthCodeClientId,
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<
    impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send + use<'a, S>,
    String,
> {
    let rec = recorded_as(client, from, to, to_expires_at_ms, now_ms)?;
    Ok(store.rotate_refresh(rec))
}

/// `r` の提示で系列を失効させる。記録の種別は `kind`。
fn revoke_as<'a, S: TokenStore>(
    store: &'a S,
    client: &AuthCodeClientId,
    r: &Refresh,
    kind: ChangeKind,
    at_ms: i64,
) -> Result<impl Future<Output = Result<(), StoreError>> + Send + use<'a, S>, String> {
    let revocation = RefreshLineageRevocation::new(r.present()?, client.clone(), at_ms);
    Ok(store.revoke_refresh_lineage(Recorded::new(revocation, kind)))
}

const T: i64 = 1_000_000;

/// 正常系（AUDB-17）: R0 から R1、R1 から R2 の回転が `Rotated`。R0 の再提示は `Rotated` でない（消費済み）。
/// R0 の再提示は `ReuseDetected` だけを合格にする。`Rejected`・`Retryable`・`Unknown`・`Rotated` は合格に数えない（AUDB-6・AUDB-30）。
fn rotate_twice<S: TokenStore + RefreshSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (r0, r1, r2, r3) = (
            Refresh::new(TAG_ROTATE, 0),
            Refresh::new(TAG_ROTATE, 1),
            Refresh::new(TAG_ROTATE, 2),
            Refresh::new(TAG_ROTATE, 3),
        );
        if store
            .seed_refresh(&r0.issue(T + 10_000)?, &client()?)
            .await
            .is_err()
        {
            return Err("seed failed".to_owned());
        }
        let first = rotate(store, &r0, &r1, T + 10_000, T)?.await;
        if first != Ok(RefreshRotationOutcome::Rotated) {
            return Err("first rotation was not Rotated".to_owned());
        }
        // 発行が実際に残ったことを、新しい値での回転が通ることで示す。
        let second = rotate(store, &r1, &r2, T + 10_000, T + 1)?.await;
        if second != Ok(RefreshRotationOutcome::Rotated) {
            return Err("rotation of the newly issued value was not Rotated".to_owned());
        }
        let replay = rotate(store, &r0, &r3, T + 10_000, T + 2)?.await;
        if replay != Ok(RefreshRotationOutcome::ReuseDetected) {
            return Err("replay of a consumed value was not ReuseDetected".to_owned());
        }
        Ok(())
    })
}

/// 一様の拒否と境界（AUDB-17・AUDB-16・THRT-25）: 未知の値の提示は拒否で、そのとき渡した新しい値は発行されない。
/// 期限 E の値は `now == E`・`now == E + 1` で同じ拒否になり、その後も `now == E - 1` で回転できる（拒否が行を変えない）。
fn reject_uniform<S: TokenStore + RefreshSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (unknown, issued, r, n1, n2, n3) = (
            Refresh::new(TAG_REJECT, 0),
            Refresh::new(TAG_REJECT, 1),
            Refresh::new(TAG_REJECT, 2),
            Refresh::new(TAG_REJECT, 3),
            Refresh::new(TAG_REJECT, 4),
            Refresh::new(TAG_REJECT, 5),
        );
        let expiry = T + 100;
        if store
            .seed_refresh(&r.issue(expiry)?, &client()?)
            .await
            .is_err()
        {
            return Err("seed failed".to_owned());
        }
        let rejected = |x: Result<RefreshRotationOutcome, StoreError>| match x {
            Err(StoreError::Rejected(rej)) => Some(rej),
            _ => None,
        };
        let by_unknown: Option<Rejection> =
            rejected(rotate(store, &unknown, &issued, T + 10_000, T)?.await);
        let Some(uniform) = by_unknown else {
            return Err("unknown value was not rejected".to_owned());
        };
        // 拒否で発行していないこと: そのとき渡した新しい値の提示は拒否になる。
        if rejected(rotate(store, &issued, &n3, T + 10_000, T)?.await) != Some(uniform) {
            return Err("a rejected rotation issued its next value".to_owned());
        }
        for (step, now) in [("at expiry", expiry), ("after expiry", expiry + 1)] {
            let got = rejected(rotate(store, &r, &n1, expiry + 10_000, now)?.await);
            if got != Some(uniform) {
                return Err(format!("{step}: not the same rejection as unknown"));
            }
        }
        let last = rotate(store, &r, &n2, expiry + 10_000, expiry - 1)?.await;
        if last != Ok(RefreshRotationOutcome::Rotated) {
            return Err("rotation just before expiry was not Rotated".to_owned());
        }
        Ok(())
    })
}

/// 失敗の注入（AUDB-17・ADB-9）: 注入点ごとに 100 回、注入つきの回転の後で、新しいものが残らず、旧いものが消費されていない。
/// 注入が効かない（成功・拒否）、新しいものの提示が基準の拒否にならない、同じ値での再回転が `Rotated` でない、を不合格にする。
/// 再回転の失敗は `ReuseDetected`・`Retryable`・`Unknown` も含めて不合格（AUDB-6・AUDB-28・AUDB-30）。
fn failure_injection<S: TokenStore + RefreshSeed + RefreshInterruptedRotate>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        // 未知の値の提示から一様の拒否の基準を取る。
        let (u, un) = (
            Refresh::numbered(TAG_REJECT, 0xF0, 0),
            Refresh::numbered(TAG_REJECT, 0xF1, 0),
        );
        let Err(StoreError::Rejected(base)) = rotate(store, &u, &un, T + 10_000, T)?.await else {
            return Err("baseline: unknown value was not rejected".to_owned());
        };
        for (at, tag) in POINTS {
            for n in 0..ATTEMPTS {
                let (o, new, probe, again) = (
                    Refresh::numbered(tag, 0, n),
                    Refresh::numbered(tag, 1, n),
                    Refresh::numbered(tag, 2, n),
                    Refresh::numbered(tag, 3, n),
                );
                let ctx = |what: &str| format!("{at:?} attempt {n}: {what}");
                if store
                    .seed_refresh(&o.issue(T + 10_000)?, &client()?)
                    .await
                    .is_err()
                {
                    return Err(ctx("seed failed"));
                }
                let cut = store
                    .rotate_refresh_interrupted(recorded(&o, &new, T + 10_000, T)?, at)
                    .await;
                if matches!(cut, Ok(_) | Err(StoreError::Rejected(_))) {
                    return Err(ctx("injection not effective"));
                }
                // 新しいものが残っていないこと。
                let leaked = rotate(store, &new, &probe, T + 10_000, T)?.await;
                if leaked != Err(StoreError::Rejected(base)) {
                    return Err(ctx("interrupted next value was issued"));
                }
                // 旧いものが消費されていないこと: 同じ値・同じ jti で回せる。
                let retry = rotate(store, &o, &new, T + 10_000, T)?.await;
                if retry != Ok(RefreshRotationOutcome::Rotated) {
                    return Err(ctx("retry with the same values was not Rotated"));
                }
                let next = rotate(store, &new, &again, T + 10_000, T + 1)?.await;
                if next != Ok(RefreshRotationOutcome::Rotated) {
                    return Err(ctx("value issued by the retry was not usable"));
                }
            }
        }
        Ok(())
    })
}

/// 5 回の連鎖（AUDB-17）: R0 から R5 まで 5 回の回転がすべて `Rotated`。再提示は流さない（`reuse_cases`）。
fn chain_five<S: TokenStore + RefreshSeed + RefreshInterruptedRotate>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let chain: Vec<Refresh> = (0..=CHAIN_LEN)
            .map(|i| Refresh::numbered(TAG_CHAIN, i, 0))
            .collect();
        if store
            .seed_refresh(&chain[0].issue(T + 10_000)?, &client()?)
            .await
            .is_err()
        {
            return Err("seed failed".to_owned());
        }
        let mut rotated = 0;
        for (i, pair) in chain.windows(2).enumerate() {
            let now = T + i as i64;
            let out = rotate(store, &pair[0], &pair[1], T + 10_000, now)?.await;
            if out == Ok(RefreshRotationOutcome::Rotated) {
                rotated += 1;
            }
        }
        if rotated != CHAIN_LEN {
            return Err(format!("chain: {rotated}/{CHAIN_LEN} rotated"));
        }
        Ok(())
    })
}

/// 再提示の後の読み返しが期待と合うか。理由は段の名前・試行・件数だけ（SECR-23〜27）。
async fn expect_effects<S: RefreshReuseReadBack>(
    store: &S,
    ctx: &str,
    jtis: &[&Refresh],
    now_ms: i64,
    want: RefreshReuseEffects,
) -> Result<(), String> {
    let list = jtis
        .iter()
        .map(|r| RefreshJti::new(r.jti.clone()).ok_or("jti"))
        .collect::<Result<Vec<_>, _>>()?;
    match store.count_refresh_effects(&list, now_ms).await {
        Ok(got) if got == want => Ok(()),
        Ok(got) => Err(format!(
            "{ctx}: effects stored={} active={} revoked={} (want {} {} {})",
            got.stored,
            got.active,
            got.revoked_records,
            want.stored,
            want.active,
            want.revoked_records
        )),
        Err(_) => Err(format!("{ctx}: read-back failed")),
    }
}

/// 再利用の検知（AUDB-18・OPRV-44・ADB-10）: 消費済みの再提示を 100 回。各回で、`ReuseDetected` だけを合格にし、
/// 系列の有効な refresh が 0 件、系列の全 jti に失効の記録があり、再利用の経路と最新からの回転で新しいものが発行されない。
/// 再提示の前の状態（有効 1 件・記録 0 件）も確かめ、0 件の期待が空振りでないことを示す（AUDB-6）。
fn reuse_detected<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (u, un) = (
            Refresh::numbered(TAG_REUSE, 0xF0, 0),
            Refresh::numbered(TAG_REUSE, 0xF1, 0),
        );
        let Err(StoreError::Rejected(base)) = rotate(store, &u, &un, T + 10_000, T)?.await else {
            return Err("baseline: unknown value was not rejected".to_owned());
        };
        let exp = T + 10_000;
        let eff = |stored, active, revoked_records| RefreshReuseEffects {
            stored,
            active,
            revoked_records,
        };
        for n in 0..ATTEMPTS {
            let (r0, r1, r2, next, probe) = (
                Refresh::numbered(TAG_REUSE, 0, n),
                Refresh::numbered(TAG_REUSE, 1, n),
                Refresh::numbered(TAG_REUSE, 2, n),
                Refresh::numbered(TAG_REUSE, 3, n),
                Refresh::numbered(TAG_REUSE, 4, n),
            );
            let ctx = |what: &str| format!("attempt {n}: {what}");
            if store
                .seed_refresh(&r0.issue(exp)?, &client()?)
                .await
                .is_err()
            {
                return Err(ctx("seed failed"));
            }
            if rotate(store, &r0, &r1, exp, T)?.await != Ok(RefreshRotationOutcome::Rotated) {
                return Err(ctx("first rotation was not Rotated"));
            }
            if rotate(store, &r1, &r2, exp, T + 1)?.await != Ok(RefreshRotationOutcome::Rotated) {
                return Err(ctx("second rotation was not Rotated"));
            }
            let all = [&r0, &r1, &r2];
            expect_effects(store, &ctx("before replay"), &all, T + 2, eff(3, 1, 0)).await?;
            // 最古と中間の消費済みの値を交互に再提示する。
            let old = if n % 2 == 0 { &r0 } else { &r1 };
            let replay = rotate(store, old, &next, exp, T + 2)?.await;
            if replay != Ok(RefreshRotationOutcome::ReuseDetected) {
                return Err(ctx("replay was not ReuseDetected"));
            }
            expect_effects(store, &ctx("after replay"), &all, T + 3, eff(3, 0, 3)).await?;
            expect_effects(store, &ctx("replay issued"), &[&next], T + 3, eff(0, 0, 0)).await?;
            // 最新の値からも新しいものは発行されない。
            let latest = rotate(store, &r2, &probe, exp, T + 3)?.await;
            if latest != Err(StoreError::Rejected(base)) {
                return Err(ctx("rotation from the latest value was not rejected"));
            }
            let issued = rotate(store, &probe, &next, exp, T + 3)?.await;
            if issued != Err(StoreError::Rejected(base)) {
                return Err(ctx("latest rotation issued its next value"));
            }
            expect_effects(store, &ctx("latest issued"), &[&probe], T + 3, eff(0, 0, 0)).await?;
            // 失効済みの系列でも、消費済みの再提示は `ReuseDetected` のまま。
            let again = rotate(store, old, &next, exp, T + 4)?.await;
            if again != Ok(RefreshRotationOutcome::ReuseDetected) {
                return Err(ctx("second replay was not ReuseDetected"));
            }
            expect_effects(
                store,
                &ctx("after second replay"),
                &all,
                T + 5,
                eff(3, 0, 3),
            )
            .await?;
        }
        Ok(())
    })
}

/// 系列 1 本の失効（AUDB-48・OPRV-53）: 消費済みの旧い値の提示で系列が失効し、系列の全 jti に失効の記録が付き、その後の回転は一様の拒否で発行しない。
/// 未知の値と失効済みの系列への再度の失効は一様の拒否で何も変えない。記録に `Revocation` が無い依頼は成立しない。
/// 失効の前の状態（有効 1 件・記録 0 件）も確かめ、0 件の期待が空振りでないことを示す（AUDB-6）。
fn lineage_revoked<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let exp = T + 10_000;
        let eff = |stored, active, revoked_records| RefreshReuseEffects {
            stored,
            active,
            revoked_records,
        };
        let own = client()?;
        let revoke = |r: &Refresh, kind, at| revoke_as(store, &own, r, kind, at);
        let (u, un) = (
            Refresh::numbered(TAG_LINEAGE, 0xF0, 0),
            Refresh::numbered(TAG_LINEAGE, 0xF1, 0),
        );
        let Err(StoreError::Rejected(base)) = rotate(store, &u, &un, exp, T)?.await else {
            return Err("baseline: unknown value was not rejected".to_owned());
        };
        for n in 0..10u32 {
            let (r0, r1, next, stranger) = (
                Refresh::numbered(TAG_LINEAGE, 0, n),
                Refresh::numbered(TAG_LINEAGE, 1, n),
                Refresh::numbered(TAG_LINEAGE, 2, n),
                Refresh::numbered(TAG_LINEAGE, 3, n),
            );
            let ctx = |what: &str| format!("attempt {n}: {what}");
            if store
                .seed_refresh(&r0.issue(exp)?, &client()?)
                .await
                .is_err()
            {
                return Err(ctx("seed failed"));
            }
            if rotate(store, &r0, &r1, exp, T)?.await != Ok(RefreshRotationOutcome::Rotated) {
                return Err(ctx("rotation was not Rotated"));
            }
            let all = [&r0, &r1];
            expect_effects(store, &ctx("before revoke"), &all, T + 1, eff(2, 1, 0)).await?;
            // 失効の記録の種別が無い依頼と、未知の値は何も変えない。
            if revoke(&r1, ChangeKind::Issuance, T + 2)?.await.is_ok() {
                return Err(ctx("revocation without a Revocation record succeeded"));
            }
            if revoke(&stranger, ChangeKind::Revocation, T + 2)?.await
                != Err(StoreError::Rejected(base))
            {
                return Err(ctx("unknown value was not the uniform rejection"));
            }
            expect_effects(store, &ctx("after no-op"), &all, T + 3, eff(2, 1, 0)).await?;
            // 消費済みの旧い値の提示でも失効させる。
            if revoke(&r0, ChangeKind::Revocation, T + 4)?.await != Ok(()) {
                return Err(ctx("revocation by a consumed value was not Ok"));
            }
            expect_effects(store, &ctx("after revoke"), &all, T + 5, eff(2, 0, 2)).await?;
            // 失効済みの系列への再度の失効は一様の拒否。
            if revoke(&r1, ChangeKind::Revocation, T + 6)?.await != Err(StoreError::Rejected(base))
            {
                return Err(ctx("second revocation was not the uniform rejection"));
            }
            // 失効の後は回転できず、新しいものも発行されない。
            if rotate(store, &r1, &next, exp, T + 7)?.await != Err(StoreError::Rejected(base)) {
                return Err(ctx("rotation after revocation was not rejected"));
            }
            expect_effects(
                store,
                &ctx("rotation issued"),
                &[&next],
                T + 8,
                eff(0, 0, 0),
            )
            .await?;
            expect_effects(store, &ctx("after second"), &all, T + 9, eff(2, 0, 2)).await?;
        }
        Ok(())
    })
}
