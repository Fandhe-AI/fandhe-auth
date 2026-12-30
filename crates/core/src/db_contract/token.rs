//! 領域「refresh とアクセストークン」の契約 trait（TASK-584 2/8・TASK-594 1/6。AUDB-1・AUDB-17）
//!
//! 認可コードの交換で発行する組の型（TASK-589 1/8）もここに置く。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-17・AUDB-18 を満たしたことにはならず、
//! 満たすかは DB ごとの実装（組込み先）と契約テスト（#778〜#782）で確かめる。
//! 任意の別 crate へ移る予定（B-store）。`LIB-15` の判定の記録までは今の置き場で扱う。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::{AuthCodeClientId, Recorded, StoreError};

/// アクセストークンの `jti`（不透明なバイト列。仮称）。比較はバイト列の完全一致。空は作れない。
///
/// 失効の対象を引く識別子で、`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccessTokenJti(Vec<u8>);

impl AccessTokenJti {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AccessTokenJti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenJti(..)")
    }
}

/// 認可コードの交換で発行する組（仮称。欄は private）。
///
/// refresh は回転と同じ [`NewRefresh`]（jti・値・期限）で受け、保存先は jti を作らない（`D-2026-12-25-4`）。
/// 時刻は UTC の Unix ミリ秒。`Debug` は固定の文字列で、`Clone`・`PartialEq` は実装しない（SECR-11・SECR-17）。
pub struct IssuedTokenSet {
    refresh: NewRefresh,
    access_jti: AccessTokenJti,
    access_expires_at_ms: i64,
}

impl IssuedTokenSet {
    /// 最初の refresh とアクセストークンの `jti`・期限から作る。空の値は [`NewRefresh::new`] が拒む。
    pub fn new(refresh: NewRefresh, access_jti: AccessTokenJti, access_expires_at_ms: i64) -> Self {
        Self {
            refresh,
            access_jti,
            access_expires_at_ms,
        }
    }

    /// 系列の最初の refresh。
    pub fn refresh(&self) -> &NewRefresh {
        &self.refresh
    }

    /// アクセストークンの `jti`。
    pub fn access_jti(&self) -> &AccessTokenJti {
        &self.access_jti
    }

    /// アクセストークンの期限（UTC ミリ秒）。
    pub fn access_expires_at_ms(&self) -> i64 {
        self.access_expires_at_ms
    }
}

impl fmt::Debug for IssuedTokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedTokenSet(<redacted>)")
    }
}

/// refresh の識別子 jti（不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RefreshJti(Vec<u8>);

impl RefreshJti {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for RefreshJti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefreshJti(..)")
    }
}

/// 提示された refresh の値（仮称）。
///
/// 平文の [`SecretString`] で受け、ハッシュ化と照合は実装（組込み先）が行う（SECR-4。core に暗号の依存を足さない。DPOL-47・LIB-2）。
/// 空は作れない。`Debug` は固定の文字列で、`Display`・`PartialEq`・`Clone` は実装しない（SECR-30）。
pub struct PresentedRefresh(SecretString);

impl PresentedRefresh {
    /// 空なら `None`。
    pub fn new(secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self(secret))
        }
    }

    /// 値。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for PresentedRefresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedRefresh(<redacted>)")
    }
}

/// 新しく発行する refresh（仮称）。欄は private。
///
/// 値（平文。保存はハッシュ。SECR-4）・jti・期限（UTC ミリ秒）を持つ。`Debug` は固定の文字列で、`Clone`・`PartialEq` は実装しない（SECR-30）。
pub struct NewRefresh {
    jti: RefreshJti,
    secret: SecretString,
    expires_at_ms: i64,
}

impl NewRefresh {
    /// 値が空なら `None`。
    pub fn new(jti: RefreshJti, secret: SecretString, expires_at_ms: i64) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self {
                jti,
                secret,
                expires_at_ms,
            })
        }
    }

    /// jti。
    pub fn jti(&self) -> &RefreshJti {
        &self.jti
    }

    /// 値。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn secret(&self) -> &SecretString {
        &self.secret
    }

    /// 期限（UTC ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for NewRefresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewRefresh(<redacted>)")
    }
}

/// refresh の回転 1 件（仮称）。欄は private。時刻は呼び出し側が渡す（AUDB-16）。
///
/// 提示された値・提示したクライアント・新しく発行する値・判定の時刻の組。`Debug` は固定の文字列。
/// クライアントは呼び出し側が認証した内部 ID を渡し、要求の値をそのまま使わない。
/// 資格情報を持たない（public の）クライアントでは、登録を引いて得た内部 ID を渡す。この照合は本人性の証明にはならない。
pub struct RefreshRotation {
    presented: PresentedRefresh,
    client: AuthCodeClientId,
    next: NewRefresh,
    now_ms: i64,
}

impl RefreshRotation {
    /// 発行する値の期限が `now_ms` 以下なら `None`（期限切れの発行は作れない）。
    pub fn new(
        presented: PresentedRefresh,
        client: AuthCodeClientId,
        next: NewRefresh,
        now_ms: i64,
    ) -> Option<Self> {
        if next.expires_at_ms() <= now_ms {
            None
        } else {
            Some(Self {
                presented,
                client,
                next,
                now_ms,
            })
        }
    }

    /// 提示された値。
    pub fn presented(&self) -> &PresentedRefresh {
        &self.presented
    }

    /// 提示したクライアントの内部 ID。
    pub fn client(&self) -> &AuthCodeClientId {
        &self.client
    }

    /// 新しく発行する値。
    pub fn next(&self) -> &NewRefresh {
        &self.next
    }

    /// 判定の時刻（UTC ミリ秒）。
    pub fn now_ms(&self) -> i64 {
        self.now_ms
    }
}

impl fmt::Debug for RefreshRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefreshRotation(<redacted>)")
    }
}

/// refresh の回転が `Ok` で返す結果（仮称）。`#[non_exhaustive]`。呼び出し側は `_` の腕を拒否として書く。
///
/// 内部の ID を戻り値に出さないので欄を持たない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::RefreshRotationOutcome;
/// fn f(o: RefreshRotationOutcome) -> bool {
///     match o {
///         RefreshRotationOutcome::Rotated => true,
///         RefreshRotationOutcome::ReuseDetected => false,
///     }
/// }
/// ```
///
/// ```
/// use fandhe_auth_core::db_contract::RefreshRotationOutcome;
/// fn f(o: RefreshRotationOutcome) -> bool {
///     match o {
///         RefreshRotationOutcome::Rotated => true,
///         _ => false,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefreshRotationOutcome {
    /// 旧いものを消費済みにし、新しいものを同じ系列で発行した。
    Rotated,
    /// 消費済みの提示を再利用と判定した（AUDB-18）。
    ///
    /// 系列の全ての refresh の失効・失効した jti の記録・失効の通知の記録と、持ち主が未失効の登録ならその登録の失効（AUDB-55）を、この呼び出しの中で同じ原子的な単位としてコミット済みで、巻き戻さない。
    /// 新しいものは発行していない。呼び出し側は拒否として扱い、トークンを出さず、再試行しない。
    ReuseDetected,
}

/// refresh の系列 1 本の失効の依頼（仮称。TASK-609 4/8。欄は private）。
///
/// 系列は提示された refresh の値で引く（契約は系列の ID を戻り値に出さない。OPRV-53）。時刻は呼び出し側が渡す（AUDB-16）。
/// `Debug` は固定の文字列で、`Clone`・`PartialEq` は実装しない（SECR-11・SECR-30）。
pub struct RefreshLineageRevocation {
    presented: PresentedRefresh,
    client: AuthCodeClientId,
    at_ms: i64,
}

impl RefreshLineageRevocation {
    /// 提示された値・認証済みのクライアント・失効の時刻（UTC ミリ秒）から作る。
    /// 資格情報を持たない（public の）クライアントでは、登録を引いて得た内部 ID を渡す。この照合は本人性の証明にはならない。
    pub fn new(presented: PresentedRefresh, client: AuthCodeClientId, at_ms: i64) -> Self {
        Self {
            presented,
            client,
            at_ms,
        }
    }

    /// 提示された値。
    pub fn presented(&self) -> &PresentedRefresh {
        &self.presented
    }

    /// 提示したクライアントの内部 ID。
    pub fn client(&self) -> &AuthCodeClientId {
        &self.client
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for RefreshLineageRevocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefreshLineageRevocation(<redacted>)")
    }
}

/// refresh とアクセストークンの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 破壊的変更（TASK-594 1/6・TASK-609 4/8）: `rotate_refresh`・`revoke_refresh_lineage` は既定の実装の無い必須メソッドで、既存の実装者は足さないとコンパイルできない（HOST-23）。
///
/// 破壊的変更（TASK-622 2/6）: 再利用の検知で、持ち主が未失効の登録なら登録の失効・他の系列の失効・jti と通知の記録も同じ単位で行う義務が足された（AUDB-55）。
/// 署名は不変だが意味が変わり、既存の実装者は失効の処理を足さないと新しい契約テストに落ちる（LIB-12）。
///
/// 破壊的変更（TASK-232 残り）: 持ち主が認証セッションの回転は、保存済みのスコープが通常のときだけ成立させる義務が足された（LIFE-29）。
/// 署名は不変で、条件を足さない実装は新しい契約テストに落ちる（LIB-12）。
///
/// 破壊的変更（TASK-286）: [`RefreshRotation`]・[`RefreshLineageRevocation`] がクライアントを受け、実装は系列に発行先を持って照合する義務が足された
/// （RFC 6749 の 6 章・10.4、OPRV-53）。条件を足さない実装は新しい契約テストに落ちる（LIB-12）。
///
/// 系列の発行先: 系列の作成時に決まり、後から変えない。認可コードの交換で始まる系列は、コードに結び付いたクライアントにする。
/// 持ち主が登録の系列は、登録に保存されたクライアントにする（始める契約の操作はまだ無い）。
///
/// 原子的な単位: 回転は旧いものの消費と新しいものの発行を 1 操作にする。再利用の検知は系列の失効と失効の記録を、回転と同じ操作の中で行う（AUDB-17〜AUDB-19）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     Recorded, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, StoreError,
///     TokenStore,
/// };
/// struct Unit;
/// impl TokenStore for Unit {
///     fn rotate_refresh(
///         &self,
///         _rotation: Recorded<RefreshRotation>,
///     ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
///     fn revoke_refresh_lineage(
///         &self,
///         _revocation: Recorded<RefreshLineageRevocation>,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Err(StoreError::Unknown))
///     }
/// }
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::TokenStore;
/// struct Unit;
/// impl TokenStore for Unit {}
/// ```
// 本人単位の系列の失効は `RevocationStore` の本人単位の 2 口が持つ（TASK-608 3/8）。系列 1 本の失効はここの `revoke_refresh_lineage`（TASK-609 4/8）。
pub trait TokenStore: Send + Sync {
    /// refresh を回転する（旧いものの消費と新しいものの発行。AUDB-17・AUDB-2）。
    ///
    /// - 成立: 提示の値のハッシュが一致し、依頼のクライアントが系列の発行先とバイト列で一致し、未消費で、系列が未失効で、`now_ms < expires_at` のときだけ、
    ///   旧いものの消費と新しいものの発行を 1 つのトランザクションで行い `Ok(Rotated)` を返す。
    ///   「旧いものが消費済みで新しいものが無い」状態を残さない（途中で失敗したら、どちらも無かったことにする）。
    /// - 再利用: 系列の発行先のクライアントによる消費済みの値の提示は、系列が失効済みかどうかによらず `Ok(ReuseDetected)`。系列の全ての refresh の失効と、失効した jti の全件の記録と失効の通知の記録を同じ単位で書く。持ち主が未失効の登録の系列なら、その登録の失効と、登録に属する他の未失効の系列の失効・jti の記録・通知の記録も同じ単位で書く（AUDB-55。系列が失効済みでも登録が未失効なら失効させ、登録が失効済みなら変えない。持ち主が登録でない系列は登録に触れない。契約の義務の追加で署名は不変。既存の実装は新しい契約テストに落ちうる。LIB-12）
    ///   （AUDB-18）。その後、系列からの新規の発行は 0 件になる。
    ///   系列が既に失効していても同じで、失効は冪等で最初の時刻を保つ（仮置き）。
    /// - セッション: 系列の持ち主が認証セッションなら、そのセッションが未失効で `now_ms < expires_at` のときだけ成立する（AUDB-48。仮置き）。
    ///   保存済みのスコープが [`SessionScope::Standard`](super::SessionScope::Standard) であることも要る（LIFE-29。仮置き・人の確認待ち）。
    ///   復旧スコープと未保存は成立させない（未保存を制限なしと読まない）。判定は未失効・期限と同じ原子的な操作の中で行う（AUDB-2）。
    ///   持ち主が無い系列は成立させない（安全側）。エージェントの登録が持ち主の系列は今のまま（登録の失効は `RevocationStore` が系列も失効させる）。
    ///   消費済みの提示の再利用の判定はセッションの状態によらない。
    /// - 無操作の期限（持ち主が認証セッションの系列だけ。SESS-19・SESS-20・SESS-21・D-2026-12-27-2 の (3)(a)）:
    ///   `now_ms < last_active_at + idle_timeout`（どちらもセッションの行の値。ちょうどは期限切れ。和を `i64` のミリ秒で表せなければ成立させない）のときだけ成立する。
    ///   判定は失効・絶対期限と同じ原子的な操作の中で行う。切れたセッションの回転は一様の拒否で、最後の操作の時刻も系列も記録も通知も変えない
    ///   （拒否したセッションは後の回転・照会でも復活しない）。成立したときは、回転と同じ原子的な単位で `last_active_at` を `now_ms` に進める。
    ///   - 記録より古い `now_ms` では小さくしない（大きい方を保つ）。
    ///   - 延長の間引き（[`SessionTouchInterval`](super::SessionTouchInterval)。SESS-20）は当てず、成立のたびに書く。
    ///   - 回転が成立しなければ（拒否・途中の失敗・再利用の検知）進めない。
    ///   - 変えるのは持ち主のセッションの `last_active_at` だけで、絶対期限を延ばさず、ほかのセッションの行は変えない（SESS-18）。
    ///   - 登録が持ち主の系列には無操作の期限が無い。
    ///   - 発行先でないクライアントの一様の拒否と、発行先のクライアントによる消費済みの提示の再利用の検知は、無操作の期限が切れていても変わらない。
    ///
    ///   契約の義務の追加で署名は不変。既存の実装は新しい契約テストに落ちうる（LIB-12）。
    /// - 一様の拒否: 発行先でないクライアントの提示（消費済みの値を含む。再利用の判定より先に見る。登録が持ち主の系列と同時の提示でも同じ。AUDB-18・AUDB-19・AGCR-31・OPRV-44・D-2026-12-29-2 の (3)(d)・D-2026-12-29-3 の (3)(a)）と、
    ///   未消費の提示のうち未知・ハッシュの不一致・期限切れ・系列が失効済み・持ち主のセッションが無効（通常のスコープでない場合と、無操作の期限切れを含む）のものは区別せず同じ
    ///   [`StoreError::Rejected`]（[`Rejection::Expired`](super::Rejection::Expired)）を返し、どの行も変えない（THRT-25）。
    ///   種別は仮置きで必須要件にしない。再試行しない（AUDB-30）。成否不明は `Unknown`（AUDB-28）。
    /// - 時刻: 引数の `now_ms` だけで判定し、`now_ms == expires_at` は期限切れ（AUDB-16）。
    /// - 記録: 回転は発行、再利用は失効にあたる（HOST-11・HOST-12）。呼び出し側は
    ///   `Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)` で両方の種別を渡す（型では縛れない）。
    ///   実装は通った経路に合う種別の記録を状態の変更と同じ単位で書き、書けないときは操作ごと失敗にして状態を残さない。
    ///   両方を渡す形は人の確認待ち。
    /// - 誤り: トランザクション・接続・ロック・DB の誤りコード・問い合わせ文を出さない（AUDB-3・AUDB-5・DPOL-37）。
    ///   誤り・`Debug` に値・jti を出さない（SECR-23・SECR-24）。保存は値のハッシュだけ（SECR-4）。
    ///
    /// 同時の提示で成功がちょうど 1 件になること（AUDB-15・AUDB-19）は実装の義務で、TASK-595 で確かめる。
    /// 再利用の検知と登録の失効は同じ単位に入れた（AUDB-55。TASK-622 2/6）。ロックの順序と窓は 3/6 以降。
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send;

    /// 系列 1 本を失効させる（AUDB-48・OPRV-53。仮置き）。
    ///
    /// - 前提: 提示の値のハッシュが保存された refresh のどれかと一致し、依頼のクライアントが系列の発行先と一致し、その系列が未失効。消費済み・期限切れの値でも失効させる（失効を広くとる側）。
    /// - 成立: 系列の失効・系列の全 jti の失効の記録・失効の通知の記録を同じ原子的な単位で書き `Ok(())` を返す（AUDB-18 と同じ単位）。
    /// - 一様の拒否: 未知・不一致・発行先でないクライアント（OPRV-53）・系列が失効済みは区別せず [`StoreError::Rejected`]（[`Rejection::Expired`](super::Rejection::Expired)。仮置き）
    ///   で、どの行・記録・通知も変えない（THRT-25）。失効は冪等で最初の時刻を保つ。再試行しない（AUDB-30）。
    /// - 記録: 失効にあたり、`Recorded` に `ChangeKind::Revocation` が無ければ状態を変える前に `Unknown`（HOST-11・HOST-12）。
    /// - 時刻: `at_ms` だけを使う（AUDB-16）。成否不明は `Unknown`（AUDB-28）。誤り・`Debug` に値・jti を出さない（SECR-23・SECR-24）。
    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
