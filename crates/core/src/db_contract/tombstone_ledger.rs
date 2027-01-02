//! 墓標の台帳の契約（参照: `AUDB-68`。名前は仮称で人の確認待ち）。
//!
//! 台帳は業務の DB の外にある追記だけの保存先で、DB の復元で失効・停止・削除が戻らないようにする。
//! 台帳と DB は 1 つのトランザクションにできないので、保存先ごとに trait を分ける。
//! この段は操作の形だけを置く。どの操作もトランザクション・接続・ロック・DB の誤りコードを署名に出さない
//! （AUDB-3・AUDB-5・DPOL-37）。

use super::{
    LedgerActor, LedgerChange, LedgerEntryError, LedgerEvidenceError, LedgerGapSettlement,
    LedgerId, LedgerTarget, LedgerWriterId, StoreError, ledger_settlement::read_page,
};
use crate::external_login::ConnectionId;
use std::future::Future;
use std::num::NonZeroU32;

/// 台帳の番号（1 以上）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LedgerSeq(i64);

impl LedgerSeq {
    /// 1 以上の値から作る。0・負は `None`。
    pub fn new(value: i64) -> Option<Self> {
        (value >= 1).then_some(Self(value))
    }

    /// 番号の値。
    pub fn get(self) -> i64 {
        self.0
    }
}

/// 追記の結果の、台帳の ID と採番した番号の組（名前は仮称で Claude の案）。
///
/// 追記の実装が作る。[`LedgerTip`] と別の型で、自分の追記の番号を台帳の最後の番号として比較へ渡せないようにする。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerReceipt {
    ledger: LedgerId,
    seq: LedgerSeq,
}

impl LedgerReceipt {
    /// 追記した台帳の ID と番号から作る（台帳を実装する側が使う）。ID は追記と同じ保存先の同じ操作で得た値にする。
    pub fn new(ledger: LedgerId, seq: LedgerSeq) -> Self {
        Self { ledger, seq }
    }

    /// 追記した台帳の ID。
    pub fn ledger(&self) -> LedgerId {
        self.ledger
    }

    /// 採番した番号。
    pub fn seq(&self) -> LedgerSeq {
        self.seq
    }
}

/// [`LedgerApplicationStore::advance_confirmed_ledger_seq`] の今回の呼び出しの結果（名前は仮称）。
///
/// 確かめた番号の大小や等しさは、過去の一致と区別できない。今回一致したかはこの型だけで判定する。
#[must_use = "only Matched means the ledger number was confirmed this time"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerSeqMatch {
    /// 適用済みの番号が渡した番号と等しく、確かめた番号も渡した番号になった。
    Matched,
    /// 今回は確かめられていない。`confirmed` は操作の後の確かめた番号（未確認は `None`）。
    Unmatched {
        /// 過去に一致した番号。渡した番号と等しくても、今回の一致ではない。
        confirmed: Option<LedgerSeq>,
    },
    /// 渡した台帳の ID が、DB に登録した ID と違う。何も書いていない。
    /// 呼び出し元は、つなぎ先を人が直して起動し直すまで発行を止めたままにする（`D-2026-12-30-4` の (3)(b)）。
    DifferentLedger,
    /// DB に台帳の ID が登録されていない。何も書いていない。登録して一致するまで発行を始めない。
    UnregisteredLedger,
}

/// [`LedgerApplicationStore::register_ledger_id`] の結果（名前は仮称で Claude の案）。
///
/// non_exhaustive を付けない理由: 未登録のときだけ書く 1 操作の結果は「登録されている」「別の ID がある」の 2 つで閉じる。
#[must_use = "DifferentLedger means the ledger was not registered"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerIdRegistration {
    /// 渡した ID が登録されている（今回入れたか、前から同じ値）。
    Registered,
    /// 別の ID が登録されている。書き換えていない。
    DifferentLedger,
}

/// 台帳の ID を照らして適用する操作の誤り（名前は仮称で Claude の案）。
///
/// どれでも、状態・適用済みの番号・確かめた番号・欠番の区分は変わらない。
///
/// 文言は固定の英文で、ID・番号・保存先の内部を含めない。[`std::error::Error::source`] は返さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerApplyError {
    /// 並び・欠番・記録の台帳の ID が、DB に登録した ID と違う。呼び出し元は、つなぎ先を人が直して起動し直すまで
    /// 発行を止めたままにし、運用向けに知らせる（`D-2026-12-30-4` の (3)(b)）。
    DifferentLedger,
    /// DB に台帳の ID が登録されていない。登録して一致するまで発行を始めない。
    UnregisteredLedger,
    /// 保存先の失敗。[`StoreError`] の扱いに従う。
    Store(StoreError),
}

impl std::fmt::Display for LedgerApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DifferentLedger => "ledger does not match the registered ledger",
            Self::UnregisteredLedger => "no ledger is registered",
            Self::Store(_) => "ledger application failed",
        })
    }
}

impl std::error::Error for LedgerApplyError {}

/// 番号の比較に渡す、台帳の ID と最後の番号（名前は仮称で Claude の案）。[`LedgerHead::tip`] で作る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerTip {
    ledger: LedgerId,
    last: LedgerSeq,
}

impl LedgerTip {
    /// crate 内の比較が、登録した ID と照らし終えた番号から作る。
    pub(crate) fn new(ledger: LedgerId, last: LedgerSeq) -> Self {
        Self { ledger, last }
    }

    /// 台帳の ID。
    pub fn ledger(&self) -> LedgerId {
        self.ledger
    }

    /// 最後に追記した番号。
    pub fn last(&self) -> LedgerSeq {
        self.last
    }
}

/// 台帳の記録の種類（列挙子の名前は仮称）。
///
/// 種類は後から足す（`non_exhaustive`）ので、網羅の `match` は外から書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::LedgerEntryKind as K;
/// fn f(k: K) -> u8 {
///     match k {
///         K::CredentialRemoval | K::RecoveryCredentialRemoval | K::PrincipalSuspension => 1,
///         K::PrincipalReactivation | K::PrincipalDeletion | K::SigningKeyRetirement => 1,
///         K::ApiKeyRevocation | K::PrincipalApiKeysRevocation | K::IdentityUnlink => 1,
///         K::TotpRemoval | K::ContactChange | K::ConsentWithdrawal => 1,
///         K::ConnectionDisable | K::ConnectionReenable | K::Mark => 1,
///     }
/// }
/// ```
///
/// `_` の腕があれば書ける。
///
/// ```
/// use fandhe_auth_core::db_contract::LedgerEntryKind as K;
/// fn f(k: K) -> u8 {
///     match k {
///         K::CredentialRemoval | K::RecoveryCredentialRemoval | K::PrincipalSuspension => 1,
///         K::PrincipalReactivation | K::PrincipalDeletion | K::SigningKeyRetirement => 1,
///         K::ApiKeyRevocation | K::PrincipalApiKeysRevocation | K::IdentityUnlink => 1,
///         K::TotpRemoval | K::ContactChange | K::ConsentWithdrawal => 1,
///         K::ConnectionDisable | K::ConnectionReenable | K::Mark => 1,
///         _ => 2,
///     }
/// }
/// assert_eq!(f(K::CredentialRemoval), 1);
/// ```
///
/// 残り（`AUDB-68` の (e) の記録の種類のうち、次はまだ無い）:
///
/// - 直前のクライアントの登録の記録: TODO(#1590)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LedgerEntryKind {
    /// passkey の削除。
    CredentialRemoval,
    /// 復旧での旧い passkey の全削除。
    RecoveryCredentialRemoval,
    /// 本人の停止。
    PrincipalSuspension,
    /// 本人の再開。
    PrincipalReactivation,
    /// 本人の削除。
    PrincipalDeletion,
    /// 署名鍵の退役。
    SigningKeyRetirement,
    /// API Key か PAT の 1 本の失効。
    ApiKeyRevocation,
    /// 復旧・再招待での API Key と PAT のまとめての失効（本人ごとに 1 件）。
    PrincipalApiKeysRevocation,
    /// 外部 Identity の連結の解除。
    IdentityUnlink,
    /// TOTP を外すこと。
    TotpRemoval,
    /// 連絡先の変更。
    ContactChange,
    /// 同意を外すこと。
    ConsentWithdrawal,
    /// 接続の無効化。
    ConnectionDisable,
    /// 接続の再有効化。
    ConnectionReenable,
    /// 印（`AUDB-70`）。本人・資格情報を変えない空の記録で、番号を進めるためだけに追記する。
    Mark,
}

impl LedgerEntryKind {
    /// この種類の記録を、この actor で追記・適用してよいか（`AUDB-68`・`ORST-4`）。
    ///
    /// 状態を変える種類は人（本人・管理者・運用担当）の actor、印（[`Self::Mark`]）は自動の印だけを受ける。
    /// 追記の側と再適用の側の両方がこの判定を使う。
    pub fn accepts_actor(self, actor: Option<&LedgerActor>) -> bool {
        let human = match actor {
            Some(LedgerActor::Principal(_) | LedgerActor::Operator(_)) => true,
            Some(LedgerActor::AutomaticMark | LedgerActor::AutomaticRecord) | None => false,
        };
        match self {
            Self::CredentialRemoval
            | Self::RecoveryCredentialRemoval
            | Self::PrincipalSuspension
            | Self::PrincipalReactivation
            | Self::PrincipalDeletion
            | Self::SigningKeyRetirement
            | Self::ApiKeyRevocation
            | Self::PrincipalApiKeysRevocation
            | Self::IdentityUnlink
            | Self::TotpRemoval
            | Self::ContactChange
            | Self::ConsentWithdrawal
            | Self::ConnectionDisable
            | Self::ConnectionReenable => human,
            Self::Mark => matches!(actor, Some(LedgerActor::AutomaticMark)),
        }
    }

    /// actor を拒むときの誤り。種類が増えたらコンパイルが止まるよう wildcard を置かない。
    fn actor_refusal(self) -> LedgerEntryError {
        match self {
            Self::CredentialRemoval
            | Self::RecoveryCredentialRemoval
            | Self::PrincipalSuspension
            | Self::PrincipalReactivation
            | Self::PrincipalDeletion
            | Self::SigningKeyRetirement
            | Self::ApiKeyRevocation
            | Self::PrincipalApiKeysRevocation
            | Self::IdentityUnlink
            | Self::TotpRemoval
            | Self::ContactChange
            | Self::ConsentWithdrawal
            | Self::ConnectionDisable
            | Self::ConnectionReenable => LedgerEntryError::HumanActorRequired,
            Self::Mark => LedgerEntryError::AutomaticMarkRequired,
        }
    }
}

/// 追記する 1 件。[`NewLedgerEntry::new`] だけで作れ、actor を省けない。
///
/// 欄を直接書いて規則を迂回することはできない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// let id = PrincipalId::new(vec![1]).unwrap();
/// let _ = NewLedgerEntry {
///     change: LedgerChange::principal_deletion(id),
///     actor: LedgerActor::AutomaticMark,
///     at_ms: 0,
///     writer: LedgerWriterId::new([0; 16]),
/// };
/// ```
///
/// actor の無い呼び出しは書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// let change = LedgerChange::principal_deletion(PrincipalId::new(vec![1]).unwrap());
/// let _ = NewLedgerEntry::new(change, 0, LedgerWriterId::new([0; 16]));
/// ```
///
/// actor を渡せば作れる。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// let id = PrincipalId::new(vec![1]).unwrap();
/// let change = LedgerChange::principal_deletion(id.clone());
/// let actor = LedgerActor::Principal(id);
/// let entry = NewLedgerEntry::new(change, actor, 0, LedgerWriterId::new([0; 16])).unwrap();
/// assert_eq!(entry.kind(), LedgerEntryKind::PrincipalDeletion);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLedgerEntry {
    change: LedgerChange,
    actor: LedgerActor,
    at_ms: i64,
    writer: LedgerWriterId,
}

impl NewLedgerEntry {
    /// 変更・actor・操作の時刻（ミリ秒）・書き手の ID から作る。
    ///
    /// [`LedgerEntryKind::accepts_actor`] を満たさなければ、印は
    /// [`LedgerEntryError::AutomaticMarkRequired`]、ほかは [`LedgerEntryError::HumanActorRequired`]。
    pub fn new(
        change: LedgerChange,
        actor: LedgerActor,
        at_ms: i64,
        writer: LedgerWriterId,
    ) -> Result<Self, LedgerEntryError> {
        if !change.kind().accepts_actor(Some(&actor)) {
            return Err(change.kind().actor_refusal());
        }
        Ok(Self {
            change,
            actor,
            at_ms,
            writer,
        })
    }

    /// 記録の種類。
    pub fn kind(&self) -> LedgerEntryKind {
        self.change.kind()
    }

    /// 対象。
    pub fn target(&self) -> &LedgerTarget {
        self.change.target()
    }

    /// actor。
    pub fn actor(&self) -> &LedgerActor {
        &self.actor
    }

    /// 操作の時刻（ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }

    /// 書いたサービスの起動ごとの ID。
    pub fn writer(&self) -> LedgerWriterId {
        self.writer
    }
}

/// 台帳から読み戻した 1 件。保存された行を検査せずに表す。
///
/// 契約を通らずに足された行（actor なし・自動の actor・書き手の ID なし）も表せる。
/// 再適用が適用しないのは、[`LedgerEntryKind::accepts_actor`] を満たさない行（`ORST-13`）。
/// 書き手の ID が無いことは、ここでは適用しない条件にしない。書き手の ID は自動で再開してよいかの判定
/// （`D-2026-12-12-17`）で扱う。TODO(#2128)
/// 読む実装の義務: 知らない種別の actor を人の actor に写さない。読めない行は黙って落とさず `Err` にする。
/// 通常の操作に記録を渡すときは、台帳に書いた書き手の ID をそのまま渡す（省かない・差し替えない）。
///
/// 記録は、入っている台帳の ID（[`Self::ledger`]）を持つ。印の適用と記録を添えた操作は、この ID を DB に登録した ID と
/// 照らす。呼び出し元の義務: ID は記録を追記した・読んだ台帳の値にする。DB から読んだ登録 ID を付け直さない
/// （必ず一致し、照合にならない）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRecord {
    ledger: LedgerId,
    seq: LedgerSeq,
    change: LedgerChange,
    actor: Option<LedgerActor>,
    at_ms: i64,
    writer: Option<LedgerWriterId>,
}

impl LedgerRecord {
    /// 保存された値から作る。検査はしない。`ledger` は読んだ台帳の ID。
    pub fn new(
        ledger: LedgerId,
        seq: LedgerSeq,
        change: LedgerChange,
        actor: Option<LedgerActor>,
        at_ms: i64,
        writer: Option<LedgerWriterId>,
    ) -> Self {
        Self {
            ledger,
            seq,
            change,
            actor,
            at_ms,
            writer,
        }
    }

    /// 追記の結果と、追記に渡した記録の組から作る。内容・actor・時刻・書き手の ID は `entry` の値になる。
    pub fn from_entry(receipt: LedgerReceipt, entry: &NewLedgerEntry) -> Self {
        Self {
            ledger: receipt.ledger,
            seq: receipt.seq,
            change: entry.change.clone(),
            actor: Some(entry.actor.clone()),
            at_ms: entry.at_ms,
            writer: Some(entry.writer),
        }
    }

    /// 記録が入っている台帳の ID。
    pub fn ledger(&self) -> LedgerId {
        self.ledger
    }

    /// 変更（種類と対象）。
    pub fn change(&self) -> &LedgerChange {
        &self.change
    }

    /// 採番された番号。
    pub fn seq(&self) -> LedgerSeq {
        self.seq
    }

    /// 記録の種類。
    pub fn kind(&self) -> LedgerEntryKind {
        self.change.kind()
    }

    /// 対象。
    pub fn target(&self) -> &LedgerTarget {
        self.change.target()
    }

    /// actor。保存された行に無ければ `None`。
    pub fn actor(&self) -> Option<&LedgerActor> {
        self.actor.as_ref()
    }

    /// 操作の時刻（ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }

    /// 書いたサービスの起動ごとの ID。保存された行に無ければ `None`。
    pub fn writer(&self) -> Option<LedgerWriterId> {
        self.writer
    }
}

/// 再適用に渡す、読み始めの位置（`after`）と記録の並び。台帳を読んで作る。空の並びは可。
///
/// [`TombstoneLedger`] の読み取りからだけ作れる。呼び出し元は記録を抜いた並びを直接は作れず、正しく読んだ
/// 欠番（`D-2026-10-30-3`）はそのまま入る。限界:
/// - `TombstoneLedger` を自作するか本物を包んで記録を落とす形は、型では防げない。
/// - 読んだ台帳の ID（[`Self::ledger`]）を持ち、適用の DB が登録した ID と照らす。ID が同じ古い写しは分からない。
///   呼び出し元は、適用先の DB と組の台帳から読む。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// let _ = LedgerReapplyBatch::new(None, Vec::new());
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// let _ = LedgerReapplyBatch { ledger: LedgerId::new([0; 16]), after: None, records: Vec::new() };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerReapplyBatch {
    ledger: LedgerId,
    after: Option<LedgerSeq>,
    records: Vec<LedgerRecord>,
}

impl LedgerReapplyBatch {
    /// `after` の後を 1 回だけ読む（最大 `limit` 件。`None` は先頭から）。
    ///
    /// `limit` で切れると後ろの記録が残る。この並びを適用しても、台帳の最後まで済んだことにはならない。
    ///
    /// - エラー: 読み取りの失敗は [`LedgerEvidenceError::Read`]。並びが狭義の昇順でない、`after` 以下の番号がある、
    ///   `limit` を超える、のどれかは [`LedgerEvidenceError::InconsistentRead`]。`Err` は空の並びと扱わない。
    pub async fn from_ledger(
        ledger: &impl TombstoneLedger,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Self, LedgerEvidenceError> {
        let read = read_page(ledger, after, limit).await?;
        Ok(Self {
            ledger: read.ledger(),
            after,
            records: read.into_records(),
        })
    }

    /// 初めに [`TombstoneLedger::ledger_head`] を 1 回読み、`after` の後をその番号まで `page` 件ずつ読んで
    /// 1 つの並びにする（並びの `after` は渡した値のまま。`D-2026-12-30-1` の (3)(g)）。
    ///
    /// - 読み始めた後の追記は入らないので、追記が続いていても読み終わる。残り全部はメモリに持つ。
    /// - `after` が最後の番号と同じなら、記録を 1 件も読まずに空の並び。欠番は許す（`D-2026-10-30-3`）。
    /// - 呼び出し元の義務: `ledger` は台帳の主の保存先から読むものを渡す
    ///   （[`LedgerApplicationStore::advance_confirmed_ledger_seq`] の前提と同じ趣旨）。
    /// - `Ok` は台帳の最後まで済んだことを示さない。読み始めた後の追記は並びに入らない。
    /// - 呼び出し元の義務: 発行を再開する前に、台帳の最後の番号を読み直して適用済みの番号と比べ、
    ///   進んでいれば続きを読んで適用する（続きの適用にも、再適用の前提が同じく掛かる）。読めない・
    ///   適用済みより小さいときは再開しない。
    /// - エラー: [`Self::from_ledger`] と同じ。加えて、最後の番号の記録に届く前に記録が尽きる・最後の番号の
    ///   記録が無く後ろに記録がある・最後の番号が `after` より前（空の台帳で `after` がある場合を含む）は
    ///   [`LedgerEvidenceError::InconsistentRead`]（`after` より前を拒むのは Claude の読み）。
    ///   途中の誤りでは部分の並びを返さない。
    /// - 読んだページに初めの番号より後の記録があれば、先頭をもう 1 回だけ読み、見えた番号より小さければ
    ///   [`LedgerEvidenceError::InconsistentRead`]。終わりの番号は初めに読んだまま（Claude の案）。
    /// - 全ページの台帳の ID が先頭の読みと違えば [`LedgerEvidenceError::InconsistentRead`]（Claude の案）。
    /// - 限界: 最後の番号を実際より小さく返す台帳（遅れた読み取り先など）で、後ろの記録がページに入らなければ
    ///   （`after` が同じ番号の場合を含む）、その番号で終わり `Ok` を返す。同じ番号を使う比較も
    ///   [`LedgerSeqMatch::Matched`] になりうる。
    /// - 並びは台帳の ID を持ち、[`LedgerApplicationStore::reapply_ledger_records`] が登録した ID と照らす。
    ///   同じ台帳の古い写しは ID が同じなので、ID では分からない。
    pub async fn rest_from_ledger(
        ledger: &impl TombstoneLedger,
        after: Option<LedgerSeq>,
        page: NonZeroU32,
    ) -> Result<Self, LedgerEvidenceError> {
        let head = ledger
            .ledger_head()
            .await
            .map_err(LedgerEvidenceError::Read)?;
        let (id, last) = (head.ledger(), head.last());
        let mut records: Vec<LedgerRecord> = Vec::new();
        if last == after {
            return Ok(Self {
                ledger: id,
                after,
                records,
            });
        }
        // `None` はどの番号よりも小さいので、空の台帳と `after` の組もここで拒む。
        let Some(last) = last.filter(|_| last > after) else {
            return Err(LedgerEvidenceError::InconsistentRead);
        };
        let mut from = after;
        let seen = loop {
            let read = read_page(ledger, from, page).await?;
            let end = read.records().last().map(LedgerRecord::seq);
            let Some(end) = end.filter(|_| read.ledger() == id) else {
                return Err(LedgerEvidenceError::InconsistentRead);
            };
            let read = read.into_records().into_iter();
            records.extend(read.take_while(|r| r.seq() <= last));
            if end >= last {
                break end;
            }
            from = Some(end);
        };
        if records.last().map(LedgerRecord::seq) != Some(last) {
            return Err(LedgerEvidenceError::InconsistentRead);
        }
        if seen > last {
            let again = ledger
                .ledger_head()
                .await
                .map_err(LedgerEvidenceError::Read)?;
            if again.ledger() != id || again.last() < Some(seen) {
                return Err(LedgerEvidenceError::InconsistentRead);
            }
        }
        Ok(Self {
            ledger: id,
            after,
            records,
        })
    }

    /// 読んだ台帳の ID。
    pub fn ledger(&self) -> LedgerId {
        self.ledger
    }

    /// 読み始めの位置。
    pub fn after(&self) -> Option<LedgerSeq> {
        self.after
    }

    /// 記録の並び。
    pub fn records(&self) -> &[LedgerRecord] {
        &self.records
    }
}

/// 再適用の結果。
///
/// 接続の 2 つの一覧（ORST-4。名前は仮称）。義務の置き方は Claude の案。
///
/// - 実装の義務: 並びに [`LedgerEntryKind::accepts_actor`] を満たす接続の記録があれば、適用済みで今回は
///   適用しなかった記録の接続も含め、適用後の状態でどちらか一方の一覧に必ず入れる。
/// - 呼び出し元の義務: 一覧の接続の処理を行い、無効にし直す処理が済むまで発行を再開しない（`D-2026-12-12-17`）。
/// - 呼び出し元の義務: 一覧に入るのは並びに含まれる接続だけ。並びを分けて呼ぶなら一覧を積み上げ、同じ接続は
///   後の結果で置き換える。
/// - 呼び出し元の義務: 有効に戻す処理は、最後の並びまで積み上げた後に行う。ページごとに処理すると、後ろのページで
///   無効にされる接続が一時的に有効へ戻る。
/// - 呼び出し元の義務: 処理が済む前に中断したら、[`LedgerApplicationStore::applied_ledger_seq`] からではなく、
///   未処理の接続の記録より前の `after`（分からなければ `None`）から読み直して適用し直す。
/// - この結果は、渡した並びの適用を表し、台帳の最後まで済んだことを示さない（並びを読み始めた後の追記は
///   入らない）。
/// - 呼び出し元の義務: 発行を再開する前に、台帳の主の保存先から [`TombstoneLedger::ledger_head`] を
///   読み直して適用済みの番号と比べ、進んでいれば続きを読んで適用する（続きの適用にも、再適用の前提が
///   同じく掛かる）。読めない・適用済みより小さいときは再開しない。
///
/// 番号が止まった場合（[`Self::halted_at_skipped`] が `Some`）。置き方は Claude の案。
///
/// - 呼び出し元の義務: 止まっている間は再適用が終わったと扱わず、発行を再開しない。
/// - 呼び出し元の義務: 残りは、適用済みの番号を `after` にした残り全部を 1 回の並びで渡す。
///   ページ送りだけでは、同じページが返り続けて進まず、次のページの位置を `after` にすると
///   [`LedgerApplicationStore::reapply_ledger_records`] が `Err` を返すので、ページの外の失効・停止・削除が適用されない。
///   [`LedgerReapplyBatch::rest_from_ledger`] に適用済みの番号を渡すと、初めに読んだ最後の番号までの
///   並びになる（読み始めた後の追記は入らない）。
/// - 残り全部を渡しても番号は飛ばした記録を越えず、止まった状態のまま残る。解き方は未決（決める人は利用者）。TODO(#2132)
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "halted_at_skipped() が Some の間は再適用が終わっていない"]
pub struct LedgerReapplyReport {
    applied_seq: Option<LedgerSeq>,
    skipped_without_actor: Vec<LedgerSeq>,
    connections_to_disable: Vec<ConnectionId>,
    connections_to_reenable: Vec<ConnectionId>,
}

impl LedgerReapplyReport {
    /// 適用済みの番号と、[`LedgerEntryKind::accepts_actor`] を満たさず適用しなかった番号から作る（実装する側が使う）。
    pub fn new(applied_seq: Option<LedgerSeq>, skipped_without_actor: Vec<LedgerSeq>) -> Self {
        Self {
            applied_seq,
            skipped_without_actor,
            connections_to_disable: Vec::new(),
            connections_to_reenable: Vec::new(),
        }
    }

    /// 接続の 2 つの一覧を持たせる（実装する側が使う。[`Self::new`] では空）。
    pub fn with_connection_changes(
        mut self,
        to_disable: Vec<ConnectionId>,
        to_reenable: Vec<ConnectionId>,
    ) -> Self {
        self.connections_to_disable = to_disable;
        self.connections_to_reenable = to_reenable;
        self
    }

    /// 再適用の後に無効のままの接続（無効にし直す）。
    pub fn connections_to_disable(&self) -> &[ConnectionId] {
        &self.connections_to_disable
    }

    /// 再適用の後に有効な接続（有効に戻す）。
    pub fn connections_to_reenable(&self) -> &[ConnectionId] {
        &self.connections_to_reenable
    }

    /// 再適用の後の適用済みの番号（[`LedgerApplicationStore::applied_ledger_seq`] と同じ意味）。
    pub fn applied_seq(&self) -> Option<LedgerSeq> {
        self.applied_seq
    }

    /// [`LedgerEntryKind::accepts_actor`] を満たさず適用しなかった記録の番号
    /// （状態を変える種類では actor なし・自動の actor、印では自動の印でないもの）。
    pub fn skipped_without_actor(&self) -> &[LedgerSeq] {
        &self.skipped_without_actor
    }

    /// 適用済みの番号が、適用しなかった記録の手前で止まっていれば、その記録の番号。
    ///
    /// 適用済みの番号より大きい [`Self::skipped_without_actor`] の最小の番号で、残りの記録があるかもしれないことを示す
    /// （並びの外は見ていない）。呼び出し元の義務は型の説明。`None` は、この並びで止まらなかったことだけを示し、
    /// 台帳を最後まで適用したことは示さない。
    pub fn halted_at_skipped(&self) -> Option<LedgerSeq> {
        let applied = self.applied_seq;
        self.skipped_without_actor
            .iter()
            .copied()
            .filter(|&seq| Some(seq) > applied)
            .min()
    }
}

/// 台帳の先頭の 1 回の読み（台帳の ID と最後に追記した番号。名前は仮称で Claude の案）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerHead {
    ledger: LedgerId,
    last: Option<LedgerSeq>,
}

impl LedgerHead {
    /// 同じ 1 回の読みで得た ID と番号から作る（台帳を実装する側が使う）。空の台帳は `last` が `None`。
    pub fn new(ledger: LedgerId, last: Option<LedgerSeq>) -> Self {
        Self { ledger, last }
    }

    /// 台帳の ID。
    pub fn ledger(&self) -> LedgerId {
        self.ledger
    }

    /// 最後に追記した番号。空なら `None`。
    pub fn last(&self) -> Option<LedgerSeq> {
        self.last
    }

    /// 番号の比較に渡す組。台帳が空なら `None`。
    pub fn tip(&self) -> Option<LedgerTip> {
        self.last.map(|last| LedgerTip {
            ledger: self.ledger,
            last,
        })
    }
}

/// 記録の 1 回の読み（台帳の ID と記録。名前は仮称で Claude の案）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerPage {
    ledger: LedgerId,
    records: Vec<LedgerRecord>,
}

impl LedgerPage {
    /// 同じ 1 回の読みで得た ID と記録から作る（台帳を実装する側が使う）。
    pub fn new(ledger: LedgerId, records: Vec<LedgerRecord>) -> Self {
        Self { ledger, records }
    }

    /// 台帳の ID。
    pub fn ledger(&self) -> LedgerId {
        self.ledger
    }

    /// 記録の並び。
    pub fn records(&self) -> &[LedgerRecord] {
        &self.records
    }

    /// 記録の並びを取り出す。
    pub fn into_records(self) -> Vec<LedgerRecord> {
        self.records
    }
}

/// 業務の DB の外の、追記だけの台帳（仮称。AUDB-68）。
///
/// 台帳へ書く口は [`TombstoneLedger::append_ledger_entry`] の 1 つだけで、更新・削除は置かない。
/// 型は原子性と順序を縛れない。実装（組込み先）と呼び出し元の義務で、契約テストで確かめる。
/// 本番の保存先は `TASK-559` で扱う。ローカルのディレクトリの開発用の実装を本番に使わない。
///
/// 台帳の ID（[`LedgerId`]。Claude の案。#8234）の実装の義務:
///
/// - ID は台帳を作るときに 1 回だけ作り、台帳に保存して変えない。ID の無い台帳の読みは `Err`。
/// - [`Self::ledger_head`] と [`Self::read_ledger_records_after`] は、ID と番号・記録を同じ保存先の
///   1 回の読みで返す。起動時などに控えた値を返さない。
/// - [`Self::append_ledger_entry`] は、採番した番号と、追記した台帳の ID を同じ 1 回の操作で返す
///   （[`LedgerReceipt`]）。[`Self::read_ledger_records_after`] の各記録の ID は、ページの ID と同じにする。
/// - DB の側（[`LedgerApplicationStore`]）は、再適用・欠番の記録・番号の比較・印の適用・記録を添えた通常の操作で、
///   この ID を登録した ID と照らす。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// use std::future::{ready, Future};
/// use std::num::NonZeroU32;
/// struct Unit;
/// impl TombstoneLedger for Unit {
///     fn append_ledger_entry(&self, _: &NewLedgerEntry) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn read_ledger_records_after(&self, _: Option<LedgerSeq>, _: NonZeroU32) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_ledger<T: TombstoneLedger>() {}
/// assert_ledger::<Unit>();
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::TombstoneLedger;
/// struct Unit;
/// impl TombstoneLedger for Unit {}
/// ```
pub trait TombstoneLedger: Send + Sync {
    /// 1 件を採番して追記し、台帳の ID と採番した番号を返す。
    ///
    /// - ID は追記した台帳に保存した値で、追記と同じ操作で得る。控えた値・別の読みの値を返さない。ID の無い台帳は
    ///   追記せず `Err`。
    /// - 採番と追記は保存先の 1 つの原子的な操作。番号は単調に増えて重複せず、追記済みの記録は変えない（AUDB-2）。
    /// - 欠番は許す（`D-2026-10-30-3`。`Q-2026-10-30-21`）。
    /// - 保存先の形は `docs/records/` の TASK-27 の確かめの記録の「利用者の決定」と `D-2026-12-24-1` の (3)(f) を参照。
    /// - 呼び出し元は `Ok` を得てから DB を更新し、`Err` なら DB を更新せず失敗を返す（ORST-9）。
    /// - `Unknown` は書けたと読まず、そのまま繰り返さない（AUDB-28）。
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send;

    /// 台帳の ID と最後に追記した番号（読み取りだけ）。空なら番号は `None`。失敗を `None` に倒さない。
    ///
    /// 返す番号は、[`Self::read_ledger_records_after`] で読める記録の番号にする
    /// （[`LedgerReapplyBatch::rest_from_ledger`] はこの番号の記録まで読み、届かなければ誤りにする）。
    /// 記録の読みが返した番号より小さい番号を、後の [`Self::ledger_head`] が返さない。
    ///
    /// - 実装の義務: この読みより前に `Ok` を返した追記の番号より小さい値を返さない。守らない台帳では、
    ///   [`LedgerReapplyBatch::rest_from_ledger`] が後ろの記録を落とし、番号の比較も一致になりうる。
    ///
    /// 限界: この番号を渡して得る [`LedgerSeqMatch::Matched`] は番号の一致だけで、中身の一致を示さない。
    /// 台帳が巻き戻った後に別の記録で同じ番号まで追い付いた場合と、別の台帳をつないだ場合は区別できない。
    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send;

    /// `after` より後の記録を番号の昇順で最大 `limit` 件返す（読み取りだけ。`None` は先頭から）。
    ///
    /// - `after` の直後の記録から、番号の小さい順に、ある記録を抜かさずに返す。`limit` で切れるのは後ろだけ。
    /// - 返した最大の番号以下に、後から記録が増えない。
    /// - [`super::LedgerGaps::from_ledger`] の欠番の確定と、[`LedgerReapplyBatch`] の再適用の並びは、上の 2 つに依存する。
    /// - 失敗を空の並びに倒さず `Err` を返す。
    fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send;
}

/// 業務の DB の側の、台帳の適用の契約（仮称。AUDB-68・AUDB-70）。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// use std::future::{ready, Future};
/// struct Unit;
/// impl LedgerApplicationStore for Unit {
///     fn register_ledger_id(&self, _: LedgerId) -> impl Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn registered_ledger_id(&self) -> impl Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn settle_ledger_gaps(&self, _: &LedgerGapSettlement) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
///         ready(Err(LedgerApplyError::UnregisteredLedger))
///     }
///     fn applied_ledger_seq(&self) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn reapply_ledger_records(&self, _: &LedgerReapplyBatch) -> impl Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send {
///         ready(Err(LedgerApplyError::UnregisteredLedger))
///     }
///     fn apply_ledger_mark(&self, _: &LedgerRecord) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
///         ready(Err(LedgerApplyError::UnregisteredLedger))
///     }
///     fn confirmed_ledger_seq(&self) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn advance_confirmed_ledger_seq(&self, _: LedgerTip) -> impl Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_store<T: LedgerApplicationStore>() {}
/// assert_store::<Unit>();
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::LedgerApplicationStore;
/// struct Unit;
/// impl LedgerApplicationStore for Unit {}
/// ```
///
/// 実装の義務（`D-2026-12-12-17`）: 適用した番号を 1 件ずつ記録し、番号の更新と同じトランザクションで書く。
/// 書き手の ID があれば添える。
///
/// 通常の操作に渡す記録には、台帳に書いた書き手の ID をそのまま渡す。記録済みの番号と書き手の ID が食い違うと
/// `Unknown` にする実装（PostgreSQL の参照実装）では、その番号を含む並びは全体が毎回 `Unknown` になり、
/// 自動では解消しない。起きるのは、台帳と DB が本当に食い違う場合と、組込み先が書き手の ID を省いた記録を
/// 通常の操作に渡し、後で ID のある台帳の行を再適用した場合。解き方は未決。TODO(#8325)・TODO(#2128)
///
/// 通常の操作は、記録を添えた操作（[`super::CredentialRevocation::with_ledger_entry`]・
/// [`super::RecoveryCompletion::with_ledger_records`]・[`super::PrincipalSuspension::with_ledger_entry`]・
/// [`super::PrincipalResumption::with_ledger_entry`]・[`super::PrincipalDeletion::with_ledger_entry`]）で、
/// 状態の更新と同じトランザクションで番号を進める。
///
/// 台帳の ID の照合（`D-2026-12-30-4`・`D-2026-12-30-6`。名前と形は Claude の案）:
///
/// - ID の登録は [`Self::register_ledger_id`] を運用担当（人）が運用の手順で 1 回呼ぶ。本体は呼ばない。
///   AI・自動処理が登録する経路を作らない。登録した ID を書き換える操作は置かない。
/// - [`Self::reapply_ledger_records`]・[`Self::settle_ledger_gaps`]・[`Self::advance_confirmed_ledger_seq`] は、
///   番号を進めるのと同じトランザクションの中で、何も書く前に、渡された値の台帳の ID を登録した ID と
///   照らす（登録した ID は書き換えないので、読んだ値は変わらない）。違う場合と未登録の場合は、
///   空の並び・欠番でも拒み、何も変えない。
/// - [`Self::apply_ledger_mark`] と記録を添えた操作（削除・復旧の完了）も、記録の台帳の ID（[`LedgerRecord::ledger`]）を
///   同じトランザクションの中で、何も書く前に照らす。適用済みの番号の記録でも省かない。記録が 0 件の復旧の
///   完了は照らさない。
/// - 台帳の ID を登録した DB では、記録を示さない削除・復旧の完了を拒む（`D-2026-12-31-2` の (3)(a)）。
///   未登録の DB では防げない。
/// - core の台帳先行の入口は、追記の前にも照らす（違う・未登録・読めないなら追記しない）。DB の側の照合は省かない。
///   読みと追記の間に台帳か DB が入れ替わると、台帳に記録が残りうる。
/// - ID の照合は、番号の比較や復元の検知と再開の条件の代わりにならない。同じ台帳の古い写し・複製は
///   ID が同じになる。
/// - 限界: ID の照合が入っても、不一致を見つけた後に発行を止める経路はまだ無い。
///
/// 組込み先がコードで確かめること（契約テストでは見つけられない）:
///
/// - 台帳の ID を、起動時に控えて返さない。
/// - 台帳の ID と記録（または番号）を、別々の 2 回の読みで取らない。
/// - 台帳の ID を、接続の設定や環境変数から返さない（`factory` が 2 つの台帳に別の設定を渡すと合格する）。
/// - 台帳の ID を、接続先（ホスト名や DB 名）から計算しない。
/// - 台帳の ID を、同じプロセスの中だけで覚えない。
/// - 記録を示さない削除・復旧の完了で、登録した ID を読めないとき（行の欠け・表が無い・接続の失敗）に、
///   未登録とみなして通さない。書き込みと別のトランザクションで読んだ ID や、覚えた ID で決めない。
///   契約テストが見るのは、準備の口が起こす 1 通りの読めなさだけ。
pub trait LedgerApplicationStore: Send + Sync {
    /// 台帳の ID を DB に登録する（運用の手順で人が呼ぶ。本体は呼ばない）。
    ///
    /// - 未登録なら入れて [`LedgerIdRegistration::Registered`]。同じ値でも `Registered`。
    /// - 別の値があれば書き換えず [`LedgerIdRegistration::DifferentLedger`]。
    /// - 未登録のときだけ書く 1 つの原子的な操作にする（同じ値は書き換えずに成功。`AUDB-2`）。違う値の並行した登録で、
    ///   `Registered` になるのは 1 つだけ。
    /// - 登録先の行が無い・壊れている場合は `Err`（未登録と読まない）。
    /// - 呼び出し元の義務: 登録する値は、この DB と組の台帳から [`TombstoneLedger::ledger_head`] で読む。
    ///   誤った台帳を登録しない確かめ方は、運用の手順で決める。
    /// - 登録の前と、登録と重なった記録なしの削除・復旧の完了は、台帳に残らず、復元で失効が消えうる。この 2 つの操作を
    ///   止めてから登録する（Claude の案）。
    fn register_ledger_id(
        &self,
        id: LedgerId,
    ) -> impl Future<Output = Result<LedgerIdRegistration, StoreError>> + Send;

    /// 登録した台帳の ID。未登録は `Ok(None)`。読めない・行の欠けは `None` に倒さず `Err`。
    fn registered_ledger_id(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerId>, StoreError>> + Send;

    /// そこまでの全部が適用済みの最後の番号（単なる最大ではない）。減らない。失敗を `None` に倒さない。
    /// 確定した欠番（[`Self::settle_ledger_gaps`]）も済みに数える。
    ///
    /// 未決（決める人は利用者）: [`LedgerEntryKind::accepts_actor`] を満たさない記録を越えて進めるか。AUDB-70 の案（Claude の案）は、
    /// 警報の後に「適用しない」と記録して済みと数え、越えて進める。そう記録する操作はまだ無い。TODO(#8184)
    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send;

    /// 台帳の記録を DB に適用する。本人確認・復旧・権限は判断しない（ORST-13）。
    ///
    /// - 適用と同じトランザクションで、適用済みの番号が [`LedgerReapplyBatch::after`] 以上であることを確かめる
    ///   （`None` は最小）。満たさなければ何も適用せず、番号も進めず、`Err` を返す（fail-closed。DB が `after` より
    ///   前に戻ると、間の失効・削除が抜けるため）。今の誤りの値は [`StoreError::Unknown`]。
    ///   専用の拒否の種類を足すかは未決（決める人は利用者）。TODO(#8325)
    ///   `Err` の後にそのまま自動で再適用せず、下の判定の前提からやり直す（Claude の案）。
    ///   [`StoreError::Retryable`] だけは別で、全体が巻き戻っているので、同じ `batch` を最初から上限つきで
    ///   呼び直してよい。尽きたら失敗として扱い、発行を再開しない（Claude の案）。
    /// - DB の更新と適用済みの番号の更新は 1 つのトランザクション（AUDB-68）。冪等で、同時に流しても二重に適用しない。
    /// - 同じ対象の状態は番号が最大の記録に合わせ、削除は戻さない。より新しい番号が適用済みなら状態を戻さない（ORST-5）。
    /// - 失効・退役の時刻（`D-2026-12-31-3` の (3)(r)・(4)(o)）: 再適用で初めて失効・退役させた passkey・署名鍵の時刻は、
    ///   その記録の `LedgerRecord::at_ms` に等しくする（適用した時刻を書かず、丸めない）。同じ対象の、番号が後の記録や
    ///   渡し直しで、最初の時刻を動かさない（後の記録の `at_ms` の方が小さいときも）。通常の操作で既に失効・退役済みなら、
    ///   その時刻を動かさない。
    ///   同じ対象の記録が番号の順に届かないときに、どの記録の時刻にするかは未定（決める人は利用者）。
    /// - 停止・削除は、状態を変えないときも、その番号までの API Key の失効を残し、番号を減らさない（`ORST-5`・`ORST-4`・`D-2026-12-23-4`）。
    /// - 停止・削除の記録を適用するときは、同じトランザクションで、その本人が発行した未消費の招待を使えなくする
    ///   （[`super::InvitationStore::redeem_invitation`]）。より新しい番号が適用済みで状態を変えないときも、
    ///   停止と再開を 1 回の並びで受けて最終の状態だけを書くときも省かない。適用済みの番号の記録を渡し直したときは、
    ///   招待を変えない（復帰の後に出した招待を使えるままにする）。満たさないうちは、`Ok` を理由に招待の受付・発行・取り消しを
    ///   再開しない。再適用が済むまでも同じ。契約テストは `fandhe-auth-db-tests` の `ledger_invitations` の表が見る。
    ///   表は操作を順に呼ぶので、招待を使えなくすることが再適用と同じトランザクションか、招待の消費と再適用の同時、
    ///   途中で失敗した再適用は見ない。この 3 点は実装の側で試験する。
    ///   再開より後に届いた古い停止を初めて適用するとき、再開の後に出した招待まで使えなくすることは許す（求めない。
    ///   参照実装は使えなくする。安全側の代償で、Claude の案）。
    /// - 停止・削除の記録の適用で使えなくするものには、その本人が発行した未消費の再招待も含める
    ///   （[`super::InvitationStore::redeem_reinvitation`]）。条件と、満たさないうちの扱いは招待と同じ。
    ///   契約テストの表は無い。
    /// - 適用してよいかは [`LedgerEntryKind::accepts_actor`] で判定する。満たさない記録（状態を変える種類では actor
    ///   なし・自動の actor、印では自動の印でないもの）はどれも適用せず（`ORST-13`・`AUDB-68`）、番号を [`LedgerReapplyReport::skipped_without_actor`]
    ///   で返す。自動の actor の番号もこの結果に含めるのは Claude の読み（`ORST-13` の結果の文言は「actor のない記録」）。
    ///   再適用はその番号を越えて適用済みの番号を進めない。警報の後に越えるかは未決
    ///   （[`LedgerApplicationStore::applied_ledger_seq`]）。TODO(#2132)
    ///   番号が止まったことは [`LedgerReapplyReport::halted_at_skipped`] で分かる。止まっている間、呼び出し元は
    ///   再適用が終わったと扱わず、発行を再開せず、残り全部を 1 回の並びで渡す（[`LedgerReapplyReport`]）。
    /// - 接続の状態を同じトランザクションで更新できない実装は、その記録を適用済みと数えない。
    ///   適用先の無い種類の記録も同じで、済みにしない。
    /// - 印（[`LedgerEntryKind::accepts_actor`] を満たすもの）は、状態を変えず、番号を適用済みと記録する
    ///   （`AUDB-70`）。並びを失敗にしない。満たさない印は上の飛ばす規則に従う。
    /// - 飛ばした記録で止まらなければ、並びの先に記録済みの番号が続く所まで進める。並びの先では、
    ///   記録の無い番号（未適用・飛ばした記録・済みと記録していない欠番）は、どれも越えない。
    ///   欠番と記録した番号に適用すべき記録が並びにあれば、全体を `Err` にする（[`Self::settle_ledger_gaps`]）。
    /// - 接続の記録を含む並びの結果と、呼び出し元の扱いの義務は [`LedgerReapplyReport`]。
    /// - 台帳が受ける ID は、必ず適用できるようにする（長さ・NUL を理由に並びを止めない）。
    /// - 呼び出し元の義務（`ORST-5`・`ORST-7`・`AUDB-68` の当てはめで、新しい決定ではない）: 適用した状態（停止・削除・
    ///   API Key の失効・連絡先・接続・退役した `kid`）は、認証・発行・鍵の登録と切替が拒否の条件として読む。
    ///   読む経路が無い種類があるうちは、`Ok` を理由に発行を再開しない。
    /// - 同じく当てはめ（`AUDB-47`・`LIFE-32`・`SESS-33`）: 本操作は、停止・削除・passkey の削除（復旧での全削除を含む）の
    ///   適用で、既存のセッション・refresh・エージェントの登録を失効させることを定めていない（未決。TODO(#8324)）。
    ///   それらが使えるまま残るうちは、`Ok` を理由に発行を再開しない。
    /// - [`LedgerReapplyBatch::ledger`] が登録した ID と違えば [`LedgerApplyError::DifferentLedger`]、未登録なら
    ///   [`LedgerApplyError::UnregisteredLedger`]。適用と同じトランザクションで、何も書く前に照らす。
    /// - 前提: `batch` は [`LedgerReapplyBatch`] の作り方が、台帳の読み取りを抜かさず持つことを保つ。
    ///   実装は途中と先頭の抜けを検出できない。呼び出し元の義務は、この DB と組の台帳から作ることと、
    ///   適用済みの番号かそれより前を `after` にすること。
    /// - 前提: 呼び出し元は、復元か書き込みの失敗かの判定の結果か、運用担当の記録を DB の外に固定するまで本操作を呼ばない
    ///   （手動でも自動でも。ORST-13・AUDB-70）。先に番号が進むと見分ける手掛かりが消え、古い許可が残ったまま発行が再開しうる。
    /// - 確かめた番号（[`LedgerApplicationStore::confirmed_ledger_seq`]）は進めない。
    /// - 未決（決める人は利用者）: 業務側の記録を同じ単位で残す形（[`super::Recorded`] で受けるか。HOST-11）。
    fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send;

    /// 台帳に追記した印 1 件を、DB に適用済みとして記録する（`AUDB-70`。名前は仮称）。
    ///
    /// - 前提（呼び出し元の義務）: 渡すのは台帳がその番号で追記した記録。番号の違う印を渡すと、その番号の記録が適用されなくなる。
    /// - 受けるのは種類が印で [`LedgerEntryKind::accepts_actor`] を満たす記録だけ。ほかは何も書かず `Err`。
    /// - 本人・資格情報・鍵・接続の状態は変えない。
    /// - 番号の記録と適用済みの番号の更新は 1 つのトランザクション。番号は続けて済んでいる所まで進め、
    ///   未適用の記録も済みと記録していない欠番も越えず、減らさない。同じ記録を 2 回渡しても結果は同じ。
    /// - 記録済みの番号と書き手の ID が違えば、何も書かず `Err`。
    /// - 済んだ番号の記録（番号と書き手）も消さない。
    /// - 番号の行をロックしてから適用済みの記録を読み直して進める（または、並行して確定した分を
    ///   取りこぼさない同じ強さの方法）。
    /// - `Ok` は適用済みの番号がこの記録の番号に達したことを示さない。達したかは
    ///   [`LedgerApplicationStore::applied_ledger_seq`] で見る。
    /// - 確かめた番号（[`LedgerApplicationStore::confirmed_ledger_seq`]）は進めない。
    /// - [`LedgerRecord::ledger`] が登録した ID と違えば [`LedgerApplyError::DifferentLedger`]、未登録なら
    ///   [`LedgerApplyError::UnregisteredLedger`]。番号を記録するのと同じトランザクションで、何も書く前に照らす
    ///   （済んだ番号でも照らす）。登録した ID を読めなければ [`LedgerApplyError::Store`] で、何も書かない。
    fn apply_ledger_mark(
        &self,
        mark: &LedgerRecord,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send;

    /// 運用担当の人が番号を確かめた欠番を、済みとして記録する（`AUDB-70`。名前は仮称）。
    ///
    /// - 番号の区分（欠番）の記録と適用済みの番号の更新は 1 つのトランザクション。番号の行をロックしてから読み直して
    ///   進め、未適用の記録は越えず、減らさない。同じ入力の 2 回目は番号の結果が同じ。
    /// - 本人・資格情報・鍵・接続の状態は変えない。
    /// - 渡された番号が別の区分で記録済みなら、何も書かず `Err`（台帳と DB の食い違い）。
    /// - 欠番で済みにした番号に後から適用すべき記録が来たら、再適用・印・通常の操作は `Err` にし、適用済みとして
    ///   黙って飛ばさない。`Err` の操作は、DB の状態・適用済みの番号・確かめた番号のどれも変えない。
    /// - 同じ番号の欠番の記録と、適用すべき記録の再適用・印・通常の操作が並行したら、成功するのは一方だけ。適用が成功したら、
    ///   その効果も書かれている。区分を読んでから後で書くまでの間に、他方が割り込めないようにする。
    /// - 確かめた番号（[`Self::confirmed_ledger_seq`]）は進めない。
    /// - [`LedgerGapSettlement::ledger`] が登録した ID と違う・未登録の場合は、空の欠番でも [`LedgerApplyError`] で
    ///   拒み、欠番の区分を 1 件も残さない。
    /// - 監査の義務（Claude の案）: 成功した呼び出し 1 回につき、担当・時刻（[`LedgerGapSettlement::at_ms`]）・
    ///   台帳の ID・番号の全部を 1 件、番号の更新と同じトランザクションで残す。番号が 0 件でも、2 回目でも残す。
    /// - 記録を書けなければ `Err` にし、欠番の区分・適用済みの番号・確かめた番号のどれも変えない（`HOST-12`）。
    /// - 拒んだ呼び出しは記録を残さない。記録は書き換えず、消さない。
    /// - 成否不明（[`StoreError::Unknown`]）の `Err` では、番号と記録の両方が残っていることがある。片方だけには
    ///   しない。呼び直すと記録は増える。
    /// - 限界: 記録は業務の DB にあり、DB の復元で失われうる。
    /// - 限界: 担当の確認と監査が掛かるのは本操作だけ。[`Self::reapply_ledger_records`] は並びの中の欠番を
    ///   記録なしに越える。
    /// - 呼び出し元の義務は [`LedgerGapSettlement`]。本体は呼ばない。
    fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send;

    /// 台帳の番号と一致したと最後に確かめた番号（`AUDB-70`・`ORST-21`。名前は仮称）。
    ///
    /// - 一度も確かめていなければ `Ok(None)`。減らず、適用済みの番号を越えない。
    /// - 読み取りの失敗や行の欠けは `None` に倒さず `Err`。
    /// - 進めるのは [`LedgerApplicationStore::advance_confirmed_ledger_seq`] だけ。記録を添えた通常の操作・
    ///   再適用・印の適用・欠番の記録は進めない。
    fn confirmed_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send;

    /// 適用済みの番号が `tip` の番号と等しいときだけ、確かめた番号をその番号へ進める（`AUDB-70`。名前は仮称）。
    /// 下の `last` は `tip` の番号を指す。
    ///
    /// - `tip` の台帳の ID が登録した ID と違えば [`LedgerSeqMatch::DifferentLedger`]、未登録なら
    ///   [`LedgerSeqMatch::UnregisteredLedger`]。番号の行をロックした同じトランザクションで先に照らし、
    ///   適用済みの番号を追い付かせることもしない。
    /// - 前提: `tip` は呼び出し元が [`TombstoneLedger::ledger_head`] で読んだ値。呼ぶたびに台帳の主の
    ///   保存先から読み直し、`Err` の後も前の値を使わない。DB から読んだ適用済みの番号を渡さない
    ///   （常に一致し、比較にならない）。
    /// - 台帳が空（`None`）で DB に番号があれば、差として扱う（この操作を飛ばして一致とみなさない）。
    /// - 1 つのトランザクションで、番号の行をロックし、適用済みの番号を続けて済んでいる所まで進め
    ///   （未適用の記録も済みと記録していない欠番も越えない）、`last` と等しければ確かめた番号を進める。
    /// - 戻り値: 今回、適用済みの番号が `last` と等しければ、確かめた番号が前から `last` でも
    ///   [`LedgerSeqMatch::Matched`]。違えば（どちらが先でも）確かめた番号を変えずに
    ///   [`LedgerSeqMatch::Unmatched`]。確かめた番号は減らさない。
    /// - `Matched` は、適用済みの番号が `last` を読んだ時点の台帳の番号と等しいことだけを示す。
    /// - `Unmatched` は差の向きを示さず、`last` を読んだ後に適用が進んだだけでも返る。呼び出し元は確かめた
    ///   と扱わず、台帳の最後の番号と適用済みの番号を読み直して照合する。`confirmed` は一致の判定に使わない。
    /// - エラー: `Err` は確かめたと扱わない。成否不明の後は読み直す（`AUDB-28`）。
    /// - 差を見つけた後の判定と固定の順序は呼び出し元の義務（`ORST-13`・`ORST-21`）。crate 内の判定は
    ///   `ledger_compare`。固定を DB の外へ残すのは未実装（TASK-564・TASK-565）。
    fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> impl Future<Output = Result<LedgerSeqMatch, StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::{CredentialId, LedgerOperatorId, PrincipalId};
    use std::sync::atomic::{AtomicU8, Ordering};

    fn principal() -> PrincipalId {
        PrincipalId::new(vec![211, 212]).unwrap()
    }

    fn record(seq: i64) -> LedgerRecord {
        LedgerRecord::new(
            LedgerId::new([1; 16]),
            LedgerSeq(seq),
            LedgerChange::principal_deletion(principal()),
            Some(LedgerActor::Principal(principal())),
            7,
            Some(LedgerWriterId::new([3; 16])),
        )
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// `honest` なら `after` より後を `limit` 件まで返し、違えば全部を返す台帳。`failing_after` 以降の読み取りは失敗する。
    struct Rows {
        seqs: Vec<i64>,
        honest: bool,
        failing_after: i64,
        /// 1 回に返す件数の上限。`limit` より少なく返す台帳を作る。
        per_read: usize,
        /// `ledger_head` の番号の返し方。`None` は並びの最大を返す。
        last: Option<Result<i64, StoreError>>,
        /// 2 回目以降の `ledger_head` の番号。`None` は 1 回目と同じ。
        later: Option<Result<i64, StoreError>>,
        /// `ledger_head` を呼んだ回数。
        heads: AtomicU8,
        /// 2 回目以降の `ledger_head` の ID。
        head_id: u8,
        /// 読みのページの ID。`after` の番号ごとに選ぶ。
        page_id: fn(i64) -> u8,
        /// 読むたびに `after` の後の番号を作り続ける（追記が止まらない台帳）。
        endless: bool,
    }

    impl TombstoneLedger for Rows {
        async fn append_ledger_entry(
            &self,
            _: &NewLedgerEntry,
        ) -> Result<LedgerReceipt, StoreError> {
            Err(StoreError::Unknown)
        }
        async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
            let first = self.heads.fetch_add(1, Ordering::Relaxed) == 0;
            let last = match self.later.filter(|_| !first).or(self.last) {
                Some(last) => last.map(LedgerSeq::new)?,
                None => self.seqs.iter().max().copied().and_then(LedgerSeq::new),
            };
            let id = if first { 1 } else { self.head_id };
            Ok(LedgerHead::new(ledger_id(id), last))
        }
        async fn read_ledger_records_after(
            &self,
            after: Option<LedgerSeq>,
            limit: NonZeroU32,
        ) -> Result<LedgerPage, StoreError> {
            let after = after.map_or(0, LedgerSeq::get);
            let id = ledger_id((self.page_id)(after));
            // 正しい台帳の記録は、ページと同じ台帳の ID を持つ。
            let page = |records: Vec<LedgerRecord>| {
                let records = records.into_iter();
                let records = records.map(|r| LedgerRecord { ledger: id, ..r });
                Ok(LedgerPage::new(id, records.collect()))
            };
            if after >= self.failing_after {
                return Err(StoreError::Retryable);
            }
            if self.endless {
                let seqs = after + 1..=after + i64::from(limit.get());
                return page(seqs.map(record).collect());
            }
            let seqs = self.seqs.iter().copied();
            let seqs = seqs.filter(|&s| !self.honest || s > after);
            let take = if self.honest {
                self.per_read.min(limit.get() as usize)
            } else {
                usize::MAX
            };
            page(seqs.take(take).map(record).collect())
        }
    }

    fn rows(seqs: &[i64], honest: bool) -> Rows {
        Rows {
            seqs: seqs.to_vec(),
            honest,
            failing_after: i64::MAX,
            per_read: usize::MAX,
            last: None,
            later: None,
            heads: AtomicU8::new(0),
            head_id: 1,
            page_id: |_| 1,
            endless: false,
        }
    }

    fn ledger_id(n: u8) -> LedgerId {
        LedgerId::new([n; 16])
    }

    fn seqs(batch: &LedgerReapplyBatch) -> Vec<i64> {
        batch.records().iter().map(|r| r.seq().get()).collect()
    }

    fn page(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    fn read_once(
        ledger: &Rows,
        after: i64,
        limit: u32,
    ) -> Result<LedgerReapplyBatch, LedgerEvidenceError> {
        let after = LedgerSeq::new(after);
        block_on(LedgerReapplyBatch::from_ledger(ledger, after, page(limit)))
    }

    fn read_rest(
        ledger: &Rows,
        after: i64,
        limit: u32,
    ) -> Result<LedgerReapplyBatch, LedgerEvidenceError> {
        let after = LedgerSeq::new(after);
        block_on(LedgerReapplyBatch::rest_from_ledger(
            ledger,
            after,
            page(limit),
        ))
    }

    #[test]
    fn batch_keeps_read_position_and_gaps() {
        let ledger = rows(&[1, 3, 4], true);
        let batch = read_once(&ledger, 0, 9).unwrap();
        assert_eq!((batch.after(), seqs(&batch)), (None, vec![1, 3, 4]));
        let batch = read_once(&ledger, 1, 1).unwrap();
        assert_eq!((batch.after(), seqs(&batch)), (LedgerSeq::new(1), vec![3]));
        let batch = read_once(&ledger, 9, 9).unwrap();
        assert_eq!((batch.after(), seqs(&batch)), (LedgerSeq::new(9), vec![]));
    }

    #[test]
    fn batch_rest_reads_every_page() {
        let ledger = rows(&[1, 3, 4, 7, 8], true);
        for limit in 1..=6 {
            let batch = read_rest(&ledger, 0, limit).unwrap();
            assert_eq!((batch.after(), seqs(&batch)), (None, vec![1, 3, 4, 7, 8]));
            let batch = read_rest(&ledger, 3, limit).unwrap();
            assert_eq!(
                (batch.after(), seqs(&batch)),
                (LedgerSeq::new(3), vec![4, 7, 8])
            );
        }
        assert!(
            read_rest(&rows(&[], true), 0, 2)
                .unwrap()
                .records()
                .is_empty()
        );
    }

    #[test]
    fn batch_rest_reads_past_short_pages() {
        let mut ledger = rows(&[1, 3, 4, 7], true);
        ledger.per_read = 1;
        let batch = read_rest(&ledger, 0, 9).unwrap();
        assert_eq!(seqs(&batch), vec![1, 3, 4, 7]);
    }

    #[test]
    fn batch_refuses_broken_reads() {
        let inconsistent = Err(LedgerEvidenceError::InconsistentRead);
        for (seq_list, after, limit) in [
            (&[2, 2][..], 0, 9),
            (&[3, 2], 0, 9),
            (&[1, 3, 2], 0, 9),
            (&[2, 4], 3, 9),
            (&[3, 4], 3, 9),
            (&[1, 2, 3], 0, 2),
        ] {
            let ledger = rows(seq_list, false);
            assert_eq!(
                read_once(&ledger, after, limit),
                inconsistent,
                "{seq_list:?}"
            );
            assert_eq!(
                read_rest(&ledger, after, limit),
                inconsistent,
                "{seq_list:?}"
            );
        }
        // `after` を無視する台帳は、2 回目の読み取りで止まる。
        let mut ignoring = rows(&[1, 2], false);
        ignoring.last = Some(Ok(3));
        assert_eq!(read_rest(&ignoring, 0, 9), inconsistent);
    }

    #[test]
    fn batch_and_gaps_keep_the_ledger_id_of_the_read() {
        let mut ledger = rows(&[1, 3], true);
        ledger.page_id = |_| 7;
        let once = read_once(&ledger, 0, 9).unwrap();
        assert_eq!(once.ledger(), ledger_id(7));
        let gaps = block_on(crate::db_contract::LedgerGaps::from_ledger(
            &ledger,
            None,
            page(9),
        ))
        .unwrap();
        assert_eq!(gaps.ledger(), ledger_id(7));
        // 全ページと先頭が同じ ID なら通し、`after` が末尾の空の並びは先頭の ID を持つ。
        let ledger = rows(&[1, 3], true);
        assert_eq!(read_rest(&ledger, 0, 1).unwrap().ledger(), ledger_id(1));
        let ledger = rows(&[1, 3], true);
        assert_eq!(read_rest(&ledger, 3, 1).unwrap().ledger(), ledger_id(1));
    }

    #[test]
    fn batch_rest_refuses_a_page_of_another_ledger() {
        let inconsistent = Err(LedgerEvidenceError::InconsistentRead);
        for (page_id, limit) in [
            // 全ページが先頭と違う。
            ((|_| 2) as fn(i64) -> u8, 9),
            // 2 ページ目だけ違う。
            (|after| if after == 0 { 1 } else { 2 }, 1),
        ] {
            let mut ledger = rows(&[1, 2], true);
            ledger.page_id = page_id;
            assert_eq!(read_rest(&ledger, 0, limit), inconsistent, "{limit}");
        }
    }

    #[test]
    fn batch_rest_rereads_the_head_only_when_later_records_are_seen() {
        // 追記が重なる台帳: 読み直しが見えた番号に追い付くので通り、終わりは初めの番号のまま。
        let mut appending = rows(&[1, 2, 3], true);
        (appending.last, appending.later) = (Some(Ok(2)), Some(Ok(3)));
        assert_eq!(seqs(&read_rest(&appending, 0, 9).unwrap()), vec![1, 2]);
        assert_eq!(appending.heads.load(Ordering::Relaxed), 2);
        // 後ろの記録が見えなければ読み直さない。
        let ledger = rows(&[1, 2], true);
        read_rest(&ledger, 0, 1).unwrap();
        assert_eq!(ledger.heads.load(Ordering::Relaxed), 1);
        // 読み直しても見えた番号より小さい・空・違う台帳・読めない形は通さない。
        for (later, head_id, expected) in [
            (Some(Ok(2)), 1, LedgerEvidenceError::InconsistentRead),
            (Some(Ok(0)), 1, LedgerEvidenceError::InconsistentRead),
            (Some(Ok(3)), 2, LedgerEvidenceError::InconsistentRead),
            (
                Some(Err(StoreError::Retryable)),
                1,
                LedgerEvidenceError::Read(StoreError::Retryable),
            ),
        ] {
            let mut ledger = rows(&[1, 2, 3], true);
            (ledger.last, ledger.later, ledger.head_id) = (Some(Ok(2)), later, head_id);
            assert_eq!(read_rest(&ledger, 0, 9), Err(expected), "{later:?}");
        }
    }

    #[test]
    fn batch_rest_ends_at_the_first_read_last_seq() {
        // 追記が続いていても、初めに読んだ最後の番号で終わる。上限の無い読みは `failing_after` で止まる。
        for limit in [1, 2, 9] {
            // head を読んだ回数を数えるので、毎回作り直す。
            let mut ledger = rows(&[], true);
            ledger.endless = true;
            ledger.failing_after = 100;
            (ledger.last, ledger.later) = (Some(Ok(5)), Some(Ok(100)));
            let batch = read_rest(&ledger, 0, limit).unwrap();
            assert_eq!(seqs(&batch), vec![1, 2, 3, 4, 5], "{limit}");
        }
        // 後ろの記録がページに入らなければ、古い番号を返す台帳は見つけられない。
        let mut unseen = rows(&[1, 2, 4], true);
        unseen.last = Some(Ok(2));
        assert_eq!(seqs(&read_rest(&unseen, 0, 2).unwrap()), vec![1, 2]);
        // ページに入れば、読み直しても小さいので拒む。
        let mut stale = rows(&[1, 2, 4], true);
        stale.last = Some(Ok(2));
        assert_eq!(
            read_rest(&stale, 0, 9),
            Err(LedgerEvidenceError::InconsistentRead)
        );
    }

    #[test]
    fn batch_rest_refuses_a_ledger_that_does_not_reach_its_last_seq() {
        let inconsistent = Err(LedgerEvidenceError::InconsistentRead);
        for (seq_list, last, after) in [
            // 届く前に記録が尽きる。
            (&[1, 2, 3][..], 5, 0),
            (&[], 5, 0),
            // 最後の番号の記録が無く、後ろに記録がある。
            (&[1, 2, 4], 3, 0),
            // 最後の番号が読み始めより手前。
            (&[1, 2], 2, 5),
        ] {
            for limit in [1, 9] {
                let mut ledger = rows(seq_list, true);
                ledger.last = Some(Ok(last));
                assert_eq!(
                    read_rest(&ledger, after, limit),
                    inconsistent,
                    "{seq_list:?} {last} {after}"
                );
            }
        }
        // 空の台帳に、DB の側の読み始めの位置がある。
        assert_eq!(read_rest(&rows(&[], true), 4, 9), inconsistent);
        // 読み始めが最後の番号なら、空の並び。
        let batch = read_rest(&rows(&[1, 2], true), 2, 9).unwrap();
        assert_eq!((batch.after(), seqs(&batch)), (LedgerSeq::new(2), vec![]));
        // 最後の番号が読めなければ、並びを作らない。
        let mut ledger = rows(&[1, 2], true);
        ledger.last = Some(Err(StoreError::Retryable));
        assert_eq!(
            read_rest(&ledger, 0, 9),
            Err(LedgerEvidenceError::Read(StoreError::Retryable))
        );
    }

    #[test]
    fn batch_read_failure_returns_no_partial_batch() {
        let failed = Err(LedgerEvidenceError::Read(StoreError::Retryable));
        let mut ledger = rows(&[1, 2, 3], true);
        ledger.failing_after = 2;
        assert_eq!(read_once(&ledger, 2, 9), failed);
        assert_eq!(read_rest(&ledger, 0, 2), failed);
    }

    fn operator() -> LedgerActor {
        LedgerActor::Operator(LedgerOperatorId::new(vec![213, 214]).unwrap())
    }

    #[test]
    fn accessors_return_stored_values() {
        let r = record(5);
        assert_eq!((r.seq().get(), r.at_ms()), (5, 7));
        assert_eq!(r.kind(), LedgerEntryKind::PrincipalDeletion);
        assert_eq!(r.target(), &LedgerTarget::Principal(principal()));
        assert_eq!(r.actor(), Some(&LedgerActor::Principal(principal())));
        assert_eq!(r.writer(), Some(LedgerWriterId::new([3; 16])));
        let writer = LedgerWriterId::new([4; 16]);
        let change = LedgerChange::contact_change(principal());
        let e = NewLedgerEntry::new(change, operator(), 9, writer).unwrap();
        assert_eq!((e.kind(), e.at_ms()), (LedgerEntryKind::ContactChange, 9));
        assert_eq!(e.target(), &LedgerTarget::Principal(principal()));
        assert_eq!((e.actor(), e.writer()), (&operator(), writer));
    }

    #[test]
    fn every_state_changing_kind_requires_a_human_actor() {
        use LedgerEntryKind as K;
        let kinds = [
            K::CredentialRemoval,
            K::RecoveryCredentialRemoval,
            K::PrincipalSuspension,
            K::PrincipalReactivation,
            K::PrincipalDeletion,
            K::SigningKeyRetirement,
            K::ApiKeyRevocation,
            K::PrincipalApiKeysRevocation,
            K::IdentityUnlink,
            K::TotpRemoval,
            K::ContactChange,
            K::ConsentWithdrawal,
            K::ConnectionDisable,
            K::ConnectionReenable,
        ];
        let actors = [
            (None, false),
            (Some(LedgerActor::Principal(principal())), true),
            (Some(operator()), true),
            (Some(LedgerActor::AutomaticMark), false),
            (Some(LedgerActor::AutomaticRecord), false),
        ];
        for kind in kinds {
            for (actor, allowed) in &actors {
                assert_eq!(
                    kind.accepts_actor(actor.as_ref()),
                    *allowed,
                    "{kind:?} {actor:?}"
                );
            }
        }
    }

    #[test]
    fn audb70_mark_accepts_only_the_automatic_mark() {
        let writer = LedgerWriterId::new([5; 16]);
        let mark = LedgerActor::AutomaticMark;
        let entry = NewLedgerEntry::new(LedgerChange::automatic_mark(), mark.clone(), 8, writer);
        let entry = entry.unwrap();
        assert_eq!(entry.kind(), LedgerEntryKind::Mark);
        assert_eq!(entry.target(), &LedgerTarget::NoTarget);
        assert_eq!((entry.actor(), entry.at_ms()), (&mark, 8));
        assert_eq!(entry.writer(), writer);
        assert!(LedgerEntryKind::Mark.accepts_actor(Some(&mark)));
        assert!(!LedgerEntryKind::Mark.accepts_actor(None));
        for actor in [
            LedgerActor::Principal(principal()),
            operator(),
            LedgerActor::AutomaticRecord,
        ] {
            assert!(
                !LedgerEntryKind::Mark.accepts_actor(Some(&actor)),
                "{actor:?}"
            );
            let err = NewLedgerEntry::new(LedgerChange::automatic_mark(), actor, 8, writer);
            assert_eq!(err, Err(LedgerEntryError::AutomaticMarkRequired));
        }
    }

    #[test]
    fn unchecked_rows_are_kept_and_not_accepted() {
        for actor in [
            None,
            Some(LedgerActor::AutomaticMark),
            Some(LedgerActor::AutomaticRecord),
        ] {
            let r = LedgerRecord::new(
                ledger_id(1),
                LedgerSeq(1),
                LedgerChange::principal_suspension(principal()),
                actor.clone(),
                1,
                None,
            );
            assert_eq!((r.actor(), r.writer()), (actor.as_ref(), None));
            assert!(!r.kind().accepts_actor(r.actor()));
        }
    }

    #[test]
    fn report_connection_lists_start_empty() {
        let report = LedgerReapplyReport::new(None, Vec::new());
        assert!(report.connections_to_disable().is_empty());
        assert!(report.connections_to_reenable().is_empty());
    }

    #[test]
    fn report_halts_only_at_a_skipped_number_above_the_applied_one() {
        let seq = |n| LedgerSeq::new(n).unwrap();
        let halted = |applied: Option<i64>, skipped: &[i64]| {
            let skipped = skipped.iter().map(|&n| seq(n)).collect();
            LedgerReapplyReport::new(applied.map(seq), skipped)
                .halted_at_skipped()
                .map(LedgerSeq::get)
        };
        assert_eq!(halted(None, &[]), None);
        assert_eq!(halted(Some(5), &[]), None);
        assert_eq!(halted(None, &[1]), Some(1));
        assert_eq!(halted(Some(2), &[5, 3]), Some(3));
        // 適用済みの番号以下の飛ばしは、止まった理由ではない。
        assert_eq!(halted(Some(5), &[2, 5]), None);
        assert_eq!(halted(Some(5), &[2, 6]), Some(6));
    }

    #[test]
    fn debug_output_hides_identifiers() {
        let credential = CredentialId::new(vec![215, 216]).unwrap();
        let e = NewLedgerEntry::new(
            LedgerChange::credential_removal(credential),
            operator(),
            1,
            LedgerWriterId::new([0; 16]),
        )
        .unwrap();
        let shown = format!("{e:?} {:?}", record(1));
        for value in ["211", "212", "213", "214", "215", "216"] {
            assert!(!shown.contains(value), "{value}");
        }
    }
}
