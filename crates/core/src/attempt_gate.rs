//! 組込み先の前段の試行の制限を問うポート [`AttemptGate`] の契約（TASK-815 1/8。HOST-26）。
//!
//! 呼ぶ側は本体の検証の関数、実装する側は組込み先。検証の直前に 1 回呼び、[`AttemptDecision::Allow`] のときだけ検証へ進み、
//! 許可を関数の外へ返さない。計数・上限・窓・待ち時間は組込み先が持ち、本体は値を決めない。
//! 結線済みは招待の検証 [`verify_invitation`](crate::invitation::verify_invitation) と、復旧コードの検証・client secret の照合（後の 2 つは crate 内で本番の呼び出し元はまだ無い）。
//! 残りの検証の関数の一覧は `docs/records/task-815-attempt-gate.md` の 3/8 の節。
//! `TODO(TASK-815)`: 対象に入るか未決の 2 つは、公開の口につなぐ前に利用者へ伺う。
//! この口があること・値を渡していることは、前段の制限があることを示さない（`D-2026-12-03-20` の (4)(c)(i)）。
//! 前段の制限が無い構成（常に許可を返す実装を含む）を、本体の要求を満たす構成と読まない。
//! 提示された値（招待の値・コード）とその要約は渡さない。`HostDeps` に入れず、Plugin にも渡さない。
//! trait 名 `AttemptGate` 以外（メソッド名・周辺の型名・列挙子の集合・module 名）は仮称で、人の確認待ち。形と限界は `docs/records/task-815-attempt-gate.md`。
//!
//! # 使い方（組込み先向け）
//!
//! 接続元などの要求ごとの情報は引数に無いので、要求ごとに作る実装に持たせる。前段の答えを実装に持たせるのは、
//! 拒否の応答（429）を見分けるためだけで、持った答えで次の `admit` を許可しない。下の例は、この形の実装が
//! 1 回しか許可しないことを示す（案。再試行は新しい要求として作り直し、前段が改めて数える）。
//!
//! ```
//! use core::future::Future;
//! use core::pin::pin;
//! use core::sync::atomic::{AtomicBool, Ordering};
//! use core::task::{Context, Poll, Waker};
//! use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
//! use fandhe_auth_core::db_contract::PrincipalId;
//!
//! /// 要求ごとに作り、`admit` 1 回で使い切る実装。
//! struct PerRequest {
//!     /// 前段の代わり。実物は `admit` の中で前段に問い、前段がその 1 回を数える。
//!     upstream_allows: bool,
//!     asked: AtomicBool,
//!     /// 429 の応答を見分けるためだけに持つ。許可の判定には読まない。
//!     limited: AtomicBool,
//! }
//!
//! impl PerRequest {
//!     fn new(upstream_allows: bool) -> Self {
//!         Self {
//!             upstream_allows,
//!             asked: AtomicBool::new(false),
//!             limited: AtomicBool::new(false),
//!         }
//!     }
//! }
//!
//! impl AttemptGate for PerRequest {
//!     async fn admit(&self, kind: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
//!         // 扱いを決めていない種類は拒否する。2 回目以降の呼び出しも拒否する。
//!         if kind != AttemptKind::RecoveryCode || self.asked.swap(true, Ordering::SeqCst) {
//!             return AttemptDecision::Deny;
//!         }
//!         if self.upstream_allows {
//!             AttemptDecision::Allow
//!         } else {
//!             self.limited.store(true, Ordering::SeqCst);
//!             AttemptDecision::Deny
//!         }
//!     }
//! }
//!
//! async fn ask<G: AttemptGate + ?Sized>(gate: &G) -> AttemptDecision {
//!     gate.admit(AttemptKind::RecoveryCode, None).await
//! }
//!
//! fn run<T>(f: impl Future<Output = T>) -> T {
//!     let mut f = pin!(f);
//!     match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
//!         Poll::Ready(v) => v,
//!         Poll::Pending => panic!("not ready"),
//!     }
//! }
//!
//! let gate = PerRequest::new(true);
//! assert_eq!(run(ask(&gate)), AttemptDecision::Allow);
//! assert_eq!(run(ask(&gate)), AttemptDecision::Deny);
//! assert!(!gate.limited.load(Ordering::SeqCst));
//! let gate = PerRequest::new(false);
//! assert_eq!(run(ask(&gate)), AttemptDecision::Deny);
//! assert!(gate.limited.load(Ordering::SeqCst));
//! ```
//!
//! # 型で閉じる道
//!
//! 既定の実装は無い。
//! ```compile_fail
//! use fandhe_auth_core::attempt_gate::AttemptGate;
//! struct G;
//! impl AttemptGate for G {}
//! ```
//! ```
//! use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
//! use fandhe_auth_core::db_contract::PrincipalId;
//! struct G;
//! impl AttemptGate for G {
//!     async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
//!         AttemptDecision::Deny
//!     }
//! }
//! ```
//! [`AttemptDecision`] に `Default`・`From<bool>` は無い。
//! ```compile_fail
//! use fandhe_auth_core::attempt_gate::AttemptDecision;
//! let _ = AttemptDecision::default();
//! ```
//! ```compile_fail
//! use fandhe_auth_core::attempt_gate::AttemptDecision;
//! let _ = AttemptDecision::from(true);
//! ```
//! ```
//! use fandhe_auth_core::attempt_gate::AttemptDecision;
//! let _ = AttemptDecision::from(AttemptDecision::Deny);
//! ```
//! 本人は文字列で渡せない。
//! ```compile_fail
//! use fandhe_auth_core::attempt_gate::{AttemptGate, AttemptKind};
//! async fn f(g: &impl AttemptGate) {
//!     let _ = g.admit(AttemptKind::RecoveryCode, Some("u1")).await;
//! }
//! ```
//! ```
//! use fandhe_auth_core::attempt_gate::{AttemptGate, AttemptKind};
//! use fandhe_auth_core::db_contract::PrincipalId;
//! async fn f(g: &impl AttemptGate) {
//!     let id = PrincipalId::new(vec![1]).unwrap();
//!     let _ = g.admit(AttemptKind::RecoveryCode, Some(&id)).await;
//! }
//! ```
//! [`AttemptKind`] は `#[non_exhaustive]` で、外の crate の網羅 `match` は通らない。
//! ```compile_fail
//! use fandhe_auth_core::attempt_gate::AttemptKind;
//! fn f(k: AttemptKind) -> u8 {
//!     match k {
//!         AttemptKind::Invitation => 0,
//!         AttemptKind::RecoveryCode => 1,
//!         AttemptKind::ClientAuthentication => 2,
//!     }
//! }
//! ```
//! ```
//! use fandhe_auth_core::attempt_gate::AttemptKind;
//! fn f(k: AttemptKind) -> u8 {
//!     match k {
//!         AttemptKind::Invitation => 0,
//!         _ => 1,
//!     }
//! }
//! assert_eq!(f(AttemptKind::RecoveryCode), 1);
//! ```

use core::future::Future;

use crate::db_contract::PrincipalId;

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
pub(crate) mod single_use_contract;

/// 試行の種類。本体に検証の口があるものだけを持ち、足すときは末尾に置く。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AttemptKind {
    /// 招待の値の検証。
    Invitation,
    /// 復旧コードの検証。
    RecoveryCode,
    /// confidential クライアントの認証（client secret の照合）。
    ///
    /// 本人は常に `None`。口の実装は、照合に渡すものと同じ復号済みの `client_id` の単位で、
    /// 登録の有無によらず同じ上限を掛ける（復号の前の値で数えると、表記の違いで上限を回避できる）。
    ClientAuthentication,
}

/// 前段の答え。2 値に閉じる。
///
/// `Default`・`From<bool>`・`FromStr` を実装せず、許可に倒れる暗黙の道を作らない。
/// 認可の [`Decision`](crate::host_authorizer::Decision) とは別の型にする（取り違えを防ぐ）。
///
/// non_exhaustive を付けない理由: 許可と拒否の 2 値に閉じ、検証の関数に網羅の match を強いるため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum AttemptDecision {
    /// 検証へ進んでよい。
    Allow,
    /// 検証へ進まない。
    Deny,
}

/// 組込み先が実装する前段の試行の制限の口（HOST-26。メソッド名 `admit` は仮称）。
///
/// 実装側の義務:
/// - 判定できないとき（接続不可・時間切れ・内部の誤り）と、扱いを決めていない種類は [`AttemptDecision::Deny`] を返す。
/// - 期限を自分で持つ。本体は期限を持たず、返らない future では検証に進まない。
/// - 複数のインスタンス・プロセスからの並列の要求でも、上限を超えて検証へ進む試行を許可しない（`THRT-2`・`AUDB-27`）。判定と計数は 1 つの不可分の操作で行い、
///   計数を読んでから書く形にしない。
/// - （案。人の確認待ち）[`AttemptDecision::Allow`] を返す前に数え終える。見て許可し、後で数える作りは、
///   並列の要求が上限を超えて検証に届く。
/// - （案。人の確認待ち）`admit` の future が途中で捨てられても、数えた分を戻さない。
/// - （案。人の確認待ち）上の計数の 3 つは全ての [`AttemptKind`] に当てる（`THRT-2` は復旧コードの提出の行）。
/// - 許可を他の要求・経路の検証に使わせない（`HOST-26` の使い回し 0 件）。本体は検証 1 回につき `admit` を 1 回呼び、
///   許可を外へ返さない（`D-2026-12-24-3` の (3)(b)）。
/// - （案。人の確認待ち）`admit` 1 回を 1 試行として数え、1 回の許可を 2 回目以降の `admit` に使わない。
///   再試行も新しい 1 回として数える。
/// - （案。人の確認待ち）前段の答えを実装に持たせるのは、拒否の応答（429。`THRT-25`）を見分けるためだけにする。
/// - 本人が `None` のときも、提示されたハンドルなどの単位で、本人があるときと同じ上限を掛ける。
///   本人だけで数えると、登録済みのハンドルだけが上限で拒否され、ハンドルの有無が分かる（`THRT-25`）。
///   ハンドルは引数に無いので、要求ごとに作る実装に持たせる。
/// - `Send + Sync` を満たす（HOST-25）。
pub trait AttemptGate: Send + Sync {
    /// `kind` の試行を検証へ進めてよいかを問う。`principal` は本人が分かっているときだけ渡る。
    fn admit(
        &self,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> impl Future<Output = AttemptDecision> + Send;
}

/// 口の形の試験。本番の検証の関数が呼ぶことの確かめではない。
#[cfg(test)]
mod tests {
    use super::fake::{FakeAttemptGate, Injected};
    use super::*;
    use core::pin::pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};

    /// 検証の関数の代わり。`Allow` のときだけ `verified` を数える。
    async fn verify<G: AttemptGate + ?Sized>(
        gate: &G,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
        verified: &AtomicUsize,
    ) {
        match gate.admit(kind, principal).await {
            AttemptDecision::Allow => {
                verified.fetch_add(1, Ordering::SeqCst);
            }
            AttemptDecision::Deny => {}
        }
    }

    fn verified_count(gate: &FakeAttemptGate) -> usize {
        let verified = AtomicUsize::new(0);
        let mut f = pin!(verify(gate, AttemptKind::RecoveryCode, None, &verified));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(f.as_mut().poll(&mut cx), Poll::Ready(()));
        verified.load(Ordering::SeqCst)
    }

    #[test]
    fn host_26_only_allow_reaches_verification() {
        let allow = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow));
        assert_eq!(verified_count(&allow), 1);
        assert_eq!(allow.calls(), 1);
        let deny = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Deny));
        assert_eq!(verified_count(&deny), 0);
        assert_eq!(deny.calls(), 1);
    }

    #[test]
    fn host_26_no_response_never_reaches_verification() {
        let gate = FakeAttemptGate::always(Injected::NoResponse);
        let verified = AtomicUsize::new(0);
        {
            let mut f = pin!(verify(&gate, AttemptKind::Invitation, None, &verified));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..3 {
                assert!(f.as_mut().poll(&mut cx).is_pending());
            }
        }
        // 途中で捨てた後も検証は走らない。
        assert_eq!(verified.load(Ordering::SeqCst), 0);
        assert_eq!(gate.calls(), 1);
    }

    #[test]
    fn host_26_exhausted_script_fails_closed() {
        let gate = FakeAttemptGate::scripted([Injected::Respond(AttemptDecision::Allow)]);
        assert_eq!(verified_count(&gate), 1);
        assert_eq!(verified_count(&gate), 0);
        assert_eq!(verified_count(&gate), 0);
    }

    #[test]
    fn host_26_kind_debug_is_the_variant_name() {
        assert_eq!(format!("{:?}", AttemptKind::Invitation), "Invitation");
        assert_eq!(format!("{:?}", AttemptKind::RecoveryCode), "RecoveryCode");
        assert_eq!(
            format!("{:?}", AttemptKind::ClientAuthentication),
            "ClientAuthentication"
        );
    }
}
