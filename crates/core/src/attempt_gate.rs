//! 組込み先の前段の試行の制限を問うポート [`AttemptGate`] の契約（TASK-815 1/8。HOST-26）。
//!
//! 呼ぶ側は本体の検証の関数、実装する側は組込み先。検証の直前に 1 回呼び、[`AttemptDecision::Allow`] のときだけ検証へ進み、
//! 許可を関数の外へ返さない。計数・上限・窓・待ち時間は組込み先が持ち、本体は値を決めない。
//! 結線済みは招待の値の検査 [`check_invite_value`](crate::invitation::check_invite_value) だけ。
//! TODO(#6478): 残りの検証の関数は、まだこの口を呼ばない（上の呼び方は契約）。
//! この口があること・値を渡していることは、前段の制限があることを示さない（`D-2026-12-03-20` の (4)(c)(i)）。
//! 提示された値（招待の値・コード）とその要約は渡さない。`HostDeps` に入れず、Plugin にも渡さない。
//! trait 名 `AttemptGate` 以外（メソッド名・周辺の型名・列挙子の集合・module 名）は仮称で、人の確認待ち。形と限界は `docs/records/task-815-attempt-gate.md`。
//!
//! # 使い方（組込み先向け）
//!
//! 接続元などの要求ごとの情報は引数に無いので、要求ごとに作る実装に持たせる。
//!
//! ```
//! use core::future::Future;
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
//! use fandhe_auth_core::db_contract::PrincipalId;
//!
//! /// 前段の答えを要求ごとに持つ実装。
//! struct PerRequest {
//!     upstream_admitted: Option<bool>,
//! }
//!
//! impl AttemptGate for PerRequest {
//!     async fn admit(&self, kind: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
//!         match (kind, self.upstream_admitted) {
//!             (AttemptKind::RecoveryCode, Some(true)) => AttemptDecision::Allow,
//!             // 答えが無い・扱いを決めていない種類は拒否する。
//!             _ => AttemptDecision::Deny,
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
//! let gate = PerRequest { upstream_admitted: Some(true) };
//! assert_eq!(run(ask(&gate)), AttemptDecision::Allow);
//! let gate = PerRequest { upstream_admitted: None };
//! assert_eq!(run(ask(&gate)), AttemptDecision::Deny);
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

/// 試行の種類。本体に検証の口があるものだけを持ち、足すときは末尾に置く。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AttemptKind {
    /// 招待の値の検証。
    Invitation,
    /// 復旧コードの検証。
    RecoveryCode,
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
    }
}
