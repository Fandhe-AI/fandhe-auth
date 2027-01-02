//! 認証済みの主体の型の試験（`PKEY-41`）。型の形だけで、操作の入口の拒否の充足の根拠にしない（`ACPT-7`）。
//! 未認証とエージェントを流す契約テストは `reauth_gate/stale_session_tests/credential_kind_contract_tests.rs`。

use fandhe_auth_secret::SecretString;

use super::{AuthenticatedPrincipal, CallerCredential, PrincipalRefusal};
use crate::db_contract::PresentedSession;
use crate::session_value::{SessionAuthError, SessionRouteKind};

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

assert_not_impl!(AuthenticatedPrincipal<'static>: Clone);
assert_not_impl!(AuthenticatedPrincipal<'static>: Default);
assert_not_impl!(AuthenticatedPrincipal<'static>: From<&'static PresentedSession>);

const SECRET: &str = "tst-principal-value";

fn presented() -> PresentedSession {
    PresentedSession::new(SecretString::new(SECRET)).expect("non-empty")
}

// PKEY-41: 資格情報が無い・判別できない呼び出しと、エージェントの呼び出しは主体を作れない。
#[test]
fn pkey41_missing_and_agent_are_refused() {
    let refused = |c| AuthenticatedPrincipal::from_credential(c).err();
    assert_eq!(
        refused(CallerCredential::Missing),
        Some(PrincipalRefusal::Missing)
    );
    assert_eq!(
        refused(CallerCredential::Agent),
        Some(PrincipalRefusal::Agent)
    );
}

// PKEY-41・THRT-25: 外向きはどちらも「認証なし」の 1 種類で、API の経路は 401。
#[test]
fn pkey41_refusals_look_the_same_outside() {
    for refusal in [PrincipalRefusal::Missing, PrincipalRefusal::Agent] {
        let error = refusal.session_error();
        assert_eq!(error, SessionAuthError::Missing, "{refusal:?}");
        assert_eq!(
            error.unauthenticated_status(SessionRouteKind::Api),
            Some(401),
            "{refusal:?}"
        );
    }
}

// PKEY-41: セッションの資格情報は通り、渡した値そのものを関門へ渡せる。
#[test]
fn pkey41_a_session_credential_keeps_the_presented_value() {
    let value = presented();
    let principal = AuthenticatedPrincipal::from_credential(CallerCredential::Session(&value))
        .expect("session");
    assert!(core::ptr::eq(principal.presented(), &value));
}

// SECR-11: Debug に値が出ない。
#[test]
fn secr11_debug_does_not_carry_the_value() {
    let value = presented();
    let credential = format!("{:?}", CallerCredential::Session(&value));
    let principal = format!(
        "{:?}",
        AuthenticatedPrincipal::from_credential(CallerCredential::Session(&value))
    );
    // 値の一部・長さ・ハッシュも出さないので、全体を固定の文字列と照合する。
    assert_eq!(credential, "Session(PresentedSession(<redacted>))");
    // 型の名前は分けて書く（組み立ての走査がこのファイルの文字列も数えるため）。
    assert_eq!(
        principal,
        concat!(
            "Ok(Authenticated",
            "Principal { presented: PresentedSession(<redacted>) })"
        )
    );
}
