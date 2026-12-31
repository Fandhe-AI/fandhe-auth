//! 外部 Identity だけでは復旧が通らないことの負の試験（`IDLK-16`・`LIFE-20`・`IDLK-25`）。
//!
//! 外部ログインのセッションは、本番の完了の入口に `Absent` を渡した起点の無いセッションで表す。
//! 関門は `SessionOrigin` を読まず、認証の時刻と保存済みのスコープで判定する。模擬は親の〔モック〕で、
//! passkey と復旧コードの入れ替えは模擬しない。合格を充足や確定の根拠にしない（`ACPT-7`）。
//! 型の試験は、外部の型から復旧の入力への `From`・`TryFrom` の変換が無いことと、構築の署名を見る。
//! 固有の構築関数の追加は検出しない。失敗の表示に出す試験の値は、操作の名前・passkey の件数・時刻・
//! スコープの有無・台帳の追記の件数で、秘密値は出さない（`SECR-23`）。

use fandhe_auth_secret::SecretString;

use super::*;
use crate::db_contract::{
    FirstPasskeyGrantId, NewRecoveryCode, PresentedReinvitation, RecoveryCompletion, RecoveryStart,
    ReinvitationRedemption, SessionId, SessionOrigin,
};
use crate::external_assertion::{ExternalAssertion, ExternalIdentityKey};
use crate::ledger_append::{
    EntranceRefusal, LedgerWrite, LedgerWriteError, complete_recovery_ledger_first,
};
use crate::ledger_append_tests::REGISTERED;
use crate::recovery_code_redeem::{
    RecoveryConfirmationAccepted, RecoveryRequestId, VerifiedRecoveryCode,
};
use crate::recovery_means::RecoveryMeans;
use crate::session_value::ActiveAuthentication;
use crate::session_value::completion_tests::{
    Request, begin_recovery, foreign_value, lifetime_until_expiry, run_with,
};

/// 復旧セッションの値の乱数の seed。
const RECOVERY_SEED: u64 = 40_000;
/// 復旧の完了に渡す新しい復旧コードの秘密部を作る乱数の seed。秘密部は直書きせず実行時に作る。
const CODE_SEED: u64 = 50_000;
/// 外部ログインのセッションの乱数の seed と系譜 ID。
const EXTERNAL: u8 = 2;
/// 起点を持つ比較用のセッションの乱数の seed と系譜 ID。
const OTHER: u8 = 3;

/// 認証器を全て失った状態と、失ったが行は残っている状態。
const PASSKEY_STATES: [&[u8]; 2] = [&[], &[TARGET, SPARE]];

fn world_with(passkeys: &[u8]) -> World {
    let world = World::empty();
    world.account.lock().unwrap().passkeys = passkeys.to_vec();
    world
}

/// 外部ログインの完了（起点なし・スコープは未保存）。`old` は提示していたセッションの値。
fn external_login(world: &World, old: Option<&SecretString>, at_ms: i64) -> SecretString {
    run_with(
        &world.model,
        old,
        ActiveAuthentication::Absent,
        Request {
            rng: &FixedRng::new(u64::from(EXTERNAL)),
            lineage: EXTERNAL,
            principal: WHO,
            at_ms,
            lifetime: lifetime_until_expiry(at_ms),
        },
    )
    .expect("completed")
}

fn recovery_session(world: &World) -> SecretString {
    let value = foreign_value(RECOVERY_SEED);
    begin_recovery(&world.model, &value, WHO, DONE);
    value
}

fn holder_of(world: &World, value: &SecretString, now_ms: i64) -> AuthenticatedSession {
    block_on(world.model.authenticate_session(&presented(value), now_ms))
        .expect("store")
        .expect("live")
}

/// 復旧の完了の入口を 1 回呼ぶ。拒否の理由が `holder` だけになるよう、他の入力は正当にする。
fn recover(
    world: &World,
    holder: &AuthenticatedSession,
    now_ms: i64,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let credential = NewCredential::new(
        person(WHO),
        CredentialId::new(vec![ADDED; 8]).expect("credential id"),
    );
    let code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![ADDED]).expect("code id"),
        foreign_value(CODE_SEED),
    )
    .expect("code");
    block_on(complete_recovery_ledger_first(
        LedgerWrite {
            ledger: &world.ledger,
            application: &REGISTERED,
            at_ms: now_ms,
            writer: LedgerWriterId::new([7; 16]),
        },
        &world.model,
        world,
        &world.model,
        holder,
        credential,
        vec![code],
    ))
}

fn denied(got: &Result<(), LedgerWriteError<EntranceRefusal>>) -> bool {
    matches!(got, Err(LedgerWriteError::Refused(EntranceRefusal::Denied)))
}

// IDLK-16・LIFE-20: 外部ログインのセッションでは復旧を完了できず、台帳にも何も書かない。
#[test]
fn idlk_16_an_external_login_session_cannot_complete_a_recovery() {
    for passkeys in PASSKEY_STATES {
        for scope in [None, Some(SessionScope::Standard)] {
            for now_ms in [DONE, EXPIRY - 1] {
                let world = world_with(passkeys);
                let value = external_login(&world, None, DONE);
                if scope.is_some() {
                    grant_standard(&world.model, &value, DONE);
                }
                let holder = holder_of(&world, &value, now_ms);
                let before = world.snapshot(&value, now_ms);
                let label = format!("passkeys={} now={now_ms}", passkeys.len());
                assert!(before.session == Some((None, scope)), "{label}: setup");

                let got = recover(&world, &holder, now_ms);
                assert!(denied(&got), "{label}: scoped={}", scope.is_some());
                assert!(world.ledger.calls() == 0, "{label}: appended");
                assert!(world.snapshot(&value, now_ms) == before, "{label}: changed");
            }
        }
    }
}

// IDLK-16・LIFE-20: 復旧セッションなら同じ入力で完了する。上の試験の空振りの防止。
#[test]
fn idlk_16_a_recovery_session_completes_the_same_recovery() {
    for passkeys in PASSKEY_STATES {
        for now_ms in [DONE, EXPIRY - 1] {
            let world = world_with(passkeys);
            let value = recovery_session(&world);
            let holder = holder_of(&world, &value, now_ms);
            let label = format!("passkeys={} now={now_ms}", passkeys.len());

            assert!(recover(&world, &holder, now_ms).is_ok(), "{label}");
            assert!(
                world.ledger.entries().len() == passkeys.len(),
                "{label}: appended {}",
                world.ledger.entries().len()
            );
            assert!(
                world.snapshot(&value, now_ms).session.is_none(),
                "{label}: the recovery session is used up"
            );
        }
    }
}

// IDLK-16・IDLK-25: 外部 Identity だけのセッションでは、passkey の登録も復旧コードの発行も始まらない。
// 完了の直後を含め、作成の時刻を起点の代わりにする誤りを検出する。
#[test]
fn idlk_16_external_login_alone_starts_no_registration_or_code_issue() {
    for passkeys in PASSKEY_STATES {
        for now_ms in [DONE, DONE + WINDOW_MS - 1, EXPIRY - 1] {
            for operation in [
                Operation::AddStart,
                Operation::AddFinish,
                Operation::Reissue,
            ] {
                let world = world_with(passkeys);
                let value = external_login(&world, None, DONE);
                // スコープが無いと拒否が「セッションが無効」になり、起点を見ないまま通る。
                grant_standard(&world.model, &value, DONE);
                // state は同じ本人の起点を持つ別のセッションで発行し、関門より後で失敗しないようにする。
                let other = finish(&world.model, None, u64::from(OTHER), OTHER, WHO);
                grant_standard(&world.model, &other, DONE);
                let state_id = world.start_add(&other, DONE, SETUP_SEED).expect("state");
                let before = world.snapshot(&value, now_ms);
                let label = format!("{operation:?} passkeys={} now={now_ms}", passkeys.len());
                assert!(
                    before.session == Some((None, Some(SessionScope::Standard))),
                    "{label}: setup"
                );

                let got = attempt(&world, operation, &value, &state_id, now_ms, 0);
                assert!(needs_reauthentication(got), "{label}: not refused");
                assert!(world.snapshot(&value, now_ms) == before, "{label}: changed");

                // 起点を持つ側は、窓の内では同じ要求が成功する。
                if now_ms - DONE < WINDOW_MS {
                    let got = attempt(&world, operation, &other, &state_id, now_ms, 1);
                    assert!(got.is_ok(), "{label}: control");
                }
            }
        }
    }
}

// IDLK-16: 外部 IdP 側で復旧してログインし直しても、自社の復旧セッションは引き継がれない。
#[test]
fn idlk_16_a_new_external_login_does_not_take_over_a_recovery_session() {
    let now_ms = DONE + 1;
    for passkeys in PASSKEY_STATES {
        let world = world_with(passkeys);
        let recovery = recovery_session(&world);
        let old_holder = holder_of(&world, &recovery, now_ms);
        let value = external_login(&world, Some(&recovery), now_ms);
        let new_holder = holder_of(&world, &value, now_ms);
        let before = world.snapshot(&value, now_ms);
        let label = format!("passkeys={}", passkeys.len());
        assert!(before.session == Some((None, None)), "{label}: setup");

        assert!(
            denied(&recover(&world, &new_holder, now_ms)),
            "{label}: new"
        );
        assert!(
            denied(&recover(&world, &old_holder, now_ms)),
            "{label}: old"
        );
        assert!(world.ledger.calls() == 0, "{label}: appended");
        assert!(world.snapshot(&value, now_ms) == before, "{label}: changed");

        // 外部ログインを挟まなければ、控えた復旧セッションの完了は成功する。
        let control = world_with(passkeys);
        let recovery = recovery_session(&control);
        let holder = holder_of(&control, &recovery, now_ms);
        assert!(
            recover(&control, &holder, now_ms).is_ok(),
            "{label}: control"
        );
    }
}

// 実装があると候補が 2 つになり推論できずコンパイルが落ちる。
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

macro_rules! assert_no_recovery_input_from {
    ($($from:ty),+) => {$(
        assert_not_impl!($from: TryInto<PresentedRecoveryCode>);
        assert_not_impl!($from: TryInto<PresentedReinvitation>);
        assert_not_impl!($from: TryInto<ReinvitationRedemption>);
        assert_not_impl!($from: TryInto<RecoveryStart>);
        assert_not_impl!($from: TryInto<RecoveryCompletion>);
        assert_not_impl!($from: TryInto<RecoveryMeans>);
        assert_not_impl!($from: TryInto<VerifiedRecoveryCode>);
        assert_not_impl!($from: TryInto<RecoveryConfirmationAccepted>);
        assert_not_impl!($from: TryInto<RecoveryRequestId>);
    )+};
}

// IDLK-16・LIFE-20: 外部ログインの側の型から、復旧の入力へ `From`・`TryFrom` で変換できない。
// 復旧の入力の型を足すときは `external_login/accepted_login.rs` の一覧にも足す。
assert_no_recovery_input_from!(
    ExternalAssertion,
    ExternalIdentityKey,
    SessionOrigin,
    FirstPasskeyGrantId,
    &'static ExternalAssertion,
    &'static ExternalIdentityKey,
    &'static SessionOrigin,
    &'static FirstPasskeyGrantId
);

// IDLK-16: 復旧の開始と再招待の完了の、構築の署名だけを固定する。
// 提示の値の型は `SecretString` を受けるので、外部の文字列を渡すことは型では止めない。
#[test]
fn idlk_16_recovery_start_and_redemption_signatures_are_fixed() {
    let _: fn(PresentedRecoveryCode, SessionId, i64, i64) -> Option<RecoveryStart> =
        RecoveryStart::new;
    let _: fn(PresentedReinvitation, CredentialId) -> ReinvitationRedemption =
        ReinvitationRedemption::new;
}
