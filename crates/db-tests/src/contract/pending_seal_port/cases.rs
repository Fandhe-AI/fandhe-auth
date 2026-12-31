//! 暗号の口の 8 件。名前は仮称で、件数と入口の形は最初の版の公開の前に確かめる
//! （`D-2026-12-30-13` の (3)(k)）。

use fandhe_auth_client::pending_port::{PendingContext, SealedPending};
use fandhe_auth_secret::SecretString;

use super::harness::{
    changed_forms, context, identical, opens, restores, seal, shows, synthetic, visible_forms,
};
use super::{EnvironmentFailed, PendingSealEnvironment};

/// 往復と平文の確かめに使う、短い平文と長い平文の文字数。
const LENGTHS: [usize; 2] = [64, 4096];
/// 暗号文の書き換えに使う平文の文字数（書き換えの回数は暗号文の長さに比例する）。
const CHANGED_LENGTHS: [usize; 2] = [64, 1024];
/// 関連データの文字数。
const CONTEXT_LENGTH: usize = 200;
/// 同じ値を 2 回暗号化する組の数。
const PAIRS: usize = 100;
const ENVIRONMENT: &str = "environment failed";
const UNCHANGED: &str = "the unchanged value did not open";
/// 途中から全部を断る口は、書き換えの確かめを素通りする。後で元の値を開き直して見分ける。
const STOPPED: &str = "the unchanged value did not open after the refused ones";

pub(crate) type PendingSealCase<E> = (&'static str, fn(&E) -> Result<(), &'static str>);

pub(crate) fn seal_cases<E: PendingSealEnvironment>() -> Vec<PendingSealCase<E>> {
    vec![
        ("seal round trip", round_trip),
        ("sealed change", sealed_change),
        ("context change", context_change),
        ("other key", other_key),
        ("same key other instance", other_instance),
        ("plaintext hidden", plaintext_hidden),
        ("sealed differs", sealed_differs),
        ("mixed pairs", mixed_pairs),
    ]
}

fn ensure(ok: bool, reason: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(reason) }
}

fn port<E: PendingSealEnvironment>(env: &E) -> Result<E::Port, &'static str> {
    env.open_port().map_err(|EnvironmentFailed| ENVIRONMENT)
}

fn secret(len: usize) -> SecretString {
    SecretString::new(synthetic(len))
}

fn round_trip<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    let port = port(env)?;
    for len in LENGTHS {
        let (context, plaintext) = (context(synthetic(CONTEXT_LENGTH)), secret(len));
        let sealed = seal(&port, &context, &plaintext)?;
        ensure(
            restores(&port, &context, &sealed, &plaintext),
            "open did not return the plaintext",
        )?;
    }
    Ok(())
}

fn sealed_change<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    let port = port(env)?;
    for len in CHANGED_LENGTHS {
        let context = context(synthetic(CONTEXT_LENGTH));
        let sealed = seal(&port, &context, &secret(len))?;
        ensure(opens(&port, &context, &sealed), UNCHANGED)?;
        ensure(
            changed_forms(sealed.as_secret())
                .all(|changed| !opens(&port, &context, &SealedPending::new(changed))),
            "a changed sealed value was opened",
        )?;
        ensure(opens(&port, &context, &sealed), STOPPED)?;
    }
    Ok(())
}

fn context_change<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    let port = port(env)?;
    let own = context(synthetic(CONTEXT_LENGTH));
    let sealed = seal(&port, &own, &secret(64))?;
    ensure(opens(&port, &own, &sealed), UNCHANGED)?;
    ensure(
        changed_forms(own.as_secret())
            .all(|changed| !opens(&port, &PendingContext::from_secret(changed), &sealed)),
        "a value was opened with a changed context",
    )?;
    ensure(opens(&port, &own, &sealed), STOPPED)
}

fn other_key<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    let own = port(env)?;
    let other = env
        .open_other_key()
        .map_err(|EnvironmentFailed| ENVIRONMENT)?;
    let (context, plaintext) = (context(synthetic(CONTEXT_LENGTH)), secret(64));
    let sealed = seal(&own, &context, &plaintext)?;
    let foreign = seal(&other, &context, &plaintext)?;
    // 別の鍵の口が何も開けないだけでは、合格にしない。
    ensure(
        opens(&own, &context, &sealed) && opens(&other, &context, &foreign),
        UNCHANGED,
    )?;
    ensure(
        !opens(&other, &context, &sealed) && !opens(&own, &context, &foreign),
        "a value sealed with another key was opened",
    )?;
    ensure(
        opens(&own, &context, &sealed) && opens(&other, &context, &foreign),
        STOPPED,
    )
}

fn other_instance<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    let (one, two) = (port(env)?, port(env)?);
    for (from, to) in [(&one, &two), (&two, &one)] {
        let (context, plaintext) = (context(synthetic(CONTEXT_LENGTH)), secret(64));
        let sealed = seal(from, &context, &plaintext)?;
        ensure(
            restores(to, &context, &sealed, &plaintext),
            "another instance with the same key did not open the value",
        )?;
    }
    Ok(())
}

fn plaintext_hidden<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    let port = port(env)?;
    for len in LENGTHS {
        let text = synthetic(len);
        let context = context(synthetic(CONTEXT_LENGTH));
        let sealed = seal(&port, &context, &SecretString::new(text.clone()))?;
        ensure(
            visible_forms(&text).all(|form| !shows(&sealed, &form)),
            "the sealed value shows a part of the plaintext",
        )?;
    }
    Ok(())
}

fn sealed_differs<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    // 口ごとに同じ順で繰り返す nonce も見つけるため、2 つのインスタンスで組にする。
    let (one, two) = (port(env)?, port(env)?);
    let (context, plaintext) = (context(synthetic(CONTEXT_LENGTH)), secret(64));
    let mut seen = Vec::with_capacity(PAIRS * 2);
    for _ in 0..PAIRS {
        for port in [&one, &two] {
            let sealed = seal(port, &context, &plaintext)?;
            ensure(
                !seen.iter().any(|old| identical(old, &sealed)),
                "sealing the same value twice gave the same result",
            )?;
            seen.push(sealed);
        }
    }
    Ok(())
}

fn mixed_pairs<E: PendingSealEnvironment>(env: &E) -> Result<(), &'static str> {
    let port = port(env)?;
    let first = context(synthetic(CONTEXT_LENGTH));
    let second = context(synthetic(CONTEXT_LENGTH));
    let first_sealed = seal(&port, &first, &secret(64))?;
    let second_sealed = seal(&port, &second, &secret(64))?;
    ensure(
        opens(&port, &first, &first_sealed) && opens(&port, &second, &second_sealed),
        UNCHANGED,
    )?;
    ensure(
        !opens(&port, &second, &first_sealed) && !opens(&port, &first, &second_sealed),
        "a value was opened with the context of another value",
    )?;
    ensure(
        opens(&port, &first, &first_sealed) && opens(&port, &second, &second_sealed),
        STOPPED,
    )
}
