//! 方式をまたぐ不変条件を、完了の入口で破る負の試験（`PLG-41` の操作 (2)）。受理が 0 件であることを、内部の理由の
//! 完全一致と呼ばれた段で見る。模擬の Plugin と代替の口の範囲〔モック〕で、合格を確定の根拠にしない（`ACPT-7`・`CG-2`）。
//!
//! OIDC と OAuth 2.0 だけを流す。SAML は入口で登録できない（`D-2026-12-19-12`）。安定した識別子の不変条件は、
//! 本体が `ExternalSubject` の中身を見分けないので、ここに拒否の試験を置かない。
//! `CASES` は行の操作の件数に合わせた試験の量で、要件の値ではない。失敗の表示は添字と項目名だけ（`SECR-23`）。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::complete_error::CompleteRejectReason as R;
use super::complete_tests::{Call, Env, PluginAnswer, oauth_env};
use super::connection_status::ConnectionStatus;
use super::connection_status_tests::Answer;
use super::connection_validate_tests::near;
use super::evidence_match_tests::CONN;
use super::flow_store_tests::presented;
use super::secrecy_scan::{
    Kind, Registry, assert_clean, dumps, error_surface, get, registry, scan,
};
use super::{BeginOutcome, ConnectionId, FlowPurpose, PluginError};

const CASES: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    Oidc,
    OAuth,
}

const METHODS: [Method; 2] = [Method::Oidc, Method::OAuth];

/// 拒否した時点までに呼ばれる段。
const CONSUMED: &[&str] = &["consume"];
const BOUND: &[&str] = &["consume", "binding"];
const STATUS: &[&str] = &["consume", "binding", "status"];
const PLUGIN: &[&str] = &["consume", "binding", "status", "secret", "open", "plugin"];
const NONCE: &[&str] = &[
    "consume", "binding", "status", "secret", "open", "plugin", "nonce",
];

/// 1 件ぶんの環境。`case` ごとに `state`・`nonce`・`code_verifier` を変える。
fn env_of(method: Method, case: usize) -> Env {
    let env = match method {
        Method::Oidc => Env::new(),
        Method::OAuth => oauth_env(),
    };
    env.seeded(u8::try_from(case % 256).unwrap())
}

fn answer_of(method: Method) -> PluginAnswer {
    match method {
        Method::Oidc => PluginAnswer::Valid,
        Method::OAuth => PluginAnswer::OAuth,
    }
}

fn start(env: &Env, flow: &str) -> BeginOutcome {
    env.start_for(flow, FlowPurpose::Login)
}

fn accepted(env: &Env, call: &Call<'_>, case: usize) {
    let before = env.finished();
    assert!(env.complete(call).is_ok(), "case {case}");
    assert_eq!(env.finished(), before + 1, "case {case}");
}

fn rejected(env: &Env, call: &Call<'_>, want: R, steps: &[&str], case: usize) {
    let before = env.finished();
    env.log.take();
    let error = env.complete(call).expect_err("rejected");
    assert_eq!(error.reason(), want, "case {case}");
    assert_eq!(env.log.take(), steps, "case {case}");
    assert_eq!(env.finished(), before, "case {case}");
}

/// `CONN` を 1 か所だけ変えた接続 ID。
fn other_connections() -> Vec<String> {
    let inserts = ["a", "x", "0", "2", "-", "_", ".", " "];
    let ids: Vec<String> = near(CONN, &inserts)
        .into_iter()
        .filter(|v| ConnectionId::new(v.as_str()).is_ok())
        .collect();
    assert!(ids.len() >= CASES, "{}", ids.len());
    ids
}

// (1) 開始時の接続の固定: 別の接続のコールバック。
#[test]
fn plg41_2_1_callback_of_another_connection_is_never_accepted() {
    for method in METHODS {
        let mut count = 0;
        for (n, id) in other_connections().iter().enumerate() {
            let env = env_of(method, n);
            let state = presented(&start(&env, "flow-1"));
            let call = Call::good(&state).with_connection(id);
            rejected(&env, &call, R::ConnectionMismatch, BOUND, n);
            count += 1;
        }
        assert!(count >= CASES, "{method:?} {count}");

        let env = env_of(method, 0);
        let state = presented(&start(&env, "flow-1"));
        accepted(&env, &Call::good(&state).with_connection(CONN), 0);
    }
}

// (1) Plugin が別の接続の結果を返す。
#[test]
fn plg41_2_1_result_of_another_connection_is_never_accepted() {
    for method in METHODS {
        let run = |n: usize, id: &str| {
            let env = env_of(method, n);
            env.set_answer(PluginAnswer::OtherConnection);
            env.set_other_connection(id);
            let state = presented(&start(&env, "flow-1"));
            (env, state)
        };
        let mut count = 0;
        for (n, id) in other_connections().iter().enumerate() {
            let (env, state) = run(n, id);
            rejected(&env, &Call::good(&state), R::ConnectionMismatch, PLUGIN, n);
            count += 1;
        }
        assert!(count >= CASES, "{method:?} {count}");

        let (env, state) = run(0, CONN);
        accepted(&env, &Call::good(&state), 0);
    }
}

// (2) 開始と完了の結び付け: 別の流れの結び付けの値で完了する。
#[test]
fn plg41_2_2_state_with_another_flows_binding_is_never_accepted() {
    for method in METHODS {
        let mut count = 0;
        for n in 0..CASES {
            let env = env_of(method, n);
            let (mine, other) = (format!("browser-{n}-a"), format!("browser-{n}-b"));
            env.set_binding_value(&mine);
            let first = presented(&start(&env, "flow-a"));
            env.set_binding_value(&other);
            let second = presented(&start(&env, "flow-b"));

            let swapped = Call::good(&first).with_binding(&other);
            rejected(&env, &swapped, R::BindingMismatch, BOUND, n);
            // 陽性対照: 自分の結び付けの値なら通る。
            accepted(&env, &Call::good(&second).with_binding(&other), n);
            count += 1;
        }
        assert!(count >= CASES, "{method:?} {count}");
    }
}

// (2) 先に受理された流れの結果を、次の流れの完了に返す。OAuth 2.0 は `nonce` が無く、呼び出しの印が守る。
// 方式ごとに分けて、片方の失敗がもう片方を隠さないようにする。
#[test]
fn plg41_2_2_oidc_result_of_an_earlier_flow_is_never_accepted() {
    result_of_an_earlier_flow_is_rejected(Method::Oidc);
}

#[test]
fn plg41_2_2_oauth_result_of_an_earlier_flow_is_never_accepted() {
    result_of_an_earlier_flow_is_rejected(Method::OAuth);
}

fn result_of_an_earlier_flow_is_rejected(method: Method) {
    let mut count = 0;
    for n in 0..CASES {
        let env = env_of(method, n);
        env.set_subject(&format!("subject-{n}"));
        let first = presented(&start(&env, &format!("flow-{n}-a")));
        accepted(&env, &Call::good(&first), n);

        let second = presented(&start(&env, &format!("flow-{n}-b")));
        env.set_answer(PluginAnswer::Previous);
        rejected(&env, &Call::good(&second), R::FlowMismatch, PLUGIN, n);

        // 陽性対照: この呼び出しで作った結果なら通る。
        env.set_answer(answer_of(method));
        let third = presented(&start(&env, &format!("flow-{n}-c")));
        accepted(&env, &Call::good(&third), n);
        count += 1;
    }
    assert!(count >= CASES, "{method:?} {count}");
}

// (2) 実際に始めた別の流れの `nonce` を持つ結果。`nonce` は OIDC だけ。
#[test]
fn plg41_2_2_nonce_of_another_live_flow_is_never_accepted() {
    let run = |n: usize, take_other: bool| {
        let env = env_of(Method::Oidc, n);
        let other = start(&env, "flow-other");
        let mine = start(&env, "flow-mine");
        let source = if take_other { &other } else { &mine };
        env.set_returned_nonce(source.nonce().unwrap().expose());
        let state = presented(&mine);
        (env, state)
    };
    let mut count = 0;
    for n in 0..CASES {
        let (env, state) = run(n, true);
        rejected(&env, &Call::good(&state), R::PluginRejected, NONCE, n);
        count += 1;
    }
    assert!(count >= CASES, "{count}");

    let (env, state) = run(0, false);
    accepted(&env, &Call::good(&state), 0);
}

// (3) 一度だけ: 受理の後と、拒否の後の再提示。
#[test]
fn plg41_2_3_replayed_state_is_never_accepted() {
    for method in METHODS {
        let (mut after_success, mut after_rejection) = (0, 0);
        for n in 0..CASES {
            let env = env_of(method, n);
            let state = presented(&start(&env, "flow-1"));
            accepted(&env, &Call::good(&state), n);
            rejected(&env, &Call::good(&state), R::StateConsumed, CONSUMED, n);
            after_success += 1;

            let env = env_of(method, n);
            let state = presented(&start(&env, "flow-1"));
            let good = || Call::good(&state);
            let (first, want, steps) = match n % 4 {
                0 => (good().with_binding("other"), R::BindingMismatch, BOUND),
                1 => (
                    good().with_connection("other-idp"),
                    R::ConnectionMismatch,
                    BOUND,
                ),
                2 => {
                    env.set_status(Answer::Status(ConnectionStatus::Disabled));
                    (good(), R::ConnectionDisabled, STATUS)
                }
                _ => {
                    env.set_answer(PluginAnswer::Fail(PluginError::Signature));
                    (good(), R::PluginRejected, PLUGIN)
                }
            };
            rejected(&env, &first, want, steps, n);
            env.set_status(Answer::Status(ConnectionStatus::Enabled));
            env.set_answer(answer_of(method));
            rejected(&env, &good(), R::StateConsumed, CONSUMED, n);
            after_rejection += 1;
        }
        assert!(after_success >= CASES, "{method:?} {after_success}");
        assert!(after_rejection >= CASES, "{method:?} {after_rejection}");
    }
}

/// 1 件ぶんの受理か拒否の結果の表示と、その流れの値の登録簿。
fn surfaces(method: Method, n: usize) -> (Vec<String>, Registry) {
    let values = registry();
    let mut env = env_of(method, n);
    env.set_code_and_secret(get(&values, Kind::Code), get(&values, Kind::ClientSecret));
    let binding = get(&values, Kind::Binding);
    env.set_binding_value(binding.expose());
    let out = start(&env, "flow-1");
    let state = presented(&out);
    let good = || Call::good(&state).with_binding(binding.expose());

    let mut reg: Registry = vec![
        (Kind::Code, get(&values, Kind::Code).clone()),
        (Kind::ClientSecret, get(&values, Kind::ClientSecret).clone()),
        (Kind::Binding, binding.clone()),
        (Kind::State, state.clone()),
        (Kind::Verifier, env.last_verifier().expect("verifier")),
    ];
    if let Some(nonce) = out.nonce() {
        reg.push((Kind::Nonce, SecretString::new(nonce.expose().to_owned())));
    }

    let call = match n % 5 {
        0 => good(),
        1 => good().with_connection("other-idp"),
        2 => good().with_binding("other"),
        3 => {
            env.set_status(Answer::Status(ConnectionStatus::Disabled));
            good()
        }
        _ => {
            env.set_answer(PluginAnswer::Fail(PluginError::Signature));
            good()
        }
    };
    let result = env.complete(&call);
    // Plugin まで進むのは受理と Plugin の失敗だけ。走査に登録した値が、実際に渡った値と同じことを確かめる。
    let inputs = env.take_plugin_inputs();
    assert_eq!(inputs.is_some(), matches!(n % 5, 0 | 4), "case {n}");
    if let Some((code, secret, verifier)) = inputs {
        let passed = [
            (Kind::Code, code),
            (Kind::ClientSecret, secret),
            (Kind::Verifier, verifier),
        ];
        for (kind, value) in passed {
            // `assert_eq!` は失敗の表示に値を出すので使わない。
            assert!(
                value.expose() == get(&reg, kind).expose(),
                "case {n} {kind:?}"
            );
        }
    }

    let mut outs = Vec::new();
    match result {
        Ok(accepted) => {
            assert_eq!(n % 5, 0, "case {n}");
            outs.extend(dumps(&accepted));
        }
        Err(error) => {
            assert_ne!(n % 5, 0, "case {n}");
            outs.extend(error_surface(&error));
        }
    }
    outs.extend(error_surface(&env.complete(&good()).expect_err("replayed")));
    (outs, reg)
}

// (5) 秘密を出さない: 受理と拒否の結果の `Debug`・`Display`・`source()` に、流れの値が現れない。
#[test]
fn plg41_2_5_results_never_show_flow_secrets() {
    for method in METHODS {
        let mut count = 0;
        for n in 0..CASES {
            let (outs, reg) = surfaces(method, n);
            assert_clean("completion result", &outs, &reg);
            count += 1;
        }
        assert!(count >= CASES, "{method:?} {count}");

        // 陽性対照: 登録した種類ごとに、その値を出す面を混ぜると検出する。
        let (outs, reg) = surfaces(method, 0);
        let kinds: Vec<Kind> = reg.iter().map(|(kind, _)| *kind).collect();
        let mut want = vec![
            Kind::Code,
            Kind::ClientSecret,
            Kind::Binding,
            Kind::State,
            Kind::Verifier,
        ];
        if method == Method::Oidc {
            want.push(Kind::Nonce);
        }
        assert_eq!(kinds, want, "{method:?}");
        for (kind, value) in &reg {
            let mut mixed = outs.clone();
            mixed.extend(dumps(&value.expose()));
            let found = scan(&mixed, &reg);
            assert!(
                found.iter().any(|f| f.kind == Some(*kind)),
                "{method:?} {kind:?}"
            );
        }
    }
}

// (6) 開始の後に無効化した接続。
#[test]
fn plg41_2_6_disabled_connection_is_never_accepted() {
    for method in METHODS {
        let mut count = 0;
        for n in 0..CASES {
            let env = env_of(method, n);
            let state = presented(&start(&env, "flow-1"));
            env.set_status(Answer::Status(ConnectionStatus::Disabled));
            rejected(&env, &Call::good(&state), R::ConnectionDisabled, STATUS, n);
            assert_eq!(env.secret_requests(), 0, "case {n}");
            count += 1;
        }
        assert!(count >= CASES, "{method:?} {count}");

        // 陽性対照: 無効で拒否した環境を有効に戻すと、新しい流れは通る。
        let env = env_of(method, 0);
        let state = presented(&start(&env, "flow-1"));
        env.set_status(Answer::Status(ConnectionStatus::Disabled));
        rejected(&env, &Call::good(&state), R::ConnectionDisabled, STATUS, 0);
        env.set_status(Answer::Status(ConnectionStatus::Enabled));
        let state = presented(&start(&env, "flow-2"));
        accepted(&env, &Call::good(&state), 0);
    }
}

// (6) 状態の口が、別の接続 ID の「有効」を返す。
#[test]
fn plg41_2_6_status_of_another_connection_is_never_accepted() {
    for method in METHODS {
        let run = |n: usize, id: &str| {
            let env = env_of(method, n);
            let state = presented(&start(&env, "flow-1"));
            let answer = Answer::Other(id.to_owned(), ConnectionStatus::Enabled);
            env.set_status(answer);
            (env, state)
        };
        let mut seen = BTreeSet::new();
        for (n, id) in other_connections().iter().enumerate() {
            let (env, state) = run(n, id);
            rejected(&env, &Call::good(&state), R::ConnectionUnknown, STATUS, n);
            assert_eq!(env.secret_requests(), 0, "case {n}");
            seen.insert(id.clone());
        }
        assert!(seen.len() >= CASES, "{method:?} {}", seen.len());

        let (env, state) = run(0, CONN);
        accepted(&env, &Call::good(&state), 0);
    }
}
