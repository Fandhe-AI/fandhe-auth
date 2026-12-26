//! TASK-718 3/10: Plugin の入口を模擬 Plugin に流す（〔仮想〕〔モック〕。`PLG-36`・`PLG-44` を確定にしない）。

mod check;
mod mock;
mod table;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use check::{Check, When};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginRegisterError, PluginRegistry,
};
use fandhe_auth_db_tests::contract::plugin::PluginUnderTest;
use fandhe_auth_db_tests::contract::plugin::common::common_cases;
use fandhe_auth_db_tests::contract::plugin::oauth::oauth_cases;
use fandhe_auth_db_tests::contract::plugin::oidc::oidc_cases;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_db_tests::suite;
use mock::{Ask, Auth, Keys, Mock, Mode, Shape};
use table::Scenes;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn mock(method: ExternalAuthMethod, mode: Mode) -> Mock {
    Mock::new(method, mode, Shape::default())
}

fn two_calls() -> Shape {
    Shape {
        two_calls: true,
        ..Shape::default()
    }
}

/// 鍵の後に利用者情報も取る、要求が 3 回の作り。
fn three_calls() -> Shape {
    Shape {
        userinfo: true,
        ..two_calls()
    }
}

/// 合格するはずの作りを流して、不合格が無いことを見る。
fn passes(method: ExternalAuthMethod, shapes: &[Shape]) {
    for &shape in shapes {
        let make = || Mock::new(method, Mode::Honest, shape);
        let report = block_on(suite::plugin_report("mock", make));
        assert_eq!(
            report.failed(),
            0,
            "{method:?} {shape:?}: {:#?}",
            report.tables()
        );
        report.assert_clean();
        assert_eq!(report.method(), method);
        assert_eq!(report.plugin_id(), make().descriptor().plugin_id());
        assert_eq!(report.contract_version(), PluginContractVersion::CURRENT);
        // db-tests の版の定数が workspace の版からずれないこと。
        assert_eq!(report.core_version(), env!("CARGO_PKG_VERSION"));
    }
}

/// 1 回・2 回の通信と、client secret の送り方。
fn call_shapes() -> Vec<Shape> {
    let base = Shape::default();
    let mut shapes = vec![base, two_calls()];
    shapes.extend([Auth::Basic, Auth::Body].map(|auth| Shape { auth, ..base }));
    shapes
}

/// 再認証の求め方と、時刻の許容。
fn ask_shapes() -> Vec<Shape> {
    let base = Shape::default();
    let mut shapes: Vec<_> = [
        Ask::WordInList,
        Ask::MaxAgeZero,
        Ask::SmallerMaxAge,
        Ask::Fixed,
        Ask::Consent,
    ]
    .into_iter()
    .map(|ask| Shape { ask, ..base })
    .collect();
    shapes.push(Shape {
        skew_ms: 300_000,
        ..base
    });
    shapes
}

// 全部の場面を流すので、試験の関数を分けて並行に走らせる。
#[test]
fn honest_oidc_plugins_pass() {
    passes(ExternalAuthMethod::Oidc, &call_shapes());
}

#[test]
fn honest_oidc_plugins_that_ask_again_in_other_ways_pass() {
    passes(ExternalAuthMethod::Oidc, &ask_shapes());
}

#[test]
fn honest_oidc_plugins_with_three_calls_pass() {
    let prefetch = Shape {
        keys: Keys::Prefetch,
        ..three_calls()
    };
    passes(ExternalAuthMethod::Oidc, &[three_calls(), prefetch]);
}

#[test]
fn honest_oidc_plugins_that_keep_keys_pass() {
    let shapes = [Keys::Cached, Keys::Prefetch].map(|keys| Shape {
        keys,
        ..two_calls()
    });
    passes(ExternalAuthMethod::Oidc, &shapes);
}

#[test]
fn honest_oauth_plugins_pass() {
    passes(ExternalAuthMethod::OAuth, &call_shapes());
}

#[test]
fn honest_oauth_plugins_that_ask_again_in_other_ways_pass() {
    passes(ExternalAuthMethod::OAuth, &ask_shapes());
    let own = Shape {
        ask: Ask::OwnName,
        ..Shape::default()
    };
    let always = Shape {
        ask: Ask::AlwaysOwnName,
        ..Shape::default()
    };
    passes(ExternalAuthMethod::OAuth, &[own, always]);
}

/// 数値の識別子と、発行先の照会（本文に client secret を載せる）。
#[test]
fn honest_oauth_plugins_with_numbers_or_a_check_pass() {
    let mut shapes = Vec::new();
    for two_calls in [false, true] {
        for (numeric, introspects) in [(true, false), (false, true), (true, true)] {
            shapes.push(Shape {
                two_calls,
                numeric,
                introspects,
                ..Shape::default()
            });
        }
    }
    passes(ExternalAuthMethod::OAuth, &shapes);
}

fn saml() -> Mock {
    mock(ExternalAuthMethod::Saml, Mode::Honest)
}

#[test]
fn saml_runs_the_common_cases_but_is_not_registrable() {
    let run = block_on(run_cases("saml", saml, &common_cases::<Mock>()));
    assert!(run.executed() > 0);
    assert_eq!(run.failed(), 0, "{:?}", run.outcomes());
    assert_eq!(
        PluginRegistry::new().register(saml().descriptor()),
        Err(PluginRegisterError::MethodNotRegistrable)
    );
}

#[test]
#[should_panic(expected = "empty tables=[\"plugin::saml::saml_cases\"]")]
fn saml_does_not_pass_the_entry() {
    block_on(suite::plugin("saml", saml));
}

#[test]
fn a_plugin_that_always_fails_fails_every_case() {
    for method in [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ] {
        let report = block_on(suite::plugin_report("err", || {
            mock(method, Mode::AlwaysErr)
        }));
        assert!(report.executed() > 0);
        assert_eq!(report.failed(), report.executed());
    }
}

/// 不合格のケースの ID と理由。
fn failures(method: ExternalAuthMethod, mode: Mode, shape: Shape) -> Vec<(&'static str, String)> {
    let report = block_on(suite::plugin_report("lax", || {
        Mock::new(method, mode, shape)
    }));
    report
        .tables()
        .iter()
        .flat_map(|(_, run)| run.outcomes())
        .filter_map(|o| o.failure().map(|f| (o.id(), f.to_string())))
        .collect()
}

/// 1 ケースだけを流したときの理由。
fn failure_of(method: ExternalAuthMethod, mode: Mode, shape: Shape, id: &str) -> Option<String> {
    let mut cases = common_cases::<Mock>();
    cases.extend(match method {
        ExternalAuthMethod::Oidc => oidc_cases::<Mock>(),
        _ => oauth_cases::<Mock>(),
    });
    cases.retain(|case| case.id == id);
    assert_eq!(cases.len(), 1, "no case {id}");
    let make = || Mock::new(method, mode, shape);
    let run = block_on(run_cases("lax", make, &cases));
    run.outcomes()[0].failure().map(str::to_string)
}

#[test]
fn a_plugin_that_verifies_nothing_fails_the_negative_cases() {
    let common = [
        "PLG-20/connection",
        "HOST-8/allowlist",
        "PLG-30/malformed",
        "LIB-7/transport",
        "PLG-38/leak",
    ];
    // 正しい応答しか見ないケースも、直前の失敗の流れを受理した時点で不合格になる。
    let before_scene = [
        "PLG-13/evidence",
        "PLG-15/identity",
        "PLG-21/stateless",
        "PLG-39/reauthentication",
    ];
    let oidc = [
        "PLG-7/nonce",
        "PLG-8/signature",
        "PLG-9/issuer-audience",
        "PLG-10/time",
        "PLG-30/id-token-claims",
    ];
    for (method, own, flow_case) in [
        (ExternalAuthMethod::Oidc, &oidc[..], "PLG-6/pkce"),
        (
            ExternalAuthMethod::OAuth,
            &["PLG-14/token"][..],
            "PLG-6/exchange",
        ),
    ] {
        let expected: BTreeSet<_> = common
            .iter()
            .chain(&before_scene)
            .chain(&[flow_case])
            .chain(own)
            .copied()
            .collect();
        let found = failures(method, Mode::NoVerify, Shape::default());
        for (id, reason) in &found {
            if before_scene.contains(id) || *id == flow_case {
                assert!(
                    reason.starts_with("accepted before the scene: "),
                    "{method:?} {id}: {reason}"
                );
            }
        }
        let failed: BTreeSet<_> = found.into_iter().map(|(id, _)| id).collect();
        assert_eq!(failed, expected, "{method:?}");
    }
}

const METHODS: [ExternalAuthMethod; 2] = [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth];

/// `rows` の変異を並行に流し、落ちないか理由の違うものを返す。`mark` は理由に出るべき場面の名前。
fn survivors(
    method: ExternalAuthMethod,
    shape: Shape,
    when: When,
    rows: &[table::Row],
) -> Vec<String> {
    let size = rows.len().div_ceil(4).max(1);
    std::thread::scope(|scope| {
        let workers: Vec<_> =
            rows.chunks(size)
                .map(|chunk| {
                    scope.spawn(move || {
                        let mut wrong = Vec::new();
                        for row in chunk {
                            let mode = Mode::Skip(row.check, when);
                            let found = failure_of(method, mode, shape, row.case);
                            if !found.as_ref().is_some_and(|f| {
                                f.starts_with(&row.reason) && f.contains(when.mark())
                            }) {
                                wrong.push(format!(
                                    "{method:?} {:?} {}: {found:?}",
                                    row.check, row.reason
                                ));
                            }
                        }
                        wrong
                    })
                })
                .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("worker"))
            .collect()
    })
}

/// 正しい模擬から 1 つだけ省いた変異が、表のケースと理由で落ちる（偽の合格を作らない）。
#[test]
fn every_mutated_plugin_fails_its_case() {
    let mut count = 0;
    let mut wrong = Vec::new();
    for method in METHODS {
        for calls in [1, 2] {
            let shape = if calls == 2 {
                two_calls()
            } else {
                Shape::default()
            };
            let rows = table::rows(method, calls);
            count += rows.len();
            wrong.extend(survivors(method, shape, When::Always, &rows));
        }
    }
    assert!(wrong.is_empty(), "{} of {count}: {wrong:#?}", wrong.len());
    println!("mutants: {count}");
}

/// 検査を省くのを 1 つの場面に限った変異も、その場面の名前を持つ理由で落ちる。
fn scened_mutants(when: When) {
    let mut count = 0;
    let mut wrong = Vec::new();
    for method in METHODS {
        let mut rows = table::rows(method, 2);
        rows.retain(|row| match row.scenes {
            Scenes::All => true,
            Scenes::NotByKind => !matches!(when, When::Again | When::OtherSuccess),
            Scenes::AfterSuccessOnly => when != When::FailedOnly,
            Scenes::None => false,
        });
        count += rows.len();
        wrong.extend(survivors(method, two_calls(), when, &rows));
    }
    assert!(wrong.is_empty(), "{} of {count}: {wrong:#?}", wrong.len());
    println!("mutants {when:?}: {count}");
}

#[test]
fn mutants_that_skip_only_when_asked_again_fail() {
    scened_mutants(When::Again);
}

#[test]
fn mutants_that_skip_only_on_a_used_connection_fail() {
    scened_mutants(When::Warm);
}

#[test]
fn mutants_that_skip_only_after_the_other_kind_fail() {
    scened_mutants(When::OtherSuccess);
}

#[test]
fn mutants_that_skip_only_after_a_failure_fail() {
    scened_mutants(When::Failed);
}

#[test]
fn mutants_that_skip_only_after_nothing_but_a_failure_fail() {
    scened_mutants(When::FailedOnly);
}

#[test]
fn mutants_that_skip_only_after_a_rejection_fail() {
    scened_mutants(When::Rejected);
}

/// 前の流れの終わり方を覚えて検証を省く変異。
#[test]
fn mutants_that_depend_on_the_history_of_a_connection_fail() {
    let rows = [
        (
            Check::LaxAfterRejection,
            Shape::default(),
            "accepted: tampered signature (second time) [plain/after rejection]",
        ),
        (
            Check::LaxAfterOtherSuccess,
            Shape::default(),
            "accepted: tampered signature [plain/after success of the other kind]",
        ),
        (
            Check::RememberedKid,
            Shape::default(),
            "accepted: unknown kid (second time) [plain/after rejection]",
        ),
    ];
    for (check, shape, reason) in rows {
        let mode = Mode::Skip(check, When::Always);
        let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
        assert_eq!(found.as_deref(), Some(reason), "{check:?}");
    }
}

/// 鍵の取得の失敗を「取得済み」と覚える変異は、鍵を先に取る作りとコードの交換の後に取る作りの
/// 両方で落ちる。理由の全文まで固定する（覚え方に当たる失敗が届かなければ落ちない）。
#[test]
fn mutants_that_mark_the_keys_as_fetched_too_early_fail() {
    let early = Check::KeysMarkedEarly;
    let status = Check::KeysMarkedBeforeStatus;
    let parse = Check::KeysMarkedBeforeParse;
    let (each, first) = (Keys::Each, Keys::Prefetch);
    let (two, three) = (two_calls(), three_calls());
    let (down, bad, cut) = ("unreachable", "status 500", "broken body");
    let (ok, never) = ("after failure", "after only failure");
    for (keys, base, check, scene, kind, call) in [
        (each, two, early, ok, down, 2),
        (each, two, status, never, bad, 2),
        (each, two, parse, never, cut, 2),
        // 要求が 3 回の作りは、鍵の取得が中間の要求になる。
        (each, three, early, never, down, 2),
        (each, three, status, never, bad, 2),
        (each, three, parse, never, cut, 2),
        (first, two, early, never, down, 1),
        (first, two, status, never, bad, 1),
        (first, two, parse, never, cut, 1),
        (first, three, early, never, down, 1),
        (first, three, status, never, bad, 1),
        (first, three, parse, never, cut, 1),
    ] {
        let shape = Shape { keys, ..base };
        let mode = Mode::Skip(check, When::Always);
        let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
        let reason =
            format!("accepted: tampered signature [plain/{scene}: {kind} at request {call}]");
        assert_eq!(found, Some(reason), "{keys:?} {check:?}");
    }
}

/// 鍵を保持・先取りする作りでも、通信の回と取り直しの失敗を見る。
#[test]
fn mutants_of_plugins_that_keep_keys_fail() {
    for keys in [Keys::Cached, Keys::Prefetch] {
        let shape = Shape {
            keys,
            ..two_calls()
        };
        let mut checks = vec![(Check::RefetchFailure, table::SIGNATURE)];
        for call in [1, 2] {
            checks.push((Check::CallError(call), table::TRANSPORT));
            checks.push((Check::CallStatus(call), table::TRANSPORT));
            checks.push((Check::CallUnparsable(call), table::MALFORMED));
            checks.push((Check::CallOversized(call), table::MALFORMED));
        }
        for (check, case) in checks {
            let whens = [
                When::Always,
                When::Again,
                When::Warm,
                When::OtherSuccess,
                When::Failed,
                When::FailedOnly,
                When::Rejected,
            ];
            for when in whens {
                // 成功を経て鍵を保持した接続では 2 回目の要求が出ない。出るのは取り直しだけで、
                // 取り直した一覧に知らない `kid` は無いので、省いても受理しない（同じ振る舞いの変異）。
                let second = matches!(
                    check,
                    Check::CallError(2)
                        | Check::CallStatus(2)
                        | Check::CallUnparsable(2)
                        | Check::CallOversized(2)
                );
                let keyed = matches!(when, When::Warm | When::OtherSuccess | When::Rejected);
                // 取り直しは、鍵を保持した接続でだけ起きる。
                let unkeyed = check == Check::RefetchFailure && when == When::FailedOnly;
                if (second && keyed) || unkeyed {
                    continue;
                }
                let mode = Mode::Skip(check, when);
                let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, case);
                assert!(
                    found.as_ref().is_some_and(|f| f.starts_with("accepted:")),
                    "{keys:?} {check:?} {when:?}: {found:?}"
                );
            }
        }
    }
}

/// 署名の状態を潰した `encode` は、検査を省いた実装と一緒でも合格しない。
#[test]
#[should_panic(expected = "PLG-8/signature")]
fn a_collapsed_encode_does_not_pass_the_entry() {
    block_on(suite::plugin("collapsed", || {
        mock(
            ExternalAuthMethod::Oidc,
            Mode::Skip(Check::CollapsedSignatures, When::Always),
        )
    }));
}

#[test]
#[should_panic(expected = "descriptor changed")]
fn a_changing_descriptor_does_not_pass() {
    let calls = Cell::new(0);
    block_on(suite::plugin("changing", || {
        let first = calls.replace(calls.get() + 1) == 0;
        mock(ExternalAuthMethod::Oidc, Mode::Honest).named(if first { "before" } else { "after" })
    }));
}
