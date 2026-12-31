//! TASK-718 3/10: Plugin の入口を模擬 Plugin に流す（〔仮想〕〔モック〕。`PLG-36`・`PLG-44` を確定にしない）。

mod check;
mod escape_mutants;
mod mock;
#[path = "../s256/mod.rs"]
mod s256;
mod spec_mutants;
mod table;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use check::{Check, When};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry,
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

/// `items` を並べて流す。長い試験が 1 本で残ると、全体の終わりが遅れる。
fn each_at_once<T: Sync>(items: &[T], check: impl Fn(&T) + Sync) {
    let check = &check;
    std::thread::scope(|scope| {
        for chunk in items.chunks(items.len().div_ceil(4).max(1)) {
            scope.spawn(move || chunk.iter().for_each(check));
        }
    });
}

/// 合格するはずの作りを流して、不合格が無いことを見る。
fn passes(method: ExternalAuthMethod, shapes: &[Shape]) {
    each_at_once(shapes, |&shape| {
        let make = || Mock::new(method, Mode::Honest, shape);
        let report = block_on(suite::plugin_report("mock", make));
        assert_eq!(
            report.failed(),
            0,
            "{method:?} {shape:?}: {:#?}",
            report.tables()
        );
        report.assert_clean();
        assert!(report.descriptor_stable());
        assert!(report.empty_tables().is_empty());
        assert_eq!(report.method(), method);
        assert_eq!(report.plugin_id(), make().descriptor().plugin_id());
        assert_eq!(report.contract_version(), PluginContractVersion::CURRENT);
        // db-tests の版の定数が workspace の版からずれないこと。
        assert_eq!(report.core_version(), env!("CARGO_PKG_VERSION"));
        assert!(report.missing().is_empty(), "{:?}", report.missing());
        report.assert_clean_for(&make().descriptor(), env!("CARGO_PKG_VERSION"));
        rejects_the_other_method(&report);
    });
}

/// OIDC と OAuth の報告は、同じ ID でも互いの方式の登録には使えない。
fn rejects_the_other_method(report: &suite::PluginReport) {
    let other = match report.method() {
        ExternalAuthMethod::Oidc => ExternalAuthMethod::OAuth,
        _ => ExternalAuthMethod::Oidc,
    };
    let descriptor = PluginDescriptor::new(
        report.plugin_id().clone(),
        other,
        report.contract_version(),
        BTreeSet::new(),
    );
    let check = || report.assert_clean_for(&descriptor, env!("CARGO_PKG_VERSION"));
    let panic = catch_unwind(AssertUnwindSafe(check)).expect_err("method mismatch");
    let why = panic.downcast_ref::<String>().expect("message");
    assert!(why.ends_with("mismatched=[\"method\"]"), "{why}");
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
    let cached = Shape {
        keys: Keys::Cached,
        ..three_calls()
    };
    // 鍵を毎回取る `three_calls()` は `honest_plugins_that_send_the_access_token_pass` が流す（同じ形。#8260）。
    passes(ExternalAuthMethod::Oidc, &[prefetch, cached]);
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

// 流れの `code_challenge` を使わず `code_verifier` から計算する作り（共通部品の形）も通る。
#[test]
fn honest_plugins_that_compute_the_challenge_themselves_pass() {
    let shape = Shape {
        derives_challenge: true,
        ..two_calls()
    };
    passes(ExternalAuthMethod::Oidc, &[shape]);
    let shape = Shape {
        derives_challenge: true,
        ..Shape::default()
    };
    passes(ExternalAuthMethod::OAuth, &[shape]);
}

#[test]
fn a_wrong_challenge_source_fails_every_case() {
    let mode = Mode::Skip(Check::WrongChallengeSource, When::Always);
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        let report = block_on(suite::plugin_report("source", || {
            Mock::new(method, mode, Shape::default())
        }));
        assert!(report.executed() > 0);
        assert_eq!(report.failed(), report.executed());
        let found = failures(method, mode, Shape::default());
        assert!(
            found
                .iter()
                .all(|(_, why)| why.contains("CodeChallengeSource does not compute S256")),
            "{found:?}"
        );
    }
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

// PLG-41 の操作 (2) のうち SAML 型で流せる範囲。1 つ壊した模擬は、共通の組で落ちる。SAML は本体の入口を
// 流せないので、行の件数には数えない。
#[test]
fn broken_saml_mocks_fail_the_common_cases() {
    use check::{Outlet, Value};
    let rows = [
        (
            Check::IdentityByEmail,
            "PLG-15/identity",
            "outcome subject differs",
        ),
        (
            Check::CompletePlugin,
            "PLG-20/connection",
            "sent a request: another plugin",
        ),
        (
            Check::SecretsConnection,
            "PLG-20/connection",
            "sent a request: another secret",
        ),
        (
            Check::OutboundConnection,
            "PLG-20/connection",
            "sent a request: another outbound",
        ),
        (
            Check::Leak(Outlet::OnReject, Value::ClientSecret),
            "PLG-38/leak",
            "a secret goes to another destination",
        ),
    ];
    for (check, id, reason) in rows {
        let mut cases = common_cases::<Mock>();
        cases.retain(|case| case.id == id);
        assert_eq!(cases.len(), 1, "no case {id}");
        let make = || mock(ExternalAuthMethod::Saml, Mode::Skip(check, When::Always));
        let run = block_on(run_cases("saml", make, &cases));
        let found = run.outcomes()[0].failure();
        assert!(
            found.is_some_and(|f| f.starts_with(reason)),
            "{check:?}: {found:?}"
        );
    }
}

// SAML では `CodeChallengeSource` を呼ばないので、口がどんな値を返しても同じ結果になる。
#[test]
fn saml_does_not_ask_the_challenge_source() {
    let wrong = || {
        let mode = Mode::Skip(Check::WrongChallengeSource, When::Always);
        mock(ExternalAuthMethod::Saml, mode)
    };
    let run = block_on(run_cases("saml", wrong, &common_cases::<Mock>()));
    assert!(run.executed() > 0);
    assert_eq!(run.failed(), 0, "{:?}", run.outcomes());
}

#[test]
#[should_panic(expected = "empty tables=[\"plugin::saml::saml_cases\"]")]
fn saml_does_not_pass_the_entry() {
    block_on(suite::plugin("saml", saml));
}

#[test]
#[should_panic(expected = "empty tables=[\"plugin::saml::saml_cases\"]")]
fn saml_does_not_pass_even_when_the_registration_matches() {
    let report = block_on(suite::plugin_report("saml", saml));
    report.assert_clean_for(&saml().descriptor(), env!("CARGO_PKG_VERSION"));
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

/// 1 ケースだけを流したときの理由。変異ごとの結果を 1 行で出す（`--nocapture` で読む）。
fn failure_of(method: ExternalAuthMethod, mode: Mode, shape: Shape, id: &str) -> Option<String> {
    let mut cases = common_cases::<Mock>();
    cases.extend(match method {
        ExternalAuthMethod::Oidc => oidc_cases::<Mock>(),
        ExternalAuthMethod::OAuth => oauth_cases::<Mock>(),
        // SAML の方式の組は 0 件で、共通の組だけを流す。
        ExternalAuthMethod::Saml => Vec::new(),
        other => panic!("unknown method: {other:?}"),
    });
    cases.retain(|case| case.id == id);
    assert_eq!(cases.len(), 1, "no case {id}");
    let make = || Mock::new(method, mode, shape);
    let run = block_on(run_cases("lax", make, &cases));
    let failure = run.outcomes()[0].failure().map(str::to_string);
    let result = if failure.is_some() {
        "Detected"
    } else {
        "Survived"
    };
    let reason = failure.as_deref().unwrap_or("-");
    println!(
        "mutant={method:?}/{mode:?} shape={shape:?} case={id} result={result} reason={reason}"
    );
    failure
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

/// 取り直しの前に鍵を消す変異は、次の流れの改竄した署名の受理で落ちる。理由の全文まで固定する
/// （取り直しの要求が届かなければ落ちない）。
#[test]
fn mutants_that_lose_the_keys_on_a_refetch_fail() {
    for keys in [Keys::Cached, Keys::Prefetch] {
        for (check, after) in [
            (
                Check::KeysDroppedUnreachable,
                "unknown kid with a failing request at request 2",
            ),
            (
                Check::KeysDroppedStatus,
                "unknown kid with a failing status at request 2",
            ),
            (
                Check::KeysDroppedBrokenBody,
                "unknown kid with a broken body at request 2",
            ),
            (Check::KeysDroppedKidAbsent, "unknown kid"),
        ] {
            let shape = Shape {
                keys,
                ..two_calls()
            };
            let mode = Mode::Skip(check, When::Always);
            let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
            let reason =
                format!("accepted: tampered signature after {after} [plain/after success]");
            assert_eq!(found, Some(reason), "{keys:?} {check:?}");
        }
    }
}

/// 取り直しの間隔（30 秒）と鍵の保持の期限（10 分）を持つ作り。
fn timed_shapes() -> [Shape; 3] {
    let timed = |keys, base| Shape {
        keys,
        timed: true,
        ..base
    };
    [
        timed(Keys::Cached, two_calls()),
        timed(Keys::Prefetch, two_calls()),
        timed(Keys::Cached, three_calls()),
    ]
}

#[test]
fn honest_oidc_plugins_that_limit_refetches_pass() {
    passes(ExternalAuthMethod::Oidc, &timed_shapes());
}

/// 間隔を守る作りでも、取り直しが実際に試される（試されなければ、取り直しの壊れ方は見えない）。
#[test]
fn a_plugin_that_limits_refetches_is_made_to_refetch() {
    let mut cases = oidc_cases::<Mock>();
    cases.retain(|case| case.id == table::SIGNATURE);
    for shape in timed_shapes() {
        let count = Arc::new(AtomicUsize::new(0));
        let make = || {
            let mut mock = Mock::new(ExternalAuthMethod::Oidc, Mode::Honest, shape);
            mock.refetches = Arc::clone(&count);
            mock
        };
        let run = block_on(run_cases("timed", make, &cases));
        assert_eq!(run.outcomes()[0].failure(), None, "{shape:?}");
        assert!(count.load(Ordering::Relaxed) > 0, "{shape:?}");
    }
}

/// 間隔と期限を持つ作りの取り直しの壊れ方は、理由の全文まで固定する。
#[test]
fn mutants_of_plugins_that_limit_refetches_fail() {
    let failing = "unknown kid with a failing request at request 2";
    for shape in timed_shapes().into_iter().take(2) {
        // 期限の後の鍵の要求は、先に取る作りでは 1 回目、交換の後に取る作りでは 2 回目。
        let keys_call = if shape.keys == Keys::Prefetch { 1 } else { 2 };
        for (check, reason) in [
            (
                Check::KeysDroppedUnreachable,
                format!("accepted: tampered signature after {failing}"),
            ),
            (
                Check::KeysDroppedStatus,
                "accepted: tampered signature after unknown kid with a failing status at request 2"
                    .to_string(),
            ),
            (
                Check::KeysDroppedBrokenBody,
                "accepted: tampered signature after unknown kid with a broken body at request 2"
                    .to_string(),
            ),
            (
                Check::KeysDroppedKidAbsent,
                "accepted: tampered signature after unknown kid".to_string(),
            ),
            (Check::RefetchFailure, format!("accepted: {failing}")),
            (
                Check::AbsentKidAccepted,
                "accepted: unknown kid".to_string(),
            ),
            (
                Check::StaleKeys,
                format!("accepted: stale keys with a failing request at request {keys_call}"),
            ),
        ] {
            let mode = Mode::Skip(check, When::Always);
            let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
            let reason = format!("{reason} [plain/after success]");
            assert_eq!(found, Some(reason), "{:?} {check:?}", shape.keys);
        }
    }
}

/// 鍵のほかの取得だけを長く保持する作りは、鍵の保持と取り違えない。
#[test]
fn honest_oidc_plugins_that_keep_only_other_settings_pass() {
    let shapes = [Keys::Each, Keys::Cached, Keys::Prefetch].map(|keys| Shape {
        keys,
        discovery: true,
        ..two_calls()
    });
    passes(ExternalAuthMethod::Oidc, &shapes);
}

/// 鍵の保持に期限が無い作りと、使うたびに期限が延びる作りは、入れ替えた旧い鍵の受理で落ちる。
/// 未知の `kid` で取り直さない形でも同じ。
#[test]
fn mutants_that_keep_keys_past_the_expiry_fail() {
    let discovery = Shape {
        discovery: true,
        ..two_calls()
    };
    let mut shapes = vec![Shape::default()];
    for keys in [Keys::Cached, Keys::Prefetch] {
        for base in [two_calls(), three_calls(), discovery] {
            for (timed, no_refetch) in [(false, false), (true, false), (false, true)] {
                shapes.push(Shape {
                    keys,
                    timed,
                    no_refetch,
                    ..base
                });
            }
        }
    }
    each_at_once(&shapes, |&shape| {
        for check in [Check::KeysNeverExpire, Check::KeysExpireAfterLastUse] {
            // 鍵の一覧を別に取らない形には、延びる期限が無い。
            if !shape.two_calls && check == Check::KeysExpireAfterLastUse {
                continue;
            }
            let mode = Mode::Skip(check, When::Always);
            let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
            assert_eq!(
                found.as_deref(),
                Some("accepted: a retired key after the keys expired [plain/after success]"),
                "{shape:?} {check:?}"
            );
        }
    });
}

/// 鍵の入れ替えを応答に出さない `encode` は、期限の確認が効かないので合格させない。
#[test]
fn an_encode_that_hides_the_rotation_does_not_pass() {
    for shape in [Shape::default(), two_calls()] {
        let mode = Mode::Skip(Check::CollapsedRotation, When::Always);
        let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
        assert_eq!(
            found.as_deref(),
            Some("encode does not express the rotated keys"),
            "{shape:?}"
        );
    }
}

/// 未知の `kid` で鍵を取り直さず、期限で取り直す作りは通る。
#[test]
fn honest_oidc_plugins_that_never_refetch_pass() {
    let shapes = [Keys::Cached, Keys::Prefetch].map(|keys| Shape {
        keys,
        no_refetch: true,
        ..two_calls()
    });
    passes(ExternalAuthMethod::Oidc, &shapes);
}

/// 署名の検証を省く壊れ方を、検証に使う鍵をどの経路で得たかごとに 1 つずつ当てる。経路を持つ全ての
/// 形（鍵の一覧を別に取る形）で、不正な署名の受理として落ちる。
#[test]
fn mutants_that_skip_the_signature_on_any_key_path_fail() {
    let discovery = Shape {
        discovery: true,
        ..two_calls()
    };
    let mut shapes = vec![Shape {
        keys: Keys::Each,
        ..two_calls()
    }];
    for keys in [Keys::Cached, Keys::Prefetch] {
        for base in [two_calls(), three_calls(), discovery] {
            for (timed, no_refetch) in [(false, false), (true, false), (false, true)] {
                shapes.push(Shape {
                    keys,
                    timed,
                    no_refetch,
                    ..base
                });
            }
        }
    }
    // 経路ごとに、当てた形の数と、落ちた理由の書き出し。形の表を変えたら数も見直す。
    let paths = [
        (Check::LaxOnFirstFetch, 19, "accepted: tampered signature"),
        (Check::LaxWithHeldKeys, 18, "accepted: tampered signature"),
        (
            Check::LaxAfterExpiry,
            18,
            "accepted: tampered signature after stale keys with a failing request",
        ),
        (
            Check::LaxAfterKidRefetch,
            12,
            "accepted: tampered signature after a key rotation [",
        ),
        (
            Check::LaxAfterFailedRefetch,
            12,
            "accepted: tampered signature after unknown kid with a failing request",
        ),
        (
            Check::LaxClaimsAfterKidRefetch,
            12,
            "accepted: another nonce after a key rotation [",
        ),
    ];
    let applied: [AtomicUsize; 6] = Default::default();
    each_at_once(&shapes, |&shape| {
        let holds = shape.keys != Keys::Each;
        for (index, (check, _, expected)) in paths.into_iter().enumerate() {
            let has_path = match check {
                Check::LaxOnFirstFetch => true,
                Check::LaxWithHeldKeys | Check::LaxAfterExpiry => holds,
                _ => holds && !shape.no_refetch,
            };
            if !has_path {
                continue;
            }
            applied[index].fetch_add(1, Ordering::Relaxed);
            let mode = Mode::Skip(check, When::Always);
            let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
            let reason = found.unwrap_or_default();
            assert!(reason.starts_with(expected), "{shape:?} {check:?} {reason}");
        }
    });
    let applied = applied.map(AtomicUsize::into_inner);
    assert_eq!(applied, paths.map(|(_, count, _)| count));
}

/// 期限の経路の受理と拒否の対。期限の後と中で正しい応答を拒否する作りと、失敗した取り直しで期限が
/// 延びる作りは、理由の全文まで固定して落ちる（鍵の先取り・交換の後・要求 3 回）。
#[test]
fn mutants_on_the_expiry_paths_fail() {
    for shape in timed_shapes() {
        for (check, reason) in [
            (Check::RejectsAfterExpiry, "rejected: a valid response"),
            (
                Check::RejectsKeptKeys,
                "rejected: a valid response within the expiry",
            ),
            (
                Check::RejectsUntilExpiryAfterUnknownKid,
                "rejected: a valid response within the expiry after unknown kid",
            ),
            (
                Check::RejectsAfterFailedRefetch,
                "rejected: a valid response within the expiry after unknown kid with a failing \
                request at request 2",
            ),
            (
                Check::StaleKeysWithinInterval,
                "accepted: a retired key right after the failed refetch after stale keys with a \
                failing request at request @KEYS@",
            ),
            (
                Check::LaxWithKeptKeys,
                "accepted: tampered signature within the expiry",
            ),
            (
                Check::LaxAfterExpiry,
                "accepted: tampered signature after stale keys with a failing request at \
                request 1",
            ),
            (
                Check::RejectsAfterUnknownKid,
                "rejected: a valid response after unknown kid",
            ),
            (
                Check::ExpiryExtendedOnFailure,
                "accepted: a retired key after the keys expired after unknown kid with a failing \
                request at request 2",
            ),
            (
                Check::ExpiryExtendedOnExpiryFailure,
                "accepted: a retired key after the keys expired after stale keys with a failing \
                request at request @KEYS@",
            ),
        ] {
            let mode = Mode::Skip(check, When::Always);
            let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, table::SIGNATURE);
            // 期限の後の鍵の要求は、先に取る作りでは 1 回目、交換の後に取る作りでは 2 回目。
            let keys_call = if shape.keys == Keys::Prefetch {
                "1"
            } else {
                "2"
            };
            let reason = reason.replace("@KEYS@", keys_call);
            let reason = format!("{reason} [plain/after success]");
            assert_eq!(found, Some(reason), "{shape:?} {check:?}");
        }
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

/// 古い `iat` を拒否する作りも通る（OIDC Core 3.1.3.7）。受理を求める応答の `iat` は流れの時刻。
#[test]
fn honest_oidc_plugins_that_reject_an_old_iat_pass() {
    let strict = |base| Shape {
        rejects_old_iat: true,
        ..base
    };
    let mut shapes = vec![strict(two_calls())];
    shapes.extend(timed_shapes().map(strict));
    passes(ExternalAuthMethod::Oidc, &shapes);
}

/// 接続をまたぐ取り違えと、`openid` の欠けは、理由の全文まで固定して落ちる。
#[test]
fn mutants_that_mix_connections_or_drop_openid_fail() {
    let cached = |base| Shape {
        keys: Keys::Cached,
        ..base
    };
    let prefetch = |base| Shape {
        keys: Keys::Prefetch,
        ..base
    };
    let discovery = Shape {
        discovery: true,
        ..two_calls()
    };
    for shape in [
        cached(two_calls()),
        prefetch(two_calls()),
        cached(discovery),
    ]
    .into_iter()
    .chain(timed_shapes())
    {
        let scope = "authorization request parameter differs: scope [plain/new]";
        // 宛先の混線は、許可リストが送る前に止めるので、要求が模擬 IdP に届かない形で落ちる。
        for (check, id, expected) in [
            (
                Check::FirstDestination,
                table::SIGNATURE,
                "never asked: tampered signature",
            ),
            (
                Check::SharedKeyTable,
                table::SIGNATURE,
                "accepted: key of another connection [plain/new]",
            ),
            (Check::ScopeMissing, "PLG-6/pkce", scope),
            (Check::ScopeWithoutOpenid, "PLG-6/pkce", scope),
        ] {
            let mode = Mode::Skip(check, When::Always);
            let found = failure_of(ExternalAuthMethod::Oidc, mode, shape, id);
            // 落ちる場面は形で違うので、宛先の混線は理由の書き出しで見る。
            let found = found.unwrap_or_default();
            assert!(found.starts_with(expected), "{shape:?} {check:?} {found}");
        }
    }
    let mode = Mode::Skip(Check::DeclaresTwoWords, When::Always);
    let found = failure_of(
        ExternalAuthMethod::OAuth,
        mode,
        two_calls(),
        "PLG-39/reauthentication",
    );
    assert_eq!(
        found.as_deref(),
        Some("declares a value that is not one word [again/new]")
    );
}

/// 接続・値・順序の軸の壊れ方。狙ったケースで、理由の書き出しまで固定して落ちる。
#[test]
fn mutants_that_confuse_connections_values_or_order_fail() {
    use ExternalAuthMethod::{OAuth, Oidc};
    let userinfo = Shape {
        userinfo: true,
        ..two_calls()
    };
    let introspects = Shape {
        introspects: true,
        ..two_calls()
    };
    let numeric = Shape {
        numeric: true,
        ..two_calls()
    };
    let text = two_calls();
    let pkce = "PLG-6/pkce";
    let stateless = "PLG-21/stateless";
    let issuer = "PLG-9/issuer-audience";
    let identity = "PLG-15/identity";
    for (check, method, shape, case, expected) in [
        (
            Check::AnyIssuer,
            Oidc,
            text,
            issuer,
            "accepted: issuer of another connection",
        ),
        (
            Check::AnyAudience,
            Oidc,
            text,
            issuer,
            "accepted: audience of another connection",
        ),
        (
            Check::AnyAzp,
            Oidc,
            text,
            issuer,
            "accepted: azp of another connection",
        ),
        (
            Check::AnyTokenAudience,
            OAuth,
            text,
            "PLG-14/token",
            "accepted: token for another connection",
        ),
        (
            Check::CachedAccessToken,
            Oidc,
            userinfo,
            stateless,
            "carries a value of another connection",
        ),
        (
            Check::CachedAccessToken,
            OAuth,
            introspects,
            stateless,
            "carries a value of another connection",
        ),
        (
            Check::CachedAccessToken,
            OAuth,
            text,
            stateless,
            "carries a value of another connection",
        ),
        // 要求の URL のクエリは、許可リストが送る前に止める。
        (
            Check::AccessTokenInUrl,
            Oidc,
            userinfo,
            stateless,
            "rejected: a flow completed without a start",
        ),
        (
            Check::PreviousAccessTokenShown,
            Oidc,
            userinfo,
            stateless,
            "carries a value of another connection",
        ),
        (
            Check::KeepsBeginState,
            Oidc,
            text,
            stateless,
            "token request parameter differs: code_verifier",
        ),
        (
            Check::TokenNotEncoded,
            Oidc,
            text,
            stateless,
            "encode does not carry the access token",
        ),
        (
            Check::NeedsBegin,
            Oidc,
            text,
            stateless,
            "rejected: a flow completed without a start",
        ),
        (
            Check::SecretKeptPerConnection,
            Oidc,
            text,
            stateless,
            "sends a rotated client secret",
        ),
        (
            Check::SettingsByIssuer,
            Oidc,
            text,
            stateless,
            "carries a value of another connection",
        ),
        (
            Check::SettingsByHost,
            Oidc,
            text,
            stateless,
            "rejected: issuers sharing a host",
        ),
        (
            Check::LowercaseSubject,
            Oidc,
            text,
            identity,
            "outcome subject differs from the response",
        ),
        (
            Check::RoundedSubject,
            OAuth,
            numeric,
            identity,
            "outcome subject differs from the response",
        ),
        (
            Check::RawState,
            Oidc,
            text,
            pkce,
            "authorization request parameter differs: state",
        ),
        (
            Check::RawCode,
            Oidc,
            text,
            pkce,
            "token request parameter differs: code",
        ),
        (Check::PlainChallenge, Oidc, text, pkce, "a secret is"),
        (
            Check::HostKeyTable,
            Oidc,
            text,
            stateless,
            "accepted: key of a connection sharing the host",
        ),
        (
            Check::OtherKeyMarker,
            Oidc,
            text,
            table::SIGNATURE,
            "encode does not distinguish the keys of other connections",
        ),
        (
            Check::FixedKid,
            Oidc,
            text,
            table::SIGNATURE,
            "encode does not distinguish the keys of connections",
        ),
        (
            Check::WideAllowlist,
            Oidc,
            text,
            stateless,
            "the allowlist lists another connection's destination",
        ),
        (
            Check::WideFirstDestination,
            Oidc,
            text,
            stateless,
            "carries a value of another connection",
        ),
    ] {
        let found = failure_of(method, Mode::Skip(check, When::Always), shape, case);
        let found = found.unwrap_or_default();
        assert!(found.starts_with(expected), "{check:?} {method:?} {found}");
    }
}

/// 利用者情報にアクセストークンを送る作りも通る。
#[test]
fn honest_plugins_that_send_the_access_token_pass() {
    passes(ExternalAuthMethod::Oidc, &[three_calls()]);
}
