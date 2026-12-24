//! 判定の流れのケースの一覧（契約テストの比較の補い）。境界を渡るのは名前と要約の文字列だけ。
//!
//! 要約は止まった段と種別・到達の判定・認可の拒否の外向きの文言・残ったセッションの件数。ハッシュは出さない。

use fandhe_auth_core::db_contract::{Rejection, StoreError};

use crate::flow::{
    FailingPending, Method, Setup, flow, pending_step, port_failure_cases, session_count,
};
use crate::support::{EXP, FAR, NOW};

type Run = Box<dyn Fn() -> String>;

fn flow_summary(setup: Setup, invite_expires_at_ms: i64, stop_first: bool) -> String {
    let mut host = setup.built();
    if !stop_first {
        host.start().expect("start");
    }
    let outcome = flow(&host, invite_expires_at_ms);
    format!("{outcome:?} sessions={}", session_count(&host))
}

/// 名前とケースの一覧（固定）。
pub fn cases() -> Vec<(String, Run)> {
    let mut list: Vec<(String, Run)> = Vec::new();
    for method in [Method::Oidc, Method::OAuth] {
        let setup = Setup {
            method,
            ..Setup::normal()
        };
        list.push((
            format!("normal-{method:?}"),
            Box::new(move || flow_summary(setup, EXP, false)),
        ));
    }
    list.push((
        "not-started".to_owned(),
        Box::new(|| flow_summary(Setup::normal(), EXP, true)),
    ));
    list.push((
        "stopped".to_owned(),
        Box::new(|| {
            let mut host = Setup::normal().started();
            host.stop().expect("stop");
            format!("{:?} sessions={}", flow(&host, EXP), session_count(&host))
        }),
    ));
    for (i, (setup, _)) in port_failure_cases().into_iter().enumerate() {
        list.push((
            format!("port-failure-{i}"),
            Box::new(move || flow_summary(setup, EXP, false)),
        ));
    }
    for (bound, invite) in [("invite", EXP), ("pending", FAR)] {
        for (at, now_ms) in [("before", EXP - 1), ("at", EXP), ("after", EXP + 1)] {
            let setup = Setup {
                now_ms,
                ..Setup::normal()
            };
            list.push((
                format!("expiry-{bound}-{at}"),
                Box::new(move || flow_summary(setup, invite, false)),
            ));
        }
    }
    for (name, error) in [
        ("retryable", StoreError::Retryable),
        ("unknown", StoreError::Unknown),
        ("rejected", StoreError::Rejected(Rejection::Expired)),
    ] {
        for (at, hold) in [("hold", Err(error)), ("find", Ok(()))] {
            list.push((
                format!("pending-store-{at}-{name}"),
                Box::new(move || {
                    let store = FailingPending { hold, error };
                    format!("{:?}", pending_step(&store, NOW))
                }),
            ));
        }
    }
    list.push((
        "reproducible".to_owned(),
        Box::new(|| {
            let trace = |seed| {
                let setup = Setup {
                    seed,
                    ..Setup::normal()
                };
                flow(&setup.started(), EXP).expect("flow")
            };
            format!(
                "same={} other={}",
                trace(1) == trace(1),
                trace(1) == trace(9)
            )
        }),
    ));
    list
}

pub fn run_case(name: &str) -> Option<String> {
    cases()
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, run)| run())
}
