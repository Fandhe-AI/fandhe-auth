//! 起動順・停止順・途中失敗時の後始末の試験（TASK-10 (1/6)）。DB・Docker・ネットワークなし。

use std::sync::{Arc, Mutex};

use fandhe_auth_it_harness::{
    Component, ComponentKind, Harness, HarnessConfig, HarnessError, HarnessErrorKind,
};

type Log = Arc<Mutex<Vec<String>>>;

struct Fake {
    kind: ComponentKind,
    log: Log,
    fail_start: bool,
    fail_stop: bool,
}

impl Component for Fake {
    fn kind(&self) -> ComponentKind {
        self.kind
    }
    fn start(&mut self) -> Result<(), HarnessError> {
        if self.fail_start {
            return Err(HarnessError::new(HarnessErrorKind::StartFailed, self.kind));
        }
        self.log
            .lock()
            .unwrap()
            .push(format!("start {:?}", self.kind));
        Ok(())
    }
    fn stop(&mut self) -> Result<(), HarnessError> {
        self.log
            .lock()
            .unwrap()
            .push(format!("stop {:?}", self.kind));
        if self.fail_stop {
            return Err(HarnessError::new(HarnessErrorKind::StopFailed, self.kind));
        }
        Ok(())
    }
}

fn fake(kind: ComponentKind, log: &Log, fail_start: bool) -> Box<dyn Component> {
    Box::new(Fake {
        kind,
        log: log.clone(),
        fail_start,
        fail_stop: false,
    })
}

fn failing_stop(kind: ComponentKind, log: &Log) -> Box<dyn Component> {
    Box::new(Fake {
        kind,
        log: log.clone(),
        fail_start: false,
        fail_stop: true,
    })
}

fn stops(log: &Log) -> Vec<String> {
    entries(log)
        .into_iter()
        .filter(|e| !e.starts_with("start "))
        .collect()
}

fn mark_post(log: &Log) {
    log.lock().unwrap().push("post".to_string());
}

fn entries(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

fn all(log: &Log, fail: Option<ComponentKind>) -> HarnessConfig {
    // 渡す順は起動順と逆にして、並べ替えを確かめる。
    ComponentKind::START_ORDER
        .iter()
        .rev()
        .fold(HarnessConfig::new(), |c, k| {
            c.with(fake(*k, log, Some(*k) == fail))
        })
}

#[test]
fn starts_in_order_and_stops_in_reverse() {
    let log: Log = Arc::default();
    let running = Harness::start(all(&log, None)).unwrap();
    assert_eq!(running.kinds(), ComponentKind::START_ORDER);
    running.stop().unwrap();
    assert_eq!(
        entries(&log),
        [
            "start Database",
            "start Host",
            "start RpStub",
            "start ConsoleStub",
            "stop ConsoleStub",
            "stop RpStub",
            "stop Host",
            "stop Database",
        ]
    );
}

#[test]
fn start_failure_stops_started_ones_in_reverse() {
    let log: Log = Arc::default();
    let err = Harness::start(all(&log, Some(ComponentKind::RpStub)))
        .err()
        .unwrap();
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
    assert_eq!(err.component(), ComponentKind::RpStub);
    assert_eq!(
        entries(&log),
        ["start Database", "start Host", "stop Host", "stop Database"]
    );
}

#[test]
fn duplicate_kind_is_rejected_before_start() {
    let log: Log = Arc::default();
    let cfg = HarnessConfig::new()
        .with(fake(ComponentKind::Database, &log, false))
        .with(fake(ComponentKind::Database, &log, false));
    let err = Harness::start(cfg).err().unwrap();
    assert_eq!(err.kind(), HarnessErrorKind::Duplicate);
    assert!(entries(&log).is_empty());
}

#[test]
fn drop_stops_and_explicit_stop_does_not_double_stop() {
    let log: Log = Arc::default();
    let cfg = HarnessConfig::new().with(fake(ComponentKind::Database, &log, false));
    drop(Harness::start(cfg).unwrap());
    assert_eq!(entries(&log), ["start Database", "stop Database"]);

    let log: Log = Arc::default();
    let cfg = HarnessConfig::new().with(fake(ComponentKind::Host, &log, false));
    Harness::start(cfg).unwrap().stop().unwrap();
    assert_eq!(entries(&log), ["start Host", "stop Host"]);
}

#[test]
fn error_shows_only_kinds() {
    let e = HarnessError::new(HarnessErrorKind::StartFailed, ComponentKind::Database);
    assert_eq!(e.to_string(), "harness error: StartFailed (Database)");
    assert_eq!(
        format!("{e:?}"),
        "HarnessError { kind: StartFailed, component: Database }"
    );
}

#[test]
fn stop_with_runs_post_between_other_components_and_database() {
    let log: Log = Arc::default();
    let running = Harness::start(all(&log, None)).unwrap();
    let (value, stopped) = running.stop_with(|| {
        mark_post(&log);
        7
    });
    assert_eq!(value, 7);
    stopped.unwrap();
    assert_eq!(
        stops(&log),
        [
            "stop ConsoleStub",
            "stop RpStub",
            "stop Host",
            "post",
            "stop Database",
        ]
    );
}

#[test]
fn stop_with_continues_after_a_failure_and_returns_the_first_one() {
    let log: Log = Arc::default();
    let cfg = HarnessConfig::new()
        .with(failing_stop(ComponentKind::Database, &log))
        .with(failing_stop(ComponentKind::Host, &log));
    let running = Harness::start(cfg).unwrap();
    let ((), stopped) = running.stop_with(|| mark_post(&log));
    let err = stopped.unwrap_err();
    assert_eq!(err.kind(), HarnessErrorKind::StopFailed);
    assert_eq!(err.component(), ComponentKind::Host);
    assert_eq!(stops(&log), ["stop Host", "post", "stop Database"]);

    // Database の停止だけが失敗した場合はその誤りを返す。
    let log: Log = Arc::default();
    let cfg = HarnessConfig::new().with(failing_stop(ComponentKind::Database, &log));
    let ((), stopped) = Harness::start(cfg).unwrap().stop_with(|| mark_post(&log));
    assert_eq!(stopped.unwrap_err().component(), ComponentKind::Database);
    assert_eq!(stops(&log), ["post", "stop Database"]);
}

#[test]
fn stop_with_stops_database_once_when_post_panics() {
    let log: Log = Arc::default();
    let running = Harness::start(all(&log, None)).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        running.stop_with(|| -> () { panic!("post failed") })
    }));
    assert!(result.is_err());
    assert_eq!(
        stops(&log),
        [
            "stop ConsoleStub",
            "stop RpStub",
            "stop Host",
            "stop Database",
        ]
    );
}

#[test]
fn stop_with_runs_post_once_without_database() {
    let log: Log = Arc::default();
    let cfg = HarnessConfig::new().with(fake(ComponentKind::Host, &log, false));
    let ((), stopped) = Harness::start(cfg).unwrap().stop_with(|| mark_post(&log));
    stopped.unwrap();
    assert_eq!(stops(&log), ["stop Host", "post"]);
}
