//! 同じ ID の再保存を拒むケース（AUDB-9・AUDB-30。TASK-718）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::future::{Future, ready};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 再保存で上書きして生き返らせる。
    Overwrites,
    /// 拒否を返すが消費済みを未消費に戻す。
    RefusesButRevives,
    /// 未消費の行だけ上書きする。
    OverwritesUnconsumed,
    /// 拒否を返すが期限を延ばす。
    ExtendsExpiry,
    /// 何も変えずに成功を返す。
    OkWithoutChange,
}

struct Row {
    expires: i64,
    payload: WebauthnStatePayload,
    consumed: bool,
}

struct Fake {
    mode: Mode,
    rows: Mutex<HashMap<Vec<u8>, Row>>,
}

impl WebauthnStateStore for Fake {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let new = Row {
            expires: state.expires_at_ms(),
            payload: WebauthnStatePayload::new(state.payload().expose()).expect("payload"),
            consumed: false,
        };
        let refused = Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        let key = state.id().as_bytes().to_vec();
        let result = match (rows.get_mut(&key), self.mode) {
            (None, _) => {
                rows.insert(key, new);
                Ok(())
            }
            (Some(row), Mode::Overwrites) => {
                *row = new;
                Ok(())
            }
            (Some(row), Mode::RefusesButRevives) => {
                row.consumed = false;
                refused
            }
            (Some(row), Mode::OverwritesUnconsumed) => {
                if !row.consumed {
                    *row = new;
                }
                refused
            }
            (Some(row), Mode::ExtendsExpiry) => {
                row.expires = row.expires.max(new.expires);
                refused
            }
            (Some(_), Mode::OkWithoutChange) => Ok(()),
            (Some(_), Mode::Correct) => refused,
        };
        ready(result)
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let result = match rows.get_mut(id.as_bytes()) {
            None => Ok(None),
            Some(row) if row.consumed => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some(row) if now_ms >= row.expires => Err(StoreError::Rejected(Rejection::Expired)),
            Some(row) => {
                row.consumed = true;
                let payload = WebauthnStatePayload::new(row.payload.expose()).expect("payload");
                Ok(Some(WebauthnState::new(id.clone(), row.expires, payload)))
            }
        };
        ready(result)
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::default(),
        },
        &contract::webauthn_state::rejection_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。理由に値の 16 進が出ないことも確かめる（SECR-23〜27）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
    assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter_map(|(i, o)| {
            let reason = o.failure()?;
            let longest = reason
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
            Some(i)
        })
        .collect()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(Mode::Correct), Vec::<usize>::new());
}

#[test]
fn every_broken_store_is_detected() {
    assert_eq!(failed_at(Mode::Overwrites), vec![0, 1]);
    assert_eq!(failed_at(Mode::RefusesButRevives), vec![1]);
    assert_eq!(failed_at(Mode::OverwritesUnconsumed), vec![0]);
    assert_eq!(failed_at(Mode::ExtendsExpiry), vec![0]);
    assert_eq!(failed_at(Mode::OkWithoutChange), vec![0, 1]);
}
