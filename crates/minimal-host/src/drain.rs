//! 起動・停止の状態と進行中の流れの件数（crate 内だけ）。
//!
//! 不変条件: 状態の確認と件数の加算は同じ lock の中で行い、減算は [`Ticket`] の `Drop` だけが行う。
//! 分けると、停止が 0 件を見た直後に受付が増える。臨界区間には panic しうる処理を置かない。

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::host::{HostError, HostState};

pub(crate) struct Gate {
    inner: Mutex<Inner>,
    drained: Condvar,
}

struct Inner {
    state: HostState,
    in_flight: usize,
}

impl Gate {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                state: HostState::Built,
                in_flight: 0,
            }),
            drained: Condvar::new(),
        }
    }

    /// `Drop` の中でも使うので、毒化しても続ける。
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn state(&self) -> HostState {
        self.lock().state
    }

    pub(crate) fn in_flight(&self) -> usize {
        self.lock().in_flight
    }

    /// `Built` のときだけ `Ok`。
    pub(crate) fn require_built(&self) -> Result<(), HostError> {
        require_built(self.state())
    }

    pub(crate) fn start(&self) -> Result<(), HostError> {
        let mut inner = self.lock();
        require_built(inner.state)?;
        inner.state = HostState::Accepting;
        Ok(())
    }

    /// 受け付け中のときだけ 1 件数える。
    pub(crate) fn admit(self: &Arc<Self>) -> Result<Ticket, HostError> {
        let mut inner = self.lock();
        match inner.state {
            HostState::Built => return Err(HostError::NotStarted),
            HostState::Accepting => {}
            HostState::Draining => return Err(HostError::Stopping),
            HostState::Stopped => return Err(HostError::Stopped),
        }
        // 溢れたら数えられないので、受けない側に倒す。
        inner.in_flight = inner.in_flight.checked_add(1).ok_or(HostError::Stopping)?;
        Ok(Ticket(Arc::clone(self)))
    }

    pub(crate) fn begin_stop(&self) -> Result<(), HostError> {
        begin_stop(&mut self.lock())
    }

    /// 受付を閉じ、0 件になるまで `limit` まで待つ。待つ間は lock を手放す。
    pub(crate) fn stop_and_wait(&self, limit: Duration) -> Result<(), HostError> {
        let mut inner = self.lock();
        begin_stop(&mut inner)?;
        let (mut inner, _) = self
            .drained
            .wait_timeout_while(inner, limit, |i| i.in_flight != 0)
            .unwrap_or_else(PoisonError::into_inner);
        // 時間切れの旗でなく件数で決める（期限ちょうどに 0 なら成功）。
        if inner.in_flight != 0 {
            return Err(HostError::DrainTimedOut);
        }
        inner.state = HostState::Stopped;
        Ok(())
    }
}

fn require_built(state: HostState) -> Result<(), HostError> {
    match state {
        HostState::Built => Ok(()),
        HostState::Accepting => Err(HostError::AlreadyStarted),
        HostState::Draining => Err(HostError::Stopping),
        HostState::Stopped => Err(HostError::Stopped),
    }
}

fn begin_stop(inner: &mut Inner) -> Result<(), HostError> {
    match inner.state {
        HostState::Built => Err(HostError::NotStarted),
        HostState::Accepting => {
            inner.state = HostState::Draining;
            Ok(())
        }
        HostState::Draining | HostState::Stopped => Ok(()),
    }
}

/// 進行中の 1 件。手放すと 1 件減る。複製できない。
pub(crate) struct Ticket(Arc<Gate>);

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut inner = self.0.lock();
        inner.in_flight = inner.in_flight.saturating_sub(1);
        if inner.in_flight == 0 {
            self.0.drained.notify_all();
        }
    }
}
