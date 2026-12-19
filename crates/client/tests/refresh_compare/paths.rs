//! 更新の経路。束ねない側と、束ねる側の代役、陰性対照用の経路。

use std::sync::Mutex;

use crate::frame::{Composition, Ctx, Outcome, RefreshPath, Renewal, yield_once};
use crate::provider::Exchange;

/// 構成から経路を作る入口。`match` は網羅にする。
pub fn new_path(c: Composition) -> Box<dyn RefreshPath> {
    match c {
        Composition::Unbundled => Box::new(UnbundledPath),
        // TODO(TASK-597): #1452 の直列化の本実装に差し替える。
        Composition::Bundled => Box::new(StandInBundledPath::new()),
    }
}

async fn exchange_and_store(ctx: &Ctx<'_>, save: bool) -> Outcome {
    let presented = ctx.session.read();
    yield_once().await;
    match ctx.provider.exchange(presented).await {
        Exchange::Renewed { next } => {
            if save {
                ctx.session.write(next);
            }
            Outcome::Renewed
        }
        Exchange::Rejected => Outcome::Rejected,
        Exchange::Transient => Outcome::Failed,
    }
}

/// 各要求が保存中の refresh を読み、そのまま Provider へ出す。
pub struct UnbundledPath;

impl RefreshPath for UnbundledPath {
    fn renew<'a>(&'a self, ctx: &'a Ctx<'a>) -> Renewal<'a> {
        Box::pin(exchange_and_store(ctx, true))
    }
}

enum Flight {
    Idle,
    Running,
    Done(Outcome),
}

/// 束ねる側の代役。先頭の 1 件だけが Provider へ出し、後続は結果を共有する。
pub struct StandInBundledPath {
    flight: Mutex<Flight>,
    save: bool,
}

impl StandInBundledPath {
    pub fn new() -> Self {
        StandInBundledPath {
            flight: Mutex::new(Flight::Idle),
            save: true,
        }
    }

    /// 新しい refresh を保存しない陰性対照。
    pub fn without_store() -> Self {
        StandInBundledPath {
            flight: Mutex::new(Flight::Idle),
            save: false,
        }
    }
}

impl RefreshPath for StandInBundledPath {
    fn renew<'a>(&'a self, ctx: &'a Ctx<'a>) -> Renewal<'a> {
        Box::pin(async move {
            let lead = {
                let mut f = self.flight.lock().expect("flight lock");
                match *f {
                    Flight::Idle => {
                        *f = Flight::Running;
                        true
                    }
                    _ => false,
                }
            };
            if lead {
                let o = exchange_and_store(ctx, self.save).await;
                *self.flight.lock().expect("flight lock") = Flight::Done(o);
                return o;
            }
            loop {
                if let Flight::Done(o) = *self.flight.lock().expect("flight lock") {
                    return o;
                }
                yield_once().await;
            }
        })
    }
}

/// 重ならないように 1 件ずつ流す陰性対照（束ねない構成として不合格になる）。
pub struct SerialPath {
    busy: Mutex<bool>,
}

impl SerialPath {
    pub fn new() -> Self {
        SerialPath {
            busy: Mutex::new(false),
        }
    }
}

impl RefreshPath for SerialPath {
    fn renew<'a>(&'a self, ctx: &'a Ctx<'a>) -> Renewal<'a> {
        Box::pin(async move {
            loop {
                {
                    let mut b = self.busy.lock().expect("busy lock");
                    if !*b {
                        *b = true;
                        break;
                    }
                }
                yield_once().await;
            }
            let o = exchange_and_store(ctx, true).await;
            *self.busy.lock().expect("busy lock") = false;
            o
        })
    }
}
