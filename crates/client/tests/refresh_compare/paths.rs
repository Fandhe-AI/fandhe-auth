//! 更新の経路。束ねない側と、束ねる側の本実装、陰性対照用の経路。

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use fandhe_auth_client::refresh_coalesce::SessionRefreshCoalescer;

use crate::frame::{Composition, Ctx, Outcome, RefreshPath, Renewal, yield_once};
use crate::provider::Exchange;

/// 構成から経路を作る入口。`match` は網羅にする。
pub fn new_path(c: Composition) -> Box<dyn RefreshPath> {
    match c {
        Composition::Unbundled => Box::new(UnbundledPath),
        Composition::Bundled => Box::new(ClientBundledPath::new()),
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

/// 本実装（`SessionRefreshCoalescer`）を包む束ねる経路。
pub struct ClientBundledPath {
    coalescer: SessionRefreshCoalescer<(), Outcome>,
    save: bool,
}

impl ClientBundledPath {
    pub fn new() -> Self {
        ClientBundledPath {
            coalescer: SessionRefreshCoalescer::new(),
            save: true,
        }
    }

    /// 新しい refresh を保存しない陰性対照。
    pub fn without_store() -> Self {
        ClientBundledPath {
            coalescer: SessionRefreshCoalescer::new(),
            save: false,
        }
    }
}

impl RefreshPath for ClientBundledPath {
    fn renew<'a>(&'a self, ctx: &'a Ctx<'a>) -> Renewal<'a> {
        Box::pin(async move {
            // 保存中の refresh は束ねの中（先頭になった後）で読む。
            self.coalescer
                .run((), || exchange_and_store(ctx, self.save))
                .await
                .unwrap_or(Outcome::Failed)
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

/// 先頭だけ Provider へ出し、後続は Provider に出さず拒否で返す陰性対照。
pub struct LeaderOnlyPath {
    taken: AtomicBool,
}

impl LeaderOnlyPath {
    pub fn new() -> Self {
        LeaderOnlyPath {
            taken: AtomicBool::new(false),
        }
    }
}

impl RefreshPath for LeaderOnlyPath {
    fn renew<'a>(&'a self, ctx: &'a Ctx<'a>) -> Renewal<'a> {
        Box::pin(async move {
            if self.taken.swap(true, Ordering::SeqCst) {
                Outcome::Rejected
            } else {
                exchange_and_store(ctx, true).await
            }
        })
    }
}
