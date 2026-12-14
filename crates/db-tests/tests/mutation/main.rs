//! TASK-585 1/4: 契約を壊した実装を差し込み、契約テストが不合格になることを確かめる枠（AUDB-2・AUDB-4）。
//!
//! 枠と壊した実装は `tests/` の中だけに置き、公開 API・feature・環境変数を足さない（DPOL-31）。
//! 公開の提供形は TASK-718 で人が決める。2 形の壊した実装は後続の段（#702・#703）が
//! 別 module を足し、ここに `mod` の行を足す。

mod frame;
mod frame_tests;

use std::future::Future;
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
