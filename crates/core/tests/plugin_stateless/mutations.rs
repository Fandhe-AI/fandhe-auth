//! 状態を持つ模擬 Plugin（変異）が、3/6 の照合と走査で検知されることの確認（TASK-737 の 4/6・#5418。参照: `PLG-21`）。
//!
//! 読み方: 変異は欄・静的変数・スレッドローカルに状態を持つ。実行するコードと走査するソースは同じ
//! マクロの本体から作る。手順は開始と完了を互い違いにするものを含む（別の接続の開始で覚えた値の混線を見るため）。
//!
//! 限界: 〔モック〕の確認で、実物の Plugin の `PLG-21` は未検証。出力は名前・件数・語だけで、秘密値を出さない。

use std::collections::BTreeSet;

use super::{Fail, FakeIdp, Flow, Outcome, count_mismatches, expected, flow, idp, scan};

/// 変異の module を作る。`SRC` は本体と同じトークンから作る（走査の対象）。
macro_rules! plugin {
    ($m:ident { $($item:item)* }) => {
        mod $m {
            use crate::{Fail, FakeIdp, Flow, MockPlugin, Outcome};
            $($item)*
            pub const SRC: &str = stringify!($($item)*);
        }
    };
}

// 状態を持たない基準。
plugin!(stateless {
    #[derive(Default)]
    pub struct P;
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            MockPlugin.complete(f, iss, &f.nonce, http)
        }
    }
});

// 直前の開始の issuer を完了で使う（欄）。
plugin!(last_begin {
    #[derive(Default)]
    pub struct P {
        last: std::cell::RefCell<Option<String>>,
    }
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            *self.last.borrow_mut() = Some(f.issuer.clone());
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            let last = self.last.borrow().clone();
            MockPlugin.complete(f, last.as_deref().unwrap_or(iss), &f.nonce, http)
        }
    }
});

// 最初の接続の issuer を使い回す（欄）。
plugin!(first_issuer {
    #[derive(Default)]
    pub struct P {
        first: std::cell::OnceCell<String>,
    }
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, _iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            let first = self.first.get_or_init(|| f.issuer.clone());
            MockPlugin.complete(f, first, &f.nonce, http)
        }
    }
});

// 失敗の後ずっと失敗する（欄）。
plugin!(sticky_failure {
    #[derive(Default)]
    pub struct P {
        failed: std::cell::Cell<bool>,
    }
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            if self.failed.get() {
                return Err(Fail::Transport);
            }
            let r = MockPlugin.complete(f, iss, &f.nonce, http);
            if r.is_err() {
                self.failed.set(true);
            }
            r
        }
    }
});

// プロセス全体の静的な計数。2 回目以降の完了が古い issuer を使う。
plugin!(static_counter {
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    #[derive(Default)]
    pub struct P;
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let iss = if n == 0 { iss } else { "https://stale.idp.test" };
            MockPlugin.complete(f, iss, &f.nonce, http)
        }
    }
});

// スレッドローカルに直前の開始を残す。
plugin!(thread_local_last {
    thread_local! {
        static LAST: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    }
    #[derive(Default)]
    pub struct P;
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            LAST.with(|l| *l.borrow_mut() = Some(f.issuer.clone()));
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            let last = LAST.with(|l| l.borrow().clone());
            MockPlugin.complete(f, last.as_deref().unwrap_or(iss), &f.nonce, http)
        }
    }
});

// 一度きりの旗（`Once`）。2 回目以降の完了が古い issuer を使う。
plugin!(once_flag {
    static ONCE: std::sync::Once = std::sync::Once::new();
    #[derive(Default)]
    pub struct P;
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            let first = !ONCE.is_completed();
            ONCE.call_once(|| {});
            let iss = if first { iss } else { "https://stale.idp.test" };
            MockPlugin.complete(f, iss, &f.nonce, http)
        }
    }
});

// 接続ごとに分けたキャッシュ。値を覚えるだけで結果は正しい（振る舞いでは見えず、走査だけが検知する）。
plugin!(keyed_cache {
    #[derive(Default)]
    pub struct P {
        cache: std::sync::Mutex<std::collections::HashMap<&'static str, String>>,
    }
    impl P {
        pub fn begin(&self, f: &Flow) -> String {
            self.cache.lock().expect("lock").insert(f.conn, f.issuer.clone());
            MockPlugin.begin(f)
        }
        pub fn complete(&self, f: &Flow, iss: &str, http: &FakeIdp) -> Result<Outcome, Fail> {
            MockPlugin.complete(f, iss, &f.nonce, http)
        }
    }
});

struct Subject<P> {
    new: fn() -> P,
    begin: fn(&P, &Flow) -> String,
    complete: fn(&P, &Flow, &str, &FakeIdp) -> Result<Outcome, Fail>,
}

macro_rules! subject {
    ($m:ident) => {
        Subject {
            new: $m::P::default,
            begin: $m::P::begin,
            complete: $m::P::complete,
        }
    };
}

#[derive(Clone, Copy)]
enum Kind {
    Begin,
    Complete,
    WrongIssuer,
}

#[derive(Debug, PartialEq)]
enum Out {
    Begin(String),
    Complete(Result<Outcome, Fail>),
}

const PROCS: [&str; 4] = ["solo", "sequential", "alternating", "failure"];
const SOLO: usize = 0;
const SEQUENTIAL: usize = 1;
const ALTERNATING: usize = 2;
const FAILURE: usize = 3;

/// 4 つの手順を新しいインスタンスで流し、期待と違った回数を返す。期待はリテラルの表で持つ。
/// 静的な状態を持つ変異は手順の間で状態が残るので、単独を最初に流す。
fn findings<P>(s: &Subject<P>) -> [usize; 4] {
    let http = idp();
    let flows = [flow("alpha"), flow("bravo")];
    let call = |p: &P, &(k, i): &(Kind, usize)| -> Out {
        let f = &flows[i];
        match k {
            Kind::Begin => Out::Begin((s.begin)(p, f)),
            Kind::Complete => Out::Complete((s.complete)(p, f, &f.issuer, &http)),
            Kind::WrongIssuer => Out::Complete((s.complete)(p, f, "https://other.idp.test", &http)),
        }
    };
    let b = |i: usize| {
        let c = ["alpha", "bravo"][i];
        (
            (Kind::Begin, i),
            Out::Begin(format!("https://{c}.idp.test?conn={c}")),
        )
    };
    let c = |i: usize| {
        let n = ["alpha", "bravo"][i];
        ((Kind::Complete, i), Out::Complete(expected(n)))
    };
    let wrong = |i: usize| ((Kind::WrongIssuer, i), Out::Complete(Err(Fail::Issuer)));
    let procs: [(Vec<_>, usize); 4] = [
        (vec![b(0), c(0)], 1),
        (vec![b(0), c(0), b(1), c(1)], ROUNDS),
        (vec![b(0), b(1), c(0), c(1)], ROUNDS),
        (vec![wrong(0), c(1), c(0)], ROUNDS),
    ];
    procs.map(|(cases, rounds)| count_mismatches(&(s.new)(), &cases, rounds, call))
}

struct Row {
    name: &'static str,
    counts: [usize; 4],
    words: BTreeSet<String>,
}

fn row<P>(name: &'static str, src: &str, s: &Subject<P>) -> Row {
    let words = scan(src).into_iter().map(|(w, _)| w).collect();
    Row {
        name,
        counts: findings(s),
        words,
    }
}

fn show(r: &Row) {
    let [a, b, c, d] = r.counts;
    println!(
        "{:<16} {}={a} {}={b} {}={c} {}={d} scan={:?}",
        r.name, PROCS[0], PROCS[1], PROCS[2], PROCS[3], r.words
    );
}

/// 繰り返し回数。`MIN_DETECTED` はこの値から導く。
const ROUNDS: usize = 100;

/// 緩めない: 下限は `ROUNDS - 1`。静的な状態は 1 回目の通過で消費されうる。
const MIN_DETECTED: usize = ROUNDS - 1;

#[test]
fn plg_21_mutations_are_detected_and_baseline_is_not() {
    let base = row("stateless", stateless::SRC, &subject!(stateless));
    show(&base);
    assert_eq!(base.counts, [0; 4], "基準の不一致が {:?} 件", base.counts);
    assert!(base.words.is_empty(), "基準の走査が {:?}", base.words);

    // (行, 狙う手順, 走査の語)。静的・スレッドローカルの変異はこの試験だけで使う（実行順で件数が変わるため）。
    let rows = [
        (
            row("last_begin", last_begin::SRC, &subject!(last_begin)),
            ALTERNATING,
            "RefCell",
        ),
        (
            row("first_issuer", first_issuer::SRC, &subject!(first_issuer)),
            SEQUENTIAL,
            "OnceCell",
        ),
        (
            row(
                "sticky_failure",
                sticky_failure::SRC,
                &subject!(sticky_failure),
            ),
            FAILURE,
            "Cell",
        ),
        (
            row(
                "static_counter",
                static_counter::SRC,
                &subject!(static_counter),
            ),
            SEQUENTIAL,
            "AtomicU32",
        ),
        (
            row(
                "thread_local",
                thread_local_last::SRC,
                &subject!(thread_local_last),
            ),
            ALTERNATING,
            "thread_local",
        ),
        (
            row("once_flag", once_flag::SRC, &subject!(once_flag)),
            SEQUENTIAL,
            "Once",
        ),
    ];
    for (r, target, word) in &rows {
        show(r);
        assert_eq!(
            r.counts[SOLO], 0,
            "{}: 単独で {} 件",
            r.name, r.counts[SOLO]
        );
        assert!(
            r.counts[*target] >= MIN_DETECTED,
            "{}: {} で {} 件",
            r.name,
            PROCS[*target],
            r.counts[*target]
        );
        assert!(
            r.words.contains(*word),
            "{}: 走査が {word} を数えない",
            r.name
        );
    }

    // 振る舞いでは見えず、走査だけが検知する。
    let keyed = row("keyed_cache", keyed_cache::SRC, &subject!(keyed_cache));
    show(&keyed);
    assert_eq!(keyed.counts, [0; 4]);
    assert!(
        keyed.words.contains("Mutex"),
        "keyed_cache: 走査が Mutex を数えない"
    );
}

#[test]
fn plg_21_alternating_begin_complete_is_needed() {
    // 直前の開始を覚える変異は、順次の手順では見えず、開始と完了の互い違いで検知される。
    let c = findings(&subject!(last_begin));
    println!(
        "last_begin sequential={} alternating={}",
        c[SEQUENTIAL], c[ALTERNATING]
    );
    assert_eq!(c[SEQUENTIAL], 0);
    assert!(
        c[ALTERNATING] >= MIN_DETECTED,
        "互い違いで {} 件",
        c[ALTERNATING]
    );
}

#[test]
fn plg_21_scan_catches_unexecuted_state_sources() {
    // 実行できない形（ファイル・DB・`static mut`）は、ソース片を走査だけで確かめる。
    let snippets = [
        (
            "file",
            "use std::fs::OpenOptions; fn w() { let _ = OpenOptions::new(); }",
        ),
        ("db", "use tokio_postgres::Client; struct P { c: Client }"),
        ("static_mut", "static mut CACHE: Option<String> = None;"),
    ];
    for (name, src) in snippets {
        let n = scan(src).len();
        println!("{name:<16} scan={n}");
        assert!(n >= 1, "{name}: 走査が 0 件");
    }
}
