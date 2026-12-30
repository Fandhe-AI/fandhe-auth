//! 同じブラウザの 2 つのタブが同時に開始する試験（`OCL-49`・`CSRF-49`）。Cookie は偽のブラウザが名前ごとに持つ。
//! 全て偽の口〔モック〕で、実際のブラウザは通さない。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。
//! 失敗の表示に値を出さない。

use std::collections::HashMap;
use std::sync::Barrier;
use std::thread;

use super::super::super::pending_store::PendingAuthorizationStore;
use super::super::super::pending_store::tests::MemoryPendingStore;
use super::state_reuse::Gated;
use super::*;

const ATTEMPTS: usize = 100;

/// 偽のブラウザ。2 つのタブで共有し、Cookie の名前ごとに値を持つ。
#[derive(Default)]
struct Browser(HashMap<String, SecretString>);

impl Browser {
    /// `Set-Cookie` の値を反映し、名前と残りを返す。
    /// `__Host-` の条件を満たす形だけを受けるので、Cookie は名前だけで区別できる。
    fn receive(&mut self, header: StateSetCookieValue) -> (String, String) {
        let (name, rest) = split_cookie(header);
        let (value, attributes) = rest.split_once(';').unwrap();
        assert!(name.starts_with("__Host-"), "prefix");
        assert!(attributes.contains(" Path=/;"), "path");
        assert!(attributes.contains(" Secure;"), "secure");
        assert!(!attributes.contains("Domain"), "domain");
        if attributes.ends_with("; Max-Age=0") {
            self.0.remove(&name);
        } else {
            self.0.insert(name.clone(), SecretString::new(value));
        }
        (name, rest)
    }
}

impl Browser {
    /// 持っている Cookie を載せた要求の `Cookie` ヘッダの値。
    fn cookie_header(&self) -> Vec<u8> {
        let pairs: Vec<String> = self
            .0
            .iter()
            .map(|(name, value)| format!("{name}={}", value.expose()))
            .collect();
        pairs.join("; ").into_bytes()
    }
}

/// コールバックの拒否の区分と、自分のタブのアクセストークンが返ったか。
type Seen = (Option<CallbackRejected>, bool);

const PASSED: Seen = (None, true);

/// 1 つのタブの認可要求。結び付けの値は持たず、送るたびにブラウザから読む。
struct Tab {
    state: SecretString,
    cookie_name: String,
    access_token: SecretString,
    exchange: Exchange,
    verifier: Verifier,
}

impl Tab {
    /// 開始する。Cookie は届く順を呼び出し側が決められるように返す。
    fn begin<S: PendingAuthorizationStore>(
        starter: &AuthorizationStarter,
        store: &S,
        random: &CountingRandom,
        label: &str,
    ) -> (Self, StateSetCookieValue) {
        let (tab, cookie, _) = Self::begin_with(starter, store, random, label, &[]);
        (tab, cookie)
    }

    /// 要求の `Cookie` ヘッダを渡して開始し、消去の値も返す。
    fn begin_with<S: PendingAuthorizationStore>(
        starter: &AuthorizationStarter,
        store: &S,
        random: &CountingRandom,
        label: &str,
        cookie_headers: &[&[u8]],
    ) -> (Self, StateSetCookieValue, Vec<StateSetCookieValue>) {
        let begun = ready(starter.begin(store, random, &FakeSha, &CLOCK, cookie_headers)).unwrap();
        let value = |name| redirect_param(&begun.redirect, name);
        let state = SecretString::new(value("state"));
        let access_token = SecretString::new(runtime_value(label));
        let mut exchange = Exchange::with_challenge(value("code_challenge"));
        exchange.access_token = access_token.clone();
        let mut verifier = Verifier::with(TestClaim::Str(SecretString::new(value("nonce"))));
        verifier.at_hash = TestClaim::Str(SecretString::new(left_half(access_token.expose())));
        let cookie_name = StateCookieName::derive(&state, &FakeSha)
            .as_str()
            .to_owned();
        let tab = Self {
            state,
            cookie_name,
            access_token,
            exchange,
            verifier,
        };
        (tab, begun.state_cookie, begun.clear_state_cookies)
    }

    /// 利用側と同じく、応答の `state` から名前を求めた Cookie の値を載せる。
    fn request(&self, browser: &Browser) -> CallbackParams {
        let binding = browser.0.get(&self.cookie_name).map(SecretString::expose);
        params_with_iss(
            Some(self.state.expose()),
            Some(ISSUER),
            Some("code"),
            binding,
        )
    }

    fn call<S: PendingAuthorizationStore>(
        &self,
        store: &S,
        params: CallbackParams,
    ) -> (Seen, Option<StateSetCookieValue>) {
        let outcome = ready(complete_callback(
            store,
            params,
            &FakeSha,
            &CLOCK,
            &self.exchange,
            &self.verifier,
        ));
        let seen = match outcome.result {
            Ok(matched) => (
                None,
                matched.access_token().expose() == self.access_token.expose(),
            ),
            Err(rejected) => (Some(rejected), false),
        };
        (seen, outcome.clear_state_cookie)
    }

    fn ports(&self) -> (usize, usize) {
        (self.exchange.count(), self.verifier.count())
    }
}

fn ordered<T>(reversed: bool, first: T, second: T) -> [T; 2] {
    if reversed {
        [second, first]
    } else {
        [first, second]
    }
}

/// 2 つのタブを開始し、Cookie をブラウザに届ける。
fn open_two(
    starter: &AuthorizationStarter,
    store: &MemoryPendingStore,
    random: &CountingRandom,
    cookies_reversed: bool,
) -> (Browser, Tab, Tab) {
    let (a, a_cookie) = Tab::begin(starter, store, random, "access-a");
    let (b, b_cookie) = Tab::begin(starter, store, random, "access-b");
    let mut browser = Browser::default();
    for cookie in ordered(cookies_reversed, a_cookie, b_cookie) {
        browser.receive(cookie);
    }
    assert!(a.cookie_name != b.cookie_name, "same cookie name");
    assert_eq!(browser.0.len(), 2);
    (browser, a, b)
}

/// 件数は（成立, 拒否）。
fn tally(results: [Seen; 2]) -> (usize, usize) {
    let passed = results.iter().filter(|seen| **seen == PASSED).count();
    let rejected = results.iter().filter(|seen| seen.0.is_some()).count();
    (passed, rejected)
}

// OCL-49: 2 つのタブは、Cookie の到着・コールバックの順と重なり方によらず両方成立する。
#[test]
fn ocl49_two_tabs_started_together_both_complete() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        for case in 0..8 {
            let [cookies_reversed, callbacks_reversed, together] =
                [1, 2, 4].map(|bit| case & bit != 0);
            let store = MemoryPendingStore::default();
            let (mut browser, a, b) = open_two(&starter, &store, &random, cookies_reversed);
            let tabs = ordered(callbacks_reversed, &a, &b);
            let results = if together {
                // 両方の要求を送ってから、応答を受ける。
                let requests = tabs.map(|tab| (tab, tab.request(&browser)));
                let responses = requests.map(|(tab, request)| tab.call(&store, request));
                responses.map(|(seen, clear)| {
                    clear.map(|cookie| browser.receive(cookie));
                    seen
                })
            } else {
                tabs.map(|tab| {
                    let (seen, clear) = tab.call(&store, tab.request(&browser));
                    clear.map(|cookie| browser.receive(cookie));
                    seen
                })
            };
            assert_eq!(tally(results), (2, 0), "i={i} case={case}");
            assert_eq!(
                (a.ports(), b.ports()),
                ((1, 1), (1, 1)),
                "i={i} case={case}"
            );
            assert_eq!(store.consume_calls(), 2, "i={i} case={case}");
            assert!(browser.0.is_empty(), "i={i} case={case}: cookie left");
        }
    }
}

// OCL-49・CSRF-49: 完了したタブは自分の Cookie だけを消し、その `state` は再び使えない。
#[test]
fn ocl49_a_finished_tab_clears_only_its_own_cookie() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        for reversed in [false, true] {
            let store = MemoryPendingStore::default();
            let (mut browser, a, b) = open_two(&starter, &store, &random, false);
            let [first, second] = ordered(reversed, &a, &b);
            let (seen, clear) = first.call(&store, first.request(&browser));
            assert_eq!(seen, PASSED, "i={i} reversed={reversed}");
            let (name, rest) = browser.receive(clear.unwrap());
            assert!(
                name == first.cookie_name,
                "i={i} reversed={reversed}: cleared name"
            );
            assert!(
                rest == CLEARED,
                "i={i} reversed={reversed}: not a clear value"
            );
            assert!(
                browser.0.contains_key(&second.cookie_name),
                "i={i} reversed={reversed}"
            );
            assert_eq!(browser.0.len(), 1, "i={i} reversed={reversed}");

            // 同じコールバックの再読み込み。消した Cookie はもう付かない。
            let (seen, clear) = first.call(&store, first.request(&browser));
            assert_eq!(
                seen.0,
                Some(CallbackRejected::StateAlreadyUsed),
                "i={i} reversed={reversed}"
            );
            assert!(clear.is_none(), "i={i} reversed={reversed}");
            assert_eq!(first.ports(), (1, 1), "i={i} reversed={reversed}");

            let (seen, clear) = second.call(&store, second.request(&browser));
            assert_eq!(seen, PASSED, "i={i} reversed={reversed}");
            browser.receive(clear.unwrap());
            assert!(
                browser.0.is_empty(),
                "i={i} reversed={reversed}: cookie left"
            );
        }
    }
}

// OCL-49: 片方のタブの失敗は、もう片方の Cookie と開始した値を壊さない。
#[test]
fn ocl49_a_failed_tab_does_not_break_the_other() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        for reversed in [false, true] {
            let store = MemoryPendingStore::default();
            let (mut browser, a, b) = open_two(&starter, &store, &random, false);
            let [mut failing, other] = ordered(reversed, a, b);
            failing.exchange.failure = Some(CodeExchangeFailed::Unavailable);
            let (seen, clear) = failing.call(&store, failing.request(&browser));
            let unavailable = Some(CallbackRejected::CodeExchangeUnavailable);
            assert_eq!(seen.0, unavailable, "i={i} reversed={reversed}");
            browser.receive(clear.unwrap());
            assert!(
                browser.0.contains_key(&other.cookie_name),
                "i={i} reversed={reversed}"
            );
            assert_eq!(browser.0.len(), 1, "i={i} reversed={reversed}");

            let (seen, clear) = other.call(&store, other.request(&browser));
            assert_eq!(seen, PASSED, "i={i} reversed={reversed}");
            browser.receive(clear.unwrap());
            assert!(
                browser.0.is_empty(),
                "i={i} reversed={reversed}: cookie left"
            );
            assert_eq!(
                (failing.ports(), other.ports()),
                ((1, 0), (1, 1)),
                "i={i} reversed={reversed}"
            );
        }
    }
}

// OCL-49: 別々のスレッドで開始とコールバックが重なっても、両方成立する。
#[test]
fn ocl49_two_tabs_on_parallel_threads_both_complete() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        // `gate` は 2 件の `peek` がそろうまで消費へ進ませない。
        let store = Gated {
            inner: MemoryPendingStore::default(),
            gate: Barrier::new(2),
        };
        let start = Barrier::new(2);
        let begin = |label| {
            start.wait();
            Tab::begin(&starter, &store, &random, label)
        };
        let [(a, a_cookie), (b, b_cookie)] = thread::scope(|scope| {
            ["access-a", "access-b"]
                .map(|label| scope.spawn(move || begin(label)))
                .map(|t| t.join().unwrap())
        });
        let mut browser = Browser::default();
        browser.receive(a_cookie);
        browser.receive(b_cookie);
        assert_eq!(browser.0.len(), 2, "i={i}");

        let requests = [&a, &b].map(|tab| (tab, tab.request(&browser)));
        let responses = thread::scope(|scope| {
            let store = &store;
            requests
                .map(|(tab, request)| scope.spawn(move || tab.call(store, request)))
                .map(|t| t.join().unwrap())
        });
        let results = responses.map(|(seen, clear)| {
            clear.map(|cookie| browser.receive(cookie));
            seen
        });
        assert_eq!(tally(results), (2, 0), "i={i}");
        assert_eq!((a.ports(), b.ports()), ((1, 1), (1, 1)), "i={i}");
        assert_eq!(store.inner.consume_calls(), 2, "i={i}");
        assert!(browser.0.is_empty(), "i={i}: cookie left");
    }
}

// OCL-49・CSRF-49: 残っている Cookie が 5 個以下なら 2 つのタブは両方成立する。6 個では後の開始が
// 全部を消すので、先のタブは開始からやり直しになる。
#[test]
fn csrf49_two_tabs_and_the_cookie_limit() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    for leftover in [0, 5, 6] {
        let store = MemoryPendingStore::default();
        let mut browser = Browser::default();
        for i in 0..leftover {
            let name = format!("__Host-fandhe-state-{i:012}");
            browser.0.insert(name, SecretString::new("left"));
        }
        let mut open = |label| {
            let header = browser.cookie_header();
            let (tab, cookie, clears) =
                Tab::begin_with(&starter, &store, &random, label, &[&header]);
            for clear in clears {
                browser.receive(clear);
            }
            browser.receive(cookie);
            tab
        };
        let (a, b) = (open("access-a"), open("access-b"));
        let results = [&a, &b].map(|tab| {
            let (seen, clear) = tab.call(&store, tab.request(&browser));
            clear.map(|cookie| browser.receive(cookie));
            seen
        });
        if leftover <= 5 {
            assert_eq!(results, [PASSED, PASSED], "leftover={leftover}");
            assert_eq!(browser.0.len(), leftover, "leftover={leftover}");
        } else {
            let missing = (Some(CallbackRejected::BrowserBindingMissing), false);
            assert_eq!(results, [missing, PASSED], "leftover={leftover}");
            assert!(browser.0.is_empty(), "leftover={leftover}");
        }
    }
}
