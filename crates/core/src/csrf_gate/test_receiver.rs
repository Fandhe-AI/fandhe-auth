//! 試験専用の受付（`D-2026-12-19-12` の (3)(b)）。`#[cfg(test)]` の中だけにあり、本番のビルドに入らない。
//!
//! ソケットを使わないメモリ内の模型で、結果は〔仮想〕。組込み先の本番の経路・Gate の登録・DB の確認の代わりにならない。
//! 経路名は代わりのもので、組込み先の経路名ではない（最終の経路名と Gate の対象の突き合わせは `CSRF-21`）。
//! `decide` を呼ぶ箇所は 1 つだけで、検査を外す口は置かない（`CSRF-7`）。

use super::{CsrfGatePolicy, CsrfGateRequest, decide};

pub(super) const SELF_ORIGIN: &str = "https://auth.example.test";
pub(super) const OTHER_ORIGIN: &str = "https://evil.example.test";
pub(super) const EXCLUDED: &str = "/token";

/// 状態を変える代わりの経路。受けるメソッドは `POST` だけ（`CSRF-4`）。デバイスの承認の口（`CSRF-5`）を含む。
pub(super) const STATE_CHANGING_ROUTES: [&str; 5] = [
    "/passkeys/rename",
    "/passkeys/delete",
    "/passkeys/register/start",
    "/logout",
    "/device/approve",
];

/// 保存先の模型。`writes` はハンドラが書くたびに増え、同じ値へ戻す書き込みも数える。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Store {
    pub(super) passkeys: Vec<(u32, String)>,
    pub(super) sessions: Vec<String>,
    pub(super) pending_registrations: u32,
    pub(super) device_approved: bool,
    pub(super) writes: usize,
}

impl Store {
    pub(super) fn seeded() -> Self {
        Self {
            passkeys: vec![(1, "first".to_owned()), (2, "second".to_owned())],
            sessions: vec!["s-1".to_owned(), "s-2".to_owned()],
            pending_registrations: 0,
            device_approved: false,
            writes: 0,
        }
    }
}

pub(super) type Handler = fn(&mut Store);

#[derive(Clone, Copy)]
pub(super) struct Route {
    pub(super) path: &'static str,
    pub(super) method: &'static str,
    pub(super) handler: Handler,
}

fn handler_for(path: &str) -> Handler {
    match path {
        "/passkeys/rename" => |s| {
            s.writes += 1;
            if let Some(p) = s.passkeys.first_mut() {
                p.1.push('x');
            }
        },
        "/passkeys/delete" => |s| {
            s.writes += 1;
            s.passkeys.pop();
        },
        "/passkeys/register/start" => |s| {
            s.writes += 1;
            s.pending_registrations += 1;
        },
        "/logout" => |s| {
            s.writes += 1;
            s.sessions.pop();
        },
        _ => |s| {
            s.writes += 1;
            s.device_approved = true;
        },
    }
}

/// 代わりの経路の表。`method` は全経路に同じ値を使う。
pub(super) fn routes_accepting(method: &'static str) -> Vec<Route> {
    STATE_CHANGING_ROUTES
        .iter()
        .map(|&path| Route {
            path,
            method,
            handler: handler_for(path),
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TestResponse {
    pub(super) status: u16,
    pub(super) body_len: usize,
}

const fn empty(status: u16) -> TestResponse {
    TestResponse {
        status,
        body_len: 0,
    }
}

pub(super) struct TestReceiver {
    policy: CsrfGatePolicy,
    routes: Vec<Route>,
    store: Store,
}

impl TestReceiver {
    pub(super) fn new(routes: Vec<Route>) -> Self {
        let policy = CsrfGatePolicy::new(vec![SELF_ORIGIN.to_owned()], vec![EXCLUDED.to_owned()])
            .expect("valid exclusion entries");
        Self::with_policy(routes, policy)
    }

    /// 政策を呼び出し側が決める。政策は [`CsrfGatePolicy::new`] の形の検査を通ったものだけで、`handle` は必ず Gate を通る。
    pub(super) fn with_policy(routes: Vec<Route>, policy: CsrfGatePolicy) -> Self {
        Self {
            policy,
            routes,
            store: Store::seeded(),
        }
    }

    pub(super) fn policy(&self) -> &CsrfGatePolicy {
        &self.policy
    }

    pub(super) fn store(&self) -> &Store {
        &self.store
    }

    /// 要求の頭（要求行とヘッダ。CRLF 区切り）を受けて応答する。形が壊れていれば 400、同じヘッダの重複も 400
    /// （`None` に落とさない。`CSRF-22` の契約）。
    pub(super) fn handle(&mut self, raw_head: &str) -> TestResponse {
        let mut lines = raw_head.split("\r\n");
        let mut parts = lines.next().unwrap_or("").split(' ');
        let (Some(method), Some(target), Some("HTTP/1.1"), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return empty(400);
        };
        // クエリとフラグメントを除いたパスを渡す（`csrf_gate` の module doc の契約）。
        let path = target.split(['?', '#']).next().unwrap_or("");

        let mut origin = None;
        let mut site = None;
        let mut mode = None;
        let mut dest = None;
        for line in lines.take_while(|l| !l.is_empty()) {
            let Some((name, value)) = line.split_once(':') else {
                return empty(400);
            };
            let slot = match name.to_ascii_lowercase().as_str() {
                "origin" => &mut origin,
                "sec-fetch-site" => &mut site,
                "sec-fetch-mode" => &mut mode,
                "sec-fetch-dest" => &mut dest,
                _ => continue,
            };
            if slot.replace(value.trim()).is_some() {
                return empty(400);
            }
        }

        let request = CsrfGateRequest {
            method,
            path,
            sec_fetch_site: site,
            origin,
            sec_fetch_mode: mode,
            sec_fetch_dest: dest,
        };
        if let Some(status) = decide(&self.policy, &request).rejection_status() {
            return empty(status);
        }

        let mut path_known = false;
        for route in &self.routes {
            if route.path == path {
                path_known = true;
                if route.method == method {
                    (route.handler)(&mut self.store);
                    return empty(204);
                }
            }
        }
        empty(if path_known { 405 } else { 404 })
    }
}
