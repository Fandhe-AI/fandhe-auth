//! 試験専用の受付（`D-2026-12-18-6` の (3)(h)）。`#[cfg(test)]` の中だけにあり、本番のビルドに入らない。
//!
//! ソケットを使わないメモリ内の模型で、結果は〔仮想〕。組込み先の経路・実際の応答・ブラウザの代わりにならない。
//! 経路名は代わりのもので、組込み先の経路名ではない。
//! `Set-Cookie` を足す箇所は、発行の応答と消去の応答の 2 つの関数だけにする。

use fandhe_auth_secret::SecretString;

use super::SessionCookieAttributes;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::session_value::issue_session_value;

struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// 経路が認証 Cookie に対して行うこと。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Issue,
    Clear,
    /// Cookie を付けず、状態コードだけを返す。
    Plain(u16),
}

/// 代わりの経路の表。表に無い経路は 404 で Cookie を付けない。
pub(super) const ROUTES: [(&str, Action); 7] = [
    ("/login/complete", Action::Issue),
    ("/reauth/complete", Action::Issue),
    ("/register/complete", Action::Issue),
    ("/recovery/complete", Action::Issue),
    ("/logout", Action::Clear),
    ("/", Action::Plain(200)),
    ("/login/failed", Action::Plain(401)),
];

/// 応答。ヘッダは行の列で持ち、同じ名前を何本でも持てる（本数の検査を型で空振りさせない）。
pub(super) struct Response {
    pub(super) status: u16,
    pub(super) headers: Vec<(&'static str, SecretString)>,
}

impl Response {
    fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
        }
    }

    /// CRLF 区切りの応答の頭。
    pub(super) fn head(&self) -> SecretString {
        let mut head = format!("HTTP/1.1 {}\r\n", self.status);
        for (name, value) in &self.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value.expose());
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        SecretString::new(head)
    }
}

pub(super) struct Receiver {
    cookie: SessionCookieAttributes,
    rng: FixedRng,
}

impl Receiver {
    pub(super) fn new(cookie: SessionCookieAttributes) -> Self {
        Self {
            cookie,
            rng: FixedRng::new(1),
        }
    }

    pub(super) fn handle(&self, path: &str) -> Response {
        let action = ROUTES
            .iter()
            .find(|(route, _)| *route == path)
            .map_or(Action::Plain(404), |(_, action)| *action);
        match action {
            Action::Issue => issue_session_value(&self.rng, &RingSha)
                .ok()
                .and_then(|mut issued| issued.take_plaintext())
                .map_or_else(|| Response::empty(500), |v| self.issue_response(v)),
            Action::Clear => self.clear_response(),
            Action::Plain(status) => Response::empty(status),
        }
    }

    /// 発行の 4 経路はすべてここを通る。値を組み立てられなければ Cookie なしの 500。
    pub(super) fn issue_response(&self, session_value: SecretString) -> Response {
        let Ok(cookie) = self.cookie.build(session_value) else {
            return Response::empty(500);
        };
        let mut response = Response::empty(200);
        response.headers.push(("Set-Cookie", cookie.into_secret()));
        response
    }

    fn clear_response(&self) -> Response {
        let mut response = Response::empty(204);
        response
            .headers
            .push(("Set-Cookie", self.cookie.clear().into_secret()));
        response
    }
}
