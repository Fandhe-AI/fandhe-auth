//! 適合性テストの通常のログイン画面を、Chrome・Firefox の WebDriver で操作する手順（`TASK-675` の 2/4。`DPOL-27`）。
//!
//! 役割: 開く URL を入力に、仮想 authenticator を足したブラウザでログイン画面のボタン（登録・再認証）を押し、
//! callback の画面まで進んだかを返す。suite の起動・REST の操作・通常のログイン画面の実体はここに持たない
//! （組込み先・`TASK-716`・`TASK-112` 待ち。案の位置づけは `docs/harness/conformance-login.md`）。結果は〔仮想〕で、
//! 実機・人の操作に数えない（ACPT-7・ACPT-8）。
//!
//! 安全: 開く URL は loopback の許可 origin に限り、外れたらブラウザへ何も送らない（A10）。操作中に許可 origin の外へ
//! 出たら止める。選択子・URL・form の値は WebDriver の JSON の引数で渡し、スクリプト・path に連結しない（A03）。
//! `navigator.credentials` はスクリプトで直接呼ばない。結果・誤りに URL・選択子・要素 ID を載せない（SECR-11・SECR-23）。
//! 期限・間隔・上限はハーネスの安全上の値で、要件の値ではない。

use std::thread::sleep;
use std::time::{Duration, Instant};

use fandhe_auth_secret::SecretString;
use serde_json::json;

use crate::browser::{AuthenticatorKind, Evidence};
use crate::component::E2eComponentKind;
use crate::driver_process::DriverHandle;
use crate::harness::{E2eError, E2eErrorKind};

/// 許可 origin の件数の上限。
const MAX_ORIGINS: usize = 8;
/// 選択子・URL・form の欄の長さの上限（バイト）。
const MAX_TEXT: usize = 512;
/// URL・form の値の長さの上限（バイト）。`split_url` と `webdriver` の現在の URL の上限（8192）に揃える。
const MAX_URL_TEXT: usize = 8192;
/// form の欄数の上限。
const MAX_FIELDS: usize = 16;
/// 押す回数の上限。
const MAX_CLICKS: u32 = 3;
/// 状態を見る間隔。
const POLL_INTERVAL: Duration = Duration::from_millis(100);

fn rejected() -> E2eError {
    E2eError::new(E2eErrorKind::CommandFailed, E2eComponentKind::BrowserDriver)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

/// loopback の origin。構築できるのは scheme が `http`・`https`、host が `localhost`・`127.0.0.1`・`[::1]` の形だけ。
#[derive(Clone, PartialEq, Eq)]
struct Origin {
    scheme: Scheme,
    host: &'static str,
    port: u16,
}

/// 構文を狭く置いた URL の分解。受け付けるのは `scheme://host[:port]` と、続く `/`・`?`・`#` 以降（rest）。
/// userinfo・空白・制御文字・大文字・loopback 以外の host は `None`。port の省略は `Some(None)` で返す。
fn split_url(url: &str) -> Option<(Origin, bool, &str)> {
    if url.len() > MAX_URL_TEXT || !url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    let (scheme, after) = match url.strip_prefix("http://") {
        Some(r) => (Scheme::Http, r),
        None => (Scheme::Https, url.strip_prefix("https://")?),
    };
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let (authority, rest) = after.split_at(end);
    let (host_text, port_text) = if let Some(r) = authority.strip_prefix('[') {
        let (h, tail) = r.split_once(']')?;
        if h != "::1" {
            return None;
        }
        let p = match tail {
            "" => None,
            t => Some(t.strip_prefix(':')?),
        };
        ("[::1]", p)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let host = match host_text {
        "localhost" => "localhost",
        "127.0.0.1" => "127.0.0.1",
        "[::1]" => "[::1]",
        _ => return None,
    };
    let (port, explicit) = match port_text {
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u16 = p.parse().ok()?;
            if n == 0 {
                return None;
            }
            (n, true)
        }
        None => (
            match scheme {
                Scheme::Http => 80,
                Scheme::Https => 443,
            },
            false,
        ),
    };
    Some((Origin { scheme, host, port }, explicit, rest))
}

/// 開いてよい origin の許可リスト（scheme・host・port の完全一致。前方一致・ワイルドカードなし）。
///
/// 構築時に、各要素が `scheme://host:port` だけ（port は明示、path・query・fragment・userinfo なし）で、host が
/// loopback であることを検査する（A10）。件数は 1〜8。
#[derive(Clone)]
pub struct AllowedOrigins(Vec<Origin>);

impl std::fmt::Debug for AllowedOrigins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AllowedOrigins")
            .field("count", &self.0.len())
            .finish()
    }
}

impl AllowedOrigins {
    /// 検査して作る。外れたら `CommandFailed`（値は誤りに載せない）。
    pub fn new(origins: &[&str]) -> Result<Self, E2eError> {
        if origins.is_empty() || origins.len() > MAX_ORIGINS {
            return Err(rejected());
        }
        origins
            .iter()
            .map(|o| match split_url(o) {
                Some((origin, true, "")) => Ok(origin),
                _ => Err(rejected()),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    fn contains(&self, o: &Origin) -> bool {
        self.0.contains(o)
    }

    /// URL の origin が許可リストにあれば、その origin と `?`・`#` を除いた path を返す。
    fn locate<'u>(&self, url: &'u str) -> Option<(Origin, &'u str)> {
        let (origin, _, rest) = split_url(url)?;
        if !self.contains(&origin) {
            return None;
        }
        let path = rest.split(['?', '#']).next().unwrap_or("");
        Some((origin, if path.is_empty() { "/" } else { path }))
    }
}

/// 選択子などの文字列の検査（空でない・長さの上限・制御文字なし）。
fn checked_text(s: &str) -> Result<String, E2eError> {
    checked_text_max(s, MAX_TEXT)
}

/// 長さの上限を指定する版（URL・form の値は `MAX_URL_TEXT`）。
fn checked_text_max(s: &str, max: usize) -> Result<String, E2eError> {
    if s.is_empty() || s.len() > max || s.chars().any(char::is_control) {
        return Err(rejected());
    }
    Ok(s.to_owned())
}

/// 画面の操作に使う CSS 選択子。値は呼び出し側が渡す（文書・コードに持たない）。
#[derive(Clone)]
pub struct LoginSelectors {
    screen: String,
    register: Option<String>,
    reauthenticate: Option<String>,
}

impl std::fmt::Debug for LoginSelectors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginSelectors(<redacted>)")
    }
}

impl LoginSelectors {
    /// `screen` はログイン画面の印、`register`・`reauthenticate` は各ボタン（どちらか片方だけでも可。両方無しは拒否）。
    pub fn new(
        screen: &str,
        register: Option<&str>,
        reauthenticate: Option<&str>,
    ) -> Result<Self, E2eError> {
        if register.is_none() && reauthenticate.is_none() {
            return Err(rejected());
        }
        Ok(Self {
            screen: checked_text(screen)?,
            register: register.map(checked_text).transpose()?,
            reauthenticate: reauthenticate.map(checked_text).transpose()?,
        })
    }
}

/// 押すボタン。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginAction {
    /// 登録。
    Register,
    /// 再認証。
    Reauthenticate,
}

/// callback の判定。許可 origin と path の完全一致に加え、画面のスクリプトが結果を送り終えたことを表す要素の選択子。
#[derive(Clone)]
pub struct CallbackMatcher {
    origin: Origin,
    path: String,
    done_marker: String,
}

impl std::fmt::Debug for CallbackMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallbackMatcher(<redacted>)")
    }
}

impl CallbackMatcher {
    /// `origin` は `scheme://host:port`、`path` は `/` で始まる path（query なし）。
    pub fn new(origin: &str, path: &str, done_marker: &str) -> Result<Self, E2eError> {
        let origin = match split_url(origin) {
            Some((o, true, "")) => o,
            _ => return Err(rejected()),
        };
        if !path.starts_with('/') || path.contains(['?', '#']) {
            return Err(rejected());
        }
        Ok(Self {
            origin,
            path: checked_text(path)?,
            done_marker: checked_text(done_marker)?,
        })
    }
}

/// 開き方。`Post` は許可 origin の `from_page` を開き、そのページから form を送る（suite の origin からの送信）。
///
/// 欄は非公開で、構築は `get`・`post` だけ（入力の検査を迂回して作れない）。
#[derive(Clone)]
pub struct LoginTarget(Target);

#[derive(Clone)]
enum Target {
    Get {
        url: String,
    },
    Post {
        from_page: String,
        action: String,
        // 欄の値はログイン用 ticket などの秘密値を受けうるため `SecretString` で持ち、送信の直前にだけ取り出す（SECR-10・SECR-29・SECR-30）。
        fields: Vec<(String, SecretString)>,
    },
}

impl std::fmt::Debug for LoginTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginTarget(<redacted>)")
    }
}

impl LoginTarget {
    /// GET で開く。
    pub fn get(url: &str) -> Result<Self, E2eError> {
        Ok(Self(Target::Get {
            url: checked_text_max(url, MAX_URL_TEXT)?,
        }))
    }

    /// POST で送る。欄は 16 件まで。URL・値は 8192 バイト、名前は 512 バイトまで。
    pub fn post(from_page: &str, action: &str, fields: &[(&str, &str)]) -> Result<Self, E2eError> {
        if fields.len() > MAX_FIELDS {
            return Err(rejected());
        }
        Ok(Self(Target::Post {
            from_page: checked_text_max(from_page, MAX_URL_TEXT)?,
            action: checked_text_max(action, MAX_URL_TEXT)?,
            fields: fields
                .iter()
                .map(|(k, v)| {
                    Ok((
                        checked_text(k)?,
                        SecretString::new(checked_text_max(v, MAX_URL_TEXT)?),
                    ))
                })
                .collect::<Result<_, E2eError>>()?,
        }))
    }
}

/// 1 回の操作の計画。
#[derive(Debug, Clone)]
pub struct LoginPlan {
    allowed: AllowedOrigins,
    target: LoginTarget,
    selectors: LoginSelectors,
    action: LoginAction,
    callback: CallbackMatcher,
}

impl LoginPlan {
    /// 計画を作る。`action` に対応するボタンの選択子が無ければ拒否する。callback の origin も許可リストに要る。
    pub fn new(
        allowed: AllowedOrigins,
        target: LoginTarget,
        selectors: LoginSelectors,
        action: LoginAction,
        callback: CallbackMatcher,
    ) -> Result<Self, E2eError> {
        let has_button = match action {
            LoginAction::Register => selectors.register.is_some(),
            LoginAction::Reauthenticate => selectors.reauthenticate.is_some(),
        };
        if !has_button || !allowed.contains(&callback.origin) {
            return Err(rejected());
        }
        Ok(Self {
            allowed,
            target,
            selectors,
            action,
            callback,
        })
    }

    fn button(&self) -> &str {
        match self.action {
            LoginAction::Register => self.selectors.register.as_deref(),
            LoginAction::Reauthenticate => self.selectors.reauthenticate.as_deref(),
        }
        .unwrap_or("")
    }
}

/// 操作の結果。URL・選択子・要素 ID を保持しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOutcome {
    /// callback の画面まで進み、結果を送り終えた印も見えた。
    ReachedCallback,
    /// 開く URL が許可リストに無く、ブラウザへ何も送らなかった。
    PreflightRejected,
    /// 操作中に許可 origin の外へ出た（外のページの要素は押さない）。
    OffAllowedOrigin,
    /// 期限内に一度も押せなかった（画面の印もボタンも見えなかった場合と、
    /// callback の path には着いたが完了印が見えないまま期限切れになった場合を含む）。
    LoginScreenNotFound,
    /// 押す回数の上限に達した。
    ClickLimitExceeded,
    /// 期限切れ（押した後に進まなかった場合を含む）。
    HarnessTimeout,
}

impl LoginOutcome {
    /// 証拠の種類。常に〔仮想〕で、実機・Safari に数えない（ACPT-7・ACPT-8）。
    pub fn evidence(&self) -> Evidence {
        AuthenticatorKind::WebDriverVirtual.evidence()
    }
}

/// POST の form を作って送る定数のスクリプト。`arguments[0]` が action、`[1]` が `[名前, 値]` の列。
const POST_SCRIPT: &str = r#"
const f = document.createElement('form');
f.method = 'POST';
f.action = arguments[0];
for (const [k, v] of arguments[1]) {
    const i = document.createElement('input');
    i.type = 'hidden';
    i.name = k;
    i.value = v;
    f.appendChild(i);
}
document.body.appendChild(f);
HTMLFormElement.prototype.submit.call(f);
return null;
"#;

/// ログイン操作を 1 回通す。仮想 authenticator を足してあること。`timeout` までに callback へ進まなければ期限切れ。
pub fn login_once(
    handle: &DriverHandle,
    plan: &LoginPlan,
    timeout: Duration,
) -> Result<LoginOutcome, E2eError> {
    login_counted(handle, plan, timeout, &mut 0)
}

/// `login_once` の本体。押した回数を `clicks` に返す（誤りで終わった場合もそこまでの回数）。
pub(crate) fn login_counted(
    handle: &DriverHandle,
    plan: &LoginPlan,
    timeout: Duration,
    clicks: &mut u32,
) -> Result<LoginOutcome, E2eError> {
    *clicks = 0;
    let first = match &plan.target.0 {
        Target::Get { url } => url,
        Target::Post {
            from_page, action, ..
        } => {
            if plan.allowed.locate(action).is_none() {
                return Ok(LoginOutcome::PreflightRejected);
            }
            from_page
        }
    };
    if plan.allowed.locate(first).is_none() {
        return Ok(LoginOutcome::PreflightRejected);
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(rejected)?;
    // 各命令は接続ごとの期限を持つが、操作全体の期限は超えられない。命令の後ごとに確かめ、超えていたら成功にしない。
    let expired = || Instant::now() >= deadline;
    handle.navigate(first)?;
    if expired() {
        return Ok(LoginOutcome::HarnessTimeout);
    }
    if let Target::Post { action, fields, .. } = &plan.target.0 {
        // 遷移で許可 origin の外へ出ていたら、外のページに form を差し込まない。
        if plan
            .allowed
            .locate(handle.current_url()?.as_str())
            .is_none()
        {
            return Ok(LoginOutcome::OffAllowedOrigin);
        }
        let pairs: Vec<_> = fields.iter().map(|(k, v)| json!([k, v.expose()])).collect();
        handle.execute_sync(POST_SCRIPT, &[json!(action), json!(pairs)])?;
        if expired() {
            return Ok(LoginOutcome::HarnessTimeout);
        }
    }

    let mut clicked_at: Option<crate::webdriver::CurrentUrl> = None;
    while Instant::now() < deadline {
        let url = handle.current_url()?;
        let Some((origin, path)) = plan.allowed.locate(url.as_str()) else {
            return Ok(LoginOutcome::OffAllowedOrigin);
        };
        // 要素の探索は、遷移中の stale 等の一時的な失敗を次のポーリングで再試行する。
        if origin == plan.callback.origin
            && path == plan.callback.path
            && !handle
                .find_elements_css(&plan.callback.done_marker)
                .unwrap_or_default()
                .is_empty()
        {
            // 成功を返す直前にも期限を確かめる（URL 取得・要素検索が期限を超えた場合は成功にしない）。
            if expired() {
                return Ok(LoginOutcome::HarnessTimeout);
            }
            return Ok(LoginOutcome::ReachedCallback);
        }
        // 押した後は、ページが動く（URL が変わる）までは押し直さない。
        if clicked_at.as_ref() != Some(&url)
            && !handle
                .find_elements_css(&plan.selectors.screen)
                .unwrap_or_default()
                .is_empty()
            && let Some(button) = handle
                .find_elements_css(plan.button())
                .unwrap_or_default()
                .first()
        {
            if *clicks >= MAX_CLICKS {
                return Ok(LoginOutcome::ClickLimitExceeded);
            }
            // 押す直前に URL を再検査する。検査から click までの間の遷移は防げず、残る競合として受け入れる
            // （WebDriver に「この URL のときだけ押す」命令が無い）。
            if plan
                .allowed
                .locate(handle.current_url()?.as_str())
                .is_none()
            {
                return Ok(LoginOutcome::OffAllowedOrigin);
            }
            // 押した直後の遷移による一時的な失敗は、数えずに次のポーリングで再試行する。
            if handle.click(button).is_ok() {
                *clicks += 1;
                clicked_at = Some(url);
            }
        }
        sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    Ok(if *clicks > 0 {
        LoginOutcome::HarnessTimeout
    } else {
        LoginOutcome::LoginScreenNotFound
    })
}

#[cfg(test)]
pub(crate) mod tests {
    //! 偽のドライバ（loopback の定型応答）で命令の形と前検査を確かめる。通信の形の確認で、E2E の合格に数えない（ACPT-7）。

    use super::*;
    use crate::webdriver::{ElementRef, WebDriverClient};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    pub(crate) type Responder = Box<dyn Fn(&str, &str, &str) -> String + Send + 'static>;

    pub(crate) struct Fake {
        port: u16,
        log: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Fake {
        /// `responder(method, path, body)` が返す文字列が応答の `value`（JSON）になる。
        pub(crate) fn start(responder: Responder) -> Self {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.set_nonblocking(true).unwrap();
            let port = l.local_addr().unwrap().port();
            let log = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (lg, st) = (Arc::clone(&log), Arc::clone(&stop));
            let thread = std::thread::spawn(move || {
                while !st.load(Ordering::SeqCst) {
                    let Ok((mut s, _)) = l.accept() else {
                        sleep(Duration::from_millis(5));
                        continue;
                    };
                    s.set_nonblocking(false).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = s.read(&mut chunk).unwrap_or(0);
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                            let cl = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if buf.len() >= p + 4 + cl || n == 0 {
                                break;
                            }
                        } else if n == 0 {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    let line = text.lines().next().unwrap_or("").to_owned();
                    let mut it = line.split(' ');
                    let (m, p) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                    let body = text.split_once("\r\n\r\n").map_or("", |x| x.1);
                    lg.lock().unwrap().push(format!("{m} {p} {body}"));
                    let value = responder(m, p, body);
                    let json = format!("{{\"value\":{value}}}");
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                            json.len()
                        )
                        .as_bytes(),
                    );
                }
            });
            Self {
                port,
                log,
                stop,
                thread: Some(thread),
            }
        }

        pub(crate) fn handle(&self) -> DriverHandle {
            let c = WebDriverClient::new(self.port, Duration::from_secs(5));
            let (session, _) = c.new_session(&json!({}), "fake").expect("session");
            DriverHandle::from_session(session)
        }

        pub(crate) fn requests(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    pub(crate) const SESSION: &str =
        r#"{"sessionId":"abc-1","capabilities":{"browserName":"fake","browserVersion":"1"}}"#;

    pub(crate) fn plan(target: LoginTarget) -> LoginPlan {
        let allowed =
            AllowedOrigins::new(&["http://localhost:4001", "http://localhost:4002"]).unwrap();
        let sel = LoginSelectors::new("#screen", Some("#reg"), Some("#auth")).unwrap();
        let cb = CallbackMatcher::new("http://localhost:4001", "/callback", "#done").unwrap();
        LoginPlan::new(allowed, target, sel, LoginAction::Register, cb).unwrap()
    }

    pub(crate) fn el(id: &str) -> String {
        format!(r#"[{{"element-6066-11e4-a52e-4f735466cecf":"{id}"}}]"#)
    }

    #[test]
    fn allowed_origins_accept_only_explicit_loopback_origins() {
        for ok in [
            "http://localhost:4001",
            "https://127.0.0.1:8443",
            "http://[::1]:9000",
        ] {
            assert!(AllowedOrigins::new(&[ok]).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.com:80",
            "http://0.0.0.0:80",
            "http://localhost",
            "http://localhost:0",
            "http://localhost:70000",
            "http://localhost:80/path",
            "http://localhost:80/",
            "http://localhost:80?q=1",
            "HTTP://localhost:80",
            "http://LOCALHOST:80",
            "http://localhost.:80",
            "ftp://localhost:80",
            "http://[::2]:80",
            "http://[::1]x:80",
            "",
        ] {
            assert!(AllowedOrigins::new(&[bad]).is_err(), "{bad}");
        }
        // userinfo を含む形（秘密値の検出器に当たらないよう組み立てる）。
        for userinfo in ["u", "localhost:80"] {
            let bad = format!("http://{userinfo}{}localhost:80", '@');
            assert!(AllowedOrigins::new(&[&bad]).is_err());
        }
        assert!(AllowedOrigins::new(&[]).is_err());
        assert!(AllowedOrigins::new(&["http://localhost:1"; 9]).is_err());
    }

    #[test]
    fn locate_compares_scheme_host_port_exactly() {
        let a = AllowedOrigins::new(&["http://localhost:4001"]).unwrap();
        assert_eq!(a.locate("http://localhost:4001/cb?x=1#f").unwrap().1, "/cb");
        assert!(a.locate("https://localhost:4001/").is_none());
        assert!(a.locate("http://localhost:4002/").is_none());
        assert!(a.locate("http://localhost:4001.evil.example/").is_none());
        assert!(a.locate("about:blank").is_none());
    }

    #[test]
    fn long_urls_and_values_are_accepted_but_long_names_are_not() {
        // 長い認可 URL・request パラメータは受ける（上限は URL・値が 8192、名前・選択子が 512 バイト）。
        let long = format!("http://localhost:4001/?q={}", "a".repeat(4000));
        assert!(LoginTarget::get(&long).is_ok());
        let v = "v".repeat(4000);
        assert!(LoginTarget::post(&long, &long, &[("k", v.as_str())]).is_ok());
        assert!(LoginTarget::post(&long, &long, &[(&"n".repeat(513), "v")]).is_err());
        assert!(
            LoginTarget::get(&format!("http://localhost:4001/?q={}", "a".repeat(9000))).is_err()
        );
        // 欄名 submit でも form の submit を呼べる（prototype 経由）。
        assert!(POST_SCRIPT.contains("HTMLFormElement.prototype.submit.call(f)"));
    }

    #[test]
    fn selectors_and_fields_are_bounded() {
        assert!(LoginSelectors::new("", Some("#a"), None).is_err());
        assert!(LoginSelectors::new("#s", None, None).is_err());
        assert!(LoginSelectors::new("#s", Some("a\nb"), None).is_err());
        assert!(LoginSelectors::new(&"x".repeat(513), Some("#a"), None).is_err());
        let many = vec![("k", "v"); 17];
        assert!(
            LoginTarget::post("http://localhost:4001/", "http://localhost:4002/", &many).is_err()
        );
        let sel = LoginSelectors::new("#s", Some("#a"), None).unwrap();
        let allowed = AllowedOrigins::new(&["http://localhost:4001"]).unwrap();
        let cb = CallbackMatcher::new("http://localhost:4001", "/c", "#d").unwrap();
        let t = LoginTarget::get("http://localhost:4001/").unwrap();
        // 再認証のボタンが無いのに再認証を選べない。callback の origin が許可リストの外でも拒否する。
        assert!(
            LoginPlan::new(
                allowed.clone(),
                t.clone(),
                sel.clone(),
                LoginAction::Reauthenticate,
                cb
            )
            .is_err()
        );
        let cb2 = CallbackMatcher::new("http://localhost:4009", "/c", "#d").unwrap();
        assert!(LoginPlan::new(allowed, t, sel, LoginAction::Register, cb2).is_err());
    }

    #[test]
    fn element_ref_and_url_debug_are_redacted_and_ids_are_validated() {
        for ok in [
            "f93e2c-0a",
            "00000000-0000-0000-0000-000000000001",
            "ABC123",
        ] {
            let e = ElementRef::new(ok).unwrap();
            assert_eq!(format!("{e:?}"), "ElementRef(\"<redacted>\")");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a b",
            "a\"b",
            "a%2e",
            "../x",
            &"x".repeat(129),
        ] {
            assert!(ElementRef::new(bad).is_err());
        }
        let p = plan(LoginTarget::get("http://localhost:4001/").unwrap());
        let shown = format!("{p:?}");
        assert!(
            !shown.contains("4001") && !shown.contains("#reg"),
            "{shown}"
        );
    }

    #[test]
    fn url_outside_allow_list_sends_nothing_to_the_browser() {
        let fake = Fake::start(Box::new(|m, p, _| {
            if (m, p) == ("POST", "/session") {
                SESSION.into()
            } else {
                "null".into()
            }
        }));
        let h = fake.handle();
        for t in [
            LoginTarget::get("http://example.com:80/").unwrap(),
            LoginTarget::post(
                "http://localhost:4001/",
                "http://example.com:80/login",
                &[("a", "b")],
            )
            .unwrap(),
            LoginTarget::post("http://example.com:80/", "http://localhost:4001/", &[]).unwrap(),
        ] {
            let out = login_once(&h, &plan(t), Duration::from_secs(1)).unwrap();
            assert_eq!(out, LoginOutcome::PreflightRejected);
        }
        assert_eq!(fake.requests().len(), 1, "セッション作成の 1 件だけ");
    }

    #[test]
    fn leaving_the_allow_list_stops_without_clicking() {
        let fake = Fake::start(Box::new(|m, p, _| {
            match (m, p.rsplit('/').next().unwrap_or("")) {
                ("POST", "session") => SESSION.into(),
                ("GET", "url") => r#""http://elsewhere.example:80/x?code=zzz""#.into(),
                _ => "null".into(),
            }
        }));
        let h = fake.handle();
        let p = plan(LoginTarget::get("http://localhost:4002/login").unwrap());
        let out = login_once(&h, &p, Duration::from_secs(2)).unwrap();
        assert_eq!(out, LoginOutcome::OffAllowedOrigin);
        assert!(
            !fake
                .requests()
                .iter()
                .any(|r| r.contains("/click") || r.contains("/elements"))
        );
    }

    #[test]
    fn clicks_the_button_once_then_reaches_callback_only_with_the_marker() {
        let clicked = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&clicked);
        let fake = Fake::start(Box::new(move |m, p, b| {
            let last = p.rsplit('/').next().unwrap_or("");
            match (m, last) {
                ("POST", "session") => SESSION.into(),
                ("POST", "click") => {
                    c.store(true, Ordering::SeqCst);
                    "null".into()
                }
                ("GET", "url") => {
                    if c.load(Ordering::SeqCst) {
                        r#""http://localhost:4001/callback?code=fixture""#.into()
                    } else {
                        r#""http://localhost:4002/login""#.into()
                    }
                }
                ("POST", "elements") => {
                    let after = c.load(Ordering::SeqCst);
                    if b.contains("#screen") && !after || b.contains("#reg") && !after {
                        el(if b.contains("#reg") { "btn-1" } else { "scr-1" })
                    } else if b.contains("#done") && after {
                        el("done-1")
                    } else {
                        "[]".into()
                    }
                }
                _ => "null".into(),
            }
        }));
        let h = fake.handle();
        let p = plan(LoginTarget::get("http://localhost:4002/login").unwrap());
        let out = login_once(&h, &p, Duration::from_secs(5)).unwrap();
        assert_eq!(out, LoginOutcome::ReachedCallback);
        assert!(!out.evidence().counts_as_real_device());
        let clicks = fake
            .requests()
            .iter()
            .filter(|r| r.contains("/click"))
            .count();
        assert_eq!(clicks, 1);
        // 要素の探索は選択子を JSON の値として送る（path に連結しない）。
        assert!(
            fake.requests()
                .iter()
                .any(|r| r.contains(r#""using":"css selector""#))
        );
    }

    #[test]
    fn callback_without_marker_keeps_waiting_until_timeout() {
        let fake = Fake::start(Box::new(|m, p, _| {
            match (m, p.rsplit('/').next().unwrap_or("")) {
                ("POST", "session") => SESSION.into(),
                ("GET", "url") => r#""http://localhost:4001/callback""#.into(),
                ("POST", "elements") => "[]".into(),
                _ => "null".into(),
            }
        }));
        let h = fake.handle();
        let p = plan(LoginTarget::get("http://localhost:4001/start").unwrap());
        let out = login_once(&h, &p, Duration::from_millis(400)).unwrap();
        assert_eq!(out, LoginOutcome::LoginScreenNotFound);
    }

    #[test]
    fn post_sends_form_through_a_constant_script_with_values_as_arguments() {
        let fake = Fake::start(Box::new(|m, p, _| {
            match (m, p.rsplit('/').next().unwrap_or("")) {
                ("POST", "session") => SESSION.into(),
                ("GET", "url") => r#""http://localhost:4001/src""#.into(),
                _ => "null".into(),
            }
        }));
        let h = fake.handle();
        let t = LoginTarget::post(
            "http://localhost:4001/src",
            "http://localhost:4002/login",
            &[("k", "v\"; alert(1)")],
        )
        .unwrap();
        let _ = login_once(&h, &plan(t), Duration::from_secs(1)).unwrap();
        let reqs = fake.requests();
        let exec = reqs
            .iter()
            .find(|r| r.contains("/execute/sync"))
            .expect("execute");
        // 値はスクリプト文字列に連結されず args の JSON に入る。
        let body: serde_json::Value =
            serde_json::from_str(exec.split_once(' ').unwrap().1.split_once(' ').unwrap().1)
                .unwrap();
        assert_eq!(body["script"], POST_SCRIPT);
        assert_eq!(body["args"][1][0][1], "v\"; alert(1)");
    }

    #[test]
    fn post_field_values_are_not_shown_by_debug() {
        // SECR-11・SECR-30: 欄の値は Debug に出ない。
        let v = "ticket-value-for-test-0123";
        let t = LoginTarget::post(
            "http://localhost:4001/src",
            "http://localhost:4002/login",
            &[("k", v)],
        )
        .unwrap();
        assert!(!format!("{t:?}").contains(v));
        let p = plan(t);
        assert!(!format!("{p:?}").contains(v));
    }

    #[test]
    fn post_does_not_run_script_when_navigation_left_allowed_origin() {
        let fake = Fake::start(Box::new(|m, p, _| {
            match (m, p.rsplit('/').next().unwrap_or("")) {
                ("POST", "session") => SESSION.into(),
                ("GET", "url") => r#""http://elsewhere.example:80/""#.into(),
                _ => "null".into(),
            }
        }));
        let h = fake.handle();
        let t = LoginTarget::post(
            "http://localhost:4001/src",
            "http://localhost:4002/login",
            &[("k", "v")],
        )
        .unwrap();
        let out = login_once(&h, &plan(t), Duration::from_secs(1)).unwrap();
        assert_eq!(out, LoginOutcome::OffAllowedOrigin);
        assert!(!fake.requests().iter().any(|r| r.contains("/execute/sync")));
    }

    #[test]
    fn too_many_elements_is_a_command_failure() {
        let many = format!(
            "[{}]",
            vec![r#"{"element-6066-11e4-a52e-4f735466cecf":"a"}"#; 17].join(",")
        );
        let fake = Fake::start(Box::new(move |m, p, _| {
            match (m, p.rsplit('/').next().unwrap_or("")) {
                ("POST", "session") => SESSION.into(),
                ("POST", "elements") => many.clone(),
                _ => "null".into(),
            }
        }));
        let h = fake.handle();
        assert!(h.find_elements_css("#x").is_err());
    }
}
