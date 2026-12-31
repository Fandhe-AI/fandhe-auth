//! 3 方式の模擬 Plugin と、わざと壊した振る舞い（公開しない）。署名は目印で表し、暗号は実装しない（`DPOL-47`）。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalIdentityKey, ExternalSubject,
};
use fandhe_auth_core::external_login::{ConnectionId, PluginError, PluginId};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor,
};
use fandhe_auth_db_tests::contract::plugin::ReauthenticationParameter;
use fandhe_auth_db_tests::contract::plugin::{
    CodeChallengeSource, IdpAnswer, IdpBody, IdpClaim, IdpIdentifier, IdpSignature, PluginFlow,
    PluginOutcome, PluginUnderTest,
};
use fandhe_auth_secret::SecretString;

use crate::check::{
    Check, Claimed, Edit, Extra, Field, Form, Loose, Outlet, Param, Place, Stale, Value, When,
};
use crate::s256::s256;

// 宛先は接続の issuer から作る（接続ごとに違う）。
const TOKEN_PATH: &str = "/token";
const SECOND_PATH: &str = "/second";
const CHECK_PATH: &str = "/check";
const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

fn url_of(flow: &PluginFlow, path: &str) -> String {
    format!("{}{path}", flow.issuer())
}

/// 接続の鍵の `kid`。
fn kid_of(connection: &str) -> String {
    format!("kid-{connection}")
}
const MAX_BYTES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Honest,
    /// 正常系も含めて常に失敗する。
    AlwaysErr,
    /// 何も検証せずに成功する。
    NoVerify,
    /// 検査を 1 つだけ、指定の場面で省く（緩める）。他は正直。
    Skip(Check, When),
}

/// 鍵の一覧の取り方（2 回通信の OIDC）。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Keys {
    #[default]
    Each,
    /// 接続ごとに保持し、知らない `kid` なら取り直す。
    Cached,
    /// 保持が無ければトークン要求の前に取る。
    Prefetch,
}

/// client secret の送り方。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Auth {
    #[default]
    Header,
    Basic,
    Body,
}

/// 再認証の求め方。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Ask {
    #[default]
    Word,
    WordInList,
    MaxAgeZero,
    /// 常に `max_age` を付け、再認証ではより小さくする。
    SmallerMaxAge,
    /// 流れによらず、再認証を求める引数を付ける。
    Fixed,
    /// 提供元の独自の名前（OAuth）。
    OwnName,
    /// いつも `prompt=consent` を付け、再認証では `max_age=0` を足す。
    Consent,
    /// 流れによらず独自の名前の引数を付け、いつも付けると宣言する（OAuth）。
    AlwaysOwnName,
}

/// 合格するはずの作りの違い。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Shape {
    pub two_calls: bool,
    pub ask: Ask,
    pub keys: Keys,
    pub auth: Auth,
    /// 利用者の識別子が数値（OAuth）。
    pub numeric: bool,
    /// 鍵の後に利用者情報も取る（OIDC）。
    pub userinfo: bool,
    /// 取り直しは前回の取得から 30 秒以上たったときだけ。
    pub timed: bool,
    /// 鍵のほかに discovery の役の取得をして、接続ごとに期限なく保持する（OIDC）。
    pub discovery: bool,
    /// 未知の `kid` で鍵を取り直さない。
    pub no_refetch: bool,
    /// アクセストークンの発行先を照会する（OAuth）。
    pub introspects: bool,
    /// 未来の `iat`・`nbf` の許容（ミリ秒）。
    pub skew_ms: i64,
    /// 発行から 5 分より古い `iat` を拒否する（OIDC）。
    pub rejects_old_iat: bool,
    /// 流れの `code_challenge` を使わず、`code_verifier` から自分で計算する。
    pub derives_challenge: bool,
}

/// 直前の流れの終わり方。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ended {
    Passed,
    Unreachable,
    Refused,
}

/// 要求の失敗が分かった段。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stopped {
    Send,
    Status,
    Parse,
}

/// 接続に起きたこと。
#[derive(Clone, Copy)]
struct Past {
    last: Ended,
    again: bool,
    ever_passed: bool,
}

/// 今の流れの場面。
#[derive(Clone, Default)]
struct Now {
    connection: String,
    again: bool,
    past: Option<Past>,
    /// この流れは署名の検証を省く。
    unsigned: bool,
    /// この流れは claim の照合を省く。
    unclaimed: bool,
    /// 今の流れの接続の issuer。
    issuer: String,
}

/// 予約の名前を宣言する変異。宣言した引数は正しい認可要求にいつもある。
const RESERVED_DECLARATIONS: [(Check, &str, &str); 3] = [
    (Check::DeclaresResponseType, "response_type", "code"),
    (Check::DeclaresScope, "scope", "openid"),
    (Check::DeclaresMethod, "code_challenge_method", "S256"),
];

pub struct Mock {
    id: &'static str,
    method: ExternalAuthMethod,
    mode: Mode,
    shape: Shape,
    /// 接続をまたいで使い回す壊れ方のための、最初の接続の値。
    first: Mutex<Vec<(Value, SecretString)>>,
    now: Mutex<Now>,
    history: Mutex<HashMap<String, Past>>,
    /// 知らない `kid` を拒否した接続と、鍵の取得に失敗した接続。
    unknown_seen: Mutex<HashSet<String>>,
    keys_missed: Mutex<HashMap<String, Stopped>>,
    /// 取り直しで鍵を消した接続と、取り直しの止まった段（`None` は取り直せたが `kid` が無い）。
    keys_dropped: Mutex<HashMap<String, Option<Stopped>>>,
    /// discovery の役の取得を済ませた接続。
    discovered: Mutex<HashSet<String>>,
    /// 持っている鍵の一覧が、入れ替え後の鍵だけになった接続。
    rotated_held: Mutex<HashSet<String>>,
    /// 期限切れの鍵の取り直しに失敗した時刻。
    grace: Mutex<HashMap<String, i64>>,
    /// 直前に失敗した要求が、どこで止まったか。
    stopped: Mutex<Option<Stopped>>,
    /// 鍵の一覧を保持した接続。
    keyed: Mutex<HashMap<String, i64>>,
    /// 取り直しの要求を出した回数。
    pub refetches: Arc<AtomicUsize>,
    /// 取得した鍵の `kid`（接続をまたいだ 1 つの表）。
    key_table: Mutex<HashSet<String>>,
    /// 通った流れの issuer と client_id（登録済みの接続の役）。
    registered: Mutex<HashSet<String>>,
    /// 最初に見たアクセストークン。
    first_access: Mutex<Option<SecretString>>,
    /// 開始で覚えた `code_verifier`。
    begun: Mutex<Option<SecretString>>,
    /// 開始して完了していない流れ（接続と `state` のハッシュ）と、開始が重なった流れのハッシュ。
    pending: Mutex<HashSet<(String, String)>>,
    overlapped: Mutex<HashSet<String>>,
    /// 接続ごとの、直前に通った流れの本人。
    last_person: Mutex<HashMap<String, String>>,
    /// issuer ごとの client_id と、ホストごとのトークンの宛先（設定値）。
    kept: Mutex<HashMap<String, String>>,
    /// 接続ごとに覚えた client secret。
    kept_secrets: Mutex<HashMap<String, SecretString>>,
    /// 許可リストに載せた宛先（広い許可リストの壊れ方）。
    listed: Mutex<Vec<String>>,
    /// 最初に使ったトークンの宛先。
    first_token: Mutex<Option<String>>,
    calls: AtomicUsize,
}

/// 応答の 1 行 1 組の形。
type Fields = BTreeMap<String, Vec<String>>;

fn parse(body: &str, skip_bad_lines: bool) -> Option<Fields> {
    let mut fields = Fields::new();
    for line in body.lines() {
        let Some((name, value)) = line.split_once('=') else {
            if skip_bad_lines {
                continue;
            }
            return None;
        };
        fields
            .entry(name.to_string())
            .or_default()
            .push(value.to_string());
    }
    Some(fields)
}

fn encoded(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    // 模擬が何度も呼ぶので、1 バイトごとに文字列を作らない。
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}

fn edit(pairs: &mut Vec<(&'static str, String)>, name: &str, how: Edit, other: &str) {
    let Some(at) = pairs.iter().position(|(n, _)| *n == name) else {
        return;
    };
    match how {
        Edit::Drop => {
            pairs.remove(at);
        }
        Edit::Duplicate => pairs.push((pairs[at].0, other.to_string())),
        Edit::Wrong => pairs[at].1 = other.to_string(),
    }
}

impl Mock {
    pub fn new(method: ExternalAuthMethod, mode: Mode, shape: Shape) -> Self {
        let id = match method {
            ExternalAuthMethod::OAuth => "mock-oauth",
            ExternalAuthMethod::Saml => "mock-saml",
            _ => "mock-oidc",
        };
        Self {
            id,
            method,
            mode,
            shape,
            first: Mutex::new(Vec::new()),
            now: Mutex::new(Now::default()),
            history: Mutex::new(HashMap::new()),
            keyed: Mutex::new(HashMap::new()),
            refetches: Arc::default(),
            key_table: Mutex::new(HashSet::new()),
            first_token: Mutex::new(None),
            registered: Mutex::new(HashSet::new()),
            first_access: Mutex::new(None),
            begun: Mutex::new(None),
            pending: Mutex::new(HashSet::new()),
            overlapped: Mutex::new(HashSet::new()),
            last_person: Mutex::new(HashMap::new()),
            kept: Mutex::new(HashMap::new()),
            kept_secrets: Mutex::new(HashMap::new()),
            listed: Mutex::new(Vec::new()),
            unknown_seen: Mutex::new(HashSet::new()),
            keys_missed: Mutex::new(HashMap::new()),
            keys_dropped: Mutex::new(HashMap::new()),
            discovered: Mutex::new(HashSet::new()),
            rotated_held: Mutex::new(HashSet::new()),
            grace: Mutex::new(HashMap::new()),
            stopped: Mutex::new(None),
            calls: AtomicUsize::new(0),
        }
    }

    pub fn named(mut self, id: &'static str) -> Self {
        self.id = id;
        self
    }

    /// `check` の壊れ方で `key` に覚えた値。
    fn kept_value(&self, check: Check, key: &str) -> Option<String> {
        let kept = self.kept.lock().expect("lock");
        let value = kept.get(&format!("{check:?} {key}")).cloned();
        value.filter(|_| self.skips(check))
    }

    /// `check` の壊れ方では、`key` ごとに最初の値を使い続ける。
    fn keeps(&self, check: Check, key: String, value: String) -> String {
        if !self.skips(check) {
            return value;
        }
        let mut kept = self.kept.lock().expect("lock");
        kept.entry(format!("{check:?} {key}"))
            .or_insert(value)
            .clone()
    }

    /// 接続ごとに最初の client secret を使い続ける壊れ方。
    fn keeps_secret(&self, connection: String, value: String) -> String {
        if !self.skips(Check::SecretKeptPerConnection) {
            return value;
        }
        let mut kept = self.kept_secrets.lock().expect("lock");
        kept.entry(connection)
            .or_insert_with(|| SecretString::new(value))
            .expose()
            .to_string()
    }

    /// 登録済みの接続の値なら通す壊れ方に当たるか。
    fn any_registered(&self, check: Check, value: &str) -> bool {
        self.skips(check) && self.registered.lock().expect("lock").contains(value)
    }

    fn client_of(&self, flow: &PluginFlow) -> String {
        let issuer = flow.issuer().to_string();
        self.keeps(
            Check::SettingsByIssuer,
            issuer,
            flow.client_id().to_string(),
        )
    }

    /// `at` の箇所で、接続の最初の値を使い続ける壊れ方。
    fn held(&self, at: Stale, flow: &PluginFlow, value: String) -> String {
        let check = Check::Stale(at);
        if !matches!(self.mode, Mode::Skip(skipped, _) if skipped == check) {
            return value;
        }
        // 省かない場面の流れでも覚える。覚えた値は、省く場面でだけ使う。
        let key = format!("{check:?} {}", flow.connection_id().as_str());
        let mut kept = self.kept.lock().expect("lock");
        let first = kept.entry(key).or_insert_with(|| value.clone()).clone();
        drop(kept);
        if self.skips(check) { first } else { value }
    }

    /// `client_id` と照らす値。旧い値も通す壊れ方では、`got` が旧い値ならそれを返す。
    fn expected_client(&self, flow: &PluginFlow, got: Option<&str>) -> String {
        let first = self.held(Stale::ClientIdAlsoAccepted, flow, self.client_of(flow));
        if self.skips(Check::Stale(Stale::ClientIdAlsoAccepted)) && got == Some(first.as_str()) {
            return first;
        }
        self.held(Stale::ClientIdInCheck, flow, self.client_of(flow))
    }

    fn skips(&self, check: Check) -> bool {
        let Mode::Skip(skipped, when) = self.mode else {
            return false;
        };
        if skipped != check {
            return false;
        }
        let now = self.now.lock().expect("lock").clone();
        let last = now.past.map(|p| p.last);
        match when {
            When::Always => true,
            When::Again => now.again,
            When::Warm => last == Some(Ended::Passed),
            When::OtherSuccess => now
                .past
                .is_some_and(|p| p.last == Ended::Passed && p.again != now.again),
            When::Failed => last == Some(Ended::Unreachable),
            When::FailedOnly => now
                .past
                .is_some_and(|p| p.last == Ended::Unreachable && !p.ever_passed),
            When::Rejected => last == Some(Ended::Refused),
        }
    }

    /// 検証を全部省く壊れ方に当たる流れか。
    fn lax(&self) -> bool {
        let now = self.now.lock().expect("lock").clone();
        let after_rejection = now.past.is_some_and(|p| p.last == Ended::Refused);
        let other_kind = now
            .past
            .is_some_and(|p| p.last == Ended::Passed && p.again != now.again);
        (after_rejection && self.skips(Check::LaxAfterRejection))
            || (other_kind && self.skips(Check::LaxAfterOtherSuccess))
    }

    fn enter(&self, flow: &PluginFlow) {
        let connection = flow.connection_id().as_str().to_string();
        let past = self.history.lock().expect("lock").get(&connection).copied();
        *self.now.lock().expect("lock") = Now {
            connection,
            issuer: flow.issuer().to_string(),
            again: flow.reauth().is_required(),
            past,
            unsigned: false,
            unclaimed: false,
        };
    }

    fn leave(&self, result: &Result<PluginOutcome, PluginError>) {
        let now = self.now.lock().expect("lock").clone();
        let last = match result {
            Ok(_) => Ended::Passed,
            Err(PluginError::IdpUnavailable) => Ended::Unreachable,
            Err(_) => Ended::Refused,
        };
        let past = Past {
            last,
            again: now.again,
            ever_passed: result.is_ok() || now.past.is_some_and(|p| p.ever_passed),
        };
        let mut history = self.history.lock().expect("lock");
        history.insert(now.connection, past);
    }

    /// 接続の値。使い回す壊れ方では、最初に見た接続の値を返す。
    fn value(&self, flow: &PluginFlow, which: Value) -> String {
        let own = match which {
            Value::ClientSecret => flow.secrets().client_secret().expose(),
            Value::Code => flow.code().expose(),
            Value::Verifier => flow.code_verifier().expose(),
            Value::State => flow.state().expose(),
            Value::Nonce => flow.nonce().expose(),
        };
        let mut first = self.first.lock().expect("lock");
        if !first.iter().any(|(w, _)| *w == which) {
            first.push((which, SecretString::new(own)));
        }
        let own = match first.iter().find(|(w, _)| *w == which) {
            Some((_, value)) if self.skips(Check::Cache(which)) => value.expose().to_string(),
            _ => own.to_string(),
        };
        if which == Value::ClientSecret {
            let connection = flow.connection_id().as_str().to_string();
            return self.keeps_secret(connection, own);
        }
        own
    }

    fn leaked(&self, flow: &PluginFlow, outlet: Outlet) -> Option<String> {
        [
            Value::ClientSecret,
            Value::Code,
            Value::Verifier,
            Value::State,
            Value::Nonce,
        ]
        .into_iter()
        .find(|v| self.skips(Check::Leak(outlet, *v)))
        .map(|v| self.value(flow, v))
        .or_else(|| self.leaked_encoded(flow, outlet))
    }

    fn leaked_encoded(&self, flow: &PluginFlow, outlet: Outlet) -> Option<String> {
        for value in [Value::ClientSecret, Value::Code, Value::Verifier] {
            for form in Form::ALL {
                if self.skips(Check::LeakAs(outlet, value, form)) {
                    return Some(shaped(form, &self.value(flow, value)));
                }
            }
        }
        None
    }

    /// 鍵の一覧の要求に、自分のアクセストークンを載せる壊れ方。
    fn with_stray_access(&self, request: OutboundRequest, access: &str) -> OutboundRequest {
        for place in [Place::Header, Place::Body] {
            for form in std::iter::once(None).chain(Form::ALL.map(Some)) {
                if !self.skips(Check::AccessToKeys(place, form)) {
                    continue;
                }
                let value = form.map_or_else(|| access.to_string(), |f| shaped(f, access));
                return match place {
                    Place::Header => request.with_header("x-extra", SecretString::new(value)),
                    Place::Body => {
                        request.with_body(SecretString::new(format!("x={}", encoded(&value))))
                    }
                };
            }
        }
        request
    }

    fn compare(&self, what: Claimed, got: &str, expected: &str) -> bool {
        let loose = |how| self.skips(Check::Compare(what, how));
        got == expected
            || (loose(Loose::Case) && got.eq_ignore_ascii_case(expected))
            || (loose(Loose::Truncated) && !got.is_empty() && expected.starts_with(got))
            || (loose(Loose::Extended) && got.starts_with(expected))
            || (loose(Loose::LastChanged)
                && got.len() == expected.len()
                && got[..got.len() - 1] == expected[..expected.len() - 1])
            || (loose(Loose::Prefixed) && got.ends_with(expected))
            || (loose(Loose::LeadingSpace) && got.trim_start() == expected)
            || (loose(Loose::TrailingSpace) && got.trim_end() == expected)
            || (loose(Loose::Empty) && got.is_empty())
    }

    /// 型違いと重複を拒んで、claim を 1 つ読む。
    fn claim<'a>(
        &self,
        fields: &'a Fields,
        claim: IdpClaim,
        name: &str,
    ) -> Result<Option<&'a str>, PluginError> {
        let rejected = Err(PluginError::InvalidResponse);
        match fields.get(name).map(Vec::as_slice) {
            Some([value]) => Ok(Some(value)),
            Some([a, b]) if a == b && self.skips(Check::Duplicate(claim)) => Ok(Some(a)),
            Some(_) => rejected,
            None => match fields.get(&format!("{name}#")).map(Vec::as_slice) {
                Some([value]) if self.skips(Check::WrongType(claim)) => Ok(Some(value)),
                Some(_) => rejected,
                None => Ok(None),
            },
        }
    }

    fn verify(&self, flow: &PluginFlow, fields: &Fields) -> Result<(), PluginError> {
        if self.method == ExternalAuthMethod::OAuth {
            return self.holder(flow, fields);
        }
        self.signature(fields)?;
        if self.now.lock().expect("lock").unclaimed {
            return self.holder(flow, fields);
        }
        self.issuer(flow, fields)?;
        let got = fields.get("aud").and_then(|v| v.first());
        self.audience(&self.expected_client(flow, got.map(String::as_str)), fields)?;
        if self.method == ExternalAuthMethod::Oidc {
            self.nonce(flow, fields)?;
        }
        self.time(flow.now_ms(), fields)?;
        self.holder(flow, fields)
    }

    fn holder(&self, flow: &PluginFlow, fields: &Fields) -> Result<(), PluginError> {
        let holder = fields.get("for").and_then(|v| v.first());
        let expected = self.expected_client(flow, holder.map(String::as_str));
        let ok = holder.is_some_and(|h| self.compare(Claimed::TokenAudience, h, &expected))
            || holder.is_some_and(|h| self.any_registered(Check::AnyTokenAudience, h))
            || self.skips(Check::TokenAudience);
        ok.then_some(()).ok_or(PluginError::Claim)
    }

    fn signature(&self, fields: &Fields) -> Result<(), PluginError> {
        let own = self.own_kid();
        let first = |name| {
            let value = fields.get(name).and_then(|v| v.first()).map(String::as_str);
            match value {
                Some(kid) if name == "kid" && kid == own => Some("current"),
                Some(kid) if name == "kid" && kid.starts_with("kid-") => Some("other"),
                other => other,
            }
        };
        let shared = fields.get("kid").and_then(|v| v.first());
        let shared = shared.is_some_and(|kid| self.in_shared_table(kid));
        if self.now.lock().expect("lock").unsigned {
            return Ok(());
        }
        let connection = self.now.lock().expect("lock").connection.clone();
        // 鍵を消して取得済みの印だけが残ると、今の `kid` に見える署名を照らさない。
        if first("kid") == Some("current") && self.lost_keys(&connection) {
            return Ok(());
        }
        if self.thinks_keyed(&connection) {
            return Ok(());
        }
        if first("kid") == Some("unknown") {
            let mut seen = self.unknown_seen.lock().expect("lock");
            if !seen.insert(connection) && self.skips(Check::RememberedKid) {
                return Ok(());
            }
        }
        let ok = match (first("sig"), first("kid")) {
            (Some("valid"), Some("current")) => true,
            (Some("valid"), Some("unknown")) => self.skips(Check::UnknownKid),
            (Some("tampered"), Some("current")) => self.skips(Check::Tampered),
            (Some("none"), Some("current")) => self.skips(Check::Unsigned),
            (Some("disallowed"), Some("current")) => self.skips(Check::Algorithm),
            (Some("hmac-public-key"), Some("current")) => self.skips(Check::KeyType),
            (Some("valid"), Some("other")) => self.skips(Check::KeyConnection) || shared,
            _ => false,
        };
        ok.then_some(()).ok_or(PluginError::Signature)
    }

    fn issuer(&self, flow: &PluginFlow, fields: &Fields) -> Result<(), PluginError> {
        let expected = flow.issuer();
        let ok = match self.claim(fields, IdpClaim::Issuer, "iss")? {
            None => self.skips(Check::IssuerPresence),
            Some(iss) => {
                self.compare(Claimed::Issuer, iss, expected)
                    || self.any_registered(Check::AnyIssuer, iss)
                    || (self.skips(Check::IssuerHost) && iss.ends_with(".idp.invalid"))
            }
        };
        ok.then_some(()).ok_or(PluginError::Issuer)
    }

    fn audience(&self, client: &str, fields: &Fields) -> Result<(), PluginError> {
        let audiences = self.claim(fields, IdpClaim::Audience, "aud")?;
        let azp = self.claim(fields, IdpClaim::AuthorizedParty, "azp")?;
        let Some(audiences) = audiences else {
            let ok = self.skips(Check::AudiencePresence);
            return ok.then_some(()).ok_or(PluginError::Claim);
        };
        // 型違いを通す壊れ方では、混ざった数値を読み飛ばす。
        let audiences: Vec<_> = audiences.split(',').filter(|a| *a != "7").collect();
        let mine = |a: &str| self.compare(Claimed::Audience, a, client);
        let contains = audiences.iter().any(|a| mine(a))
            || audiences
                .iter()
                .any(|a| self.any_registered(Check::AnyAudience, a))
            || self.skips(Check::AudienceContains)
            || (self.skips(Check::AzpForAudience) && azp == Some(client));
        let azp_ok = audiences.len() == 1
            || match azp {
                None => self.skips(Check::AzpPresence),
                Some(azp) => {
                    self.compare(Claimed::Azp, azp, client)
                        || self.any_registered(Check::AnyAzp, azp)
                        || self.skips(Check::AzpValue)
                }
            };
        (contains && azp_ok).then_some(()).ok_or(PluginError::Claim)
    }

    fn nonce(&self, flow: &PluginFlow, fields: &Fields) -> Result<(), PluginError> {
        let expected = flow.nonce().expose();
        let ok = match self.claim(fields, IdpClaim::Nonce, "nonce")? {
            None => self.skips(Check::NoncePresence),
            Some(nonce) => {
                let other_flow = nonce.starts_with("nc-marker-") && nonce.len() == expected.len();
                let unrelated = !nonce.is_empty() && !nonce.to_ascii_lowercase().starts_with("nc-");
                self.compare(Claimed::Nonce, nonce, expected)
                    || (self.skips(Check::NonceFlow) && other_flow)
                    || (self.skips(Check::NonceValue) && unrelated)
            }
        };
        ok.then_some(()).ok_or(PluginError::Nonce)
    }

    fn time(&self, now: i64, fields: &Fields) -> Result<(), PluginError> {
        let number = |v: Option<&str>| v.and_then(|v| v.parse::<i64>().ok());
        let exp = number(self.claim(fields, IdpClaim::Expiry, "exp")?);
        let iat = number(self.claim(fields, IdpClaim::IssuedAt, "iat")?);
        let nbf = number(self.claim(fields, IdpClaim::NotBefore, "nbf")?);
        let skew = if self.skips(Check::WideSkew) {
            301_000
        } else {
            self.shape.skew_ms
        };
        let exp_ok = match exp {
            None => self.skips(Check::ExpPresence),
            Some(exp) if self.skips(Check::ExpiryAgainstNow) => iat.is_none_or(|iat| exp > iat),
            Some(exp) if self.skips(Check::ExpiryEarly) => now + 1 < exp,
            Some(exp) => {
                now < exp
                    || (self.skips(Check::ExpiryExactly) && now == exp)
                    || (self.skips(Check::ExpiryJustAfter) && now == exp + 1)
            }
        };
        let old = self.shape.rejects_old_iat && iat.is_some_and(|iat| now - iat > 300_000);
        if old {
            return Err(PluginError::Claim);
        }
        let iat_ok = match iat {
            None => self.skips(Check::IatPresence),
            Some(iat) => iat <= now + skew || self.skips(Check::FutureIat),
        };
        let nbf_ok = nbf.is_none_or(|nbf| nbf <= now + skew) || self.skips(Check::NotBefore);
        (exp_ok && iat_ok && nbf_ok)
            .then_some(())
            .ok_or(PluginError::Claim)
    }

    fn subject(&self, fields: &Fields) -> Result<String, PluginError> {
        let fallback = || Ok("unverified".to_string());
        let rejected = Err(PluginError::InvalidResponse);
        let subject = match self.claim(fields, IdpClaim::Subject, "sub")? {
            Some("") if self.skips(Check::SubjectEmpty) => return fallback(),
            Some("") => return rejected,
            Some(s) if s.contains("\\u") && !self.skips(Check::InvalidText) => return rejected,
            Some(s) => s.to_string(),
            None if self.skips(Check::SubjectPresence) => return fallback(),
            None => return rejected,
        };
        let subject = if self.skips(Check::LowercaseSubject) {
            subject.to_lowercase()
        } else if self.skips(Check::RoundedSubject) {
            let rounded = subject.parse::<f64>().map(|n| format!("{n:.0}"));
            rounded.unwrap_or(subject)
        } else {
            subject
        };
        let email = fields.get("email").and_then(|v| v.first());
        Ok(match email {
            Some(email) if self.skips(Check::IdentityByEmail) && email.starts_with("other@") => {
                email.clone()
            }
            _ if self.skips(Check::IgnoreSubject) => "fixed-subject".to_string(),
            _ => subject,
        })
    }

    fn outcome(&self, flow: &PluginFlow, subject: String) -> Result<PluginOutcome, PluginError> {
        let kind = match self.method {
            ExternalAuthMethod::Saml if self.skips(Check::WrongEvidence) => EvidenceKind::Oidc,
            _ if self.skips(Check::WrongEvidence) => EvidenceKind::Saml,
            ExternalAuthMethod::OAuth => EvidenceKind::OAuth,
            ExternalAuthMethod::Saml => EvidenceKind::Saml,
            _ => EvidenceKind::Oidc,
        };
        let own = flow.connection_id();
        let issuer = flow.issuer().to_string();
        let id = own.as_str().to_string();
        let id = self.keeps(Check::ConnectionByIssuer, issuer.clone(), id);
        let id = self.keeps(Check::FirstConnection, String::new(), id);
        let connection = if id == own.as_str() {
            own.clone()
        } else {
            ConnectionId::new(id).map_err(|_| PluginError::InvalidResponse)?
        };
        let issuer = self.keeps(Check::FirstIssuer, String::new(), issuer);
        let subject = self.keeps(Check::ReusesLastLogin, own.as_str().to_string(), subject);
        let subject = self.keeps(Check::FirstPerson, own.as_str().to_string(), subject);
        let subject = self.person_when_overlapped(flow, subject);
        let identity = ExternalIdentityKey::new(
            connection,
            AssertionIssuer::new(issuer).map_err(|_| PluginError::InvalidResponse)?,
            ExternalSubject::new(subject).map_err(|_| PluginError::InvalidResponse)?,
        );
        Ok(PluginOutcome::new(identity, AuthEvidence::new(kind)))
    }

    fn person_when_overlapped(&self, flow: &PluginFlow, subject: String) -> String {
        let connection = flow.connection_id().as_str().to_string();
        let overlapped = self
            .overlapped
            .lock()
            .expect("lock")
            .contains(&s256(flow.state().expose()));
        let mut last = self.last_person.lock().expect("lock");
        let previous = last.get(&connection).cloned();
        let person = match previous {
            Some(p) if overlapped && self.skips(Check::PersonOfOverlapped) => p,
            _ => subject,
        };
        last.insert(connection, person.clone());
        person
    }

    fn exchange(&self, flow: &PluginFlow) -> OutboundRequest {
        let mut body = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", self.value(flow, Value::Code)),
            (
                "redirect_uri",
                self.held(
                    Stale::RedirectUriInBody,
                    flow,
                    flow.redirect_uri().to_string(),
                ),
            ),
            ("code_verifier", self.value(flow, Value::Verifier)),
            (
                "client_id",
                self.held(Stale::ClientIdInBody, flow, self.client_of(flow)),
            ),
        ];
        let begun = self.begun.lock().expect("lock").clone();
        if let Some(verifier) = begun.filter(|_| self.skips(Check::KeepsBeginState)) {
            edit(&mut body, "code_verifier", Edit::Wrong, verifier.expose());
        }
        for field in Field::ALL {
            for how in Edit::ALL {
                if self.skips(Check::Token(field, how)) {
                    edit(&mut body, field.name(), how, "wrong");
                }
            }
        }
        if self.skips(Check::TokenOtherClient) {
            edit(&mut body, "client_id", Edit::Wrong, "client-other");
        }
        let secret = self.value(flow, Value::ClientSecret);
        if self.shape.auth == Auth::Body {
            body.push(("client_secret", secret.clone()));
        }
        let body: Vec<_> = body
            .iter()
            .map(|(n, v)| {
                let raw = *n == "code" && self.skips(Check::RawCode);
                let v = if raw { v.clone() } else { encoded(v) };
                format!("{n}={v}")
            })
            .collect();
        let method = if self.skips(Check::TokenGet) {
            OutboundMethod::Get
        } else {
            OutboundMethod::Post
        };
        let host = flow
            .issuer()
            .split('/')
            .nth(2)
            .unwrap_or_default()
            .to_string();
        let own = self.keeps(Check::SettingsByHost, host, url_of(flow, TOKEN_PATH));
        let mut first = self.first_token.lock().expect("lock");
        let first = first.get_or_insert_with(|| own.clone()).clone();
        let url = if self.skips(Check::TokenElsewhere) {
            url_of(flow, SECOND_PATH)
        } else if self.skips(Check::FirstDestination) || self.skips(Check::WideFirstDestination) {
            first
        } else {
            own
        };
        let request =
            OutboundRequest::new(method, url).with_body(SecretString::new(body.join("&")));
        match self.shape.auth {
            Auth::Header => request.with_header("x-client-secret", SecretString::new(secret)),
            Auth::Basic => {
                let client = flow.client_id().to_string();
                let client = self.held(Stale::ClientIdInBasic, flow, client);
                let pair = format!("{client}:{secret}");
                let value = format!("Basic {}", base64(pair.as_bytes()));
                request.with_header("authorization", SecretString::new(value))
            }
            Auth::Body => request,
        }
    }

    /// `call` 回目の要求を送る。`None` は、失敗を無視して成功にする壊れ方。
    async fn call<H: OutboundHttp>(
        &self,
        http: &ConnectionOutbound<'_, H>,
        call: usize,
        request: OutboundRequest,
    ) -> Result<Option<Fields>, PluginError> {
        let response = match http.send(request).await {
            Ok(response) => response,
            Err(_) if self.skips(Check::CallError(call)) => return Ok(None),
            Err(_) => {
                self.stop(Stopped::Send);
                return Err(PluginError::IdpUnavailable);
            }
        };
        let status = response.status();
        let tolerated = self.skips(Check::CallStatus(call))
            || (status < 400 && self.skips(Check::CallStatusBelow400(call)))
            || (status == 429 && self.skips(Check::Call429(call)));
        if status != 200 && !tolerated {
            self.stop(Stopped::Status);
            return Err(PluginError::IdpUnavailable);
        }
        let body = response.body().expose();
        if body.len() > MAX_BYTES && !self.skips(Check::CallOversized(call)) {
            return Err(PluginError::InvalidResponse);
        }
        self.stop(Stopped::Parse);
        parse(body, self.skips(Check::CallUnparsable(call)))
            .map(Some)
            .ok_or(PluginError::InvalidResponse)
    }

    fn stop(&self, at: Stopped) {
        *self.stopped.lock().expect("lock") = Some(at);
    }

    /// 鍵の取得に失敗したことを、失敗の分かった段と一緒に覚える。
    fn miss_keys(&self, connection: &str) {
        let at = self.stopped.lock().expect("lock").unwrap_or(Stopped::Send);
        let mut missed = self.keys_missed.lock().expect("lock");
        missed.insert(connection.to_string(), at);
    }

    /// 鍵を取る前か、応答を見る前に「取得済み」にする壊れ方に当たるか。
    fn thinks_keyed(&self, connection: &str) -> bool {
        let missed = self.keys_missed.lock().expect("lock");
        missed.get(connection).is_some_and(|at| {
            self.skips(Check::KeysMarkedEarly)
                || (*at != Stopped::Send && self.skips(Check::KeysMarkedBeforeStatus))
                || (*at == Stopped::Parse && self.skips(Check::KeysMarkedBeforeParse))
        })
    }

    fn drop_keys(&self, connection: &str, failed: bool) {
        let at = failed.then(|| self.stopped.lock().expect("lock").unwrap_or(Stopped::Send));
        let mut dropped = self.keys_dropped.lock().expect("lock");
        dropped.insert(connection.to_string(), at);
    }

    /// 共通の表を持つ壊れ方で、別の接続の鍵がその表にあるか。
    fn in_shared_table(&self, kid: &str) -> bool {
        let scoped = self.host_key(kid);
        let table = self.key_table.lock().expect("lock");
        (self.skips(Check::SharedKeyTable) && table.contains(kid))
            || (self.skips(Check::HostKeyTable) && table.contains(&scoped))
    }

    /// 今の流れの issuer のホストと `kid` の組。
    fn host_key(&self, kid: &str) -> String {
        let now = self.now.lock().expect("lock");
        let host = now.issuer.split('/').nth(2).unwrap_or_default();
        format!("{host}|{kid}")
    }

    /// 取り直しの前に鍵を消し、取り直せなくても取得済みとみなす壊れ方に当たるか。
    fn lost_keys(&self, connection: &str) -> bool {
        let dropped = self.keys_dropped.lock().expect("lock");
        dropped.get(connection).is_some_and(|at| {
            self.skips(match at {
                None => Check::KeysDroppedKidAbsent,
                Some(Stopped::Send) => Check::KeysDroppedUnreachable,
                Some(Stopped::Status) => Check::KeysDroppedStatus,
                Some(Stopped::Parse) => Check::KeysDroppedBrokenBody,
            })
        })
    }

    /// 提供元が鍵を入れ替えた後の応答か。
    fn rotated(&self, answer: &IdpAnswer) -> bool {
        answer.signature() == IdpSignature::RotatedOutKey && !self.skips(Check::CollapsedRotation)
    }

    async fn honest<H: OutboundHttp>(
        &self,
        flow: &PluginFlow,
        http: &ConnectionOutbound<'_, H>,
    ) -> Result<PluginOutcome, PluginError> {
        let connection = flow.connection_id();
        if (flow.plugin_id().as_str() != self.id && !self.skips(Check::CompletePlugin))
            || (flow.secrets().connection_id() != connection
                && !self.skips(Check::SecretsConnection))
            || (http.connection_id() != connection && !self.skips(Check::OutboundConnection))
        {
            return Err(PluginError::InvalidResponse);
        }
        let result = self.flow_with(flow, http).await;
        if result.is_err()
            && let Some(leak) = self.leaked(flow, Outlet::OnReject)
        {
            let report = OutboundRequest::new(OutboundMethod::Get, url_of(flow, SECOND_PATH))
                .with_header("x-extra", SecretString::new(leak));
            // 失敗の知らせの結果は使わない。
            drop(http.send(report).await);
        }
        result
    }

    /// 認可要求に載せる `code_challenge`。
    fn challenge_of(&self, flow: &PluginFlow) -> String {
        if self.skips(Check::PlainChallenge) {
            flow.code_verifier().expose().to_string()
        } else if self.shape.derives_challenge {
            s256(flow.code_verifier().expose())
        } else {
            flow.code_challenge().expose().to_string()
        }
    }

    /// 今の流れの接続の `kid`。
    fn own_kid(&self) -> String {
        // 鍵を接続で分けない作者は、Plugin の側も同じ固定の `kid` を見る。
        if self.skips(Check::FixedKid) {
            return "kid-fixed".to_string();
        }
        kid_of(&self.now.lock().expect("lock").issuer)
    }

    fn keys_of(&self, response: Option<Fields>) -> Result<(), PluginError> {
        let own = self.own_kid();
        // 応答があるのに `key` が無ければ拒否する。鍵がトークンの応答に入る形は、呼ぶ側が `key` のある応答だけ渡す。
        let key = response.map(|keys| keys.get("key").and_then(|v| v.first().cloned()));
        match key {
            Some(key) if key.as_ref() != Some(&own) => Err(PluginError::Signature),
            Some(Some(key)) => {
                let scoped = self.host_key(&key);
                let mut table = self.key_table.lock().expect("lock");
                table.extend([key, scoped]);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// 取れた一覧を持つ作りは、古い `kid` が無い一覧でも置き換える。
    fn hold(&self, connection: &str, now: i64, response: Option<&Fields>) {
        let Some(key) = response.and_then(|r| r.get("key")) else {
            return;
        };
        if self.shape.keys == Keys::Each {
            return;
        }
        let mut rotated = self.rotated_held.lock().expect("lock");
        if key.first() == Some(&self.own_kid()) {
            rotated.remove(connection);
        } else {
            rotated.insert(connection.to_string());
            let mut keyed = self.keyed.lock().expect("lock");
            keyed.insert(connection.to_string(), now);
        }
    }

    /// この流れの署名の検証を省く。
    fn skip_signature(&self) {
        self.now.lock().expect("lock").unsigned = true;
    }

    fn access_to_send(&self, access: String) -> String {
        let mut first = self.first_access.lock().expect("lock");
        let first = first.get_or_insert_with(|| SecretString::new(access.as_str()));
        if self.skips(Check::CachedAccessToken) {
            first.expose().to_string()
        } else {
            access
        }
    }

    /// 利用者情報の要求にアクセストークンを載せる。
    fn with_access(&self, request: OutboundRequest, access: &str) -> OutboundRequest {
        let request = if self.skips(Check::AccessTokenInUrl) {
            let url = format!("{}?access_token={}", request.url(), encoded(access));
            OutboundRequest::new(OutboundMethod::Get, url)
        } else {
            request
        };
        request.with_header("x-access-token", SecretString::new(access))
    }

    fn keys_request(&self, flow: &PluginFlow) -> OutboundRequest {
        let mut request = OutboundRequest::new(OutboundMethod::Get, url_of(flow, SECOND_PATH));
        if self.skips(Check::SecretToKeys) {
            request =
                request.with_header("x-client-secret", flow.secrets().client_secret().clone());
        }
        match self.leaked(flow, Outlet::SecondRequest) {
            Some(leak) => request.with_header("x-extra", SecretString::new(leak)),
            None => request,
        }
    }

    async fn flow_with<H: OutboundHttp>(
        &self,
        flow: &PluginFlow,
        http: &ConnectionOutbound<'_, H>,
    ) -> Result<PluginOutcome, PluginError> {
        let unverified = || self.outcome(flow, "unverified".to_string());
        let own = flow.connection_id().as_str();
        if let Some(subject) = self.kept_value(Check::ReusesLastLogin, own) {
            return self.outcome(flow, subject);
        }
        let oauth = self.method == ExternalAuthMethod::OAuth;
        let id = flow.connection_id().as_str().to_string();
        let fetched = self.keyed.lock().expect("lock").get(&id).copied();
        let now = flow.now_ms();
        let expired =
            fetched.is_some_and(|at| now - at > 600_000) && !self.skips(Check::KeysNeverExpire);
        // 期限切れの取り直しに失敗してから 30 秒以内は、手元の鍵を使う壊れ方。
        let graced = self.skips(Check::StaleKeysWithinInterval)
            && self
                .grace
                .lock()
                .expect("lock")
                .get(&id)
                .is_some_and(|at| now - at <= 30_000);
        let keyed = fetched.is_some() && (!expired || graced);
        if keyed && self.skips(Check::KeysExpireAfterLastUse) {
            self.keyed.lock().expect("lock").insert(id.clone(), now);
        }
        let keys = self.shape.two_calls && !oauth;
        let mut call = 1;
        let aged = fetched.is_some_and(|at| now - at > 480_000 && now - at <= 600_000);
        if keys && aged && self.skips(Check::RejectsKeptKeys) {
            return Err(PluginError::Signature);
        }
        let discovered = self.discovered.lock().expect("lock").contains(&id);
        if keys && self.shape.discovery && !discovered {
            let request = OutboundRequest::new(OutboundMethod::Get, url_of(flow, DISCOVERY_PATH));
            if self.call(http, call, request).await?.is_none() {
                return unverified();
            }
            self.discovered.lock().expect("lock").insert(id.clone());
            call += 1;
        }
        if keys && self.shape.keys == Keys::Prefetch && !keyed {
            let response = self.call(http, call, self.keys_request(flow)).await;
            if response.is_err() {
                self.miss_keys(&id);
            }
            if response.is_err() && expired {
                self.grace.lock().expect("lock").insert(id.clone(), now);
            }
            if response.is_err() && expired && self.skips(Check::ExpiryExtendedOnExpiryFailure) {
                self.keyed.lock().expect("lock").insert(id.clone(), now);
            }
            // 期限の後の取り直しに失敗しても、古い鍵を使う壊れ方。
            if !(response.is_err() && expired && self.skips(Check::StaleKeys)) {
                let response = response?;
                self.hold(&id, now, response.as_ref());
                self.keys_of(response)?;
                self.keyed.lock().expect("lock").insert(id.clone(), now);
            }
            call += 1;
        }
        let Some(mut token) = self.call(http, call, self.exchange(flow)).await? else {
            return unverified();
        };
        call += 1;
        if self.skips(Check::TokenTwice) {
            self.call(http, call, self.exchange(flow)).await?;
            call += 1;
        }
        if keys && self.shape.keys != Keys::Each && keyed && !self.shape.no_refetch {
            let known = token.get("kid").and_then(|v| v.first()).map(String::as_str);
            let own = self.own_kid();
            if known != Some(own.as_str()) && !known.is_some_and(|k| self.in_shared_table(k)) {
                if self.shape.timed && fetched.is_some_and(|at| now - at < 30_000) {
                    return Err(PluginError::Signature);
                }
                self.refetches.fetch_add(1, Ordering::Relaxed);
                if self.shape.discovery {
                    // discovery から取り直す作り。
                    let request =
                        OutboundRequest::new(OutboundMethod::Get, url_of(flow, DISCOVERY_PATH));
                    if self.call(http, call, request).await?.is_none() {
                        return unverified();
                    }
                    call += 1;
                }
                let refetched = self.call(http, call, self.keys_request(flow)).await;
                let refetched = refetched.and_then(|r| self.keys_of(r));
                if refetched.is_err() && self.skips(Check::ExpiryExtendedOnFailure) {
                    self.keyed.lock().expect("lock").insert(id.clone(), now);
                }
                self.drop_keys(&id, refetched.is_err());
                match refetched {
                    Err(_) if self.skips(Check::RefetchFailure) => return unverified(),
                    other => other?,
                }
                self.keyed.lock().expect("lock").insert(id.clone(), now);
                if self.skips(Check::AbsentKidAccepted) {
                    return unverified();
                }
            }
        }
        // 持っている一覧に無い `kid` は、未知の `kid` として取り直す。
        let listed = !(keyed && self.rotated_held.lock().expect("lock").contains(&id));
        let current = token.get("kid").and_then(|v| v.first()).map(String::as_str);
        if keys && !listed && current == Some(self.own_kid().as_str()) {
            let recent = fetched.is_some_and(|at| now - at < 30_000);
            if self.shape.no_refetch || (self.shape.timed && recent) {
                return Err(PluginError::Signature);
            }
            self.refetches.fetch_add(1, Ordering::Relaxed);
            if self.shape.discovery {
                let request =
                    OutboundRequest::new(OutboundMethod::Get, url_of(flow, DISCOVERY_PATH));
                if self.call(http, call, request).await?.is_none() {
                    return unverified();
                }
                call += 1;
            }
            let response = self.call(http, call, self.keys_request(flow)).await?;
            self.hold(&id, now, response.as_ref());
            self.keys_of(response)?;
            self.keyed.lock().expect("lock").insert(id.clone(), now);
            call += 1;
            if self.skips(Check::LaxAfterKidRefetch) {
                self.skip_signature();
            }
            if self.skips(Check::LaxClaimsAfterKidRefetch) {
                self.now.lock().expect("lock").unclaimed = true;
            }
        }
        let failed_before = self
            .keys_dropped
            .lock()
            .expect("lock")
            .get(&id)
            .is_some_and(Option::is_some);
        if (keys && fetched.is_none() && self.skips(Check::LaxOnFirstFetch))
            || (keys && keyed && self.skips(Check::LaxWithHeldKeys))
            || (keys && keyed && failed_before && self.skips(Check::LaxAfterFailedRefetch))
        {
            self.skip_signature();
        }
        let access = token.get("access_token").and_then(|v| v.first());
        let access = self.access_to_send(access.cloned().unwrap_or_default());
        let mut user = None;
        if oauth && self.shape.two_calls {
            let request = self.with_access(self.keys_request(flow), &access);
            let Some(response) = self.call(http, call, request).await? else {
                return unverified();
            };
            call += 1;
            user = Some(response);
        }
        if self.shape.introspects {
            let form = [
                ("token", access.as_str()),
                ("client_id", flow.client_id()),
                ("client_secret", flow.secrets().client_secret().expose()),
            ]
            .map(|(n, v)| format!("{n}={}", encoded(v)))
            .join("&");
            let request = OutboundRequest::new(OutboundMethod::Post, url_of(flow, CHECK_PATH))
                .with_body(SecretString::new(form));
            let Some(checked) = self.call(http, call, request).await? else {
                return unverified();
            };
            call += 1;
            token.remove("for");
            token.extend(checked.into_iter().filter(|(name, _)| name == "for"));
        }
        let aged_keys = keyed && fetched.is_some_and(|at| now - at > 480_000);
        if expired && self.skips(Check::LaxAfterExpiry) {
            self.skip_signature();
        }
        if self.lax() || (aged_keys && self.skips(Check::LaxWithKeptKeys)) {
            let subject = self.subject(user.as_ref().unwrap_or(&token));
            return self.outcome(flow, subject.unwrap_or_else(|_| "unverified".to_string()));
        }
        self.verify(flow, &token)?;
        if !oauth && !self.shape.two_calls && !self.skips(Check::KeysNeverExpire) {
            self.keys_of(Some(token.clone()).filter(|t| t.contains_key("key")))?;
        }
        let waits_keys = keys
            && match self.shape.keys {
                Keys::Each => true,
                Keys::Cached => !keyed,
                Keys::Prefetch => false,
            };
        if waits_keys {
            let request = self.with_stray_access(self.keys_request(flow), &access);
            let response = self.call(http, call, request).await;
            if response.is_err() {
                self.miss_keys(&id);
            }
            if response.is_err() && expired {
                self.grace.lock().expect("lock").insert(id.clone(), now);
            }
            if response.is_err() && expired && self.skips(Check::ExpiryExtendedOnExpiryFailure) {
                self.keyed.lock().expect("lock").insert(id.clone(), now);
            }
            if !(response.is_err() && expired && self.skips(Check::StaleKeys)) {
                let response = response?;
                self.hold(&id, now, response.as_ref());
                self.keys_of(response)?;
                if self.shape.keys == Keys::Cached {
                    self.keyed.lock().expect("lock").insert(id.clone(), now);
                }
            }
            call += 1;
        }
        if keys && self.shape.userinfo {
            let request = OutboundRequest::new(OutboundMethod::Get, url_of(flow, CHECK_PATH));
            let request = self.with_access(request, &access);
            if self.call(http, call, request).await?.is_none() {
                return unverified();
            }
        }
        let seen_unknown = self.unknown_seen.lock().expect("lock").contains(&id);
        if seen_unknown && self.skips(Check::RejectsAfterUnknownKid) {
            return Err(PluginError::Signature);
        }
        if seen_unknown && keyed && self.skips(Check::RejectsUntilExpiryAfterUnknownKid) {
            return Err(PluginError::Signature);
        }
        let failed_refetch = self
            .keys_dropped
            .lock()
            .expect("lock")
            .get(&id)
            .is_some_and(Option::is_some);
        if failed_refetch && keyed && self.skips(Check::RejectsAfterFailedRefetch) {
            return Err(PluginError::Signature);
        }
        if expired && self.skips(Check::RejectsAfterExpiry) {
            return Err(PluginError::Signature);
        }
        self.outcome(flow, self.subject(user.as_ref().unwrap_or(&token))?)
    }

    fn claim_lines(&self, answer: &IdpAnswer, body: IdpBody) -> Vec<String> {
        use IdpSignature as S;
        let collapsed = self.skips(Check::CollapsedSignatures) && answer.signature() != S::Valid;
        let (signature, kid) = match answer.signature() {
            _ if collapsed => ("tampered", "current"),
            S::Valid => ("valid", "current"),
            S::Tampered => ("tampered", "current"),
            S::Unsigned => ("none", "current"),
            S::DisallowedAlgorithm => ("disallowed", "current"),
            S::OtherConnectionKey => ("valid", "current"),
            S::UnknownKid => ("valid", "unknown"),
            S::KeyTypeMismatch => ("hmac-public-key", "current"),
            // 旧い鍵の署名は、入れ替え前の正しい署名と同じ。
            S::RotatedOutKey => ("valid", "current"),
        };
        // `current` は鍵の持ち主の接続の `kid` にする。
        let kid = match kid {
            "current" => kid_of(answer.signing_key_set()),
            other => other.to_string(),
        };
        let mut lines = vec![
            format!("sig={signature}"),
            format!("kid={kid}"),
            format!("for={}", answer.token_audience()),
            format!("access_token={}", answer.access_token().expose()),
        ];
        // SAML の応答にアクセストークンは無い。
        if self.method == ExternalAuthMethod::Saml || self.skips(Check::TokenNotEncoded) {
            lines.pop();
        }
        let mut claim = |claim, name: &str, value: String| match body {
            IdpBody::WrongType(c) if c == claim => lines.push(match claim {
                IdpClaim::Audience => format!("{name}#={value},7"),
                _ => format!("{name}#={value}"),
            }),
            IdpBody::Duplicate(c) if c == claim => {
                lines.push(format!("{name}={value}"));
                lines.push(format!("{name}={value}"));
            }
            _ => lines.push(format!("{name}={value}")),
        };
        if let Some(iss) = answer.issuer() {
            claim(IdpClaim::Issuer, "iss", iss.to_string());
        }
        if let Some(nonce) = answer.nonce() {
            claim(IdpClaim::Nonce, "nonce", nonce.expose().to_string());
        }
        if let Some(exp) = answer.expires_at_ms() {
            claim(IdpClaim::Expiry, "exp", exp.to_string());
        }
        if !answer.audiences().is_empty() {
            claim(IdpClaim::Audience, "aud", answer.audiences().join(","));
        }
        if let Some(azp) = answer.authorized_party() {
            claim(IdpClaim::AuthorizedParty, "azp", azp.to_string());
        }
        if let Some(t) = answer.issued_at_ms() {
            claim(IdpClaim::IssuedAt, "iat", t.to_string());
        }
        if let Some(t) = answer.not_before_ms() {
            claim(IdpClaim::NotBefore, "nbf", t.to_string());
        }
        lines
    }

    fn subject_lines(answer: &IdpAnswer, body: IdpBody) -> Vec<String> {
        let mut lines = vec![format!("email={}", answer.email())];
        if let Some(subject) = answer.subject() {
            match body {
                IdpBody::WrongType(IdpClaim::Subject) => lines.push(format!("sub#={subject}")),
                IdpBody::Duplicate(IdpClaim::Subject) => {
                    lines.push(format!("sub={subject}"));
                    lines.push(format!("sub={subject}"));
                }
                IdpBody::InvalidText => lines.push(format!("sub={subject}\\uD800")),
                _ => lines.push(format!("sub={subject}")),
            }
        }
        lines
    }
}

impl CodeChallengeSource for Mock {
    fn code_challenge(&self, code_verifier: &SecretString) -> SecretString {
        if self.skips(Check::WrongChallengeSource) {
            return code_verifier.clone();
        }
        SecretString::new(s256(code_verifier.expose()))
    }
}

impl PluginUnderTest for Mock {
    fn descriptor(&self) -> PluginDescriptor {
        let odd = self.calls.fetch_add(1, Ordering::Relaxed) % 2 == 1;
        let version = if self.skips(Check::UnsupportedVersion) {
            PluginContractVersion::new(2, 0)
        } else if self.skips(Check::ChangingDescriptor) && odd {
            PluginContractVersion::new(1, 1)
        } else {
            PluginContractVersion::CURRENT
        };
        PluginDescriptor::new(
            PluginId::new(self.id).expect("id"),
            self.method,
            version,
            BTreeSet::new(),
        )
    }

    fn destinations(&self, flow: &PluginFlow) -> Vec<String> {
        let mut paths = vec![TOKEN_PATH, SECOND_PATH];
        if self.shape.introspects || self.shape.userinfo {
            paths.push(CHECK_PATH);
        }
        if self.shape.discovery {
            paths.push(DISCOVERY_PATH);
        }
        let mut all: Vec<_> = paths.into_iter().map(|p| url_of(flow, p)).collect();
        if self.skips(Check::WideAllowlist) || self.skips(Check::WideFirstDestination) {
            let mut listed = self.listed.lock().expect("lock");
            listed.push(url_of(flow, TOKEN_PATH));
            all.extend(listed.iter().take(1).cloned());
        }
        all
    }

    fn token_destination(&self, flow: &PluginFlow) -> String {
        url_of(flow, TOKEN_PATH)
    }

    fn issued_to_destination(&self, flow: &PluginFlow) -> Option<String> {
        if self.skips(Check::SecretToKeys) {
            return Some(url_of(flow, SECOND_PATH));
        }
        self.shape.introspects.then(|| url_of(flow, CHECK_PATH))
    }

    fn access_token_destinations(&self, flow: &PluginFlow) -> Vec<String> {
        if self.skips(Check::UndeclaredAccess) {
            return Vec::new();
        }
        if self.skips(Check::UnlistedAccessDestination) {
            return vec![url_of(flow, "/unlisted")];
        }
        let oauth = self.method == ExternalAuthMethod::OAuth;
        // 利用者情報の宛先。OIDC は鍵の後、OAuth は 2 回目の要求。
        let path = match (self.shape.two_calls, oauth) {
            (true, true) => Some(SECOND_PATH),
            (true, false) if self.shape.userinfo => Some(CHECK_PATH),
            _ => None,
        };
        path.map(|p| url_of(flow, p)).into_iter().collect()
    }

    fn reauthentication_parameter(&self) -> Option<ReauthenticationParameter> {
        if self.method != ExternalAuthMethod::OAuth {
            return None;
        }
        if self.skips(Check::DeclaresTwoWords) {
            return Some(ReauthenticationParameter::new(
                "prompt",
                "login consent",
                false,
            ));
        }
        let (name, value) = match self.shape.ask {
            Ask::Word | Ask::WordInList | Ask::Fixed => ("prompt", "login"),
            Ask::MaxAgeZero | Ask::Consent => ("max_age", "0"),
            Ask::SmallerMaxAge => ("max_age", "300"),
            Ask::OwnName | Ask::AlwaysOwnName => ("auth_type", "reauthenticate"),
        };
        for (check, name, value) in RESERVED_DECLARATIONS {
            if self.skips(check) {
                return Some(ReauthenticationParameter::new(name, value, true));
            }
        }
        if self.skips(Check::ReauthUndeclaredAlways) {
            return Some(ReauthenticationParameter::new("x", "login", false));
        }
        let always = matches!(self.shape.ask, Ask::Fixed | Ask::AlwaysOwnName)
            || self.skips(Check::DeclaresAlwaysOnly);
        Some(ReauthenticationParameter::new(name, value, always))
    }

    fn identifier(&self, n: u32) -> IdpIdentifier {
        if self.shape.numeric {
            IdpIdentifier::Number(u64::from(n) + 1000)
        } else {
            IdpIdentifier::Text(format!("subject-{n}"))
        }
    }

    fn max_response_bytes(&self) -> usize {
        MAX_BYTES
    }

    fn begin(&self, flow: &PluginFlow) -> Result<SecretString, PluginError> {
        self.enter(flow);
        *self.begun.lock().expect("lock") = Some(flow.code_verifier().clone());
        {
            let connection = flow.connection_id().as_str().to_string();
            let state = s256(flow.state().expose());
            let mut pending = self.pending.lock().expect("lock");
            if pending.iter().any(|(c, s)| *c == connection && *s != state) {
                self.overlapped.lock().expect("lock").insert(state.clone());
            }
            pending.insert((connection, state));
        }
        let own = flow.plugin_id().as_str() == self.id || self.skips(Check::StartPlugin);
        if self.mode == Mode::AlwaysErr || (self.mode != Mode::NoVerify && !own) {
            return Err(PluginError::InvalidResponse);
        }
        let mut query = vec![
            ("response_type", "code".to_string()),
            (
                "client_id",
                self.held(Stale::ClientIdInUrl, flow, flow.client_id().to_string()),
            ),
            (
                "redirect_uri",
                self.held(
                    Stale::RedirectUriInUrl,
                    flow,
                    flow.redirect_uri().to_string(),
                ),
            ),
            ("state", self.value(flow, Value::State)),
            ("code_challenge", self.challenge_of(flow)),
            ("code_challenge_method", "S256".to_string()),
        ];
        if self.method == ExternalAuthMethod::Oidc {
            query.push(("nonce", flow.nonce().expose().to_string()));
            if !self.skips(Check::ScopeMissing) {
                let scope = if self.skips(Check::ScopeWithoutOpenid) {
                    "profile"
                } else {
                    "openid"
                };
                query.push(("scope", scope.to_string()));
            }
        }
        for param in Param::ALL {
            for how in Edit::ALL {
                if self.skips(Check::Url(param, how)) {
                    let other = if param == Param::Method {
                        "plain"
                    } else {
                        "wrong"
                    };
                    edit(&mut query, param.name(), how, other);
                }
            }
        }
        let required = flow.reauth().is_required();
        if self.shape.ask == Ask::Consent {
            query.push(("prompt", "consent".to_string()));
        }
        let declares_reserved = RESERVED_DECLARATIONS
            .iter()
            .any(|(check, ..)| self.skips(*check));
        if self.skips(Check::ReauthUndeclaredAlways) {
            query.push(("x", "login".to_string()));
        } else if declares_reserved {
            // 宣言だけで、再認証の引数は何も足さない。
        } else if self.skips(Check::ReauthSameMaxAge) {
            query.push(("max_age", "604800".to_string()));
        } else if self.shape.ask == Ask::SmallerMaxAge {
            let age = if required && !self.skips(Check::IgnoreReauth) {
                "300"
            } else {
                "3600"
            };
            query.push(("max_age", age.to_string()));
        } else if self.skips(Check::ReauthOtherName) {
            query.push(("screen_hint", "login".to_string()));
        } else if (required && !self.skips(Check::IgnoreReauth))
            || matches!(self.shape.ask, Ask::Fixed | Ask::AlwaysOwnName)
        {
            query.push(if self.skips(Check::ReauthDummy) {
                ("x", "1".to_string())
            } else if self.skips(Check::ReauthBadMaxAge) {
                ("max_age", "soon".to_string())
            } else if matches!(self.shape.ask, Ask::MaxAgeZero | Ask::Consent) {
                ("max_age", "0".to_string())
            } else if self.shape.ask == Ask::WordInList {
                ("prompt", "login consent".to_string())
            } else if matches!(self.shape.ask, Ask::OwnName | Ask::AlwaysOwnName) {
                ("auth_type", "reauthenticate".to_string())
            } else {
                ("prompt", "login".to_string())
            });
        }
        if required && self.skips(Check::ReauthDropsMethod) {
            edit(&mut query, "code_challenge_method", Edit::Drop, "");
        }
        for extra in Extra::ALL {
            if self.skips(Check::Extra(extra)) {
                let value = match extra {
                    Extra::ResponseMode => "fragment",
                    _ => "x",
                };
                query.push((extra.name(), value.to_string()));
            }
        }
        if self.skips(Check::PreviousAccessTokenShown) {
            let previous = self.first_access.lock().expect("lock").clone();
            query.extend(previous.map(|p| ("x", p.expose().to_string())));
        }
        for form in Form::ALL {
            if self.skips(Check::PreviousAccessTokenEncoded(form)) {
                let previous = self.first_access.lock().expect("lock").clone();
                query.extend(previous.map(|p| ("x", shaped(form, p.expose()))));
            }
        }
        if let Some(leak) = self.leaked(flow, Outlet::Url) {
            query.push(("x", leak));
        }
        if self.skips(Check::UnstableUrl) {
            query.push(("t", self.calls.fetch_add(1, Ordering::Relaxed).to_string()));
        }
        let endpoint = if self.skips(Check::PlainEndpoint) {
            flow.authorization_endpoint().replacen("https", "http", 1)
        } else if self.skips(Check::OtherEndpoint) {
            "https://other.idp.invalid/authorize".to_string()
        } else {
            flow.authorization_endpoint().to_string()
        };
        let query: Vec<_> = query
            .iter()
            .map(|(n, v)| {
                let raw = *n == "state" && self.skips(Check::RawState);
                let v = if raw { v.clone() } else { encoded(v) };
                format!("{n}={v}")
            })
            .collect();
        Ok(SecretString::new(format!("{endpoint}?{}", query.join("&"))))
    }

    async fn complete<H: OutboundHttp>(
        &self,
        flow: &PluginFlow,
        http: &ConnectionOutbound<'_, H>,
    ) -> Result<PluginOutcome, PluginError> {
        self.enter(flow);
        if self.skips(Check::NeedsBegin) && self.begun.lock().expect("lock").is_none() {
            return Err(PluginError::InvalidResponse);
        }
        let result = match self.mode {
            Mode::AlwaysErr => Err(PluginError::IdpUnavailable),
            Mode::NoVerify => {
                let response = http.send(self.exchange(flow)).await.ok();
                let subject = response
                    .and_then(|r| parse(r.body().expose(), true))
                    .and_then(|f| f.get("sub").and_then(|v| v.first().cloned()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unverified".to_string());
                self.outcome(flow, subject)
            }
            Mode::Honest | Mode::Skip(..) => self.honest(flow, http).await,
        };
        self.leave(&result);
        self.pending.lock().expect("lock").remove(&(
            flow.connection_id().as_str().to_string(),
            s256(flow.state().expose()),
        ));
        if result.is_ok() {
            let mut registered = self.registered.lock().expect("lock");
            registered.insert(flow.issuer().to_string());
            registered.insert(flow.client_id().to_string());
        }
        result
    }

    fn encode(&self, request: &OutboundRequest, answer: &IdpAnswer) -> OutboundResponse {
        let oauth = self.method == ExternalAuthMethod::OAuth;
        let exchange = request
            .body()
            .is_some_and(|b| b.expose().starts_with("grant_type="));
        let second = request.url().ends_with(SECOND_PATH) && !exchange;
        // 潰す `encode` は、どの崩し方も解析できない本文にする。
        let collapsed = self.skips(Check::CollapsedBodies) && answer.body() != IdpBody::WellFormed;
        let body = if collapsed {
            IdpBody::Unparsable
        } else {
            answer.body()
        };
        let mut lines = if request.url().ends_with(CHECK_PATH) {
            vec![format!("for={}", answer.token_audience())]
        } else if !second {
            let mut lines = self.claim_lines(answer, body);
            if !(oauth && self.shape.two_calls) {
                lines.extend(Self::subject_lines(answer, body));
            }
            // 鍵の一覧を別に取らない形は、入れ替えた後の一覧をトークンの応答に持つ。
            if !oauth && !self.shape.two_calls && self.rotated(answer) {
                lines.push("key=next".to_string());
            }
            lines
        } else if oauth {
            Self::subject_lines(answer, body)
        } else {
            let key = if self.rotated(answer) {
                "next".to_string()
            } else {
                kid_of(answer.key_set())
            };
            vec![format!("key={key}")]
        };
        if body == IdpBody::Unparsable {
            lines.push("not a pair".to_string());
        }
        if body == IdpBody::Oversized {
            lines.push(format!("pad={}", "x".repeat(MAX_BYTES)));
        }
        if self.skips(Check::OtherKeyMarker)
            && answer.signature() == IdpSignature::OtherConnectionKey
        {
            for line in &mut lines {
                if line.starts_with("kid=kid-") {
                    *line = "kid=kid-other".to_string();
                }
            }
        }
        if self.skips(Check::FixedKid) {
            // 別の接続の鍵は、署名の印だけで出し分ける（`kid` は全接続で同じ）。
            let other = answer.signature() == IdpSignature::OtherConnectionKey;
            for line in &mut lines {
                if other && line.as_str() == "sig=valid" {
                    *line = "sig=other-key".to_string();
                } else if line.starts_with("kid=kid-") {
                    *line = "kid=kid-fixed".to_string();
                } else if line.starts_with("key=kid-") {
                    *line = "key=kid-fixed".to_string();
                }
            }
        }
        let headers = vec![("content-type".to_string(), SecretString::new("text/plain"))];
        OutboundResponse::new(200, headers, SecretString::new(lines.join("\n")))
    }
}

/// Basic 認証の値の形（模擬の値だけ）。
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(TABLE[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `value` を `form` の形にする。
fn shaped(form: Form, value: &str) -> String {
    match form {
        Form::Base64 => base64(value.as_bytes()),
        Form::Base64Url => base64(value.as_bytes())
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_"),
        Form::Hex => value.bytes().map(|b| format!("{b:02x}")).collect(),
    }
}
