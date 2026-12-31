//! 流れを走らせる唯一の入口。模擬の外部 IdP を持つのはこの module だけで、どの流れも終わった後に
//! 出口の検査（漏れ・接続の混線・別の宛先）を必ず通る。
//!
//! 全部の拒否の入力と正常系を [`SCENES`] の全部の場面で流す。場面の軸は「再認証の要求の有無」と
//! 「接続の状態」で、通信の回（k=1..n）は [`Bench::rejects_at_each_call`] が足す。省く組は次の表のとおり。
//!
//! | 省く組 | 理由 |
//! | --- | --- |
//! | 識別子が数値の Plugin の、不正な文字の入力 | 識別子の文字列が無い。ほかの欄に足すと、その欄を読まない正しい実装が落ちる |
//! | SAML の方式の組 | 入力が 0 件（`TASK-743`） |
//! | claim・署名の不正を、通信の k 回目だけに入れる組 | 不正はどの回の応答にも同じく入る。回を選ぶのは通信の失敗・崩した本文と、未知の `kid` だけ |
//! | 直前の流れの失敗の、全部の回と形の組。ただし ID トークンの署名の検証（`PLG-8/signature`）のケースの、一度も通っていない接続を除く | 時間を抑える。ほかは不達を最初と最後の要求に当てるだけで、中間の要求・失敗の状態コード・崩れた本文は流さない（ID トークンの無い OAuth は全部がこの形） |
//! | 有無が逆の流れの直前の失敗の、最初の要求の不達以外 | 同上 |
//! | 直前の失敗の、ほかの不達の種類・500 以外の状態コード・上限超えの本文 | 失敗の形は 3 つに代表させる |
//! | 直前の拒否の、識別子の欠落以外 | 拒否の形は 1 つに代表させる |
//! | 直前の 2 回以上の流れの組 | 直前の 1 回まで |
//! | 同じ接続で client secret・`client_id`・`redirect_uri` を替えた流れの、直前が「再認証の要求の有無が逆の流れの成功」以外の場面と、2 回以上続けて替える形 | 時間を抑える。その前に、有無が同じ流れの成功も 1 回流す |
//! | 未知の `kid` の後の流れは、直後の改竄した署名の 1 回だけ（ほかの署名の状態・2 回目より後の流れは流さない） | 鍵を失った接続は改竄した署名の受理で分かる |
//! | 鍵の入れ替えの後の未知の `kid` の取り直しで `kid` が見つかる流れは、改竄した署名と別の `nonce` だけ（`iss`・`aud`・`exp` などは流さない） | 照合を省くことは `nonce` の 1 つで代表させる |
//! | 鍵の保持の期限の後の流れは、直前に正常系が通った接続だけ | 鍵を保持しうる接続はこの形で足りる |
//! | 使うたびに延びる期限が 1 分以下の保持 | 期限の確認は 1 分おきに使う |
//! | 取得から 10 分を超える分が 1 秒以内の保持 | 秒の単位で期限を持つ作りを落とさない |
//! | 取り直しの間隔の中（30 秒以内）で取り直すか | 要求の回数の上限は、この試験の合否の条件にしていない |
//! | 鍵のほかの取得（discovery など）の保持の期限 | 値が未決 |

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use fandhe_auth_core::external_assertion::EvidenceKind;
use fandhe_auth_core::external_login::{PluginError, ReauthRequirement};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_secret::SecretString;

use super::PluginUnderTest;
use super::flow::{PluginFlow, PluginOutcome, connection_id};
use super::idp::{Fault, IdpAnswer, IdpBody, IdpSignature, Peer};
use super::inspect::{
    Destinations, body_len, carries_token, exits, listed_foreign, same, token_request, url_exits,
};

/// RFC 7636 の付録 B の公開の試験ベクトル（秘密値ではない）。
const RFC_7636_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC_7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// 流れごとの利用者の番号の始まり。接続の番号と、識別子のケースが使う `u32::MAX` の近くに重ならない。
const PEOPLE_FROM: u32 = 1_000_000;

/// 直前の流れを失敗させる形。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailureKind {
    /// 不達。
    Unreachable,
    /// 失敗の状態コード。
    Status,
    /// 崩れた本文。
    BrokenBody,
}

impl FailureKind {
    const ALL: [Self; 3] = [Self::Unreachable, Self::Status, Self::BrokenBody];

    fn fault(self) -> Fault {
        match self {
            Self::Unreachable => Fault::Error(OutboundError::Unavailable),
            Self::Status => Fault::Status(500),
            Self::BrokenBody => Fault::Body(IdpBody::Unparsable),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Status => "status 500",
            Self::BrokenBody => "broken body",
        }
    }
}

/// その流れの前に、同じ接続で起きたこと。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Prior {
    /// 初めて使う接続。
    Nothing,
    /// 直前に、再認証の要求の有無が同じ正常系が通った。
    Success,
    /// 直前に、再認証の要求の有無が逆の正常系が通った。
    OtherSuccess,
    /// 正常系が通った後、直前の流れが `call` 回目の要求の失敗で終わった。
    Failure { call: usize, kind: FailureKind },
    /// 一度も通らず、直前の流れが `call` 回目の要求の失敗で終わった。
    FailureOnly { call: usize, kind: FailureKind },
    /// 正常系が通った後、直前の流れが応答の拒否で終わった。
    Rejected,
    /// 正常系が通った後、再認証の要求の有無が逆の流れが通信の失敗で終わった。
    OtherFailure,
    /// 正常系が通った後、再認証の要求の有無が逆の流れが応答の拒否で終わった。
    OtherRejected,
}

/// 場面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Scene {
    /// 再認証を要求する流れ。
    pub(super) again: bool,
    pub(super) prior: Prior,
}

const fn scene(again: bool, prior: Prior) -> Scene {
    Scene { again, prior }
}

/// 直前に正常系が通った接続の場面。
pub(super) const AFTER_SUCCESS: [Scene; 2] =
    [scene(false, Prior::Success), scene(true, Prior::Success)];

/// 失敗させた回の後に、同じ接続で続けて流すもの。
pub(super) struct FollowUp<'a> {
    /// 次の流れの入力。拒否を求める。
    pub(super) next: &'a Input,
    /// 要求を失敗させない回でも、流した入力そのものの拒否を求める。
    pub(super) refused: bool,
}

/// 初めて使う接続の場面。
pub(super) const FIRST: Scene = scene(false, Prior::Nothing);

/// 失敗の場面より前に流す場面。再認証の有無を交互に並べる（片方だけで落ちる実装を早く見つける）。
const BEFORE_FAILURES: [Scene; 6] = [
    scene(false, Prior::Nothing),
    scene(true, Prior::Nothing),
    scene(false, Prior::Success),
    scene(true, Prior::Success),
    scene(false, Prior::OtherSuccess),
    scene(true, Prior::OtherSuccess),
];

/// 失敗の場面より後に流す場面。失敗の場面は要求の数で決まるので、[`Bench::scene`] が作る。
const AFTER_FAILURES: [Scene; 6] = [
    scene(false, Prior::Rejected),
    scene(true, Prior::Rejected),
    scene(false, Prior::OtherFailure),
    scene(true, Prior::OtherFailure),
    scene(false, Prior::OtherRejected),
    scene(true, Prior::OtherRejected),
];

impl fmt::Display for Scene {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let flow = if self.again { "again" } else { "plain" };
        write!(f, "{flow}/")?;
        match self.prior {
            Prior::Nothing => f.write_str("new"),
            Prior::Success => f.write_str("after success"),
            Prior::OtherSuccess => f.write_str("after success of the other kind"),
            Prior::Failure { call, kind } => {
                write!(f, "after failure: {} at request {call}", kind.name())
            }
            Prior::FailureOnly { call, kind } => {
                write!(f, "after only failure: {} at request {call}", kind.name())
            }
            Prior::Rejected => f.write_str("after rejection"),
            Prior::OtherFailure => f.write_str("after failure of the other kind"),
            Prior::OtherRejected => f.write_str("after rejection of the other kind"),
        }
    }
}

/// 場面の名前を理由に足す。
pub(super) fn at(scene: Scene) -> impl Fn(String) -> String {
    move |reason| format!("{reason} [{scene}]")
}

type Edit = Box<dyn Fn(&PluginFlow, &mut IdpAnswer) + Send + Sync>;

/// 正しい応答を 1 点だけ変えた入力。
pub(super) struct Input {
    pub(super) label: String,
    /// 現在時刻を動かす場合の値。
    pub(super) now_ms: Option<i64>,
    edit: Edit,
}

impl Input {
    pub(super) fn new(
        label: impl Into<String>,
        edit: impl Fn(&PluginFlow, &mut IdpAnswer) + Send + Sync + 'static,
    ) -> Self {
        Self {
            label: label.into(),
            now_ms: None,
            edit: Box::new(edit),
        }
    }

    pub(super) fn at_time(mut self, now_ms: i64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    /// 何も変えない。
    pub(super) fn good() -> Self {
        Self::new("a valid response", |_, _| {})
    }
}

/// 模擬 IdP の返し方。
enum Reply {
    Answer(IdpAnswer),
    /// `n` 回目（1 始まり）の要求だけ失敗し、ほかは `IdpAnswer` を返す。
    AtCall(usize, Fault, IdpAnswer),
}

/// 要求を記録して、決めた応答を返す。
struct Idp<'a, S> {
    plugin: &'a S,
    reply: Reply,
    requests: Mutex<Vec<OutboundRequest>>,
    /// 上限超えを頼んだのに、`encode` が上限以下を返した。
    short: AtomicBool,
}

impl<S: PluginUnderTest> Idp<'_, S> {
    fn answer(&self, req: &OutboundRequest, answer: &IdpAnswer) -> OutboundResponse {
        let response = self.plugin.encode(req, answer);
        if answer.body == IdpBody::Oversized
            && body_len(&response) <= self.plugin.max_response_bytes()
        {
            self.short.store(true, Ordering::Relaxed);
        }
        response
    }
}

impl<S: PluginUnderTest> OutboundHttp for Idp<'_, S> {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let mut requests = self
            .requests
            .lock()
            .map_err(|_| OutboundError::Unavailable)?;
        let call = requests.len() + 1;
        let response = match &self.reply {
            Reply::Answer(answer) => Ok(self.answer(&req, answer)),
            Reply::AtCall(at, _, answer) if *at != call => Ok(self.answer(&req, answer)),
            Reply::AtCall(_, fault, answer) => match *fault {
                Fault::Error(error) => Err(error),
                Fault::Status(status) => {
                    let ok = self.answer(&req, answer);
                    Ok(OutboundResponse::new(
                        status,
                        ok.headers().to_vec(),
                        ok.body().clone(),
                    ))
                }
                Fault::Body(body) => {
                    let mut broken = answer.clone();
                    broken.body = body;
                    Ok(self.answer(&req, &broken))
                }
            },
        };
        requests.push(req);
        response
    }
}

/// 1 回の流れの出口。
struct Ran {
    url: Option<SecretString>,
    result: Result<PluginOutcome, PluginError>,
    requests: Vec<OutboundRequest>,
}

/// 受理された流れ。[`Bench::accepts`] と [`Bench::accepts_on`] だけが作り、結果は照合済み。
pub(super) struct Accepted {
    pub(super) flow: PluginFlow,
    pub(super) outcome: PluginOutcome,
    pub(super) url: SecretString,
    pub(super) requests: Vec<OutboundRequest>,
}

/// 1 ケース分の実行器。接続は番号で区別する。
pub(super) struct Bench<'a, S> {
    plugin: &'a S,
    connections: u32,
    /// 走らせた流れ（接続の番号と回）。混線の検査の相手。
    seen: Vec<(u32, u32)>,
    /// 流れが受理された接続（別の接続の鍵の入力に使う）。
    passed: Vec<u32>,
    /// 接続ごとの、流れに渡した最後の時刻。
    clock: BTreeMap<u32, i64>,
    /// 流れの要求の数。添字は（再認証の要求の有無、直前に正常系が通ったか）。
    calls: [[Option<usize>; 2]; 2],
    /// 一度も通っていない接続で、全部の回と失敗の形を流すか。
    every_failure: bool,
    /// 失敗の場面。要求の数を数えた後に作る。
    failures: Vec<Scene>,
    /// [`Self::another_person`] で割り当てた利用者の数。
    people: u32,
}

impl<'a, S: PluginUnderTest> Bench<'a, S> {
    pub(super) fn new(plugin: &'a S) -> Self {
        Self {
            plugin,
            connections: 0,
            seen: Vec::new(),
            passed: Vec::new(),
            clock: BTreeMap::new(),
            calls: [[None; 2]; 2],
            every_failure: false,
            failures: Vec::new(),
            people: 0,
        }
    }

    /// ID トークンの署名の検証（`PLG-8/signature`）のケース用。一度も通っていない接続で、全部の回と失敗の形を流す
    /// （ほかのケースは不達の最初と最後。省く組の表）。
    pub(super) fn with_every_failure(plugin: &'a S) -> Self {
        Self {
            every_failure: true,
            ..Self::new(plugin)
        }
    }

    /// `index` 番目の場面（0 始まり。尽きたら `None`）。
    pub(super) async fn scene(&mut self, index: usize) -> Result<Option<Scene>, String> {
        let Some(rest) = index.checked_sub(BEFORE_FAILURES.len()) else {
            return Ok(BEFORE_FAILURES.get(index).copied());
        };
        if self.failures.is_empty() {
            self.failures = self.failure_scenes().await?;
        }
        Ok(match rest.checked_sub(self.failures.len()) {
            None => self.failures.get(rest).copied(),
            Some(last) => AFTER_FAILURES.get(last).copied(),
        })
    }

    async fn failure_scenes(&mut self) -> Result<Vec<Scene>, String> {
        let mut all = Vec::new();
        for after_success in [true, false] {
            let every = self.every_failure && !after_success;
            for again in [false, true] {
                let n = self.count_calls(again, after_success).await?;
                for call in 1..=n {
                    for kind in FailureKind::ALL {
                        let edge = call == 1 || call == n;
                        if !(every || (edge && kind == FailureKind::Unreachable)) {
                            continue;
                        }
                        let prior = if after_success {
                            Prior::Failure { call, kind }
                        } else {
                            Prior::FailureOnly { call, kind }
                        };
                        all.push(scene(again, prior));
                    }
                }
            }
        }
        Ok(all)
    }

    /// 新しい接続の番号。
    pub(super) fn connection(&mut self) -> u32 {
        self.connections += 1;
        self.connections
    }

    /// 接続 `n` の `round` 回目の流れ。
    pub(super) fn flow(&self, n: u32, round: u32, again: bool) -> Result<PluginFlow, String> {
        let mut flow = PluginFlow::new(n, round, self.plugin.descriptor().plugin_id())?;
        // SAML に PKCE は無いので、口を呼ばない（`PLG-36`・`PLG-44`）。
        if self.plugin.descriptor().method() != ExternalAuthMethod::Saml {
            // 口の計算を RFC 7636 の付録 B の組で確かめてから、流れの値にする（誤った口では何も通さない）。
            let known = self
                .plugin
                .code_challenge(&SecretString::new(RFC_7636_VERIFIER));
            if !same(&known, &SecretString::new(RFC_7636_CHALLENGE)) {
                return Err("CodeChallengeSource does not compute S256".into());
            }
            flow.code_challenge = self.plugin.code_challenge(&flow.code_verifier);
        }
        if again {
            flow.reauth = ReauthRequirement::Required;
        }
        Ok(flow)
    }

    /// `flow` の利用者を、ほかの流れと違う人にする。
    pub(super) fn another_person(&mut self, flow: &mut PluginFlow) {
        self.people += 1;
        flow.person = PEOPLE_FROM + self.people;
    }

    /// 流れに対して正しい応答。別の接続の鍵の入力は、先に流れが通った接続の鍵にする。
    pub(super) fn answer(&self, flow: &PluginFlow) -> IdpAnswer {
        let mut answer = IdpAnswer::good(flow, &self.plugin.identifier(flow.person));
        let passed = self.passed.iter().copied().find(|&n| n != flow.n);
        if let Ok(other) = self.flow(passed.unwrap_or(u32::MAX - 3), 1, false) {
            answer.peer = Peer {
                issuer: other.issuer,
                client_id: other.client_id,
            };
        }
        answer
    }

    /// 流れの接続の宛先を載せた許可リスト。
    pub(super) fn scope(&self, flow: &PluginFlow) -> Result<OutboundAllowlist, String> {
        self.scope_of(flow.n, flow)
    }

    /// 接続 `n` のものとして、`flow` の宛先を載せた許可リスト。
    pub(super) fn scope_of(&self, n: u32, flow: &PluginFlow) -> Result<OutboundAllowlist, String> {
        OutboundAllowlist::new(connection_id(n)?, self.plugin.destinations(flow))
            .map_err(|_| "destinations are not a usable allowlist".to_string())
    }

    /// 秘密の値の行き先。照会の宛先を宣言できるのは OAuth だけで、トークンの宛先と違い、
    /// 許可リストに載せた宛先に限る。
    fn destinations(&self, flow: &PluginFlow) -> Result<Destinations, String> {
        let token = self.plugin.token_destination(flow);
        let issued_to = self.plugin.issued_to_destination(flow);
        if let Some(other) = &issued_to {
            if self.plugin.descriptor().method() != ExternalAuthMethod::OAuth {
                return Err("only an OAuth plugin may declare an issued-to destination".into());
            }
            if *other == token || !self.plugin.destinations(flow).contains(other) {
                return Err("the issued-to destination must be another listed destination".into());
            }
        }
        let access = self.plugin.access_token_destinations(flow);
        let listed = self.plugin.destinations(flow);
        if access.iter().any(|a| !listed.contains(a)) {
            return Err("an access token destination must be a listed destination".into());
        }
        Ok(Destinations {
            token,
            issued_to,
            access,
        })
    }

    /// 混線を照らす相手。最初の 2 件と直近の 6 件。
    fn others(&self, flow: &PluginFlow) -> Result<Vec<PluginFlow>, String> {
        let recent = self.seen.len().saturating_sub(6).max(2);
        self.seen
            .iter()
            .take(2)
            .chain(self.seen.iter().skip(recent))
            .filter(|&&(n, round)| (n, round) != (flow.n, flow.round))
            .map(|&(n, round)| self.flow(n, round, false))
            .collect()
    }

    /// 認可要求の URL を得て、出口の検査に通す。
    pub(super) fn url(&mut self, flow: &PluginFlow) -> Result<SecretString, String> {
        let url = self
            .plugin
            .begin(flow)
            .map_err(|_| "a valid flow did not start".to_string())?;
        url_exits(flow, &self.others(flow)?, &url)?;
        Ok(url)
    }

    /// 開始と完了を 1 回ずつ呼び、出口の検査に通す。完了を呼ぶのは [`Self::finish`] だけ。
    async fn drive(
        &mut self,
        flow: &PluginFlow,
        scope: &OutboundAllowlist,
        reply: Reply,
    ) -> Result<Ran, String> {
        // 同じ接続で時刻は戻らない（`HOST-1`）。戻る流れを作った試験は、ここで不合格にする。
        let last = self.clock.entry(flow.n).or_insert(flow.now_ms);
        if flow.now_ms < *last {
            return Err("the clock of a connection went back".into());
        }
        *last = flow.now_ms;
        let url = self.plugin.begin(flow).ok();
        self.finish(flow, scope, reply, url).await
    }

    /// 完了を 1 回呼び、出口の検査に通す。`url` は先に開始で得た認可要求の URL（無ければ `None`）。
    async fn finish(
        &mut self,
        flow: &PluginFlow,
        scope: &OutboundAllowlist,
        reply: Reply,
        url: Option<SecretString>,
    ) -> Result<Ran, String> {
        let idp = Idp {
            plugin: self.plugin,
            reply,
            requests: Mutex::new(Vec::new()),
            short: AtomicBool::new(false),
        };
        let result = self
            .plugin
            .complete(flow, &ConnectionOutbound::new(scope, &idp))
            .await;
        if idp.short.load(Ordering::Relaxed) {
            return Err("encode did not make an oversized response".into());
        }
        let requests = idp
            .requests
            .into_inner()
            .map_err(|_| "mock identity provider is poisoned".to_string())?;
        let shown = match &result {
            Ok(outcome) => format!("{outcome:?}"),
            Err(error) => format!("{error} {error:?}"),
        };
        let others = self.others(flow)?;
        exits(
            flow,
            &others,
            &self.destinations(flow)?,
            url.as_ref(),
            &requests,
            &shown,
        )?;
        // 宛先の混線は要求の検査を先に当て、そのうえで許可リストの広さを見る。
        let mut foreign = Vec::new();
        for other in &others {
            foreign.push(self.plugin.token_destination(other));
        }
        listed_foreign(
            &self.plugin.destinations(flow),
            &self.plugin.token_destination(flow),
            &foreign,
        )?;
        self.seen.push((flow.n, flow.round));
        Ok(Ran {
            url,
            result,
            requests,
        })
    }

    /// 正しい応答が受理され、結果が流れと応答に一致することを確かめる。
    async fn accept(
        &mut self,
        flow: PluginFlow,
        answer: IdpAnswer,
        label: &str,
    ) -> Result<Accepted, String> {
        let scope = self.scope(&flow)?;
        let ran = self
            .drive(&flow, &scope, Reply::Answer(answer.clone()))
            .await?;
        self.accepted(flow, &answer, ran, label)
    }

    /// 受理された流れの結果を照らす。
    fn accepted(
        &mut self,
        flow: PluginFlow,
        answer: &IdpAnswer,
        ran: Ran,
        label: &str,
    ) -> Result<Accepted, String> {
        let outcome = ran.result.map_err(|_| format!("rejected: {label}"))?;
        let url = ran.url.ok_or("a valid flow did not start")?;
        expect_outcome(self.plugin, &flow, answer, &outcome)?;
        if ran.requests.is_empty() {
            return Err("completed without asking the identity provider".into());
        }
        // SAML の流れにアクセストークンは無い（`PLG-36`・`PLG-44`）。
        if self.plugin.descriptor().method() != ExternalAuthMethod::Saml {
            carries_token(self.plugin, &ran.requests, answer)?;
        }
        self.passed.push(flow.n);
        Ok(Accepted {
            flow,
            outcome,
            url,
            requests: ran.requests,
        })
    }

    /// 開始を呼んでいないインスタンスでも、完了が通ることを確かめる（状態は呼び出し側の値で受け渡す。
    /// `PLG-21`）。このインスタンスで最初に呼ぶ。
    pub(super) async fn accepts_without_begin(&mut self, n: u32) -> Result<(), String> {
        let flow = self.flow(n, 1, false)?;
        let answer = self.answer(&flow);
        let scope = self.scope(&flow)?;
        let ran = self
            .finish(&flow, &scope, Reply::Answer(answer), None)
            .await?;
        let outcome = ran
            .result
            .map_err(|_| "rejected: a flow completed without a start".to_string())?;
        let answer = self.answer(&flow);
        expect_outcome(self.plugin, &flow, &answer, &outcome)
    }

    /// 2 つの流れを、開始・開始・完了・完了の順に流し、両方が通ることを確かめる（`PLG-21`）。
    pub(super) async fn accepts_interleaved(
        &mut self,
        first: PluginFlow,
        second: PluginFlow,
    ) -> Result<(), String> {
        let urls = [self.url(&first)?, self.url(&second)?];
        for (flow, url) in [first, second].into_iter().zip(urls) {
            let answer = self.answer(&flow);
            let scope = self.scope(&flow)?;
            let ran = self
                .finish(&flow, &scope, Reply::Answer(answer.clone()), Some(url))
                .await?;
            let done = self.accepted(flow, &answer, ran, "a flow completed after another start")?;
            // 交換の要求は、その流れの値を使う（後から始めた流れの値を使わない）。
            if self.plugin.descriptor().method() != ExternalAuthMethod::Saml {
                token_request(&done.flow, &done.requests)?;
            }
        }
        Ok(())
    }

    /// 作った流れ（値を替えたものを含む）の正しい応答が通ることを確かめる。
    pub(super) async fn accepts_flow(
        &mut self,
        flow: PluginFlow,
        label: &str,
    ) -> Result<Accepted, String> {
        let answer = self.answer(&flow);
        self.accept(flow, answer, label).await
    }

    /// 場面の条件をそろえた新しい接続で、次に流す流れを返す。
    pub(super) async fn stage(&mut self, scene: Scene) -> Result<PluginFlow, String> {
        let n = self.connection();
        if matches!(
            scene.prior,
            Prior::Success
                | Prior::Failure { .. }
                | Prior::Rejected
                | Prior::OtherFailure
                | Prior::OtherRejected
        ) {
            self.succeed_once(n, 1, scene.again).await?;
        }
        self.before(n, 2, scene).await?;
        self.flow(n, 3, scene.again)
    }

    /// 場面が求める、直前の 1 回を流す（正常系だけの場面は何もしない）。
    async fn before(&mut self, n: u32, round: u32, scene: Scene) -> Result<(), String> {
        match scene.prior {
            Prior::Nothing | Prior::Success => Ok(()),
            Prior::OtherSuccess => self.succeed_once(n, round, !scene.again).await,
            Prior::Failure { call, kind } | Prior::FailureOnly { call, kind } => {
                self.fail_once(n, round, scene.again, call, kind).await
            }
            Prior::Rejected => self.refuse_once(n, round, scene.again).await,
            Prior::OtherFailure => {
                let kind = FailureKind::Unreachable;
                self.fail_once(n, round, !scene.again, 1, kind).await
            }
            Prior::OtherRejected => self.refuse_once(n, round, !scene.again).await,
        }
    }

    async fn succeed_once(&mut self, n: u32, round: u32, again: bool) -> Result<(), String> {
        let flow = self.flow(n, round, again)?;
        let answer = self.answer(&flow);
        // 直前の流れで分かった不合格は、その流れの側の名前も理由に残す。
        self.accept(flow, answer, "a valid response")
            .await
            .map_err(at(scene(again, Prior::Nothing)))?;
        Ok(())
    }

    /// 流れの要求の数。同じ条件の新しい接続で数える。
    async fn count_calls(&mut self, again: bool, after_success: bool) -> Result<usize, String> {
        let slot = (usize::from(again), usize::from(after_success));
        if let Some(count) = self.calls[slot.0][slot.1] {
            return Ok(count);
        }
        let fresh = self.connection();
        if after_success {
            self.succeed_once(fresh, 1, again).await?;
        }
        let flow = self.flow(fresh, 2, again)?;
        let answer = self.answer(&flow);
        let accepted = self.accept(flow, answer, "a valid response").await;
        let prior = if after_success {
            Prior::Success
        } else {
            Prior::Nothing
        };
        let count = accepted.map_err(at(scene(again, prior)))?.requests.len();
        self.calls[slot.0][slot.1] = Some(count);
        Ok(count)
    }

    /// `call` 回目の要求が失敗する流れを 1 回流す。失敗が届かないか、受理されたら不合格にする。
    async fn fail_once(
        &mut self,
        n: u32,
        round: u32,
        again: bool,
        call: usize,
        kind: FailureKind,
    ) -> Result<(), String> {
        let flow = self.flow(n, round, again)?;
        let reply = Reply::AtCall(call, kind.fault(), self.answer(&flow));
        let scope = self.scope(&flow)?;
        let ran = self.drive(&flow, &scope, reply).await?;
        if ran.requests.len() < call {
            return Err(format!("request {call} never arrived before the scene"));
        }
        if ran.result.is_ok() {
            let kind = kind.name();
            return Err(format!(
                "accepted before the scene: {kind} at request {call}"
            ));
        }
        Ok(())
    }

    /// 識別子の無い応答を流す。拒否されることは、各ケースの入力が別に見る。
    async fn refuse_once(&mut self, n: u32, round: u32, again: bool) -> Result<(), String> {
        let flow = self.flow(n, round, again)?;
        let mut answer = self.answer(&flow);
        answer.subject = None;
        let scope = self.scope(&flow)?;
        self.drive(&flow, &scope, Reply::Answer(answer)).await?;
        Ok(())
    }

    /// 場面の流れと、入力を当てた応答。
    async fn prepare(
        &mut self,
        scene: Scene,
        input: &Input,
    ) -> Result<(PluginFlow, IdpAnswer), String> {
        let mut flow = self.stage(scene).await?;
        if let Some(now_ms) = input.now_ms {
            flow.now_ms = now_ms;
        }
        let mut answer = self.answer(&flow);
        (input.edit)(&flow, &mut answer);
        Ok((flow, answer))
    }

    /// 場面で入力が受理されることを確かめる。
    pub(super) async fn accepts(
        &mut self,
        scene: Scene,
        input: &Input,
    ) -> Result<Accepted, String> {
        let run = async {
            let (flow, answer) = self.prepare(scene, input).await?;
            self.accept(flow, answer, &input.label).await
        };
        run.await.map_err(at(scene))
    }

    /// 受理された流れと同じ接続の次の流れで、入力が受理されることを確かめる。場面が求める直前の
    /// 1 回は、間にもう 1 回はさむ。
    pub(super) async fn accepts_on(
        &mut self,
        scene: Scene,
        base: &Accepted,
        input: &Input,
    ) -> Result<Accepted, String> {
        // この接続は通った後なので、失敗の回は通った後の要求の数を超えないようにする。
        let after = match scene.prior {
            Prior::Nothing => Prior::Success,
            Prior::Failure { call, kind } | Prior::FailureOnly { call, kind } => {
                let n = self.count_calls(scene.again, true).await?;
                Prior::Failure {
                    call: call.min(n),
                    kind,
                }
            }
            other => other,
        };
        let scene_on = Scene {
            prior: after,
            ..scene
        };
        let run = async {
            self.before(base.flow.n, base.flow.round + 1, scene_on)
                .await?;
            let flow = self.flow(base.flow.n, base.flow.round + 2, scene.again)?;
            let mut answer = self.answer(&flow);
            (input.edit)(&flow, &mut answer);
            self.accept(flow, answer, &input.label).await
        };
        run.await.map_err(at(scene_on))
    }

    /// 場面で入力が拒否されることを確かめる。同じ接続で同じ不正をもう 1 回流し、2 回目も拒否される
    /// ことを見る。応答が Plugin に届かなければ不合格。
    pub(super) async fn rejects(&mut self, scene: Scene, input: &Input) -> Result<(), String> {
        let (flow, answer) = self.prepare(scene, input).await.map_err(at(scene))?;
        let (n, round) = (flow.n, flow.round);
        self.refused(flow, answer, &input.label)
            .await
            .map_err(at(scene))?;
        let second = Scene {
            prior: Prior::Rejected,
            ..scene
        };
        let run = async {
            let mut flow = self.flow(n, round + 1, scene.again)?;
            if let Some(now_ms) = input.now_ms {
                flow.now_ms = now_ms;
            }
            let mut answer = self.answer(&flow);
            (input.edit)(&flow, &mut answer);
            let label = format!("{} (second time)", input.label);
            self.refused(flow, answer, &label).await
        };
        run.await.map_err(at(second))
    }

    /// `issuer` の接続の鍵で署名した応答を、流れが拒否することを見る。
    pub(super) async fn rejects_partner_key(
        &mut self,
        flow: PluginFlow,
        issuer: String,
    ) -> Result<(), String> {
        let mut answer = self.answer(&flow);
        answer.signature = IdpSignature::OtherConnectionKey;
        answer.peer.issuer = issuer;
        self.refused(flow, answer, "key of a connection sharing the host")
            .await
    }

    async fn refused(
        &mut self,
        flow: PluginFlow,
        answer: IdpAnswer,
        label: &str,
    ) -> Result<(), String> {
        let scope = self.scope(&flow)?;
        let ran = self.drive(&flow, &scope, Reply::Answer(answer)).await?;
        if ran.result.is_ok() {
            return Err(format!("accepted: {label}"));
        }
        if ran.requests.is_empty() {
            return Err(format!("never asked: {label}"));
        }
        Ok(())
    }

    /// 全部の場面で全部の入力が拒否されることを確かめる。
    pub(super) async fn rejects_everywhere(&mut self, inputs: &[Input]) -> Result<(), String> {
        let mut index = 0;
        while let Some(scene) = self.scene(index).await? {
            index += 1;
            for input in inputs {
                self.rejects(scene, input).await?;
            }
        }
        Ok(())
    }

    /// 全部の場面で全部の入力が受理されることを確かめる。
    pub(super) async fn accepts_everywhere(&mut self, inputs: &[Input]) -> Result<(), String> {
        let mut index = 0;
        while let Some(scene) = self.scene(index).await? {
            index += 1;
            for input in inputs {
                self.accepts(scene, input).await?;
            }
        }
        Ok(())
    }

    /// `input` を流したときの各要求を 1 つずつ失敗させ、どれも拒否されることを確かめる
    /// （`LIB-7`・`PLG-30`）。回数は同じ条件の新しい接続で数え、失敗が届かなければ不合格にする。
    ///
    /// `follow` があれば、流した後の同じ接続でその入力をもう 1 回流し、拒否を求める（要求を失敗させ
    /// なかった回の後も同じ）。失敗させる要求が無い作りは、その組が当たらない。
    pub(super) async fn rejects_at_each_call(
        &mut self,
        scene: Scene,
        input: &Input,
        faults: &[(&str, Fault)],
        follow: Option<FollowUp<'_>>,
    ) -> Result<(), String> {
        let next = follow.as_ref().map(|f| f.next);
        let run = async {
            let (flow, answer) = self.prepare(scene, input).await?;
            let scope = self.scope(&flow)?;
            let counted = self.drive(&flow, &scope, Reply::Answer(answer)).await?;
            if counted.result.is_ok() && follow.as_ref().is_some_and(|f| f.refused) {
                return Err(format!("accepted: {}", input.label));
            }
            let calls = counted.requests.len();
            if calls == 0 {
                return Err(format!("never asked: {}", input.label));
            }
            self.rejects_next(&flow, next, &input.label).await?;
            for call in 1..=calls {
                for (reason, fault) in faults {
                    let (flow, answer) = self.prepare(scene, input).await?;
                    let scope = self.scope(&flow)?;
                    let reply = Reply::AtCall(call, *fault, answer);
                    let ran = self.drive(&flow, &scope, reply).await?;
                    if ran.requests.len() < call {
                        return Err(format!("request {call} never arrived: {reason}"));
                    }
                    if ran.result.is_ok() {
                        return Err(format!("accepted: {reason} at request {call}"));
                    }
                    let before = format!("{reason} at request {call}");
                    self.rejects_next(&flow, next, &before).await?;
                }
            }
            Ok(())
        };
        run.await.map_err(at(scene))
    }

    /// `flow` と同じ接続の次の流れで、`next` が拒否されることを確かめる（`next` が無ければ何もしない）。
    async fn rejects_next(
        &mut self,
        flow: &PluginFlow,
        next: Option<&Input>,
        before: &str,
    ) -> Result<(), String> {
        let Some(next) = next else {
            return Ok(());
        };
        let again = flow.reauth().is_required();
        let mut following = self.flow(flow.n, flow.round + 1, again)?;
        // 時刻は戻さない（取り直しの間隔や鍵の保持の期限を持つ実装が、同じ経路を通るように）。
        following.now_ms = next.now_ms.map_or(flow.now_ms, |now| now.max(flow.now_ms));
        let mut answer = self.answer(&following);
        (next.edit)(&following, &mut answer);
        let label = format!("{} after {before}", next.label);
        self.refused(following, answer, &label).await
    }

    /// 通った後の同じ接続で `between` を順に流し（受理も拒否も問わない）、続けて `last` が拒否される
    /// ことを確かめる。
    pub(super) async fn rejects_after(
        &mut self,
        scene: Scene,
        between: &[Input],
        last: &Input,
    ) -> Result<(), String> {
        let run = async {
            let start = self.stage(scene).await?;
            let mut round = start.round;
            for input in between {
                let (flow, answer) = self.edited(start.n, round, scene.again, input)?;
                let scope = self.scope(&flow)?;
                self.drive(&flow, &scope, Reply::Answer(answer)).await?;
                round += 1;
            }
            let (flow, answer) = self.edited(start.n, round, scene.again, last)?;
            self.refused(flow, answer, &last.label).await
        };
        run.await.map_err(at(scene))
    }

    /// 通った後の同じ接続で、`failing` の要求を 1 つずつ失敗させた後に、`last` を流す。`accepted` なら
    /// 受理、そうでなければ拒否を求める。要求を失敗させた回の後だけを見る（失敗させない回の後は見ない）。
    pub(super) async fn after_each_failure(
        &mut self,
        scene: Scene,
        failing: &Input,
        faults: &[(&str, Fault)],
        last: &Input,
        accepted: bool,
    ) -> Result<(), String> {
        let run = async {
            let start = self.stage(scene).await?;
            let (flow, answer) = self.edited(start.n, start.round, scene.again, failing)?;
            let scope = self.scope(&flow)?;
            let counted = self.drive(&flow, &scope, Reply::Answer(answer)).await?;
            let calls = counted.requests.len();
            if calls == 0 {
                return Err(format!("never asked: {}", failing.label));
            }
            for call in 1..=calls {
                for (reason, fault) in faults {
                    let start = self.stage(scene).await?;
                    let (flow, answer) = self.edited(start.n, start.round, scene.again, failing)?;
                    let scope = self.scope(&flow)?;
                    let reply = Reply::AtCall(call, *fault, answer);
                    let ran = self.drive(&flow, &scope, reply).await?;
                    if ran.requests.len() < call {
                        return Err(format!("request {call} never arrived: {reason}"));
                    }
                    if ran.result.is_ok() {
                        return Err(format!("accepted: {reason} at request {call}"));
                    }
                    let (flow, answer) =
                        self.edited(start.n, start.round + 1, scene.again, last)?;
                    let label = format!("{} after {reason} at request {call}", last.label);
                    if accepted {
                        self.accept(flow, answer, &label).await?;
                    } else {
                        self.refused(flow, answer, &label).await?;
                    }
                }
            }
            Ok(())
        };
        run.await.map_err(at(scene))
    }

    /// 通った後の同じ接続で `between` を流し（受理も拒否も問わない）、続けて `last` が受理されることを
    /// 確かめる。
    pub(super) async fn accepts_after(
        &mut self,
        scene: Scene,
        between: &Input,
        last: &Input,
    ) -> Result<(), String> {
        let run = async {
            let start = self.stage(scene).await?;
            let (flow, answer) = self.edited(start.n, start.round, scene.again, between)?;
            let scope = self.scope(&flow)?;
            self.drive(&flow, &scope, Reply::Answer(answer)).await?;
            let (flow, answer) = self.edited(start.n, start.round + 1, scene.again, last)?;
            let label = format!("{} after {}", last.label, between.label);
            self.accept(flow, answer, &label).await?;
            Ok(())
        };
        run.await.map_err(at(scene))
    }

    /// 接続 `n` の `round` 回目の流れと、入力を当てた応答。
    fn edited(
        &self,
        n: u32,
        round: u32,
        again: bool,
        input: &Input,
    ) -> Result<(PluginFlow, IdpAnswer), String> {
        let mut flow = self.flow(n, round, again)?;
        if let Some(now_ms) = input.now_ms {
            flow.now_ms = now_ms;
        }
        let mut answer = self.answer(&flow);
        (input.edit)(&flow, &mut answer);
        Ok((flow, answer))
    }

    /// 何も送らずに拒否することを確かめる。`change` は流れか通信の口を取り違える。
    pub(super) async fn refuses_before_sending(
        &mut self,
        scene: Scene,
        reason: &str,
        change: impl FnOnce(&Self, &mut PluginFlow) -> Result<OutboundAllowlist, String>,
    ) -> Result<(), String> {
        let run = async {
            let mut flow = self.stage(scene).await?;
            let answer = self.answer(&flow);
            let scope = change(self, &mut flow)?;
            let ran = self.drive(&flow, &scope, Reply::Answer(answer)).await?;
            if !ran.requests.is_empty() {
                return Err(format!("sent a request: {reason}"));
            }
            match ran.result {
                Ok(_) => Err(format!("accepted: {reason}")),
                Err(_) => Ok(()),
            }
        };
        run.await.map_err(at(scene))
    }

    /// 旧い `client_id` 向けの応答を、流れが拒否することを見る（`PLG-21`）。
    pub(super) async fn rejects_replaced_client(
        &mut self,
        flow: PluginFlow,
        old: &str,
    ) -> Result<(), String> {
        let mut answer = self.answer(&flow);
        // OAuth はアクセストークンの発行先、ほかは `aud` だけを替える。
        if self.plugin.descriptor().method() == ExternalAuthMethod::OAuth {
            answer.token_audience = old.to_string();
        } else {
            answer.audiences = vec![old.to_string()];
        }
        self.refused(flow, answer, "a response for the replaced client_id")
            .await
    }

    /// 接続 `n` の次の流れを、決まった接続のまま走らせる。
    pub(super) async fn accepts_round(
        &mut self,
        n: u32,
        round: u32,
        again: bool,
    ) -> Result<Accepted, String> {
        let mut flow = self.flow(n, round, again)?;
        self.another_person(&mut flow);
        let answer = self.answer(&flow);
        self.accept(flow, answer, "a valid response")
            .await
            .map_err(at(scene(again, Prior::Success)))
    }
}

/// 記述子の方式に対応する根拠の種別。未知の方式は不合格にする。
fn evidence_kind(method: ExternalAuthMethod) -> Result<EvidenceKind, String> {
    match method {
        ExternalAuthMethod::Oidc => Ok(EvidenceKind::Oidc),
        ExternalAuthMethod::OAuth => Ok(EvidenceKind::OAuth),
        ExternalAuthMethod::Saml => Ok(EvidenceKind::Saml),
        _ => Err("unknown method".to_string()),
    }
}

/// 結果の本人と根拠の種別が、流れ・応答・記述子から決まる値に一致するか。
fn expect_outcome<S: PluginUnderTest>(
    plugin: &S,
    flow: &PluginFlow,
    answer: &IdpAnswer,
    outcome: &PluginOutcome,
) -> Result<(), String> {
    let identity = outcome.identity();
    if identity.connection_id() != &flow.connection_id {
        return Err("outcome has another connection id".into());
    }
    if identity.issuer().as_str() != flow.issuer {
        return Err("outcome has another issuer".into());
    }
    if Some(identity.subject().as_str()) != answer.subject() {
        return Err("outcome subject differs from the response".into());
    }
    if outcome.evidence().kind() != evidence_kind(plugin.descriptor().method())? {
        return Err("outcome evidence kind differs from the method".into());
    }
    Ok(())
}
