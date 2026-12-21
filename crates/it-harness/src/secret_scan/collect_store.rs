//! 監査の応答と受け口の stub の記録の収集（TASK-518 3/6。SECR-23・SECR-26・AAUD-30・AAUD-31）。
//!
//! 役割: 記録を欄ごとに書き出して 16 進の `SecretString` で貯め、走査の入力 [`Surface`] にする。
//! `Debug` が値を伏せる型（`FeedEntry` 等）を `{:?}` で集めると何も出ない面になるので、欄を明示して書き出す。
//! 契約: 空・起動していない・集めきれなかった記録は面にしたうえで空を許さず、走査側で検査不能（2）になる。
//! `Debug` は件数と取りこぼしの有無だけ（SECR-11・SECR-30）。合格は AAUD-30・AAUD-31 の確定ではない（ACPT-7）。
//! 名前は仮置きで、人が確認する。

use std::fmt::{self, Debug, Write as _};

use fandhe_auth_console_stub::config::{AgentCredentialConfig, ConsoleStubConfig};
use fandhe_auth_console_stub::fault::{
    InjectionLog as ConsoleInjectionLog, InjectionRecord as ConsoleInjectionRecord,
};
use fandhe_auth_console_stub::record::{CallLog, CallRecord as ConsoleCallRecord};
use fandhe_auth_rp_stub::assertion::CallRecord;
use fandhe_auth_rp_stub::fault::{InjectionLog, InjectionRecord};
use fandhe_auth_rp_stub::feed::{ChangeFeedFetcher, FeedEntry, FeedEntryKind, FetchRecord};
use fandhe_auth_rp_stub::heartbeat::HeartbeatRecord;
use fandhe_auth_rp_stub::logout::LogoutReceipt;
use fandhe_auth_rp_stub::presentation::ReceivedIdentity;
use fandhe_auth_secret::SecretString;
use serde_json::Value;

use super::collect::{hex_string, join_surface};
use super::{Surface, SurfaceKind};
use crate::console_stub::ConsoleStubHandle;
use crate::rp_stub::RpStubHandle;

/// 記録の集め役。監査の応答（`audit`）か受け口の stub の記録（`stub_store`）の 2 種類だけ作れる。
pub struct RecordSamples {
    kind: SurfaceKind,
    lines: Vec<SecretString>,
    incomplete: bool,
}

impl fmt::Debug for RecordSamples {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordSamples")
            .field("len", &self.lines.len())
            .field("incomplete", &self.incomplete)
            .finish()
    }
}

impl RecordSamples {
    /// 監査の応答の集め役。
    #[must_use]
    pub fn audit() -> Self {
        Self::of(SurfaceKind::Audit)
    }

    /// 受け口の stub の記録の集め役。
    #[must_use]
    pub fn stub_store() -> Self {
        Self::of(SurfaceKind::StubStore)
    }

    fn of(kind: SurfaceKind) -> Self {
        Self {
            kind,
            lines: Vec::new(),
            incomplete: false,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// 集めきれなかった（整形の失敗・起動していない等）。あれば面は検査不能になる。
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        self.incomplete
    }

    /// 集めきれなかったと覚える（面は検査不能になる）。
    pub fn mark_incomplete(&mut self) {
        self.incomplete = true;
    }

    /// 欄の値をそのまま 1 行にする。
    pub fn push_field(&mut self, label: &'static str, value: &str) {
        self.push_bytes(label, value.as_bytes());
    }

    /// 生のバイト列（DB の行・stub が受けた中身）を 1 行にする。面に足すかは人が決める〔提案〕。
    pub fn push_bytes(&mut self, label: &'static str, bytes: &[u8]) {
        let mut line = label.as_bytes().to_vec();
        line.push(b'=');
        line.extend_from_slice(bytes);
        line.push(b'\n');
        self.lines.push(hex_string(&line));
    }

    /// 値を持たない記録（列挙・数値だけ）の `Debug`。値を伏せる型には使わない（何も出ない面になる）。
    pub fn push_debug(&mut self, label: &'static str, v: &dyn Debug) {
        let mut s = String::new();
        if write!(s, "{v:?}").is_ok() {
            self.push_field(label, &s);
        } else {
            self.incomplete = true;
        }
    }

    /// Logout Token の受信の記録。全ての欄を書き出す（欄が増えたらコンパイルが止まる）。
    pub fn push_logout_receipts(&mut self, rs: &[LogoutReceipt]) {
        for r in rs {
            let LogoutReceipt {
                iss,
                sub,
                aud,
                iat,
                exp,
                jti,
                sid,
                pairs,
                duplicate,
            } = r;
            self.push_field("logout.iss", iss);
            self.push_field("logout.sub", sub);
            for a in aud {
                self.push_field("logout.aud", a);
            }
            self.push_debug("logout.iat", iat);
            self.push_debug("logout.exp", exp);
            self.push_field("logout.jti", jti);
            if let Some(s) = sid {
                self.push_field("logout.sid", s);
            }
            for (k, v) in pairs {
                self.push_field("logout.pair.0", k);
                self.push_field("logout.pair.1", v);
            }
            self.push_debug("logout.duplicate", duplicate);
        }
    }

    /// 本人トークンの受信の記録。全ての欄を書き出す。
    pub fn push_identities(&mut self, rs: &[ReceivedIdentity]) {
        for r in rs {
            let ReceivedIdentity {
                iss,
                sub,
                aud,
                iat,
                exp,
                jti,
                sid,
                client_id,
                scope,
                auth_time,
                acr,
                amr,
                auth_event_id,
            } = r;
            self.push_field("identity.iss", iss);
            self.push_field("identity.sub", sub);
            for a in aud {
                self.push_field("identity.aud", a);
            }
            self.push_debug("identity.iat", iat);
            self.push_debug("identity.exp", exp);
            self.push_field("identity.jti", jti);
            self.push_field("identity.sid", sid);
            self.push_field("identity.client_id", client_id);
            self.push_field("identity.scope", scope);
            self.push_debug("identity.auth_time", auth_time);
            if let Some(a) = acr {
                self.push_field("identity.acr", a);
            }
            for a in amr.iter().flatten() {
                self.push_field("identity.amr", a);
            }
            if let Some(a) = auth_event_id {
                self.push_field("identity.auth_event_id", a);
            }
        }
    }

    /// assertion の呼び出しの記録。`jti` は値、エンドポイントと結果は列挙。
    pub fn push_assertion_calls(&mut self, rs: &[CallRecord]) {
        for r in rs {
            let CallRecord {
                endpoint,
                jti,
                outcome,
            } = r;
            self.push_debug("assertion.endpoint", endpoint);
            if let Some(j) = jti {
                self.push_field("assertion.jti", j);
            }
            self.push_debug("assertion.outcome", outcome);
        }
    }

    /// 生存確認の受信の記録（識別子を持たない列挙と数値だけ）。
    pub fn push_heartbeats(&mut self, rs: &[HeartbeatRecord]) {
        for r in rs {
            let HeartbeatRecord { at, db, pending } = r;
            self.push_debug("heartbeat.at", at);
            self.push_debug("heartbeat.db", db);
            self.push_debug("heartbeat.pending", pending);
        }
    }

    /// 変更のフィードの取得の記録（取り込んだ項目・取得の記録・カーソル）。`Debug` は伏せるので欄を書き出す。
    pub fn push_feed(&mut self, feed: &ChangeFeedFetcher) {
        for e in feed.entries() {
            let FeedEntry {
                jti,
                kind,
                claims,
                duplicate,
            } = e;
            if let Some(j) = jti {
                self.push_field("feed.jti", j);
            }
            match kind {
                FeedEntryKind::Session { sid, pairs } => {
                    if let Some(s) = sid {
                        self.push_field("feed.sid", s);
                    }
                    for (k, v) in pairs {
                        self.push_field("feed.pair.0", k);
                        self.push_field("feed.pair.1", v);
                    }
                }
                FeedEntryKind::Principal => self.push_field("feed.kind", "principal"),
            }
            for (k, v) in claims {
                self.push_string_forms("feed.claim.key", k);
                self.push_json_value("feed.claim.value", v);
            }
            self.push_debug("feed.duplicate", duplicate);
        }
        for r in feed.records() {
            let FetchRecord {
                at,
                assertion_jti,
                outcome,
            } = r;
            self.push_debug("feed.fetch.at", at);
            self.push_field("feed.fetch.assertion_jti", assertion_jti);
            self.push_debug("feed.fetch.outcome", outcome);
        }
        if let Some(c) = feed.cursor() {
            self.push_field("feed.cursor", c);
        }
    }

    /// 文字列を元の値で書き出し、JSON のエスケープで形が変わるときだけエスケープした形も足す
    /// （エスケープ形を持たない走査器向け。変わらなければ同じ値が二重に数えられる）。
    fn push_string_forms(&mut self, label: &'static str, s: &str) {
        self.push_field(label, s);
        let json = Value::String(s.to_owned()).to_string();
        if json.get(1..json.len() - 1) != Some(s) {
            self.push_field(label, &json);
        }
    }

    /// JSON の値を、文字列（オブジェクトのキーを含む）は元の値と JSON 表現の両方で、配列・オブジェクトは再帰して書き出す。
    /// 限界: 数値は `serde_json` の表記で書き出すので、f64 に書き直された数値は元の表記と変わりうる。
    fn push_json_value(&mut self, label: &'static str, v: &Value) {
        match v {
            Value::String(s) => self.push_string_forms(label, s),
            Value::Array(items) => {
                for i in items {
                    self.push_json_value(label, i);
                }
            }
            Value::Object(m) => {
                for (k, i) in m {
                    self.push_string_forms(label, k);
                    self.push_json_value(label, i);
                }
            }
            other => self.push_field(label, &other.to_string()),
        }
    }

    /// 障害注入の呼び出しの記録（種類・番号・論理時刻・注入の種類。値を持たない）。
    pub fn push_injection_log(&mut self, log: &InjectionLog) {
        for r in log.records() {
            let InjectionRecord {
                kind,
                call_index,
                at,
                injected,
            } = r;
            self.push_debug("injection.kind", kind);
            self.push_debug("injection.call_index", call_index);
            self.push_debug("injection.at", at);
            self.push_debug("injection.injected", injected);
        }
    }

    /// console の stub の呼び出しの記録（種別と結果だけ。値を持たない設計）。
    pub fn push_call_log(&mut self, log: &CallLog) {
        for r in log.records() {
            let ConsoleCallRecord { kind, outcome } = r;
            self.push_field("console.call.kind", kind.as_str());
            self.push_debug("console.call.outcome", outcome);
        }
    }

    /// console の障害注入の記録（種類・番号・注入の内容。値を持たない）。
    pub fn push_console_injections(&mut self, log: &ConsoleInjectionLog) {
        for r in log.records() {
            let ConsoleInjectionRecord {
                kind,
                call_index,
                injected,
            } = r;
            self.push_field("console.injection.kind", kind.as_str());
            self.push_debug("console.injection.call_index", call_index);
            self.push_debug("console.injection.injected", injected);
        }
    }

    /// console の stub が保持する設定の文字列。全ての欄を書き出す（欄が増えたらコンパイルが止まる）。
    pub fn push_console_config(&mut self, c: &ConsoleStubConfig, a: &AgentCredentialConfig) {
        let ConsoleStubConfig {
            issuer,
            audience,
            client_id,
            introspection_endpoint,
            validity_endpoint,
            delivery_window_max,
        } = c;
        self.push_field("console.config.issuer", issuer);
        self.push_field("console.config.audience", audience);
        self.push_field("console.config.client_id", client_id);
        self.push_field(
            "console.config.introspection_endpoint",
            introspection_endpoint,
        );
        self.push_field("console.config.validity_endpoint", validity_endpoint);
        self.push_debug("console.config.delivery_window_max", delivery_window_max);
        let AgentCredentialConfig {
            client_id,
            device_authorization_endpoint,
            token_endpoint,
            revocation_endpoint,
            registration_revocation_endpoint,
        } = a;
        self.push_field("console.agent.client_id", client_id);
        self.push_field(
            "console.agent.device_authorization_endpoint",
            device_authorization_endpoint,
        );
        self.push_field("console.agent.token_endpoint", token_endpoint);
        self.push_field("console.agent.revocation_endpoint", revocation_endpoint);
        self.push_field(
            "console.agent.registration_revocation_endpoint",
            registration_revocation_endpoint,
        );
    }

    /// 同じ種類の集め役の行を後ろに足す。種類が違えば取りこぼしにする。
    pub fn append(&mut self, other: RecordSamples) {
        if self.kind != other.kind {
            self.incomplete = true;
            return;
        }
        self.incomplete |= other.incomplete;
        self.lines.extend(other.lines);
    }

    /// 面にする。空でも面にして、空を許す口は持たない（走査側で検査不能になる）。
    #[must_use]
    pub fn into_surface(self) -> Surface {
        join_surface(self.kind, &self.lines, self.incomplete)
    }

    /// 陽性対照（`route_control`）用の面。対照の判定は種類 `Log` の面だけを見るので、種類を `Log` に置き換える。
    /// 書き出しの処理は `into_surface` と同じで、対照以外では使わない。
    #[must_use]
    pub fn into_control_surface(self) -> Surface {
        join_surface(SurfaceKind::Log, &self.lines, self.incomplete)
    }
}

/// 起動中の RP の stub の記録（生存確認・フィード）を集める。起動前・停止後・lock の毒化は検査不能に倒して `false`。
/// 値を持ちうるのはフィード（`jti`・`sid`・claims・取得の記録・カーソル）で、生存確認は値を持たない。
/// 起動していてもフィードから 1 行も集まらなければ、生存確認や `out` に既にある別の記録によらず
/// 取りこぼしを覚えて `false`（値を持つ欄が 1 行も無い面を合格に数えない。AAUD-30・AAUD-31）。
/// 集めない欄: `jwks`（RP が公開する JWKS。公開鍵と提供の時刻・版だけ）・`auth_jwks`（取得した公開鍵と取得の結果だけ）。
/// どちらも秘密値を持つ欄が無い。欄が増えると `fields` の分解でコンパイルが止まる。
pub fn collect_rp_session(handle: &RpStubHandle, out: &mut RecordSamples) -> bool {
    let collected = handle.with(|s| {
        let (jwks, heartbeat, auth_jwks, feed) = s.fields();
        let _ = (jwks, auth_jwks);
        out.push_heartbeats(heartbeat.records());
        let before_feed = out.len();
        out.push_feed(feed);
        out.len() > before_feed
    });
    let gathered = collected == Some(true);
    if !gathered {
        out.mark_incomplete();
    }
    gathered
}

/// 起動中の console の stub の呼び出しの記録（発行・失効）を集める。固定の契約情報は面に入れない。
/// 起動していない・呼び出しの記録が空なら検査不能に倒して `false`。
pub fn collect_console_session(handle: &ConsoleStubHandle, out: &mut RecordSamples) -> bool {
    let collected = handle.with(|s| {
        if s.credential.log().records().is_empty() {
            return false;
        }
        out.push_call_log(s.credential.log());
        true
    });
    if collected != Some(true) {
        out.mark_incomplete();
    }
    collected == Some(true)
}
