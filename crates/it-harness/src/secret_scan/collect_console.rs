//! console の stub の保存先の収集（TASK-518 5/6。SECR-23・SECR-26・AAUD-30・AAUD-31）。
//!
//! 役割: stub が相手側から受けた答え（introspection の本文・発行の答え等）を、口を包んで欄ごとに貯める。
//! stub の記録は種別と結果だけで値を持たないので、受けた中身を面に足す〔提案。人が確認する〕。
//! 契約: 借りた token・`device_code`・proof・要求は保持しない。`Debug` は件数だけ（SECR-11・SECR-30）。
//! 値を持ちうる行が 1 行も無い面は取りこぼしにして検査不能に倒す。合格は確定ではない（ACPT-7）。
//! 重ね方: `RecordingDeliveryPorts<ReceivedRecorder<FaultInjecting…<Scripted…>>>` とすると、
//! 注入の後に stub が実際に受けた答えを記録できる。

use std::fmt;

use fandhe_auth_console_stub::credential::{
    CredentialPorts, DeviceAuthorizationRequest, DeviceTokenRequest, IssuedCredential,
    RegistrationRevocationRequest, RevokeAnswer, StartAnswer, TokenAnswer, TokenRevocationRequest,
};
use fandhe_auth_console_stub::delivery::{
    DeliveryPorts, HostValidityRequest, ValidityAnswer, ValidityRequest,
};
use fandhe_auth_console_stub::fault::InjectionLog;
use fandhe_auth_console_stub::introspection::{
    IntrospectionHttpResponse, IntrospectionRequest, TransportFailure,
};
use fandhe_auth_console_stub::record::CallLog;

use super::collect_store::RecordSamples;
use crate::console_stub::ConsoleStubHandle;

/// 受けた答えの記録。値を持ちうる行の数（本文・文字列の欄）を別に数える。
pub struct Received {
    samples: RecordSamples,
    value_rows: usize,
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Received")
            .field("len", &self.samples.len())
            .field("value_rows", &self.value_rows)
            .finish()
    }
}

impl Received {
    /// 集めた行を取り出す（陽性対照用）。
    #[must_use]
    pub fn into_samples(self) -> RecordSamples {
        self.samples
    }

    /// 値を持ちうる行の数。
    #[must_use]
    pub fn value_rows(&self) -> usize {
        self.value_rows
    }
}

/// 内側の口へそのまま転送し、返ってきた答えだけを貯める。
pub struct ReceivedRecorder<P> {
    inner: P,
    samples: RecordSamples,
    value_rows: usize,
}

impl<P> fmt::Debug for ReceivedRecorder<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedRecorder")
            .field("len", &self.samples.len())
            .field("incomplete", &self.samples.is_incomplete())
            .finish_non_exhaustive()
    }
}

impl<P> ReceivedRecorder<P> {
    #[must_use]
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            samples: RecordSamples::stub_store(),
            value_rows: 0,
        }
    }

    #[must_use]
    pub fn inner(&self) -> &P {
        &self.inner
    }

    /// 貯めた答えを取り出す。
    #[must_use]
    pub fn into_received(self) -> Received {
        Received {
            samples: self.samples,
            value_rows: self.value_rows,
        }
    }

    fn value(&mut self, label: &'static str, v: &str) {
        self.samples.push_field(label, v);
        self.value_rows += 1;
    }

    fn issued(&mut self, c: &IssuedCredential) {
        let IssuedCredential {
            token_type,
            expires_in,
            scope,
            refresh_issued,
            cnf_jkt,
        } = c;
        self.samples
            .push_debug("console.recv.token_type", token_type);
        self.samples
            .push_debug("console.recv.expires_in", expires_in);
        for s in scope {
            self.value("console.recv.scope", s);
        }
        self.samples
            .push_debug("console.recv.refresh_issued", refresh_issued);
        if let Some(j) = cnf_jkt {
            self.value("console.recv.cnf_jkt", j);
        }
    }

    fn revoke(&mut self, label: &'static str, r: &Result<RevokeAnswer, TransportFailure>) {
        self.samples.push_debug(label, r);
    }
}

impl<P: DeliveryPorts> DeliveryPorts for ReceivedRecorder<P> {
    fn introspect(
        &mut self,
        request: &IntrospectionRequest,
        token: &str,
    ) -> Result<IntrospectionHttpResponse, TransportFailure> {
        let r = self.inner.introspect(request, token);
        match &r {
            Ok(resp) => {
                self.samples
                    .push_debug("console.recv.introspect.status", &resp.status);
                self.samples
                    .push_bytes("console.recv.introspect.body", &resp.body);
                self.value_rows += 1;
            }
            Err(e) => self
                .samples
                .push_debug("console.recv.introspect.failure", e),
        }
        r
    }

    fn query_validity(
        &mut self,
        request: &ValidityRequest,
    ) -> Result<ValidityAnswer, TransportFailure> {
        let r = self.inner.query_validity(request);
        self.samples.push_debug("console.recv.decider", &r);
        r
    }

    fn query_host(
        &mut self,
        request: &HostValidityRequest,
    ) -> Result<ValidityAnswer, TransportFailure> {
        let r = self.inner.query_host(request);
        self.samples.push_debug("console.recv.host", &r);
        r
    }
}

impl<P: CredentialPorts> CredentialPorts for ReceivedRecorder<P> {
    fn device_authorization(
        &mut self,
        request: &DeviceAuthorizationRequest,
        dpop_proof: Option<&str>,
    ) -> Result<StartAnswer, TransportFailure> {
        let r = self.inner.device_authorization(request, dpop_proof);
        self.samples.push_debug("console.recv.start", &r);
        r
    }

    fn token(
        &mut self,
        request: &DeviceTokenRequest,
        device_code: &str,
        dpop_proof: Option<&str>,
    ) -> Result<TokenAnswer, TransportFailure> {
        let r = self.inner.token(request, device_code, dpop_proof);
        match &r {
            Ok(TokenAnswer::Issued(c)) => self.issued(c),
            other => self.samples.push_debug("console.recv.token", other),
        }
        r
    }

    fn revoke_token(
        &mut self,
        request: &TokenRevocationRequest,
        token: &str,
        dpop_proof: Option<&str>,
    ) -> Result<RevokeAnswer, TransportFailure> {
        let r = self.inner.revoke_token(request, token, dpop_proof);
        self.revoke("console.recv.revoke_token", &r);
        r
    }

    fn revoke_registration(
        &mut self,
        request: &RegistrationRevocationRequest,
    ) -> Result<RevokeAnswer, TransportFailure> {
        let r = self.inner.revoke_registration(request);
        self.revoke("console.recv.revoke_registration", &r);
        r
    }
}

/// console の stub の保存先（配送の確認の記録・障害注入の記録・受けた答え・保持する設定）を `out` に集める。
/// 起動していない・配送の記録が空・値を持ちうる受信の行が無いときは、取りこぼしを覚えて `false`（検査不能に倒す）。
/// 発行・失効の呼び出しの記録は `collect_console_session` が集める。
pub fn collect_console_store(
    handle: &ConsoleStubHandle,
    delivery_log: &CallLog,
    injections: &[&InjectionLog],
    received: Vec<Received>,
    out: &mut RecordSamples,
) -> bool {
    let value_rows: usize = received.iter().map(|r| r.value_rows).sum();
    let mut rows = RecordSamples::stub_store();
    rows.push_call_log(delivery_log);
    for i in injections {
        rows.push_console_injections(i);
    }
    for r in received {
        rows.append(r.samples);
    }
    let config = handle.with(|s| rows.push_console_config(s.config(), s.credential_config()));
    // 種類の不一致・行の取りこぼしは append が incomplete に反映するので、足した後の状態で見る。
    out.append(rows);
    let ok = config.is_some()
        && !delivery_log.records().is_empty()
        && value_rows > 0
        && !out.is_incomplete();
    if !ok {
        out.mark_incomplete();
    }
    ok
}
