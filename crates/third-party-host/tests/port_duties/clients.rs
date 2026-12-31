//! 第三者の更新の口と失効の口を流す。Provider は依頼を記録して、指定の答えを返す模擬。

use std::cell::RefCell;

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RefreshRequestFailed, RefreshRequestPort, RefreshRevocationFailed, RefreshRevocationPort,
    RenewedTokens,
};
use fandhe_auth_db_tests::suite::{
    ProviderReply, RefreshRequestEnvironment, RefreshRevocationEnvironment, refresh_request,
    refresh_revocation,
};
use fandhe_auth_secret::SecretString;

use crate::{LIMIT, advance};

const TOKEN_URL: &str = "https://provider.example/token";

#[derive(Default)]
struct Provider {
    /// 受けた値（本文は `refresh_token=<値>`）。
    received: Vec<SecretString>,
    grants: Vec<(SecretString, SecretString, SecretString)>,
    live: Vec<SecretString>,
}

fn copy(value: &SecretString) -> SecretString {
    SecretString::new(value.expose().to_owned())
}

struct Port {
    reply: ProviderReply,
    provider: RefCell<Provider>,
}

impl Port {
    fn new(reply: ProviderReply) -> Self {
        Port {
            reply,
            provider: RefCell::default(),
        }
    }

    /// 本文で 1 回だけ送る。接続できない場面では、何も届かない。
    fn send(&self, value: &SecretString) {
        if self.reply != ProviderReply::NotSent {
            self.provider.borrow_mut().received.push(copy(value));
        }
    }

    fn sent(&self) -> Vec<(String, SecretString)> {
        self.provider
            .borrow()
            .received
            .iter()
            .map(|v| {
                let body = SecretString::new(format!("refresh_token={}", v.expose()));
                (TOKEN_URL.to_owned(), body)
            })
            .collect()
    }
}

impl RefreshRequestPort for Port {
    async fn request_refresh(
        &self,
        refresh: &SecretString,
    ) -> Result<RenewedTokens, RefreshRequestFailed> {
        self.send(refresh);
        match self.reply {
            ProviderReply::Success => {}
            ProviderReply::InvalidGrant => return Err(RefreshRequestFailed::Rejected),
            ProviderReply::NotSent => return Err(RefreshRequestFailed::NotConsumed),
            _ => return Err(RefreshRequestFailed::Unavailable),
        }
        let provider = self.provider.borrow();
        let grant = provider
            .grants
            .iter()
            .find(|g| g.0.expose() == refresh.expose());
        let (_, access, next) = grant.ok_or(RefreshRequestFailed::Unavailable)?;
        Ok(RenewedTokens::new(copy(access), copy(next)))
    }
}

impl RefreshRevocationPort for Port {
    async fn revoke_refresh(&self, refresh: &SecretString) -> Result<(), RefreshRevocationFailed> {
        self.send(refresh);
        if self.reply != ProviderReply::Success {
            return Err(RefreshRevocationFailed::NotConfirmed);
        }
        let mut provider = self.provider.borrow_mut();
        provider.live.retain(|v| v.expose() != refresh.expose());
        Ok(())
    }
}

struct Host;

impl RefreshRequestEnvironment for Host {
    type Port = Port;

    fn open(&self, reply: ProviderReply) -> Option<Port> {
        Some(Port::new(reply))
    }

    fn grant(&self, port: &Port, presented: &SecretString, next: &RenewedTokens) -> bool {
        port.provider.borrow_mut().grants.push((
            copy(presented),
            copy(next.access_token()),
            copy(next.refresh_token()),
        ));
        true
    }

    fn sent(&self, port: &Port) -> Vec<(String, SecretString)> {
        port.sent()
    }
}

impl RefreshRevocationEnvironment for Host {
    type Port = Port;

    fn open(&self, reply: ProviderReply) -> Option<Port> {
        Some(Port::new(reply))
    }

    fn issue(&self, port: &Port, refresh: &SecretString) -> bool {
        port.provider.borrow_mut().live.push(copy(refresh));
        true
    }

    fn is_live(&self, port: &Port, refresh: &SecretString) -> Option<bool> {
        let provider = port.provider.borrow();
        Some(provider.live.iter().any(|v| v.expose() == refresh.expose()))
    }

    fn sent(&self, port: &Port) -> Vec<(String, SecretString)> {
        port.sent()
    }
}

#[test]
fn host_24_third_party_refresh_request_passes_the_port_duties() {
    refresh_request("third party request port", &Host, advance, LIMIT);
}

#[test]
fn host_24_third_party_refresh_revocation_passes_the_port_duties() {
    refresh_revocation("third party revocation port", &Host, advance, LIMIT);
}
