//! OAuth（ID トークンなし）の方式の組。`nonce` は求めない。

use super::PluginUnderTest;
use super::bench::{Bench, Input};
use super::common::{identifier_inputs, refuses_replaced_client};
use super::flow::PluginFlow;
use super::oidc::{near, pkce_round_trip, reauthentication};
use crate::runner::{Case, CaseFuture};

fn exchange_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(pkce_round_trip(plugin, false))
}

fn token_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut inputs = vec![Input::new("token for another client", |_, a| {
            a.token_audience = "client-other".into();
        })];
        inputs.extend(near(
            "token audience",
            PluginFlow::client_id,
            "x",
            |a, v| {
                a.token_audience = v;
            },
        ));
        inputs.push(Input::new("token for another connection", |_, a| {
            a.token_audience = a.peer.client_id.clone();
        }));
        inputs.extend(identifier_inputs(plugin));
        let mut bench = Bench::new(plugin);
        bench.rejects_everywhere(&inputs).await?;
        refuses_replaced_client(&mut bench).await
    })
}

/// OAuth の組。
pub fn oauth_cases<S: PluginUnderTest>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "PLG-6/exchange",
            run: exchange_case,
        },
        Case {
            id: "PLG-14/token",
            run: token_case,
        },
        reauthentication(),
    ]
}
