//! OAuth（ID トークンなし）の方式の組。`nonce` は求めない。

use super::PluginUnderTest;
use super::idp::{Change, IdpAnswer, IdpBody, Reply, happy, rejects};
use super::oidc::{pkce_round_trip, reauthentication_case};
use crate::runner::{Case, CaseFuture};

fn exchange_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move { pkce_round_trip(plugin).await.map(drop) })
}

fn token_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = happy(plugin, "a").await?;
        let changes: [Change; 4] = [
            ("token for another client", |a| {
                a.token_audience = "client-other".into();
            }),
            ("missing identifier", |a| a.subject = None),
            ("empty identifier", |a| a.subject = Some(String::new())),
            ("identifier of another type", |a| {
                a.body = IdpBody::SubjectWrongType;
            }),
        ];
        for (reason, change) in changes {
            let mut answer = IdpAnswer::good(&base.flow, "a");
            change(&mut answer);
            rejects(plugin, &base.flow, "a", Reply::Answer(answer), reason).await?;
        }
        Ok(())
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
        Case {
            id: "PLG-39/reauthentication",
            run: reauthentication_case,
        },
    ]
}
