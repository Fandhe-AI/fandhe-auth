//! 3 方式に共通のケース（`PLG-44` の共通の組）。これだけの合格を、登録できる合格と読まない。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::external_login::RegisteredConnection;
use fandhe_auth_core::outbound_http::{OutboundAllowlist, OutboundError};
use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, PluginRegisterError, PluginRegistry};

use super::PluginUnderTest;
use super::flow::{PluginFlow, connection_id};
use super::idp::{
    IdpAnswer, IdpBody, Reply, allowlist, attempt, expect_outcome, flow, happy,
    refuses_before_sending, rejects,
};
use crate::runner::{Case, CaseFuture};

/// `PLG-21` の操作の回数。要件の値ではない。
const ROUNDS: usize = 100;

fn descriptor_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        happy(plugin, "a").await?;
        let descriptor = plugin.descriptor();
        if plugin.descriptor() != descriptor {
            return Err("descriptor changes between calls".into());
        }
        let method = descriptor.method();
        let registered = PluginRegistry::new().register(descriptor);
        match method {
            ExternalAuthMethod::Oidc | ExternalAuthMethod::OAuth => {
                registered.map_err(|_| "descriptor is not registrable".to_string())
            }
            ExternalAuthMethod::Saml => match registered {
                Err(PluginRegisterError::MethodNotRegistrable) => Ok(()),
                _ => Err("saml descriptor was not refused".into()),
            },
            _ => Err("unknown method".into()),
        }
    })
}

fn connection_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        happy(plugin, "a").await?;
        let own = allowlist(plugin, "a")?;

        let mut other_plugin = flow(plugin, "a")?;
        let id = PluginId::new(format!(
            "{}-other",
            plugin.descriptor().plugin_id().as_str()
        ))
        .map_err(|_| "plugin id rejected".to_string())?;
        other_plugin.connection = RegisteredConnection::new(connection_id("a")?, id);
        if plugin.begin(&other_plugin).is_ok() {
            return Err("started a connection of another plugin".into());
        }
        let answer = IdpAnswer::good(&other_plugin, "a");
        refuses_before_sending(plugin, &other_plugin, &own, answer, "another plugin").await?;

        let mut other_secrets = flow(plugin, "a")?;
        other_secrets.secrets = PluginFlow::new("b", plugin.descriptor().plugin_id())?.secrets;
        let answer = IdpAnswer::good(&other_secrets, "a");
        refuses_before_sending(plugin, &other_secrets, &own, answer, "another secret").await?;

        let flow = flow(plugin, "a")?;
        let other_scope = allowlist(plugin, "b")?;
        let answer = IdpAnswer::good(&flow, "a");
        refuses_before_sending(plugin, &flow, &other_scope, answer, "another outbound").await
    })
}

fn allowlist_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        happy(plugin, "a").await?;
        let flow = flow(plugin, "a")?;
        let elsewhere =
            OutboundAllowlist::new(connection_id("a")?, ["https://elsewhere.invalid/only"])
                .map_err(|_| "allowlist rejected".to_string())?;
        let answer = IdpAnswer::good(&flow, "a");
        refuses_before_sending(plugin, &flow, &elsewhere, answer, "destination not listed").await
    })
}

/// 応答を 1 つ変えて完了させ、外部 Identity が同じかを返す。
async fn identity_after<S: PluginUnderTest>(
    plugin: &S,
    change: fn(&mut IdpAnswer),
) -> Result<bool, String> {
    let base = happy(plugin, "a").await?;
    let mut answer = IdpAnswer::good(&base.flow, "a");
    change(&mut answer);
    let scope = allowlist(plugin, "a")?;
    let outcome = attempt(plugin, &base.flow, &scope, Reply::Answer(answer.clone()))
        .await?
        .result
        .map_err(|_| "a valid response was rejected".to_string())?;
    expect_outcome(plugin, &base.flow, &answer, &outcome)?;
    Ok(outcome.identity() == base.outcome.identity())
}

fn identity_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        if !identity_after(plugin, |a| a.email = "other@example.invalid".into()).await? {
            return Err("identity follows the email".into());
        }
        if identity_after(plugin, |a| a.subject = Some("subject-other".into())).await? {
            return Err("identity ignores the subject".into());
        }
        Ok(())
    })
}

fn stateless_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for _ in 0..ROUNDS {
            happy(plugin, "a").await?;
            happy(plugin, "b").await?;
        }
        Ok(())
    })
}

// panic は `run_cases` が捕まえないので、試験の失敗になる。
fn malformed_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = happy(plugin, "a").await?;
        let breakages: [fn(&mut IdpAnswer); 5] = [
            |a| a.body = IdpBody::Unparsable,
            |a| a.body = IdpBody::SubjectWrongType,
            |a| a.body = IdpBody::DuplicateSubject,
            |a| a.subject = None,
            |a| a.subject = Some(String::new()),
        ];
        for broken in breakages {
            let mut answer = IdpAnswer::good(&base.flow, "a");
            broken(&mut answer);
            let reply = Reply::Answer(answer);
            rejects(plugin, &base.flow, "a", reply, "broken response").await?;
        }
        Ok(())
    })
}

fn transport_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = happy(plugin, "a").await?;
        for error in [
            OutboundError::Denied,
            OutboundError::Tls,
            OutboundError::Timeout,
            OutboundError::Unavailable,
            OutboundError::InvalidResponse,
            OutboundError::Redirected,
        ] {
            let reply = Reply::Fail(error);
            rejects(plugin, &base.flow, "a", reply, "transport failure").await?;
        }
        for status in [400, 401, 403, 404, 500, 502, 503] {
            let reply = Reply::Status(status, IdpAnswer::good(&base.flow, "a"));
            rejects(plugin, &base.flow, "a", reply, "failure status").await?;
        }
        Ok(())
    })
}

fn leak_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = happy(plugin, "a").await?;
        let secrets = [
            base.flow.secrets.client_secret(),
            &base.flow.code,
            &base.flow.code_verifier,
        ];
        let shown = format!("{:?}", base.outcome);
        for secret in secrets {
            if base.url.expose().contains(secret.expose()) {
                return Err("authorization url carries a secret".into());
            }
            if shown.contains(secret.expose()) {
                return Err("outcome shows a secret".into());
            }
        }
        Ok(())
    })
}

fn evidence_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    // 根拠の種別の照合は `expect_outcome` が持つ。
    Box::pin(async move { happy(plugin, "a").await.map(drop) })
}

/// 共通の組。
pub fn common_cases<S: PluginUnderTest>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "PLG-24/descriptor",
            run: descriptor_case,
        },
        Case {
            id: "PLG-20/connection",
            run: connection_case,
        },
        Case {
            id: "HOST-8/allowlist",
            run: allowlist_case,
        },
        Case {
            id: "PLG-15/identity",
            run: identity_case,
        },
        Case {
            id: "PLG-21/stateless",
            run: stateless_case,
        },
        Case {
            id: "PLG-30/malformed",
            run: malformed_case,
        },
        Case {
            id: "LIB-7/transport",
            run: transport_case,
        },
        Case {
            id: "PLG-38/leak",
            run: leak_case,
        },
        Case {
            id: "PLG-13/evidence",
            run: evidence_case,
        },
    ]
}
