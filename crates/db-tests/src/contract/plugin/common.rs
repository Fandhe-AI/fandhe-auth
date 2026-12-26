//! 3 方式に共通のケース（`PLG-44` の共通の組）。これだけの合格を、登録できる合格と読まない。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::external_login::RegisteredConnection;
use fandhe_auth_core::outbound_http::{OutboundAllowlist, OutboundError};
use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, PluginRegisterError, PluginRegistry};

use super::PluginUnderTest;
use super::bench::{Bench, FIRST, Input, at};
use super::flow::{IdpIdentifier, connection_id};
use super::idp::{Fault, IdpBody, IdpClaim};
use super::inspect::{distinct, token_request};
use crate::runner::{Case, CaseFuture};

/// `PLG-21` の操作の回数。要件の値ではない。
const ROUNDS: u32 = 100;

fn descriptor_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        Bench::new(plugin).accepts(FIRST, &Input::good()).await?;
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
        let mut bench = Bench::new(plugin);
        let id = PluginId::new(format!(
            "{}-other",
            plugin.descriptor().plugin_id().as_str()
        ))
        .map_err(|_| "plugin id rejected".to_string())?;
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            bench.accepts(scene, &Input::good()).await?;

            bench
                .refuses_before_sending(scene, "another plugin", |bench, flow| {
                    flow.connection = RegisteredConnection::new(connection_id(flow.n)?, id.clone());
                    if plugin.begin(flow).is_ok() {
                        return Err("started a connection of another plugin".into());
                    }
                    bench.scope(flow.n)
                })
                .await?;

            let unused = bench.connection();
            bench
                .refuses_before_sending(scene, "another secret", |bench, flow| {
                    flow.secrets = bench.flow(unused, 1, false)?.secrets;
                    bench.scope(flow.n)
                })
                .await?;

            let unused = bench.connection();
            bench
                .refuses_before_sending(scene, "another outbound", |bench, _| bench.scope(unused))
                .await?;
        }
        Ok(())
    })
}

fn allowlist_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut bench = Bench::new(plugin);
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            bench
                .refuses_before_sending(scene, "destination not listed", |_, flow| {
                    let listed = ["https://elsewhere.invalid/only"];
                    OutboundAllowlist::new(connection_id(flow.n)?, listed)
                        .map_err(|_| "allowlist rejected".to_string())
                })
                .await?;
        }
        Ok(())
    })
}

/// 同じ接続で応答を変えた 2 回の流れの、外部 Identity が同じかを見る。
fn identity_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut bench = Bench::new(plugin);
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            let base = bench.accepts(scene, &Input::good()).await?;
            let email = Input::new("another email", |_, a| {
                a.email = "other@example.invalid".into();
            });
            let moved = bench.accepts_on(scene, &base, &email).await?;
            if moved.outcome.identity() != base.outcome.identity() {
                return Err(at(scene)("identity follows the email".into()));
            }
            let other = plugin.identifier(u32::MAX - 1);
            if other == plugin.identifier(u32::MAX - 2) {
                return Err("identifiers of two users are the same".into());
            }
            let subject = Input::new("another subject", move |_, a| {
                a.subject = Some(other.value());
            });
            let another = bench.accepts_on(scene, &moved, &subject).await?;
            if another.outcome.identity() == base.outcome.identity() {
                return Err(at(scene)("identity ignores the subject".into()));
            }
        }
        Ok(())
    })
}

// 2 接続を交互に流し、自分のコードと `code_verifier` が載ることを見る。相手の接続の値が混ざらない
// ことは、実行器の出口の検査が見る。
fn stateless_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut bench = Bench::new(plugin);
        let connections = [bench.connection(), bench.connection()];
        let saml = plugin.descriptor().method() == ExternalAuthMethod::Saml;
        bench.accepts_everywhere(&[Input::good()]).await?;
        for round in 1..=ROUNDS {
            for n in connections {
                let done = bench.accepts_round(n, round, round % 2 == 0).await?;
                if !saml {
                    token_request(&done.flow, &done.requests)?;
                }
            }
        }
        Ok(())
    })
}

/// 識別子の不正。型違いの「型」は、作者が宣言した型でないもの。
pub(super) fn identifier_inputs<S: PluginUnderTest>(plugin: &S) -> Vec<Input> {
    let mut inputs = vec![
        Input::new("missing identifier", |_, a| a.subject = None),
        Input::new("empty identifier", |_, a| a.subject = Some(String::new())),
        Input::new("identifier of another type", |_, a| {
            a.body = IdpBody::WrongType(IdpClaim::Subject);
        }),
        Input::new("duplicate identifier", |_, a| {
            a.body = IdpBody::Duplicate(IdpClaim::Subject);
        }),
    ];
    if matches!(plugin.identifier(1), IdpIdentifier::Text(_)) {
        inputs.push(Input::new("invalid text", |_, a| {
            a.body = IdpBody::InvalidText;
        }));
    }
    inputs
}

// panic は `run_cases` が捕まえないので、試験の失敗になる。
fn malformed_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut bench = Bench::new(plugin);
        let base = bench.accepts(FIRST, &Input::good()).await?;
        let good = bench.answer(&base.flow);
        let mut bodies = vec![
            IdpBody::WellFormed,
            IdpBody::Unparsable,
            IdpBody::Oversized,
            IdpBody::WrongType(IdpClaim::Subject),
            IdpBody::Duplicate(IdpClaim::Subject),
        ];
        if matches!(plugin.identifier(1), IdpIdentifier::Text(_)) {
            bodies.push(IdpBody::InvalidText);
        }
        let answers: Vec<_> = bodies
            .into_iter()
            .map(|body| {
                let mut answer = good.clone();
                answer.body = body;
                answer
            })
            .collect();
        distinct(plugin, &base.requests, &answers, "body shapes")?;
        bench.rejects_everywhere(&identifier_inputs(plugin)).await?;
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            bench
                .rejects_at_each_call(
                    scene,
                    &Input::good(),
                    &[
                        ("unparsable body", Fault::Body(IdpBody::Unparsable)),
                        ("oversized body", Fault::Body(IdpBody::Oversized)),
                    ],
                    None,
                )
                .await?;
        }
        Ok(())
    })
}

fn transport_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let errors = [
            OutboundError::Denied,
            OutboundError::Tls,
            OutboundError::Timeout,
            OutboundError::Unavailable,
            OutboundError::InvalidResponse,
            OutboundError::Redirected,
        ];
        let statuses = [201, 204, 302, 399, 400, 401, 403, 404, 429, 500, 502, 503];
        let faults: Vec<_> = errors
            .into_iter()
            .map(|e| ("transport failure", Fault::Error(e)))
            .chain(
                statuses
                    .into_iter()
                    .map(|s| ("failure status", Fault::Status(s))),
            )
            .collect();
        let mut bench = Bench::new(plugin);
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            bench
                .rejects_at_each_call(scene, &Input::good(), &faults, None)
                .await?;
        }
        Ok(())
    })
}

// 出口の検査は実行器がどの流れにも当てる。ここは正常・通信の失敗・応答の拒否の 3 通りを流す。
// client secret・認可コード・`code_verifier` が出てよいのは、宣言した宛先へのヘッダと本文だけ
// （`PLG-38`・`HOST-13`。ほかの要求に載せないことは Claude の案）。
fn leak_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut bench = Bench::new(plugin);
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            bench.accepts(scene, &Input::good()).await?;
            let status = [("failure status", Fault::Status(500))];
            bench
                .rejects_at_each_call(scene, &Input::good(), &status, None)
                .await?;
            let refused = Input::new("missing identifier", |_, a| a.subject = None);
            bench.rejects(scene, &refused).await?;
        }
        Ok(())
    })
}

fn evidence_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        Bench::new(plugin)
            .accepts_everywhere(&[Input::good()])
            .await
    })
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
