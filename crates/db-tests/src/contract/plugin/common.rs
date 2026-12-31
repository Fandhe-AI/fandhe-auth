//! 3 方式に共通のケース（`PLG-44` の共通の組）。これだけの合格を、登録できる合格と読まない。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::outbound_http::{OutboundAllowlist, OutboundError};
use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, PluginRegisterError, PluginRegistry};

use super::PluginUnderTest;
use super::bench::{Bench, FIRST, Input, at};
use super::flow::{IdpIdentifier, PluginFlow, Tenant, connection_id};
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
                    flow.plugin_id = id.clone();
                    if plugin.begin(flow).is_ok() {
                        return Err("started a connection of another plugin".into());
                    }
                    bench.scope(flow)
                })
                .await?;

            let unused = bench.connection();
            bench
                .refuses_before_sending(scene, "another secret", |bench, flow| {
                    flow.secrets = bench.flow(unused, 1, false)?.secrets;
                    bench.scope(flow)
                })
                .await?;

            let unused = bench.connection();
            bench
                .refuses_before_sending(scene, "another outbound", |bench, flow| {
                    bench.scope_of(unused, flow)
                })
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
            // 作者の宣言の形によらず、契約の側で紛らわしい 2 値を作る。
            let [first, second] = confusable(&plugin.identifier(1));
            let first = Input::new("a confusable identifier", move |_, a| {
                a.subject = Some(first.clone());
            });
            let second = Input::new("its neighbour", move |_, a| {
                a.subject = Some(second.clone());
            });
            let first = bench.accepts_on(scene, &another, &first).await?;
            let second = bench.accepts_on(scene, &first, &second).await?;
            if first.outcome.identity() == second.outcome.identity() {
                return Err(at(scene)("identity confuses two subjects".into()));
            }
        }
        Ok(())
    })
}

/// 流れの値の替え方と、替えた流れの名前。
type Change = (fn(&mut PluginFlow), &'static str);

/// 同じ接続で値を 1 つずつ替えた次の流れが、新しい値を使う（`PLG-21`）。`issuer`・方式・Plugin の ID の
/// 変更は登録簿が拒否する（`D-2026-12-29-1` の (3)(v)）ので、当てない。
async fn replaced_values<S: PluginUnderTest>(
    bench: &mut Bench<'_, S>,
    method: ExternalAuthMethod,
) -> Result<(), String> {
    let changes: [Change; 3] = [
        (
            PluginFlow::rotate_secret,
            "a flow after the client secret changed",
        ),
        (
            PluginFlow::replace_client_id,
            "a flow after the client_id changed",
        ),
        (
            PluginFlow::replace_redirect_uri,
            "a flow after the redirect_uri changed",
        ),
    ];
    for again in [false, true] {
        for (change, label) in changes {
            let n = bench.connection();
            // 直前は有無が逆の流れにする。有無ごとに控える作りも、またいで控える作りも落とす。
            for (round, kind) in [(1, again), (2, !again)] {
                bench
                    .accepts_flow(bench.flow(n, round, kind)?, "a valid response")
                    .await?;
            }
            let mut flow = bench.flow(n, 3, again)?;
            change(&mut flow);
            let done = bench.accepts_flow(flow, label).await?;
            if method == ExternalAuthMethod::Saml {
                continue;
            }
            token_request(&done.flow, &done.requests)?;
        }
    }
    Ok(())
}

/// `client_id` を替えた接続が、旧い `client_id` 向けの応答を拒否する（`PLG-9`・`PLG-14`・`PLG-21`）。
/// 発行先の照合を見るので、共通の組ではなく方式の組が流す（`LIB-13`）。
/// 接続の値と出口の検査を前の流れと分けないため、ケースの実行器を使う。
pub(super) async fn refuses_replaced_client<S: PluginUnderTest>(
    bench: &mut Bench<'_, S>,
) -> Result<(), String> {
    for again in [false, true] {
        let n = bench.connection();
        let before = bench.flow(n, 1, again)?;
        let old = before.client_id().to_string();
        bench.accepts_flow(before, "a valid response").await?;
        bench
            .accepts_flow(bench.flow(n, 2, !again)?, "a valid response")
            .await?;
        for (round, kind) in [(3, again), (4, !again)] {
            let mut flow = bench.flow(n, round, kind)?;
            flow.replace_client_id();
            bench
                .accepts_flow(flow, "a flow after the client_id changed")
                .await?;
        }
        let mut flow = bench.flow(n, 5, again)?;
        flow.replace_client_id();
        bench.rejects_replaced_client(flow, &old).await?;
    }
    Ok(())
}

// 2 接続を交互に流し、自分のコードと `code_verifier` が載ることを見る。相手の接続の値が混ざらない
// ことは、実行器の出口の検査が見る。
fn stateless_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut bench = Bench::new(plugin);
        let connections = [bench.connection(), bench.connection()];
        let saml = plugin.descriptor().method() == ExternalAuthMethod::Saml;
        // このインスタンスで最初の呼び出しは、開始の無い完了にする。
        let fresh = bench.connection();
        bench.accepts_without_begin(fresh).await?;
        bench.accepts_everywhere(&[Input::good()]).await?;
        // 開始・開始・完了・完了の順。同じ接続の 2 人と、2 接続。
        let [one, two] = [bench.connection(), bench.connection()];
        // 流れごとに違う本人にし、前の流れの本人を返す実装を落とす。
        for pair in [[(one, 1), (one, 2)], [(one, 3), (two, 1)]] {
            let [mut a, mut b] = [
                bench.flow(pair[0].0, pair[0].1, false)?,
                bench.flow(pair[1].0, pair[1].1, false)?,
            ];
            bench.another_person(&mut a);
            bench.another_person(&mut b);
            bench.accepts_interleaved(a, b).await?;
        }
        // 同じ issuer で client_id が違う 2 接続と、同じホストでパスが違う issuer の 2 接続を交互に流す。
        for (label, tenants) in [
            (
                "connections sharing an issuer",
                [Tenant::Shared, Tenant::Shared],
            ),
            ("issuers sharing a host", [Tenant::First, Tenant::Second]),
        ] {
            let pair = [bench.connection(), bench.connection()];
            for round in 1..=2 {
                for (n, tenant) in pair.into_iter().zip(tenants) {
                    let mut flow = bench.flow(n, round, false)?;
                    flow.set_tenant(pair[0], tenant);
                    bench.accepts_flow(flow, label).await?;
                }
            }
            // パスが違う組は鍵も違う。相手の鍵の応答を拒否する（鍵をホストの単位で持つ実装を落とす）。
            // OAuth の流れに署名は無い。
            if tenants[0] != tenants[1] && plugin.descriptor().method() != ExternalAuthMethod::OAuth
            {
                for i in 0..2 {
                    let mut flow = bench.flow(pair[i], 3, false)?;
                    flow.set_tenant(pair[0], tenants[i]);
                    let mut partner = bench.flow(pair[1 - i], 3, false)?;
                    partner.set_tenant(pair[0], tenants[1 - i]);
                    bench.rejects_partner_key(flow, partner.issuer).await?;
                }
            }
        }
        // 同じ issuer の 2 接続より後に流す（issuer ごとに値を覚える実装は、接続の混線で落とす）。
        replaced_values(&mut bench, plugin.descriptor().method()).await?;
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

/// 大文字小文字だけが違う 2 つの文字列か、倍精度の浮動小数点では区別できない 2 つの整数。
fn confusable(declared: &IdpIdentifier) -> [String; 2] {
    match declared {
        IdpIdentifier::Text(_) => ["Subject-Case-A".into(), "subject-case-a".into()],
        IdpIdentifier::Number(_) => ["9007199254740993".into(), "9007199254740992".into()],
    }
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
