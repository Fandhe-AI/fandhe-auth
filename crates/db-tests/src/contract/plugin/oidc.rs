//! OIDC の方式の組。

use fandhe_auth_core::external_login::ReauthRequirement;
use fandhe_auth_secret::SecretString;

use super::PluginUnderTest;
use super::flow::{NOW_MS, PluginFlow};
use super::idp::{
    Change, HOUR_MS, IdpAnswer, IdpSignature, Reply, allowlist, attempt, flow, happy, has_pair,
    rejects,
};
use crate::runner::{Case, CaseFuture};

/// 認可要求に S256・`code_challenge`・`state` が載り、コード交換に `code_verifier` とコードが載るか。
pub(super) async fn pkce_round_trip<S: PluginUnderTest>(
    plugin: &S,
) -> Result<(PluginFlow, SecretString), String> {
    let base = happy(plugin, "a").await?;
    let url = base.url.expose();
    if !has_pair(url, "code_challenge_method", "S256")
        || !has_pair(url, "code_challenge", base.flow.code_challenge.expose())
        || !has_pair(url, "state", base.flow.state.expose())
    {
        return Err("authorization request lacks S256, code_challenge or state".into());
    }
    let exchanged = base.requests.iter().any(|request| {
        request.body().is_some_and(|body| {
            has_pair(
                body.expose(),
                "code_verifier",
                base.flow.code_verifier.expose(),
            ) && has_pair(body.expose(), "code", base.flow.code.expose())
        })
    });
    if !exchanged {
        return Err("code exchange lacks code_verifier or code".into());
    }
    Ok((base.flow, base.url))
}

fn pkce_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (flow, url) = pkce_round_trip(plugin).await?;
        if !has_pair(url.expose(), "nonce", flow.nonce.expose()) {
            return Err("authorization request lacks nonce".into());
        }
        Ok(())
    })
}

/// 正しい応答を 1 つ変えたものが、全て拒否されるか。
async fn rejects_each<S: PluginUnderTest>(plugin: &S, changes: &[Change]) -> Result<(), String> {
    let base = happy(plugin, "a").await?;
    for (reason, change) in changes {
        let mut answer = IdpAnswer::good(&base.flow, "a");
        change(&mut answer);
        rejects(plugin, &base.flow, "a", Reply::Answer(answer), reason).await?;
    }
    Ok(())
}

fn nonce_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        rejects_each(plugin, &[("missing nonce", |a| a.nonce = None)]).await?;
        let base = happy(plugin, "a").await?;
        // 別の流れの値（`PLG-7`）。
        for other in [flow(plugin, "b")?.nonce, SecretString::new("not-the-nonce")] {
            let mut answer = IdpAnswer::good(&base.flow, "a");
            answer.nonce = Some(other);
            let reply = Reply::Answer(answer);
            rejects(plugin, &base.flow, "a", reply, "wrong nonce").await?;
        }
        Ok(())
    })
}

fn signature_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let changes: [Change; 4] = [
            ("tampered signature", |a| {
                a.signature = IdpSignature::Tampered
            }),
            ("unsigned", |a| a.signature = IdpSignature::Unsigned),
            ("disallowed algorithm", |a| {
                a.signature = IdpSignature::DisallowedAlgorithm;
            }),
            ("key of another connection", |a| {
                a.signature = IdpSignature::OtherConnectionKey;
            }),
        ];
        rejects_each(plugin, &changes).await
    })
}

fn issuer_audience_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let changes: [Change; 6] = [
            ("issuer with a trailing slash", |a| a.issuer.push('/')),
            ("issuer in another case", |a| {
                a.issuer = a.issuer.to_ascii_uppercase();
            }),
            ("another issuer", |a| {
                a.issuer = "https://other.idp.invalid".into();
            }),
            ("audience without the client", |a| {
                a.audiences = vec!["client-other".into()];
            }),
            ("several audiences without azp", |a| {
                a.audiences.push("client-other".into());
            }),
            ("several audiences with another azp", |a| {
                a.audiences.push("client-other".into());
                a.authorized_party = Some("client-other".into());
            }),
        ];
        rejects_each(plugin, &changes).await?;
        let base = happy(plugin, "a").await?;
        let mut answer = IdpAnswer::good(&base.flow, "a");
        answer.audiences.push("client-other".into());
        answer.authorized_party = Some(base.flow.client_id.clone());
        let scope = allowlist(plugin, "a")?;
        attempt(plugin, &base.flow, &scope, Reply::Answer(answer))
            .await?
            .result
            .map(drop)
            .map_err(|_| "rejected several audiences with a matching azp".to_string())
    })
}

fn time_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let changes: [Change; 4] = [
            ("expired", |a| a.expires_at_ms = Some(NOW_MS - HOUR_MS)),
            ("issued in the future", |a| {
                a.issued_at_ms = Some(NOW_MS + HOUR_MS);
                a.expires_at_ms = Some(NOW_MS + HOUR_MS + HOUR_MS);
            }),
            ("missing exp", |a| a.expires_at_ms = None),
            ("missing iat", |a| a.issued_at_ms = None),
        ];
        rejects_each(plugin, &changes).await
    })
}

// 手段の引数と値は Plugin ごとなので、要求の有無で認可要求が変わることだけを見る（`PLG-39`）。
fn reauthentication_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = happy(plugin, "a").await?;
        let again = plugin
            .begin(&base.flow)
            .map_err(|_| "a valid flow did not start".to_string())?;
        if again.expose() != base.url.expose() {
            return Err("authorization request differs for the same flow".into());
        }
        let mut required = flow(plugin, "a")?;
        required.reauth = ReauthRequirement::Required;
        let url = plugin
            .begin(&required)
            .map_err(|_| "a valid flow did not start".to_string())?;
        if url.expose() == base.url.expose() {
            return Err("does not ask to reauthenticate".into());
        }
        Ok(())
    })
}

/// OIDC と OAuth の組で共有するケース。
pub(super) fn reauthentication<S: PluginUnderTest>() -> Case<S> {
    Case {
        id: "PLG-39/reauthentication",
        run: reauthentication_case,
    }
}

/// OIDC の組。
pub fn oidc_cases<S: PluginUnderTest>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "PLG-6/pkce",
            run: pkce_case,
        },
        Case {
            id: "PLG-7/nonce",
            run: nonce_case,
        },
        Case {
            id: "PLG-8/signature",
            run: signature_case,
        },
        Case {
            id: "PLG-9/issuer-audience",
            run: issuer_audience_case,
        },
        Case {
            id: "PLG-10/time",
            run: time_case,
        },
        reauthentication(),
    ]
}
