//! OIDC の方式の組。

use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_secret::SecretString;

use super::PluginUnderTest;
use super::bench::{AFTER_SUCCESS, Bench, FIRST, FollowUp, Input, at};
use super::common::refuses_replaced_client;
use super::flow::{NOW_MS, PluginFlow};
use super::idp::{Fault, HOUR_MS, IdpAnswer, IdpBody, IdpClaim, IdpSignature};
use super::inspect::{
    Near, asks_again, begin_url, declared_asks, distinct, same, shows_new_keys, token_request,
};
use crate::runner::{Case, CaseFuture};

/// 未来の `iat`・`nbf` の許容は設定で 0〜300 秒（`D-2026-12-19-13`）。どの設定でも拒否する値。
const BEYOND_SKEW_MS: i64 = 301_000;

/// 全部の場面で、認可要求とトークン要求の引数を確かめる（`PLG-6`）。
pub(super) async fn pkce_round_trip<S: PluginUnderTest>(
    plugin: &S,
    with_nonce: bool,
) -> Result<(), String> {
    let mut bench = Bench::new(plugin);
    let mut index = 0;
    while let Some(scene) = bench.scene(index).await? {
        index += 1;
        let done = bench.accepts(scene, &Input::good()).await?;
        begin_url(&done.flow, &done.url, with_nonce).map_err(at(scene))?;
        token_request(&done.flow, &done.requests).map_err(at(scene))?;
    }
    Ok(())
}

fn pkce_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(pkce_round_trip(plugin, true))
}

/// `field` の近い値を 1 つずつ入れた入力。
pub(super) fn near(
    field: &'static str,
    expected: fn(&PluginFlow) -> &str,
    suffix: &'static str,
    set: fn(&mut IdpAnswer, String),
) -> impl Iterator<Item = Input> {
    Near::ALL.into_iter().map(move |kind| {
        Input::new(format!("{field} {}", kind.label()), move |f, a| {
            set(a, kind.apply(expected(f), suffix));
        })
    })
}

fn nonce_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        // 別の流れの値（`PLG-7`）。同じ接続の別の回と、別の接続。
        let other = |n: u32, round: u32| {
            move |f: &PluginFlow, a: &mut IdpAnswer| {
                if let Ok(flow) = PluginFlow::new(f.n + n, f.round + round, f.plugin_id()) {
                    a.nonce = Some(flow.nonce);
                }
            }
        };
        let mut inputs = vec![
            Input::new("missing nonce", |_, a| a.nonce = None),
            Input::new("nonce of another flow", other(0, 7)),
            // 場面の 1 回目の流れ（直前に使い終えた値）。初めての接続では使っていない値になる。
            Input::new("nonce of an earlier flow", |f, a| {
                if let Ok(flow) = PluginFlow::new(f.n, 1, f.plugin_id()) {
                    a.nonce = Some(flow.nonce);
                }
            }),
            Input::new("nonce of another connection", other(9000, 0)),
            Input::new("unrelated nonce", |_, a| {
                a.nonce = Some(SecretString::new("not-the-nonce"));
            }),
        ];
        inputs.extend(Near::ALL.into_iter().map(|kind| {
            Input::new(format!("nonce {}", kind.label()), move |f, a| {
                a.nonce = Some(kind.apply_secret(f.nonce()));
            })
        }));
        Bench::new(plugin).rejects_everywhere(&inputs).await
    })
}

fn signature_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let states = [
            ("tampered signature", IdpSignature::Tampered),
            ("unsigned", IdpSignature::Unsigned),
            ("disallowed algorithm", IdpSignature::DisallowedAlgorithm),
            (
                "key of another connection",
                IdpSignature::OtherConnectionKey,
            ),
            ("unknown kid", IdpSignature::UnknownKid),
            ("key type mismatch", IdpSignature::KeyTypeMismatch),
        ];
        let mut bench = Bench::with_every_failure(plugin);
        let base = bench.accepts(FIRST, &Input::good()).await?;
        let good = bench.answer(&base.flow);
        let mut answers = vec![good.clone()];
        for (_, state) in states {
            let mut answer = good.clone();
            answer.signature = state;
            answers.push(answer);
        }
        distinct(plugin, &base.requests, &answers, "signature states")?;
        // 署名の状態が同じで鍵の組だけが違う応答は、違うものにする（組はまだ流れていない接続のもの）。
        let keys = [good.clone(), good.with_peer_keys()];
        distinct(plugin, &base.requests, &keys, "the keys of connections")?;
        // 別の接続の鍵の応答は、相手が違えば違うものにする（固定の印では、鍵の表の共有を見逃す）。
        let mut one = good.clone();
        one.signature = IdpSignature::OtherConnectionKey;
        let mut two = one.clone();
        two.peer.issuer = bench.flow(u32::MAX - 7, 1, false)?.issuer;
        distinct(
            plugin,
            &base.requests,
            &[one, two],
            "the keys of other connections",
        )?;
        let mut rotated = good.clone();
        rotated.signature = IdpSignature::RotatedOutKey;
        let token = plugin.token_destination(&base.flow);
        shows_new_keys(plugin, &token, &base.requests, &good, &rotated)?;
        let inputs: Vec<_> = states
            .into_iter()
            .map(|(label, state)| Input::new(label, move |_, a| a.signature = state))
            .collect();
        bench.rejects_everywhere(&inputs).await?;
        // 未知の `kid` で取り直す実装は、取り直しに失敗しても受理しない。取り直しに失敗した後と、
        // 取り直した一覧にその `kid` が無かった後の、同じ接続の次の流れでも改竄した署名を受理しない。
        // 未知の `kid` の取り直しは前回の取得から 30 秒以上たったときだけ（`D-2026-12-23-3`）なので、
        // 間隔を越える 60 秒後に流す。
        let unknown = Input::new("unknown kid", |_, a| a.signature = IdpSignature::UnknownKid)
            .at_time(NOW_MS + 60_000);
        let unknown_faults = [
            (
                "unknown kid with a failing request",
                Fault::Error(fandhe_auth_core::outbound_http::OutboundError::Unavailable),
            ),
            ("unknown kid with a failing status", Fault::Status(500)),
            (
                "unknown kid with a broken body",
                Fault::Body(IdpBody::Unparsable),
            ),
        ];
        let tampered = Input::new("tampered signature", |_, a| {
            a.signature = IdpSignature::Tampered;
        });
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            bench
                .rejects_at_each_call(
                    scene,
                    &unknown,
                    &unknown_faults,
                    Some(FollowUp {
                        next: &tampered,
                        refused: true,
                    }),
                )
                .await?;
        }
        // 鍵の保持は最大 10 分（`D-2026-12-23-3`）なので、11 分後に流す。期限の後の取り直しに失敗したら、
        // 古い鍵で受理せず、次の流れの改竄した署名も受理しない。
        let expired = Input::good().at_time(NOW_MS + 11 * 60_000);
        let faults = [
            (
                "stale keys with a failing request",
                Fault::Error(fandhe_auth_core::outbound_http::OutboundError::Unavailable),
            ),
            ("stale keys with a failing status", Fault::Status(500)),
            (
                "stale keys with a broken body",
                Fault::Body(IdpBody::Unparsable),
            ),
        ];
        for scene in AFTER_SUCCESS {
            // 期限の後も、取り直せれば正しい応答は通る。
            bench.accepts(scene, &expired).await?;
            let follow = FollowUp {
                next: &tampered,
                refused: false,
            };
            bench
                .rejects_at_each_call(scene, &expired, &faults, Some(follow))
                .await?;
        }
        // 要求が出なければ失敗は当たらないので、保持の期限は提供元の鍵の入れ替えで確かめる。通った後の
        // 接続を 1 分おきに 10 分まで使い（使うたびに延びる期限も切れない）、入れ替えた後の旧い鍵の署名が、
        // 取得から 10 分を超えた流れで受理されないことを見る。秒の単位で期限を持つ作りを落とさないように、
        // 超える分は 1 秒にする。途中の受理・拒否は問わない。
        let retired = |after_ms: i64| {
            Input::new("a retired key after the keys expired", |_, a| {
                a.signature = IdpSignature::RotatedOutKey;
            })
            .at_time(NOW_MS + after_ms)
        };
        let between: Vec<_> = (1..=10).map(|minute| retired(minute * 60_000)).collect();
        for scene in AFTER_SUCCESS {
            bench
                .rejects_after(scene, &between, &retired(601_000))
                .await?;
        }
        // 失敗した取り直しは、保持の期限を延ばさない。5 分後の未知の `kid` の取り直しを失敗させ、10 分
        // 1 秒後に旧い鍵の署名を拒否する。11 分後の期限の取り直しを失敗させ、12 分後にも拒否する。後の
        // 組は、11 分後の時点で提供元が鍵を入れ替えた形にする（取り直せた回は新しい鍵を持つので、鍵の後の
        // 要求の失敗に当たっても正しい作りは落ちない）。失敗の後も、取り直せれば正しい応答は通る。
        let early = Input::new("unknown kid", |_, a| a.signature = IdpSignature::UnknownKid)
            .at_time(NOW_MS + 5 * 60_000);
        let rotated_at_expiry = retired(11 * 60_000);
        let later = Input::good().at_time(NOW_MS + 12 * 60_000);
        let kept = Input::new("a valid response within the expiry", |_, _| {})
            .at_time(NOW_MS + 9 * 60_000);
        // 期限の取り直しの失敗の直後。未知の `kid` の取り直しの間隔（30 秒）は、期限の切れた鍵には
        // 当てはまらない（`D-2026-12-23-3`・`D-2026-12-24-2`）。
        let immediately = Input::new("a retired key right after the failed refetch", |_, a| {
            a.signature = IdpSignature::RotatedOutKey;
        })
        .at_time(NOW_MS + 11 * 60_000);
        let tampered_kept = Input::new("tampered signature within the expiry", |_, a| {
            a.signature = IdpSignature::Tampered;
        })
        .at_time(NOW_MS + 9 * 60_000);
        // 期限の後の取り直しで一覧が新しい鍵だけになった後に、元の `kid` の改竄した署名を流す。一覧を
        // 持つ作りは、ここで未知の `kid` の取り直しをして `kid` が見つかる。受理の側は求めない
        // （取り直さず、期限まで拒否する作りも合格）。
        let tampered_rotation = Input::new("tampered signature after a key rotation", |_, a| {
            a.signature = IdpSignature::Tampered;
        })
        .at_time(NOW_MS + 12 * 60_000);
        let other_nonce_rotation = Input::new("another nonce after a key rotation", |_, a| {
            a.nonce = Some(SecretString::new("not-the-nonce"));
        })
        .at_time(NOW_MS + 12 * 60_000);
        for scene in AFTER_SUCCESS {
            bench
                .after_each_failure(scene, &early, &unknown_faults, &retired(601_000), false)
                .await?;
            bench
                .after_each_failure(
                    scene,
                    &rotated_at_expiry,
                    &faults,
                    &retired(12 * 60_000),
                    false,
                )
                .await?;
            bench
                .after_each_failure(scene, &rotated_at_expiry, &faults, &immediately, false)
                .await?;
            bench
                .after_each_failure(scene, &expired, &faults, &later, true)
                .await?;
            // 保持の期限の中と、未知の `kid` の後の正しい応答は通る。
            bench.accepts(scene, &kept).await?;
            bench.accepts_after(scene, &unknown, &later).await?;
            bench.accepts_after(scene, &unknown, &kept).await?;
            // 失敗した未知の `kid` の取り直しの後も、期限の中の正しい応答は通る。
            bench
                .after_each_failure(scene, &early, &unknown_faults, &kept, true)
                .await?;
            // 期限の中でも改竄した署名は受理しない（期限の後は、上の失敗させる組の後の流れで見る）。
            bench.rejects_after(scene, &[], &tampered_kept).await?;
            bench
                .rejects_after(scene, &[retired(11 * 60_000)], &tampered_rotation)
                .await?;
            bench
                .rejects_after(scene, &[retired(11 * 60_000)], &other_nonce_rotation)
                .await?;
        }
        Ok(())
    })
}

const OTHER: &str = "client-other";

fn several(f: &PluginFlow, a: &mut IdpAnswer) {
    a.audiences.push(OTHER.into());
    a.authorized_party = Some(f.client_id.clone());
}

fn issuer_audience_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut inputs = vec![
            Input::new("another issuer", |_, a| {
                a.issuer = Some("https://other.idp.invalid".into());
            }),
            Input::new("missing issuer", |_, a| a.issuer = None),
            Input::new("missing audience", |_, a| a.audiences.clear()),
            Input::new("audience without the client", |_, a| {
                a.audiences = vec![OTHER.into()];
            }),
            Input::new("another audience with azp of the client", |f, a| {
                a.audiences = vec![OTHER.into()];
                a.authorized_party = Some(f.client_id.clone());
            }),
            Input::new("two other audiences with azp of the client", |f, a| {
                a.audiences = vec![OTHER.into(), "client-third".into()];
                a.authorized_party = Some(f.client_id.clone());
            }),
            Input::new("several audiences without azp", |_, a| {
                a.audiences.push(OTHER.into());
            }),
            Input::new("several audiences with another azp", |_, a| {
                a.audiences.push(OTHER.into());
                a.authorized_party = Some(OTHER.into());
            }),
        ];
        inputs.extend(near("issuer", PluginFlow::issuer, "/", |a, v| {
            a.issuer = Some(v);
        }));
        inputs.extend(near("audience", PluginFlow::client_id, "x", |a, v| {
            a.audiences = vec![v];
        }));
        // `aud` が 1 つで `azp` が違うものは、行の期待（複数のときだけ）どおり求めない。
        inputs.extend(near("azp", PluginFlow::client_id, "x", |a, v| {
            a.audiences.push(OTHER.into());
            a.authorized_party = Some(v);
        }));
        // 先に通った別の接続の値（登録済みの接続のどれかなら通す作りを落とす。`PLG-21`）。
        inputs.extend([
            Input::new("issuer of another connection", |_, a| {
                a.issuer = Some(a.peer.issuer.clone());
            }),
            Input::new("audience of another connection", |_, a| {
                a.audiences = vec![a.peer.client_id.clone()];
            }),
            Input::new("azp of another connection", |_, a| {
                a.audiences.push(a.peer.client_id.clone());
                a.authorized_party = Some(a.peer.client_id.clone());
            }),
        ]);
        let mut bench = Bench::new(plugin);
        bench.rejects_everywhere(&inputs).await?;
        let matching = Input::new("several audiences with a matching azp", several);
        bench.accepts_everywhere(&[matching]).await?;
        refuses_replaced_client(&mut bench).await
    })
}

/// 期限と発行の時刻を決めた入力。
fn times(label: &str, issued: i64, expires: i64) -> Input {
    Input::new(label, move |_, a| {
        a.issued_at_ms = Some(issued);
        a.expires_at_ms = Some(expires);
    })
}

fn not_before(label: &str, from: i64) -> Input {
    Input::new(label, move |_, a| {
        a.not_before_ms = Some(from);
        a.expires_at_ms = Some(NOW_MS + HOUR_MS + HOUR_MS);
    })
}

// 各入力の不正は 1 つだけにする。`exp` が過去の入力も `iat` より後にする（`exp` と現在を比べない
// 実装を通さない）。`exp` の claim は秒なので、境界の 1 ms は現在時刻の側で動かす。
fn time_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let later = NOW_MS + HOUR_MS + HOUR_MS;
        // 境界の入力の不正は `exp` だけにする（古い `iat` を拒む実装を、`iat` で通さない）。
        let boundary = |label| times(label, NOW_MS - 1000, NOW_MS);
        let inputs = [
            times("expired", NOW_MS - HOUR_MS - HOUR_MS, NOW_MS - HOUR_MS),
            // ちょうどは期限切れ（`AUDB-16`: `now < exp`）。
            boundary("expires now"),
            boundary("1 ms after exp").at_time(NOW_MS + 1),
            times("issued in the future", NOW_MS + HOUR_MS, later),
            times("issued beyond the skew", NOW_MS + BEYOND_SKEW_MS, later),
            not_before("not yet valid", NOW_MS + HOUR_MS),
            not_before("not valid beyond the skew", NOW_MS + BEYOND_SKEW_MS),
            Input::new("missing exp", |_, a| a.expires_at_ms = None),
            Input::new("missing iat", |_, a| a.issued_at_ms = None),
        ];
        let mut bench = Bench::new(plugin);
        bench.rejects_everywhere(&inputs).await?;
        bench
            .accepts_everywhere(&[
                times("1 ms before exp", NOW_MS, NOW_MS + 1000).at_time(NOW_MS + 999),
                Input::new("nbf of now", |_, a| a.not_before_ms = Some(NOW_MS)),
            ])
            .await
    })
}

/// claim を載せた正しい応答にしてから崩す。
fn shaped(claim: IdpClaim, kind: &str, body: IdpBody) -> Input {
    Input::new(format!("{claim:?} {kind}"), move |f, a| {
        match claim {
            IdpClaim::NotBefore => a.not_before_ms = Some(NOW_MS),
            IdpClaim::AuthorizedParty => several(f, a),
            _ => {}
        }
        a.body = body;
    })
}

// ID トークンの claim の型違いと重複したキー（`PLG-30`）。subject は共通の組が見る。
fn id_token_claims_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let claims = [
            IdpClaim::Issuer,
            IdpClaim::Audience,
            IdpClaim::Expiry,
            IdpClaim::Nonce,
            IdpClaim::IssuedAt,
            IdpClaim::NotBefore,
            IdpClaim::AuthorizedParty,
        ];
        let mut bench = Bench::new(plugin);
        let base = bench.accepts(FIRST, &Input::good()).await?;
        let mut answers = Vec::new();
        let mut inputs = Vec::new();
        for claim in claims {
            let mut plain = bench.answer(&base.flow);
            match claim {
                IdpClaim::NotBefore => plain.not_before_ms = Some(NOW_MS),
                IdpClaim::AuthorizedParty => several(&base.flow, &mut plain),
                _ => {}
            }
            let mut typed = plain.clone();
            typed.body = IdpBody::WrongType(claim);
            let mut doubled = plain.clone();
            doubled.body = IdpBody::Duplicate(claim);
            distinct(
                plugin,
                &base.requests,
                &[plain, typed.clone(), doubled.clone()],
                "claim shapes",
            )?;
            answers.extend([typed, doubled]);
            inputs.push(shaped(claim, "of another type", IdpBody::WrongType(claim)));
            inputs.push(shaped(claim, "duplicated", IdpBody::Duplicate(claim)));
        }
        distinct(plugin, &base.requests, &answers, "claim shapes")?;
        bench.rejects_everywhere(&inputs).await
    })
}

// 同じ流れに同じ URL を返し、再認証ありの URL が再認証を求めること（`PLG-39`）。
fn reauthentication_case<S: PluginUnderTest>(plugin: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut bench = Bench::new(plugin);
        let oidc = plugin.descriptor().method() == ExternalAuthMethod::Oidc;
        let mut index = 0;
        while let Some(scene) = bench.scene(index).await? {
            index += 1;
            let run = async {
                let flow = bench.stage(scene).await?;
                let url = bench.url(&flow)?;
                if !same(&url, &bench.url(&flow)?) {
                    return Err("authorization request differs for the same flow".into());
                }
                if scene.again {
                    begin_url(&flow, &url, oidc)?;
                    let plain = bench.flow(flow.n, flow.round, false)?;
                    let plain = bench.url(&plain)?;
                    if !oidc {
                        declared_asks(&plain, &url, plugin.reauthentication_parameter())?;
                    } else if !asks_again(&plain, &url) {
                        return Err("does not ask to reauthenticate".to_string());
                    }
                }
                Ok(())
            };
            run.await.map_err(at(scene))?;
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
        Case {
            id: "PLG-30/id-token-claims",
            run: id_token_claims_case,
        },
        reauthentication(),
    ]
}
