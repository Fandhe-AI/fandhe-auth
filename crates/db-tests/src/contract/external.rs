//! 領域「外部ログインの接続の登録」の契約テストの本体（TASK-800 2/6。AUDB-83 の操作 (2)(3)）。
//!
//! 戻り値だけで判定する。行の数・保存の全体は参照実装（組込み先）の試験が持ち、ここは `list` の件数と内容で言い換える。
//! 3/6 で `list` だけのケース（空・全件）を足した。空の場合は「全件を返す」から導く書き手の読みで、期待を狭めない追加の確かめ。
//! 4/6 で 3 方式の往復の全項目（E1）と、`list` の出力の秘密値の形の走査（E5 の言い換え）を足した。
//! 変異の検知（E6）は `tests/mutation/external_m83.rs`（5/6）。失敗の注入（E4）は戻り値だけでは足せず未充足で、保存の全体の走査と注入は組込み先の試験の担当。
//! 組込み先が本体の版を固定してこの表を流す手順は `docs/records/` の TASK-800 の記録の 6/6 の節。
//! 接続の設定の全部を往復させる（`D-2026-12-29-1` の (3)(s)）。同じ ID で内容が異なる `put` は、1 回の操作で全体を置き換える
//! こと（`D-2026-12-29-2` の (3)(c)）を `replace`（ID の先頭の印 `8f`）と `concurrent-replace`（同 `9f`）で見る。
//! `concurrent-replace` は置き換えの途中の `list` も見る。混ざりを見つけるのは実行の順に左右される発見的な確かめで、
//! 合格は混ざらないことの保証ではない。SAML の行は `from_stored` で作る（SAML は登録できない）。
//! `replace-field`（印 `f7`）は、方式ごとに 1 欄だけが違う組を全欄で作り、A→B→A と戻す保存まで見る。
//! `similar-ids`（印 `f8`）は、大文字小文字・前後の空白・合成と分解・長い共通の先頭の後だけが違う ID が別の接続のままで
//! あることを見る（`ConnectionId` は空以外を全部受け付けるので、外した形は無い）。`concurrent-distinct`（印 `f9`）は、
//! 違う ID の同時の `put` が互いを消さないことを見る。
//! 同時に流すケースは、`put` と `list` の `Retryable` を上限つきでやり直す。同じ内容が混じる組は `put` の `Ok` と「登録済み」を
//! 受け、全部違う内容の組は `Ok` だけを受ける。
//! 値の違いは、大文字小文字だけ・末尾の空白だけ・長い値の末尾だけ・並びの順だけの組も流す。登録の検査を通らない値に
//! なる欄には当てない（`replace-field` の欄の一覧の形を参照）。長い接続 ID と長い Plugin の ID は、長さの上限が未決
//! （#8247）なので、何も変えずに拒否する保存先を落とさない。
//! 0 件の表や偽の実装の合格を充足の根拠にしない（AUDB-6）。

use super::{StoreFuture, join_all, save_retrying_up_to, yield_once};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{ExternalRegistration, ExternalStore, Rejection, StoreError};
use fandhe_auth_core::external_login::{
    ClientSecretMethod, ConnectionConfig, ConnectionId, OAuthConnectionConfig,
    OidcConnectionConfig, PluginId, SamlConnectionConfig,
};
use fandhe_auth_core::outbound_http::OutboundAllowlist;
use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, SubjectSource};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 同じ ID に同時に出す `put` の本数（AUDB-83 の操作 (3) の条件）。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// 同時に流すケースで `Retryable` をやり直す回数の上限（試験の値で、要件の値ではない）。競り負けを `Retryable` で返す
/// 保存先は、1 本あたり最大で競争者の数だけ負ける。直列化して 1 本ずつ通す形は、待つ間の回数がその数倍になる。
const CONTENDED_RETRIES: usize = PARALLEL * 4;

/// 外部ログインの接続の登録の契約のケース表。
pub fn cases<S: ExternalStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-83/reput-idempotent",
            run: reput_idempotent::<S>,
        },
        Case {
            id: "AUDB-83/concurrent-put",
            run: concurrent_put::<S>,
        },
        Case {
            id: "AUDB-83/list-empty",
            run: list_empty::<S>,
        },
        Case {
            id: "AUDB-83/list-all",
            run: list_all::<S>,
        },
        Case {
            id: "AUDB-83/roundtrip",
            run: roundtrip::<S>,
        },
        Case {
            id: "AUDB-83/no-secret-form",
            run: no_secret_form::<S>,
        },
        Case {
            id: "AUDB-83/replace",
            run: replace::<S>,
        },
        Case {
            id: "AUDB-83/concurrent-replace",
            run: concurrent_replace::<S>,
        },
        Case {
            id: "AUDB-83/replace-field",
            run: replace_field::<S>,
        },
        Case {
            id: "AUDB-83/similar-ids",
            run: similar_ids::<S>,
        },
        Case {
            id: "AUDB-83/concurrent-distinct",
            run: concurrent_distinct::<S>,
        },
    ]
}

const METHODS: [ExternalAuthMethod; 3] = [
    ExternalAuthMethod::Oidc,
    ExternalAuthMethod::OAuth,
    ExternalAuthMethod::Saml,
];

/// 設定の値の組。`A` と `B` は接続 ID 以外の全ての欄の値が違う。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Values {
    A,
    B,
}

/// 省ける欄を全部埋めるか、全部省くか。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fill {
    Full,
    Omitted,
}

/// 目印の文字列だけで設定を作る（本物の秘密値の形は置かない）。値は未検査で、登録の検査は通らなくてよい。
fn config(
    id: &str,
    method: ExternalAuthMethod,
    values: Values,
    fill: Fill,
) -> Result<ConnectionConfig, &'static str> {
    let (tag, port, send, source) = match values {
        Values::A => (
            "a",
            "",
            ClientSecretMethod::ClientSecretBasic,
            SubjectSource::OidcSub,
        ),
        Values::B => (
            "b",
            ":8443",
            ClientSecretMethod::ClientSecretPost,
            SubjectSource::OauthStableId,
        ),
    };
    let text = |name: &str| format!("audb83-{tag}-{name}");
    let list = |name: &str| vec![text(&format!("{name}-2")), text(&format!("{name}-1"))];
    let connection = ConnectionId::new(id.to_owned()).map_err(|_| "connection id")?;
    let plugin = PluginId::new(text("plugin")).map_err(|_| "plugin id")?;
    let base = format!("https://audb83-{tag}.example{port}");
    let allowlist = OutboundAllowlist::new(
        connection.clone(),
        [format!("{base}/one"), format!("{base}/two")],
    )
    .map_err(|_| "allowlist")?;
    let full = fill == Fill::Full;
    Ok(match method {
        ExternalAuthMethod::Oidc => {
            let mut c = OidcConnectionConfig::new();
            if full {
                c = c
                    .with_issuer(text("issuer"))
                    .with_client_id(text("client"))
                    .with_id_token_signing_alg(text("alg"))
                    .with_jwks_uri(text("jwks"))
                    .with_token_endpoint(text("token"))
                    .with_code_challenge_methods(list("challenge"))
                    .with_client_secret_method(send)
                    .with_authorization_endpoint(text("authorize"))
                    .with_redirect_uri(text("redirect"))
                    .with_allowed_scopes(list("scope"));
            }
            ConnectionConfig::oidc(connection, plugin, c, allowlist)
        }
        ExternalAuthMethod::OAuth => {
            let mut c = OAuthConnectionConfig::new();
            if full {
                c = c
                    .with_client_id(text("client"))
                    .with_authorization_endpoint(text("authorize"))
                    .with_token_endpoint(text("token"))
                    .with_userinfo_endpoint(text("userinfo"))
                    .with_code_challenge_methods(list("challenge"))
                    .with_subject_source(source)
                    .with_client_secret_method(send)
                    .with_redirect_uri(text("redirect"))
                    .with_identity_namespace(text("namespace"))
                    .with_allowed_scopes(list("scope"));
            }
            ConnectionConfig::oauth(connection, plugin, c, allowlist)
        }
        ExternalAuthMethod::Saml => {
            let mut c = SamlConnectionConfig::new();
            if full {
                c = c
                    .with_idp_entity_id(text("entity"))
                    .with_idp_verification_key(text("key"))
                    .with_signing_alg(text("alg"))
                    .with_sp_audience(text("audience"))
                    .with_acs_url(text("acs"))
                    .with_authn_context_map(BTreeMap::from([
                        (text("ctx-1"), text("level-1")),
                        (text("ctx-2"), text("level-2")),
                    ]));
            }
            ConnectionConfig::saml(connection, plugin, c)
        }
        _ => return Err("unknown method"),
    })
}

/// 設定を保存の型にする。
fn stored(
    id: &str,
    method: ExternalAuthMethod,
    values: Values,
    fill: Fill,
) -> Result<ExternalRegistration, &'static str> {
    Ok(ExternalRegistration::from_stored(config(
        id, method, values, fill,
    )?))
}

/// 全ての欄を埋めた登録。
fn registration(
    id: String,
    method: ExternalAuthMethod,
) -> Result<ExternalRegistration, &'static str> {
    stored(&id, method, Values::A, Fill::Full)
}

/// 違う欄の名前を返す（無ければ `None`）。値は返さない。
fn first_difference(
    got: &ExternalRegistration,
    want: &ExternalRegistration,
) -> Option<&'static str> {
    macro_rules! compare {
        ($g:expr, $w:expr, $($field:ident),+) => {
            $(if $g.$field() != $w.$field() {
                return Some(stringify!($field));
            })+
        };
    }
    let (g, w) = (got.config(), want.config());
    compare!(g, w, connection_id, plugin_id, method);
    if let (Some(a), Some(b)) = (g.oidc_config(), w.oidc_config()) {
        compare!(
            a,
            b,
            issuer,
            client_id,
            id_token_signing_alg,
            jwks_uri,
            token_endpoint,
            code_challenge_methods,
            client_secret_method,
            authorization_endpoint,
            redirect_uri,
            allowed_scopes
        );
    }
    if let (Some(a), Some(b)) = (g.oauth_config(), w.oauth_config()) {
        compare!(
            a,
            b,
            client_id,
            authorization_endpoint,
            token_endpoint,
            userinfo_endpoint,
            code_challenge_methods,
            subject_source,
            client_secret_method,
            redirect_uri,
            identity_namespace,
            allowed_scopes
        );
    }
    if let (Some(a), Some(b)) = (g.saml_config(), w.saml_config()) {
        compare!(
            a,
            b,
            idp_entity_id,
            idp_verification_key,
            signing_alg,
            sp_audience,
            acs_url,
            authn_context_map
        );
    }
    if g.allowlist() != w.allowlist() {
        return Some("allowlist");
    }
    // 上の一覧に無い欄の違いも落とす。
    (got != want).then_some("content")
}

/// `list` に、`expected` と等しい項目がちょうど 1 件あり、全体の件数が `total` であることを確かめる。
async fn expect_single<S: ExternalStore>(
    store: &S,
    expected: &ExternalRegistration,
    total: usize,
    ctx: &str,
) -> Result<(), String> {
    let listed = store
        .list_connection_registrations()
        .await
        .map_err(|_| format!("{ctx}: list failed"))?;
    let same_id = listed
        .iter()
        .filter(|r| r.connection_id() == expected.connection_id())
        .count();
    if same_id != 1 {
        return Err(format!("{ctx}: entries with the id = {same_id}"));
    }
    if !listed.iter().any(|r| r == expected) {
        return Err(format!("{ctx}: stored content differs from the put value"));
    }
    if listed.len() != total {
        return Err(format!(
            "{ctx}: total entries = {} (want {total})",
            listed.len()
        ));
    }
    Ok(())
}

/// AUDB-83 (2): 同じ ID・同じ内容の再 `put` で、状態の変化 0・重複 0。方式 3 種それぞれで行う。
/// 2 回目の戻り値は `Ok` か「登録済み」だけを許す（行に形の定めが無いため狭めない）。
/// `Retryable`・`Unknown`・ほかの拒否は不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn reput_idempotent<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (i, method) in METHODS.into_iter().enumerate() {
            let reg = registration(format!("audb83-reput-{i}"), method)?;
            store
                .put_connection_registration(&reg)
                .await
                .map_err(|_| format!("method {i}: first put failed"))?;
            match store.put_connection_registration(&reg).await {
                Ok(()) | Err(StoreError::Rejected(Rejection::AlreadyRegistered)) => {}
                Err(_) => return Err(format!("method {i}: second put returned another error")),
            }
            expect_single(store, &reg, i + 1, &format!("method {i}")).await?;
        }
        Ok(())
    })
}

/// AUDB-83 (3): 同じ ID・同じ内容の `put` を 64 本同時に出し、100 回繰り返す。保存はちょうど 1 件。
/// 各結果は `Ok` か「登録済み」だけで、`Ok` は 1 件以上。`Retryable` は上限までやり直した後の結果で見る。
fn concurrent_put<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let reg = registration(format!("audb83-conc-{attempt}"), ExternalAuthMethod::Saml)?;
            let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
                .map(|_| -> StoreFuture<'_> { Box::pin(put_contended(store, &reg)) })
                .collect();
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let dup = results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered))))
                .count();
            if ok == 0 || ok + dup != PARALLEL {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_registered={dup} of {PARALLEL}"
                ));
            }
            expect_single(store, &reg, attempt + 1, &format!("attempt {attempt}")).await?;
        }
        Ok(())
    })
}

/// AUDB-83 の前提（`list` は保存した全件を返す）から導く書き手の読み: 何も保存していなければ `Ok` で空。
/// 期待を狭めない追加の確かめで、どの誤り（`Retryable`・`Unknown` を含む）も不合格にする（AUDB-6）。
fn list_empty<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let listed = store
            .list_connection_registrations()
            .await
            .map_err(|_| "empty store: list failed".to_owned())?;
        if !listed.is_empty() {
            return Err(format!("empty store: entries = {} (want 0)", listed.len()));
        }
        Ok(())
    })
}

/// 登録する件数（`list_all`）。
const LIST_COUNT: usize = 5;

/// AUDB-83 (1) の `list` 側: 異なる ID を `put` した分が、件数と ID の集合で全件返る。順序は比べない。
/// 各 `put` の直後にも件数が 1 ずつ増えることを見る。全項目の一致（E1）は 4/6 の担当で、ここは ID と件数に留める。
fn list_all<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut regs = Vec::with_capacity(LIST_COUNT);
        for i in 0..LIST_COUNT {
            let reg = registration(format!("audb83-list-{i}"), METHODS[i % METHODS.len()])?;
            store
                .put_connection_registration(&reg)
                .await
                .map_err(|_| format!("entry {i}: put failed"))?;
            let n = store
                .list_connection_registrations()
                .await
                .map_err(|_| format!("entry {i}: list failed"))?
                .len();
            if n != i + 1 {
                return Err(format!("entry {i}: total entries = {n} (want {})", i + 1));
            }
            regs.push(reg);
        }
        let listed = store
            .list_connection_registrations()
            .await
            .map_err(|_| "final: list failed".to_owned())?;
        if listed.len() != regs.len() {
            return Err(format!(
                "final: total entries = {} (want {})",
                listed.len(),
                regs.len()
            ));
        }
        for (i, reg) in regs.iter().enumerate() {
            let n = listed
                .iter()
                .filter(|r| r.connection_id() == reg.connection_id())
                .count();
            if n != 1 {
                return Err(format!("final: entries with id {i} = {n} (want 1)"));
            }
        }
        if listed
            .iter()
            .any(|r| !regs.iter().any(|g| g.connection_id() == r.connection_id()))
        {
            return Err("final: an entry that was not put".to_owned());
        }
        Ok(())
    })
}

/// 往復の組。方式ごとに、省ける欄を全部埋めた 2 件と全部省いた 1 件。`prefix` で ID を分ける。
fn sample_set(prefix: &str) -> Result<Vec<ExternalRegistration>, &'static str> {
    let shapes = [
        ("full-a", Values::A, Fill::Full),
        ("full-b", Values::B, Fill::Full),
        ("omitted", Values::A, Fill::Omitted),
    ];
    let mut out = Vec::new();
    for (i, method) in METHODS.into_iter().enumerate() {
        for (name, values, fill) in shapes {
            out.push(stored(
                &format!("{prefix}-{i}-{name}"),
                method,
                values,
                fill,
            )?);
        }
    }
    Ok(out)
}

/// `list` の結果が `want` と集合として一致することを確かめる（順序は比べない）。値は出さず、欄の名前と番号だけを報告する。
fn check_same_set(
    listed: &[ExternalRegistration],
    want: &[ExternalRegistration],
    ctx: &str,
) -> Result<(), String> {
    if listed.len() != want.len() {
        return Err(format!(
            "{ctx}: total entries = {} (want {})",
            listed.len(),
            want.len()
        ));
    }
    for (i, w) in want.iter().enumerate() {
        let same: Vec<_> = listed
            .iter()
            .filter(|r| r.connection_id() == w.connection_id())
            .collect();
        let [got] = same.as_slice() else {
            return Err(format!(
                "{ctx}: entries with id {i} = {} (want 1)",
                same.len()
            ));
        };
        if let Some(field) = first_difference(got, w) {
            return Err(format!("{ctx}: entry {i}: {field} differs"));
        }
    }
    if listed
        .iter()
        .any(|r| !want.iter().any(|w| w.connection_id() == r.connection_id()))
    {
        return Err(format!("{ctx}: an entry that was not put"));
    }
    Ok(())
}

/// AUDB-83 (1): 方式 3 種（省ける欄の有無を含む組）を `put` し、`list` で全項目が一致する。順序は比べない。
/// 読み出しが状態を変えないことも、`list` をもう 1 回呼んで確かめる。
fn roundtrip<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let want = sample_set("audb83-rt")?;
        for (i, reg) in want.iter().enumerate() {
            store
                .put_connection_registration(reg)
                .await
                .map_err(|_| format!("entry {i}: put failed"))?;
        }
        for pass in ["first list", "second list"] {
            let listed = store
                .list_connection_registrations()
                .await
                .map_err(|_| format!("{pass}: list failed"))?;
            check_same_set(&listed, &want, pass)?;
        }
        Ok(())
    })
}

/// 全ての `eyJ` の出現位置から JWT の 3 区切りの形を探す（先頭の短い `eyJ` で打ち切らない）。
fn has_jwt_shape(text: &str) -> bool {
    let seg = |s: &str| {
        s.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count()
    };
    text.match_indices("eyJ").any(|(a, _)| {
        let rest = &text[a + 3..];
        let n1 = seg(rest);
        if n1 < 8 {
            return false;
        }
        match rest[n1..].strip_prefix(".eyJ") {
            Some(b) => seg(b) >= 8 && b[seg(b)..].starts_with('.'),
            None => false,
        }
    })
}

/// 秘密値の形の走査（AUDB-83 (5) の `list` の出力での言い換え）。形は書き手の読み。値・長さは報告しない。
fn secret_form(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("client_secret") {
        return Some("client_secret word");
    }
    if text.contains("PRIVATE KEY") {
        return Some("private key header");
    }
    if text.contains("\"d\"") && text.contains(':') {
        return Some("jwk private member");
    }
    if has_jwt_shape(text) {
        return Some("jwt shape");
    }
    None
}

/// 登録が持つ文字列の全部。
fn entry_texts(r: &ExternalRegistration) -> Vec<String> {
    let c = r.config();
    let mut single: Vec<Option<&str>> = vec![
        Some(c.connection_id().as_str()),
        Some(c.plugin_id().as_str()),
    ];
    let mut many: Vec<String> = Vec::new();
    if let Some(s) = c.oidc_config() {
        single.extend([
            s.issuer(),
            s.client_id(),
            s.id_token_signing_alg(),
            s.jwks_uri(),
            s.token_endpoint(),
            s.authorization_endpoint(),
            s.redirect_uri(),
        ]);
        many.extend_from_slice(s.code_challenge_methods());
        many.extend_from_slice(s.allowed_scopes());
    }
    if let Some(s) = c.oauth_config() {
        single.extend([
            s.client_id(),
            s.authorization_endpoint(),
            s.token_endpoint(),
            s.userinfo_endpoint(),
            s.redirect_uri(),
            s.identity_namespace(),
        ]);
        many.extend_from_slice(s.code_challenge_methods());
        many.extend_from_slice(s.allowed_scopes());
    }
    if let Some(s) = c.saml_config() {
        single.extend([
            s.idp_entity_id(),
            s.idp_verification_key(),
            s.signing_alg(),
            s.sp_audience(),
            s.acs_url(),
        ]);
        for (k, v) in s.authn_context_map() {
            many.push(k.clone());
            many.push(v.clone());
        }
    }
    if let Some(list) = c.allowlist() {
        many.push(list.connection_id().as_str().to_owned());
        many.extend(list.destination_urls());
    }
    many.extend(single.into_iter().flatten().map(str::to_owned));
    many
}

/// AUDB-83 (5) の言い換え: 保存した登録の `list` の出力を秘密値の形で走査し、一致 0。
/// 保存の全体（行・ログ・ダンプ）の走査は組込み先の試験の担当で、ここはその充足を主張しない。
fn no_secret_form<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let regs = sample_set("audb83-ns")?;
        for (i, reg) in regs.iter().enumerate() {
            store
                .put_connection_registration(reg)
                .await
                .map_err(|_| format!("entry {i}: put failed"))?;
        }
        let listed = store
            .list_connection_registrations()
            .await
            .map_err(|_| "list failed".to_owned())?;
        for (i, r) in listed.iter().enumerate() {
            for t in entry_texts(r) {
                if let Some(form) = secret_form(&t) {
                    return Err(format!("secret form: {form} in entry {i}"));
                }
            }
        }
        // AUDB-6: 欠けた一覧は走査が空振りするので、件数の不一致を失敗にする。
        if listed.len() != regs.len() {
            return Err(format!(
                "list count mismatch: expected {}, got {}",
                regs.len(),
                listed.len()
            ));
        }
        Ok(())
    })
}

/// 同じ ID で内容が違う `put` は、全体を置き換える（`D-2026-12-29-2` の (3)(c)）。2 回目の戻り値は `Ok` だけを許す。
/// 全欄が違う組・省ける欄を省く向き・埋める向き・方式の違う組を流し、古い値が 1 欄も残らないことを見る。
fn replace<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        use ExternalAuthMethod::{OAuth, Oidc, Saml};
        use Fill::{Full, Omitted};
        let pairs = [
            (Oidc, Full, Oidc, Full),
            (OAuth, Full, OAuth, Full),
            (Saml, Full, Saml, Full),
            (Oidc, Full, Oidc, Omitted),
            (OAuth, Full, OAuth, Omitted),
            (Saml, Full, Saml, Omitted),
            (Oidc, Omitted, Oidc, Full),
            (OAuth, Omitted, OAuth, Full),
            (Saml, Omitted, Saml, Full),
            (Oidc, Full, OAuth, Full),
            (OAuth, Full, Saml, Full),
            (Saml, Full, Oidc, Full),
        ];
        let mut want = Vec::with_capacity(pairs.len());
        for (i, (from, from_fill, to, to_fill)) in pairs.into_iter().enumerate() {
            let id = format!("audb83-8f-{i}");
            let old = stored(&id, from, Values::A, from_fill)?;
            let new = stored(&id, to, Values::B, to_fill)?;
            store
                .put_connection_registration(&old)
                .await
                .map_err(|_| format!("pair {i}: first put failed"))?;
            store
                .put_connection_registration(&new)
                .await
                .map_err(|_| format!("pair {i}: replacing put failed"))?;
            want.push(new);
            let listed = store
                .list_connection_registrations()
                .await
                .map_err(|_| format!("pair {i}: list failed"))?;
            check_same_set(&listed, &want, &format!("pair {i}"))?;
        }
        Ok(())
    })
}

/// `put` の結果として受けるもの。同じ内容が続けて確定する順では、後の `put` が「登録済み」でよい（`reput-idempotent` と
/// 同じ）。置き換えを拒否する保存先は、残った内容の確かめで落ちる。
fn accepted(result: &Result<(), StoreError>) -> bool {
    matches!(
        result,
        Ok(()) | Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    )
}

/// 競り負けの `Retryable` だけを上限つきでやり直す `put`。
async fn put_contended<S: ExternalStore>(
    store: &S,
    registration: &ExternalRegistration,
) -> Result<(), StoreError> {
    save_retrying_up_to(CONTENDED_RETRIES, || {
        store.put_connection_registration(registration)
    })
    .await
}

/// `list` の `Retryable` だけを上限つきでやり直す（保存の [`put_contended`] と同じ考え方）。
async fn list_retrying<S: ExternalStore>(
    store: &S,
) -> Result<Vec<ExternalRegistration>, StoreError> {
    for _ in 0..CONTENDED_RETRIES {
        match store.list_connection_registrations().await {
            Err(StoreError::Retryable) => yield_once().await,
            other => return other,
        }
    }
    store.list_connection_registrations().await
}

/// 同じ ID への違う内容の `put` を同時に出す。残るのは出した新しい内容のどちらか 1 つの全体。置き換えの間に読めるのも、
/// 前の全体か新しい全体だけ（`D-2026-12-29-2` の (3)(c)）。出す順は 2 つの内容を 2 本ずつ交互にする。
fn concurrent_replace<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let id = format!("audb83-9f-{attempt}");
            let method = METHODS[attempt % METHODS.len()];
            let old = stored(&id, method, Values::A, Fill::Full)?;
            let first = stored(&id, method, Values::B, Fill::Full)?;
            let second = stored(&id, method, Values::A, Fill::Omitted)?;
            store
                .put_connection_registration(&old)
                .await
                .map_err(|_| format!("attempt {attempt}: seed put failed"))?;
            let torn = AtomicUsize::new(0);
            let whole = [&old, &first, &second];
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL * 2);
            for i in 0..PARALLEL {
                let next = if (i / 2) % 2 == 0 { &first } else { &second };
                futs.push(Box::pin(put_contended(store, next)));
                let (torn, target) = (&torn, &old);
                futs.push(Box::pin(async move {
                    let listed = list_retrying(store).await?;
                    let mut same_id = listed
                        .iter()
                        .filter(|r| r.connection_id() == target.connection_id());
                    let ok = matches!(
                        (same_id.next(), same_id.next()),
                        (Some(got), None) if whole.contains(&got)
                    );
                    if !ok {
                        torn.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(())
                }));
            }
            let failed = join_all(futs).await.iter().filter(|r| !accepted(r)).count();
            if failed != 0 {
                return Err(format!("attempt {attempt}: failed calls = {failed}"));
            }
            let torn = torn.load(Ordering::SeqCst);
            if torn != 0 {
                return Err(format!(
                    "attempt {attempt}: reads that saw neither whole content = {torn}"
                ));
            }
            let listed = list_retrying(store)
                .await
                .map_err(|_| format!("attempt {attempt}: list failed"))?;
            let kept = listed
                .iter()
                .filter(|r| r.connection_id() == old.connection_id())
                .collect::<Vec<_>>();
            if !matches!(kept.as_slice(), [got] if **got == first || **got == second) {
                return Err(format!(
                    "attempt {attempt}: the kept entry is not one of the new contents"
                ));
            }
            if listed.len() != attempt + 1 {
                return Err(format!(
                    "attempt {attempt}: total entries = {}",
                    listed.len()
                ));
            }
        }
        all_different_puts(store).await
    })
}

/// 全部違う内容の `put` を同時に出す回数。
const DIFFERENT_ATTEMPTS: usize = 10;

/// 同じ ID への全部違う内容の `put` は、どれも「登録済み」にならず `Ok`（競り負けは `Retryable` でやり直す）。
/// 書かずに「登録済み」を返す保存先は、呼び出し側には保存できたと区別できないので落とす。残るのは出した 1 つの全体。
async fn all_different_puts<S: ExternalStore>(store: &S) -> Result<(), String> {
    let before = list_retrying(store)
        .await
        .map_err(|_| "different: list failed".to_owned())?
        .len();
    for attempt in 0..DIFFERENT_ATTEMPTS {
        let id = format!("audb83-9f-different-{attempt}");
        let method = METHODS[attempt % METHODS.len()];
        let seed = stored(&id, method, Values::A, Fill::Full)?;
        store
            .put_connection_registration(&seed)
            .await
            .map_err(|_| format!("different {attempt}: seed put failed"))?;
        let next = (0..PARALLEL)
            .map(|n| numbered(&id, method, n))
            .collect::<Result<Vec<_>, _>>()?;
        let futs: Vec<StoreFuture<'_>> = next
            .iter()
            .map(|reg| -> StoreFuture<'_> { Box::pin(put_contended(store, reg)) })
            .collect();
        let failed = join_all(futs).await.iter().filter(|r| r.is_err()).count();
        if failed != 0 {
            return Err(format!("different {attempt}: puts not saved = {failed}"));
        }
        let listed = list_retrying(store)
            .await
            .map_err(|_| format!("different {attempt}: list failed"))?;
        let kept = listed
            .iter()
            .filter(|r| r.connection_id() == seed.connection_id())
            .collect::<Vec<_>>();
        if !matches!(kept.as_slice(), [got] if next.contains(got)) {
            return Err(format!(
                "different {attempt}: the kept entry is not one of the new contents"
            ));
        }
        if listed.len() != before + attempt + 1 {
            return Err(format!(
                "different {attempt}: total entries = {}",
                listed.len()
            ));
        }
    }
    Ok(())
}

/// `n` ごとに 1 欄の値が違う設定。
fn numbered(
    id: &str,
    method: ExternalAuthMethod,
    n: usize,
) -> Result<ExternalRegistration, &'static str> {
    let connection = ConnectionId::new(id.to_owned()).map_err(|_| "connection id")?;
    let plugin = PluginId::new(format!("audb83-plugin-{n}")).map_err(|_| "plugin id")?;
    let base = stored(id, method, Values::B, Fill::Full)?.into_config();
    let list = base.allowlist().cloned();
    let config = match (base.oidc_config(), base.oauth_config(), base.saml_config()) {
        (Some(c), ..) => {
            ConnectionConfig::oidc(connection, plugin, c.clone(), list.ok_or("allowlist")?)
        }
        (_, Some(c), _) => {
            ConnectionConfig::oauth(connection, plugin, c.clone(), list.ok_or("allowlist")?)
        }
        (_, _, Some(c)) => ConnectionConfig::saml(connection, plugin, c.clone()),
        _ => return Err("unknown method"),
    };
    Ok(ExternalRegistration::from_stored(config))
}

/// 1 欄の値の選び。`Base` が元の値で、ほかは `Base` と違う。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pick {
    Base,
    /// 文字列・列挙は別の値、並び・対応表・宛先は 1 件増やす。
    Other,
    /// 並び・対応表・宛先を 1 件減らす。
    Shrunk,
    /// 対応表の値か宛先の 1 件を、件数を変えずに変える。
    Changed,
    /// 省ける欄を省く（並びと対応表は空）。
    Omitted,
    /// 並びの順だけを変える。
    Reordered,
    /// `Base` と大文字小文字だけが違う。
    Cased,
    /// `Base` と末尾の空白だけが違う。
    Spaced,
    /// 長い値。`LongA` と `LongB` は末尾の 1 文字だけが違う。
    LongA,
    LongB,
}

/// 欄の形。作る組の集合を決める。大文字小文字・末尾の空白・長さの組は、登録の検査を通る値になる欄だけに当てる。
#[derive(Clone, Copy)]
enum Kind {
    /// 値の集合が決まっている欄（署名方式・送り方・出所）、形が小文字と 128 バイトまでの欄（名前空間）、登録できない
    /// SAML の欄。
    Scalar,
    /// URL の欄。末尾の空白は通らない。
    Url,
    /// 空でなければ通る欄（`client_id`）。
    Free,
    /// scope と PKCE の方式の並び。要素の末尾の空白は通らない。
    List,
    Map,
    Plugin,
    Allowlist,
}

impl Kind {
    /// （前の値, 後の値）の組。
    fn changes(self) -> Vec<(Pick, Pick)> {
        use Pick::{Base, Cased, Changed, LongA, LongB, Omitted, Other, Reordered, Shrunk, Spaced};
        let scalar = [(Base, Other), (Base, Omitted), (Omitted, Base)];
        let list = [
            (Base, Other),
            (Base, Shrunk),
            (Base, Omitted),
            (Omitted, Base),
        ];
        let long = (LongA, LongB);
        match self {
            Self::Scalar => scalar.to_vec(),
            Self::Url => [&scalar[..], &[(Base, Cased), long]].concat(),
            Self::Free => [&scalar[..], &[(Base, Cased), (Base, Spaced), long]].concat(),
            Self::List => [
                &list[..],
                &[(Base, Changed), (Base, Reordered), (Base, Cased), long],
            ]
            .concat(),
            Self::Map => [&list[..], &[(Base, Changed)]].concat(),
            Self::Plugin => vec![(Base, Other), (Base, Cased), (Base, Spaced), long],
            Self::Allowlist => vec![
                (Base, Other),
                (Base, Shrunk),
                (Base, Changed),
                (Base, Cased),
                long,
            ],
        }
    }
}

/// 長い値の伸ばす分（登録の検査の URL の上限の内側）。
const LONG: usize = 8000;

// 欄の一覧は core の構造体の欄と 1 対 1（この module の試験が名前を照らす）。接続 ID は組の鍵なので変えない。
const OIDC_FIELDS: &[(&str, Kind)] = &[
    ("issuer", Kind::Url),
    ("client_id", Kind::Free),
    ("id_token_signing_alg", Kind::Scalar),
    ("jwks_uri", Kind::Url),
    ("token_endpoint", Kind::Url),
    ("code_challenge_methods", Kind::List),
    ("client_secret_method", Kind::Scalar),
    ("authorization_endpoint", Kind::Url),
    ("redirect_uri", Kind::Url),
    ("allowed_scopes", Kind::List),
];
const OAUTH_FIELDS: &[(&str, Kind)] = &[
    ("client_id", Kind::Free),
    ("authorization_endpoint", Kind::Url),
    ("token_endpoint", Kind::Url),
    ("userinfo_endpoint", Kind::Url),
    ("code_challenge_methods", Kind::List),
    ("subject_source", Kind::Scalar),
    ("client_secret_method", Kind::Scalar),
    ("redirect_uri", Kind::Url),
    ("identity_namespace", Kind::Scalar),
    ("allowed_scopes", Kind::List),
];
const SAML_FIELDS: &[(&str, Kind)] = &[
    ("idp_entity_id", Kind::Scalar),
    ("idp_verification_key", Kind::Scalar),
    ("signing_alg", Kind::Scalar),
    ("sp_audience", Kind::Scalar),
    ("acs_url", Kind::Scalar),
    ("authn_context_map", Kind::Map),
];

/// その方式の 1 欄ずつの組（欄の名前, 前の値, 後の値）。
fn field_changes(method: ExternalAuthMethod) -> Vec<(&'static str, Pick, Pick)> {
    let (fields, allowlist) = match method {
        ExternalAuthMethod::Oidc => (OIDC_FIELDS, true),
        ExternalAuthMethod::OAuth => (OAUTH_FIELDS, true),
        _ => (SAML_FIELDS, false),
    };
    let plugin = match method {
        ExternalAuthMethod::Saml => Kind::Scalar,
        _ => Kind::Plugin,
    };
    let common = [("plugin_id", plugin)];
    let list = allowlist.then_some(("allowlist", Kind::Allowlist));
    let changes = common
        .iter()
        .chain(fields)
        .chain(list.iter())
        .flat_map(|(name, kind)| {
            kind.changes()
                .into_iter()
                .map(move |(from, to)| (*name, from, to))
        });
    // Plugin の ID は省けない。
    changes
        .filter(|(name, from, to)| *name != "plugin_id" || ![*from, *to].contains(&Pick::Omitted))
        .collect()
}

/// `field` だけを `pick` にし、ほかの欄は元の値にした設定。
fn varied(
    id: &str,
    method: ExternalAuthMethod,
    field: &str,
    pick: Pick,
) -> Result<ExternalRegistration, &'static str> {
    let of = |name: &str| if name == field { pick } else { Pick::Base };
    let long = |pick: Pick| {
        let last = if pick == Pick::LongA { "a" } else { "b" };
        format!("{}{last}", "x".repeat(LONG))
    };
    let text = |name: &str| {
        let pick = of(name);
        let base = format!("audb83-base-{name}");
        Some(match pick {
            Pick::Base => base,
            Pick::Omitted => return None,
            Pick::Cased => format!("audb83-BASE-{name}"),
            Pick::Spaced => format!("{base} "),
            Pick::LongA | Pick::LongB => format!("{base}-{}", long(pick)),
            _ => format!("audb83-other-{name}"),
        })
    };
    let list = |name: &str| {
        let item = |n: u8| format!("audb83-{name}-{n}");
        let pick = of(name);
        match pick {
            Pick::Omitted => Vec::new(),
            Pick::Shrunk => vec![item(2)],
            Pick::Other => vec![item(2), item(1), item(3)],
            Pick::Changed => vec![item(2), item(9)],
            Pick::Reordered => vec![item(1), item(2)],
            Pick::Cased => vec![item(2), item(1).to_uppercase()],
            Pick::LongA | Pick::LongB => vec![item(2), long(pick)],
            _ => vec![item(2), item(1)],
        }
    };
    let send = match of("client_secret_method") {
        Pick::Base => Some(ClientSecretMethod::ClientSecretBasic),
        Pick::Omitted => None,
        _ => Some(ClientSecretMethod::ClientSecretPost),
    };
    let source = match of("subject_source") {
        Pick::Base => Some(SubjectSource::OidcSub),
        Pick::Omitted => None,
        _ => Some(SubjectSource::OauthStableId),
    };
    // 未設定の欄は設定しない。
    fn set<C>(config: C, value: Option<String>, with: fn(C, String) -> C) -> C {
        match value {
            Some(v) => with(config, v),
            None => config,
        }
    }
    let connection = ConnectionId::new(id.to_owned()).map_err(|_| "connection id")?;
    let plugin = PluginId::new(text("plugin_id").ok_or("plugin id")?).map_err(|_| "plugin id")?;
    let url = |path: &str| format!("https://audb83-f7.example/{path}");
    let destinations = match of("allowlist") {
        Pick::Other => vec![url("one"), url("two"), url("three")],
        Pick::Shrunk => vec![url("one")],
        Pick::Changed => vec![url("one"), url("three")],
        Pick::Cased => vec![url("one"), url("TWO")],
        pick @ (Pick::LongA | Pick::LongB) => vec![url("one"), url(&long(pick))],
        _ => vec![url("one"), url("two")],
    };
    let allowlist =
        OutboundAllowlist::new(connection.clone(), destinations).map_err(|_| "allowlist")?;
    let config = match method {
        ExternalAuthMethod::Oidc => {
            let mut c = OidcConnectionConfig::new()
                .with_code_challenge_methods(list("code_challenge_methods"))
                .with_allowed_scopes(list("allowed_scopes"));
            c = set(c, text("issuer"), |c, v| c.with_issuer(v));
            c = set(c, text("client_id"), |c, v| c.with_client_id(v));
            c = set(c, text("id_token_signing_alg"), |c, v| {
                c.with_id_token_signing_alg(v)
            });
            c = set(c, text("jwks_uri"), |c, v| c.with_jwks_uri(v));
            c = set(c, text("token_endpoint"), |c, v| c.with_token_endpoint(v));
            c = set(c, text("authorization_endpoint"), |c, v| {
                c.with_authorization_endpoint(v)
            });
            c = set(c, text("redirect_uri"), |c, v| c.with_redirect_uri(v));
            if let Some(send) = send {
                c = c.with_client_secret_method(send);
            }
            ConnectionConfig::oidc(connection, plugin, c, allowlist)
        }
        ExternalAuthMethod::OAuth => {
            let mut c = OAuthConnectionConfig::new()
                .with_code_challenge_methods(list("code_challenge_methods"))
                .with_allowed_scopes(list("allowed_scopes"));
            c = set(c, text("client_id"), |c, v| c.with_client_id(v));
            c = set(c, text("authorization_endpoint"), |c, v| {
                c.with_authorization_endpoint(v)
            });
            c = set(c, text("token_endpoint"), |c, v| c.with_token_endpoint(v));
            c = set(c, text("userinfo_endpoint"), |c, v| {
                c.with_userinfo_endpoint(v)
            });
            c = set(c, text("redirect_uri"), |c, v| c.with_redirect_uri(v));
            c = set(c, text("identity_namespace"), |c, v| {
                c.with_identity_namespace(v)
            });
            if let Some(send) = send {
                c = c.with_client_secret_method(send);
            }
            if let Some(source) = source {
                c = c.with_subject_source(source);
            }
            ConnectionConfig::oauth(connection, plugin, c, allowlist)
        }
        ExternalAuthMethod::Saml => {
            let mut c = SamlConnectionConfig::new();
            c = set(c, text("idp_entity_id"), |c, v| c.with_idp_entity_id(v));
            c = set(c, text("idp_verification_key"), |c, v| {
                c.with_idp_verification_key(v)
            });
            c = set(c, text("signing_alg"), |c, v| c.with_signing_alg(v));
            c = set(c, text("sp_audience"), |c, v| c.with_sp_audience(v));
            c = set(c, text("acs_url"), |c, v| c.with_acs_url(v));
            let entry = |n: u8, level: &str| (format!("audb83-ctx-{n}"), format!("audb83-{level}"));
            let map = match of("authn_context_map") {
                Pick::Omitted => vec![],
                Pick::Shrunk => vec![entry(1, "level-1")],
                Pick::Other => vec![
                    entry(1, "level-1"),
                    entry(2, "level-2"),
                    entry(3, "level-3"),
                ],
                Pick::Changed => vec![entry(1, "level-1"), entry(2, "level-9")],
                _ => vec![entry(1, "level-1"), entry(2, "level-2")],
            };
            ConnectionConfig::saml(
                connection,
                plugin,
                c.with_authn_context_map(map.into_iter().collect()),
            )
        }
        _ => return Err("unknown method"),
    };
    Ok(ExternalRegistration::from_stored(config))
}

/// 長い ID（接続 ID・Plugin の ID）の `put`。受け付けたら `true`。
///
/// ID の長さに上限を置くかは未決（#8247）なので、`may_refuse` のときは `Retryable` と「登録済み」以外の誤りで拒否してよい。そのときは
/// 一覧が直前と変わらないことを確かめて `false` を返す。`Ok` を返した内容は、呼び出し側が完全一致で確かめる。
async fn put_or_refuse<S: ExternalStore>(
    store: &S,
    registration: &ExternalRegistration,
    may_refuse: bool,
    ctx: &str,
) -> Result<bool, String> {
    let before = store
        .list_connection_registrations()
        .await
        .map_err(|_| format!("{ctx}: list failed"))?;
    match store.put_connection_registration(registration).await {
        Ok(()) => Ok(true),
        // 「登録済み」は保存できたと取り違えうるので、拒否に使わせない。
        Err(StoreError::Retryable | StoreError::Rejected(Rejection::AlreadyRegistered)) => {
            Err(format!("{ctx}: put failed"))
        }
        Err(_) if may_refuse => {
            let after = store
                .list_connection_registrations()
                .await
                .map_err(|_| format!("{ctx}: list failed"))?;
            check_same_set(&after, &before, &format!("{ctx}: refused put"))?;
            Ok(false)
        }
        Err(_) => Err(format!("{ctx}: put failed")),
    }
}

/// 同じ ID で 1 欄だけが違う内容の `put` も、全体を置き換える。続けて元の内容へ戻す `put` も置き換える
/// （`D-2026-12-29-2` の (3)(c)。一部の欄だけの比較や、前に見た内容の除去で捨てない）。
fn replace_field<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut want: Vec<ExternalRegistration> = Vec::new();
        for method in METHODS {
            for (field, from, to) in field_changes(method) {
                let n = want.len();
                let ctx = format!("pair {n} ({field} {from:?} to {to:?})");
                let id = format!("audb83-f7-{n}");
                let old = varied(&id, method, field, from)?;
                let new = varied(&id, method, field, to)?;
                // 長い Plugin の ID だけは拒否してよい。最初を受け付けたら、同じ長さの後の 2 回も受け付ける。
                let long_plugin = field == "plugin_id" && from == Pick::LongA;
                let mut refused = false;
                for (step, next) in [("first", &old), ("change", &new), ("revert", &old)] {
                    let at = format!("{ctx}: {step}");
                    if long_plugin {
                        let may_refuse = step == "first" || refused;
                        if !put_or_refuse(store, next, may_refuse, &at).await? {
                            refused = true;
                            continue;
                        }
                    } else {
                        store
                            .put_connection_registration(next)
                            .await
                            .map_err(|_| format!("{ctx}: {step} put failed"))?;
                    }
                    expect_single(store, next, n + 1, &at).await?;
                }
                // 長い値を残すと、以後の `list` が毎回その全部を運んで試験が遅くなるので、短い値へ置き換えて残す。
                if from == Pick::LongA {
                    let short = varied(&id, method, field, Pick::Base)?;
                    store
                        .put_connection_registration(&short)
                        .await
                        .map_err(|_| format!("{ctx}: shorten put failed"))?;
                    expect_single(store, &short, n + 1, &format!("{ctx}: shorten")).await?;
                    want.push(short);
                } else {
                    want.push(old);
                }
            }
        }
        let listed = store
            .list_connection_registrations()
            .await
            .map_err(|_| "final: list failed".to_owned())?;
        check_same_set(&listed, &want, "final")
    })
}

/// これより長い接続 ID は、長さの上限が未決（#8247）なので、書かずに拒否してよい。
const LONG_ID: usize = 100;

/// 見た目の近い ID は別の接続（ID は完全一致。`IDLK-1` の鍵の 1 つ）。片方の置き換えで、他方は変わらない。
fn similar_ids<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let long = format!("audb83-f8-{}", "x".repeat(200));
        let longer = format!("audb83-f8-{}", "y".repeat(1000));
        let pairs = [
            ["audb83-f8-case".to_owned(), "audb83-f8-CASE".to_owned()],
            ["audb83-f8-tail".to_owned(), "audb83-f8-tail ".to_owned()],
            ["audb83-f8-head".to_owned(), " audb83-f8-head".to_owned()],
            [
                "audb83-f8-\u{e9}".to_owned(),
                "audb83-f8-e\u{301}".to_owned(),
            ],
            [format!("{long}1"), format!("{long}2")],
            [format!("{longer}1"), format!("{longer}2")],
            // ID を `LIKE` の形として引く保存先は、後の ID の `_`・`%` が前の ID に当たる。
            ["audb83-f8-abc".to_owned(), "audb83-f8-a_c".to_owned()],
            ["audb83-f8-pXYZ".to_owned(), "audb83-f8-p%".to_owned()],
        ];
        let ids: Vec<String> = pairs.into_iter().flatten().collect();
        // 長い接続 ID は拒否してよい。拒否された ID は `None` のままで、一覧に現れない。
        let mut want: Vec<Option<ExternalRegistration>> = vec![None; ids.len()];
        let kept = |want: &[Option<ExternalRegistration>]| {
            want.iter().flatten().cloned().collect::<Vec<_>>()
        };
        for (values, phase) in [(Values::A, "insert"), (Values::B, "replace")] {
            for (i, id) in ids.iter().enumerate() {
                let next = stored(id, METHODS[i % METHODS.len()], values, Fill::Full)?;
                let at = format!("{phase} {i}");
                let accepted = if id.len() > LONG_ID {
                    // 一度受け付けた ID の置き換えは拒否できない。
                    put_or_refuse(store, &next, want[i].is_none(), &at).await?
                } else {
                    store
                        .put_connection_registration(&next)
                        .await
                        .map_err(|_| format!("{at}: put failed"))?;
                    true
                };
                if accepted {
                    want[i] = Some(next);
                }
                let listed = store
                    .list_connection_registrations()
                    .await
                    .map_err(|_| format!("{at}: list failed"))?;
                check_same_set(&listed, &kept(&want), &at)?;
            }
        }
        Ok(())
    })
}

/// 違う ID を同時に出す回数と、1 回の本数。
const DISTINCT_ROUNDS: usize = 20;
const DISTINCT_IDS: usize = 8;

/// 違う ID の `put` を同時に出す（新規の追加と、既存の置き換え）。どれも消えず、古い内容へ戻らない。
fn concurrent_distinct<S: ExternalStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut want: Vec<ExternalRegistration> = Vec::new();
        for round in 0..DISTINCT_ROUNDS {
            let start = want.len();
            for (phase, values) in [("insert", Values::A), ("replace", Values::B)] {
                let mut next = Vec::with_capacity(DISTINCT_IDS);
                for i in 0..DISTINCT_IDS {
                    next.push(stored(
                        &format!("audb83-f9-{round}-{i}"),
                        METHODS[i % METHODS.len()],
                        values,
                        Fill::Full,
                    )?);
                }
                let futs: Vec<StoreFuture<'_>> = next
                    .iter()
                    .map(|reg| -> StoreFuture<'_> { Box::pin(put_contended(store, reg)) })
                    .collect();
                // 同じ内容の `put` は混じらないので、「登録済み」は受けない。
                let failed = join_all(futs).await.iter().filter(|r| r.is_err()).count();
                if failed != 0 {
                    return Err(format!("round {round} {phase}: failed calls = {failed}"));
                }
                want.truncate(start);
                want.extend(next);
                let listed = list_retrying(store)
                    .await
                    .map_err(|_| format!("round {round} {phase}: list failed"))?;
                check_same_set(&listed, &want, &format!("round {round} {phase}"))?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Kind, METHODS, OAUTH_FIELDS, OIDC_FIELDS, SAML_FIELDS, field_changes, secret_form, varied,
    };

    /// core の構造体の欄の名前。
    fn declared(source: &str, head: &str) -> Vec<String> {
        let body = &source[source.find(head).expect("struct") + head.len()..];
        body[..body.find("\n}").expect("end")]
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
            .map(|l| {
                let name = l.split_once(':').expect("field").0;
                name.trim_start_matches("pub(crate) ").to_owned()
            })
            .collect()
    }

    fn names(fields: &[(&str, Kind)]) -> Vec<String> {
        fields.iter().map(|(n, _)| (*n).to_owned()).collect()
    }

    /// core に欄を足したら、`replace-field` の欄の一覧に足すまで落ちる。
    #[test]
    fn field_lists_cover_every_declared_field() {
        macro_rules! source {
            ($file:literal) => {
                include_str!(concat!("../../../core/src/", $file))
            };
        }
        assert_eq!(
            declared(
                source!("external_login/oidc_connection_check.rs"),
                "pub struct OidcConnectionConfig {"
            ),
            names(OIDC_FIELDS)
        );
        assert_eq!(
            declared(
                source!("external_login/oauth_connection_check.rs"),
                "pub struct OAuthConnectionConfig {"
            ),
            names(OAUTH_FIELDS)
        );
        assert_eq!(
            declared(
                source!("external_login/saml_connection_check.rs"),
                "pub struct SamlConnectionConfig {"
            ),
            names(SAML_FIELDS)
        );
        // 接続 ID は組の鍵、`method` は方式の違う組（`replace`）、許可リストは `allowlist` の組で見る。
        assert_eq!(
            declared(
                source!("external_login/connection_validate.rs"),
                "pub struct ConnectionConfig {"
            ),
            ["connection_id", "plugin_id", "method"]
        );
        // 許可リストの接続 ID は、検査を通る設定では設定の接続 ID と同じなので変えない。
        assert_eq!(
            declared(
                source!("outbound_http/allowlist.rs"),
                "pub struct OutboundAllowlist {"
            ),
            ["connection_id", "destinations"]
        );
    }

    #[test]
    fn every_change_differs_in_exactly_the_named_field() {
        for method in METHODS {
            for (field, from, to) in field_changes(method) {
                let old = varied("c", method, field, from).expect("old");
                let new = varied("c", method, field, to).expect("new");
                assert!(old != new, "{field} {from:?} {to:?}");
                assert_eq!(
                    super::first_difference(&old, &new),
                    Some(field),
                    "{field} {from:?} {to:?}"
                );
            }
        }
    }

    #[test]
    fn marker_strings_pass() {
        assert_eq!(secret_form("audb83-ctx-a"), None);
        assert_eq!(secret_form("audb83-lv-b2"), None);
    }

    #[test]
    fn each_form_is_detected() {
        let seg = "A".repeat(10);
        let jwt = format!("eyJ{seg}.eyJ{seg}.{seg}");
        assert_eq!(secret_form(&jwt), Some("jwt shape"));
        let jwk = format!("{{\"{}\":\"{}\"}}", "d", "x".repeat(20));
        assert_eq!(secret_form(&jwk), Some("jwk private member"));
        let pem = format!("-----{} RSA {}-----", "X", "PRIVATE KEY");
        assert_eq!(secret_form(&pem), Some("private key header"));
        assert_eq!(secret_form("My_Client_Secret"), Some("client_secret word"));
    }

    #[test]
    fn jwt_after_a_short_eyj_prefix_is_detected() {
        let seg = "A".repeat(10);
        let text = format!("eyJabc x eyJ{seg}.eyJ{seg}.{seg}");
        assert_eq!(secret_form(&text), Some("jwt shape"));
    }

    #[test]
    fn short_jwt_prefix_is_not_a_match() {
        assert_eq!(secret_form("eyJabc.eyJabc.x"), None);
    }
}
