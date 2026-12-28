//! CLM-24: 既定の scope での認可コードのフローで、標準クレームが 0 件の試験（TASK-343 2/6・#495。〔モック〕）。
//!
//! 登録の読み込み → scope の付与（OCL-11）→ 認可コードの発行・交換（試験用の 1 件の store）→ 本人トークンの組み立て → JSON を通す。
//! 本番の結線は無く、部品を試験の中でつないだもの。CLM-24 の確定の根拠にしない（ACPT-7）。
//! ID トークンは認証の 3 クレームだけを数える（全体は OPRV-38）。標準 scope の要求の拒否は OPRV-49 の担当。

use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::super::{AccessTokenClaimParts, AccessTokenClaims};
use super::tests::EXPECTED;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, StatelessExceptionLifetimeMax, grant_scope,
};
use crate::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId,
    AuthCodeRedirectUri, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet, NewAuthCode,
    NewRefresh, PkceS256Challenge, Recorded, RefreshJti, Rejection, SessionId, StoreError,
};
use fandhe_auth_secret::SecretString;

const ISS: &str = "https://issuer.example.test";
const ALL_STANDARD: [&str; 5] = ["openid", "profile", "email", "address", "phone"];
const ROUNDS: usize = 100;
/// 利用者でなく、発行・宛先・セッション・クライアントの属性である 9 つ。
const NON_USER: [&str; 9] = [
    "iss",
    "aud",
    "iat",
    "exp",
    "jti",
    "sid",
    "client_id",
    "scope",
    "https://issuer.example.test/claims/auth_event_id",
];

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

fn entry(id: &str, default: &[&str], grantable: &[&str]) -> RegistrationEntry {
    let items = vec![
        ("client_id", V::Text(id.to_owned())),
        ("client_name", V::Text("n".to_owned())),
        ("client_type", V::Text("public".to_owned())),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(default)),
        ("grantable_scopes", l(grantable)),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(true)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

fn registrations() -> LoadedRegistrations {
    load_registrations(
        vec![
            entry("client-a", &["openid"], &["openid"]),
            entry("client-b", &["openid"], &ALL_STANDARD),
            // TODO(#2937): OPRV-49 の実装後、既定に標準 scope を含む登録は拒否される見込み。そのとき拒否の期待に変えるか外す。
            entry("client-c", &ALL_STANDARD, &ALL_STANDARD),
        ],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

/// 1 件だけを持つ試験用の store。秘密値の欄は持たず、コードの値の照合・原子性・同時実行は契約テスト（TASK-589）の担当。
struct OneSlotStore(Mutex<Option<Slot>>);

struct Slot {
    grant: AuthCodeGrant,
    expires_at_ms: i64,
    consumed: bool,
}

impl AuthCodeStore for OneSlotStore {
    async fn issue_auth_code(&self, code: &NewAuthCode) -> Result<(), StoreError> {
        let mut slot = self.0.lock().unwrap();
        if slot.is_some() {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        *slot = Some(Slot {
            grant: code.grant().clone(),
            expires_at_ms: code.expires_at_ms(),
            consumed: false,
        });
        Ok(())
    }

    async fn exchange_auth_code(
        &self,
        _code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let mut guard = self.0.lock().unwrap();
        let slot = guard
            .as_mut()
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        if slot.consumed {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        if now_ms >= slot.expires_at_ms {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        slot.consumed = true;
        if slot.grant.matches(presented) {
            Ok(slot.grant.clone())
        } else {
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        }
    }
}

/// 実行時に組み立てる秘密でない値（ソースに秘密値らしいリテラルを置かない。SECR-23）。
fn runtime_value(tag: &str, n: usize) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    h.write_usize(n);
    format!("{tag}{:016x}", h.finish())
}

/// 標準クレーム名に当たる件数。大文字小文字を区別せず、全体と最後の `/` の後ろを見る（部分文字列では数えない）。
fn count_standard<S: AsRef<str>>(names: &[S]) -> usize {
    let hit = |s: &str| EXPECTED.iter().any(|e| s.eq_ignore_ascii_case(e));
    names
        .iter()
        .filter(|n| {
            let n = n.as_ref();
            hit(n) || n.rsplit_once('/').is_some_and(|(_, t)| hit(t))
        })
        .count()
}

/// JSON オブジェクトの最上位のキーを順に返す。文字列（エスケープを含む）・入れ子・配列の値を飛ばす。
pub(in crate::access_claims) fn top_level_keys(json: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    let (mut cur, mut key_slot, mut prev) = (String::new(), false, ' ');
    for c in json.chars() {
        if in_str {
            if esc {
                esc = false;
                cur.push(c);
            } else if c == '\\' {
                esc = true;
                cur.push(c);
            } else if c == '"' {
                in_str = false;
                if key_slot {
                    keys.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                cur.clear();
                key_slot = depth == 1 && (prev == '{' || prev == ',');
            }
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            c if c.is_whitespace() => continue,
            _ => {}
        }
        prev = c;
    }
    keys
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort_unstable();
    v
}

struct Counts {
    issued: usize,
    scope_has_profile: usize,
    standard_in_names: usize,
    standard_in_json: usize,
    standard_in_id_token: usize,
    shape_mismatch: usize,
    user_claims_mismatch: usize,
}

/// 1 回分のフロー。結果の集計を `Counts` へ足す。
fn run_flow(regs: &LoadedRegistrations, client: &str, n: usize, c: &mut Counts) {
    let reg = regs.get(client).expect("registered");
    // authorize: scope を省略（既定。OCL-11）。
    let scope = grant_scope(reg, None).expect("grant");
    let defaults: Vec<&str> = reg.default_scopes().iter().map(String::as_str).collect();
    assert_eq!(scope.iter().collect::<Vec<_>>(), defaults);

    let cid = AuthCodeClientId::new(reg.client_id().as_str().as_bytes().to_vec()).unwrap();
    let uri = AuthCodeRedirectUri::new(reg.redirect_uris()[0].as_str().to_owned()).unwrap();
    let pkce = PkceS256Challenge::new(&[(n % 251) as u8; 32]).unwrap();
    let auth_time_ms = 1_700_000_050_000 + n as i64;
    let grant = AuthCodeGrant::new(
        AuthCodeGrantId::new(runtime_value("grant", n).into_bytes()).unwrap(),
        cid.clone(),
        uri.clone(),
        pkce.clone(),
        scope,
        auth_time_ms,
    );
    let code = || AuthCodeValue::new(SecretString::new(runtime_value("code", n))).unwrap();
    let new_code = NewAuthCode::new(
        code(),
        grant,
        SessionId::new(runtime_value("session", n)).unwrap(),
        auth_time_ms + 60_000,
    );
    let store = OneSlotStore(Mutex::new(None));
    block_on(store.issue_auth_code(&new_code)).expect("issue");

    let issued = IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(runtime_value("rjti", n).into_bytes()).expect("refresh jti"),
            SecretString::new(runtime_value("refresh", n)),
            auth_time_ms + 3_600_000,
        )
        .expect("refresh"),
        AccessTokenJti::new(runtime_value("ajti", n).into_bytes()).unwrap(),
        auth_time_ms + 600_000,
    );
    let binding = AuthCodeBinding::new(cid, Some(uri), Some(pkce));
    let rec = Recorded::new(&issued, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    let got = block_on(store.exchange_auth_code(&code(), &binding, auth_time_ms + 1_000, rec))
        .expect("exchange");

    // 本人トークン: 交換で返った付与の scope と認証時刻だけから組む。
    let scope_str = got.scope().iter().collect::<Vec<_>>().join(" ");
    let (jti, sid) = (runtime_value("jti", n), runtime_value("sid", n));
    let claims = AccessTokenClaims::new(AccessTokenClaimParts {
        iss: ISS,
        sub: "subject-synthetic",
        aud: &["rs-one"],
        iat: 1_700_000_100,
        exp: 1_700_000_700,
        jti: &jti,
        sid: &sid,
        client_id: reg.client_id().as_str(),
        scope: &scope_str,
        auth_time: (got.auth_time_ms() / 1000) as u64,
        acr: "acr-synthetic",
        amr: &["amr-synthetic"],
        auth_event_id: "event-synthetic",
    })
    .expect("claims");

    let names: Vec<String> = claims
        .claim_names()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let json = claims.to_json_payload();
    let keys = top_level_keys(json.expose());
    let id_names: Vec<&str> = claims
        .id_token_authn()
        .members()
        .iter()
        .map(|(k, _)| *k)
        .collect();

    c.issued += 1;
    c.scope_has_profile += usize::from(scope_str.split(' ').any(|t| t == "profile"));
    c.standard_in_names += count_standard(&names);
    c.standard_in_json += count_standard(&keys);
    c.standard_in_id_token += count_standard(&id_names);
    c.shape_mismatch += usize::from(sorted(keys) != sorted(names.clone()));
    c.shape_mismatch += usize::from(id_names != ["auth_time", "acr", "amr"]);
    let mut user: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|n| !NON_USER.contains(n))
        .collect();
    user.sort_unstable();
    c.user_claims_mismatch += usize::from(user != ["acr", "amr", "auth_time", "sub"]);
}

#[test]
fn clm_24_default_scope_auth_code_flow_issues_no_standard_claim() {
    let regs = registrations();
    let mut c = Counts {
        issued: 0,
        scope_has_profile: 0,
        standard_in_names: 0,
        standard_in_json: 0,
        standard_in_id_token: 0,
        shape_mismatch: 0,
        user_claims_mismatch: 0,
    };
    for client in ["client-a", "client-b", "client-c"] {
        for n in 0..ROUNDS {
            run_flow(&regs, client, n, &mut c);
        }
    }
    assert_eq!(c.issued, 3 * ROUNDS, "母数");
    // client-c は標準 scope を付与したうえで 0 件であることの裏付け。
    assert_eq!(c.scope_has_profile, ROUNDS, "標準 scope を付与した件数");
    assert_eq!(c.shape_mismatch, 0, "13 個・ID トークンの 3 個の形の不一致");
    assert_eq!(c.user_claims_mismatch, 0, "利用者を示すクレームの不一致");
    assert_eq!(c.standard_in_names, 0, "本人トークンの名前");
    assert_eq!(c.standard_in_json, 0, "本人トークンの JSON のキー");
    assert_eq!(c.standard_in_id_token, 0, "ID トークンの認証のクレーム");
}

#[test]
fn clm_24_counter_detects_standard_key_control() {
    let keys = top_level_keys(r#"{"sub":"x","email":"y"}"#);
    assert_eq!(keys, ["sub", "email"]);
    assert_eq!(count_standard(&keys), 1);
    // 値の中の語は数えない。
    let keys = top_level_keys(r#"{"scope":"openid profile"}"#);
    assert_eq!(count_standard(&keys), 0);
    assert_eq!(count_standard(&["https://x.test/claims/email"]), 1);
    assert_eq!(count_standard(&["Email"]), 1);
    assert_eq!(count_standard(&["phone"]), 0);
}

#[test]
fn clm_24_top_level_keys_skip_escapes_and_arrays() {
    let keys = top_level_keys(r#"{"a":"q\"x\":","aud":["b","c"],"amr":["d"],"n":{"k":1},"z":2}"#);
    assert_eq!(keys, ["a", "aud", "amr", "n", "z"]);
}
