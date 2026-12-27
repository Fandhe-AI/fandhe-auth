//! CLM-24・CLM-25: 本番の既定（空の表）のもとで発行を流し、標準クレームが載る件数が 0 件であることを数える試験（TASK-343 6/6・#499。〔モック〕）。
//!
//! 表は `ScopeClaimMapConfig::default()` を `ScopeClaimMap::load` に通して作る（`for_test` は陽性の対照だけ）。
//! 登録の読み込み → scope の付与（OCL-11）→ 本人トークンの組み立て → 対応表からの選び出し。
//! 本番の結線は無く、載せる先は OPRV-38・OPRV-48 の担当。CLM-24・CLM-25 の確定の根拠にしない（ACPT-7）。

use super::super::standard_claims::default_scope_flow_tests::top_level_keys;
use super::super::standard_claims::is_standard_scope_claim_name;
use super::super::{AccessTokenClaimParts, AccessTokenClaims};
use super::{ScopeClaimMap, ScopeClaimMapConfig};
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, ScopeRejection, StatelessExceptionLifetimeMax, grant_scope,
};

const ROUNDS: usize = 100;
const STANDARD: [&str; 4] = ["profile", "email", "address", "phone"];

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
            entry(
                "client-all",
                &["openid"],
                &["openid", "profile", "email", "address", "phone"],
            ),
            entry("client-profile", &["openid"], &["openid", "profile"]),
            entry("client-openid", &["openid"], &["openid"]),
        ],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

fn count_standard<S: AsRef<str>>(names: &[S]) -> usize {
    names
        .iter()
        .filter(|n| is_standard_scope_claim_name(n.as_ref()))
        .count()
}

#[derive(Default)]
struct Counts {
    issued: usize,
    rejected: usize,
    standard_granted: usize,
    selected_total: usize,
    selected_standard: usize,
    standard_in_names: usize,
    standard_in_json: usize,
    standard_in_id_token: usize,
    user_claims_mismatch: usize,
}

/// 1 回分。要求を `grant_scope` に通し、付与済みの scope からだけクレームを選ぶ。
fn run(
    regs: &LoadedRegistrations,
    map: &ScopeClaimMap,
    client: &str,
    requested: Option<&[String]>,
    n: usize,
    c: &mut Counts,
) {
    let reg = regs.get(client).expect("registered");
    let scope = match grant_scope(reg, requested) {
        Ok(s) => s,
        Err(e) => {
            assert_eq!(e, ScopeRejection::NotRegistered);
            c.rejected += 1;
            return;
        }
    };
    let scope_str = scope.iter().collect::<Vec<_>>().join(" ");
    c.standard_granted += scope.iter().filter(|t| STANDARD.contains(t)).count();
    let (jti, sid) = (format!("jti{n}"), format!("sid{n}"));
    let claims = AccessTokenClaims::new(AccessTokenClaimParts {
        iss: "https://issuer.example.test",
        sub: "subject-synthetic",
        aud: &["rs-one"],
        iat: 1_700_000_100,
        exp: 1_700_000_700,
        jti: &jti,
        sid: &sid,
        client_id: reg.client_id().as_str(),
        scope: &scope_str,
        auth_time: 1_700_000_050,
        acr: "acr-synthetic",
        amr: &["amr-synthetic"],
        auth_event_id: "event-synthetic",
    })
    .expect("claims");
    let names = claims.claim_names();
    let json = claims.to_json_payload();
    let keys = top_level_keys(json.expose());
    let id_names: Vec<&str> = claims
        .id_token_authn()
        .members()
        .iter()
        .map(|(k, _)| *k)
        .collect();
    c.issued += 1;
    c.standard_in_names += count_standard(&names);
    c.standard_in_json += count_standard(&keys);
    c.standard_in_id_token += count_standard(&id_names);
    let mut user: Vec<&str> = names
        .iter()
        .copied()
        .filter(|k| ["sub", "auth_time", "acr", "amr"].contains(k))
        .collect();
    user.sort_unstable();
    c.user_claims_mismatch += usize::from(user != ["acr", "amr", "auth_time", "sub"]);

    let selected = map.claims_for_granted(&scope);
    c.selected_total += selected.len();
    c.selected_standard += selected
        .iter()
        .filter(|s| is_standard_scope_claim_name(s))
        .count();
}

fn flow(map: &ScopeClaimMap) -> [Counts; 5] {
    let regs = registrations();
    let all: [&[&str]; 2] = [
        &["openid", "profile", "email", "address", "phone"],
        &["phone", "address", "email", "profile", "openid", "profile"],
    ];
    let prof: [&[&str]; 2] = [&["openid", "profile"], &["profile", "openid", "profile"]];
    let own = |s: &[&str]| s.iter().map(|t| (*t).to_owned()).collect::<Vec<String>>();
    let mut c: [Counts; 5] = Default::default();
    for n in 0..ROUNDS {
        let (ra, rp) = (own(all[n % 2]), own(prof[n % 2]));
        let denied = own(&["openid", "profile"]);
        run(&regs, map, "client-all", None, n, &mut c[0]);
        run(&regs, map, "client-all", Some(&ra), n, &mut c[1]);
        run(&regs, map, "client-profile", Some(&rp), n, &mut c[2]);
        run(&regs, map, "client-openid", None, n, &mut c[3]);
        run(&regs, map, "client-openid", Some(&denied), n, &mut c[4]);
    }
    c
}

#[test]
fn clm_25_production_default_table_issues_no_standard_claim() {
    let map = ScopeClaimMap::load(&ScopeClaimMapConfig::default()).expect("map");
    assert!(map.is_empty(), "本番の既定の表は空");
    let [omitted, all, prof, openid, denied] = flow(&map);
    assert_eq!(omitted.issued, ROUNDS, "既定の scope の発行");
    assert_eq!(all.issued, ROUNDS, "全許可の明示要求の発行");
    assert_eq!(prof.issued, ROUNDS, "profile の明示要求の発行");
    assert_eq!(openid.issued, ROUNDS, "openid だけの発行");
    assert_eq!(
        all.standard_granted,
        4 * ROUNDS,
        "標準 scope の付与（母数）"
    );
    assert_eq!(prof.standard_granted, ROUNDS, "profile の付与（母数）");
    assert_eq!(omitted.standard_granted + openid.standard_granted, 0);
    assert_eq!(denied.rejected, ROUNDS, "範囲外の要求の拒否");
    assert_eq!(denied.issued, 0, "拒否された要求の発行");
    for c in [&omitted, &all, &prof, &openid, &denied] {
        assert_eq!(c.selected_total, 0, "選び出した名前の総数");
        assert_eq!(c.selected_standard, 0, "選び出した標準クレーム");
        assert_eq!(c.standard_in_names, 0, "本人トークンの名前の標準クレーム");
        assert_eq!(c.standard_in_json, 0, "JSON の最上位キーの標準クレーム");
        assert_eq!(c.standard_in_id_token, 0, "ID トークンの認証クレーム");
        assert_eq!(c.user_claims_mismatch, 0, "利用者を示すクレームの限定");
    }
}

#[test]
fn clm_25_counter_detects_mapped_claim_control() {
    let cfg = ScopeClaimMapConfig::for_test(&[("profile", &["locale"])]);
    let map = ScopeClaimMap::load(&cfg).expect("map");
    let [omitted, all, prof, openid, _] = flow(&map);
    assert_eq!(
        all.selected_standard, ROUNDS,
        "対照: 対応づけると数えられる"
    );
    assert_eq!(prof.selected_standard, ROUNDS);
    assert_eq!(omitted.selected_total + openid.selected_total, 0);
}
