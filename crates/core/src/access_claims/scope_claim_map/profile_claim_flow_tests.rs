//! CLM-25: `profile` に 1 つのクレームを対応づけた表のもとで、許可されたクライアントにだけ載る試験（TASK-343 5/6・#498。〔モック〕）。
//!
//! 登録の読み込み → scope の付与（OCL-11）→ 本人トークンの組み立て → 対応表からの選び出し。認可コードの store は 2/6 で確かめ済みのため通さない。
//! 本番の結線は無い。CLM-25 の確定の根拠にしない（ACPT-7）。空の既定の表での試験は #499 の担当。

use super::super::standard_claims::STANDARD_SCOPE_CLAIM_NAMES;
use super::super::{AccessTokenClaimParts, AccessTokenClaims};
use super::{ScopeClaimMap, ScopeClaimMapConfig};
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, ScopeRejection, StatelessExceptionLifetimeMax, grant_scope,
    load_registrations,
};

const ROUNDS: usize = 100;
const MAPPED: &str = "locale";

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
            entry("client-allowed", &["openid"], &["openid", "profile"]),
            entry("client-denied", &["openid"], &["openid"]),
        ],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

/// 標準クレーム名に当たる件数（大文字小文字を区別せず、全体と最後の `/` の後ろを見る）。
fn count_standard<S: AsRef<str>>(names: &[S]) -> usize {
    let hit = |s: &str| {
        STANDARD_SCOPE_CLAIM_NAMES
            .iter()
            .any(|e| s.eq_ignore_ascii_case(e))
    };
    names
        .iter()
        .filter(|n| {
            let n = n.as_ref();
            hit(n) || n.rsplit_once('/').is_some_and(|(_, t)| hit(t))
        })
        .count()
}

#[derive(Default)]
struct Counts {
    issued: usize,
    rejected: usize,
    mapped_selected: usize,
    other_selected: usize,
    standard_in_names: usize,
    mapped_in_names: usize,
    profile_granted_mismatch: usize,
}

/// 1 回分。要求を発行側の `grant_scope` に通し、付与済みの scope からだけクレームを選ぶ。
fn run(
    regs: &LoadedRegistrations,
    map: &ScopeClaimMap,
    client: &str,
    requested: Option<&[String]>,
    expect_profile: bool,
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
    c.profile_granted_mismatch +=
        usize::from(scope.iter().any(|t| t == "profile") != expect_profile);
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
    c.issued += 1;
    c.standard_in_names += count_standard(&names);
    c.mapped_in_names += names.iter().filter(|n| **n == MAPPED).count();

    let selected = map.claims_for_granted(&scope);
    c.mapped_selected += usize::from(selected.contains(MAPPED));
    c.other_selected += selected.iter().filter(|s| **s != MAPPED).count();
}

#[test]
fn clm_25_profile_claim_is_selected_only_for_permitted_client() {
    let regs = registrations();
    let map = ScopeClaimMap::load(&ScopeClaimMapConfig::for_test(&[("profile", &[MAPPED])]))
        .expect("map");
    let shapes: [&[&str]; 2] = [&["openid", "profile"], &["profile", "openid", "profile"]];
    let (mut allowed, mut omitted, mut denied, mut denied_req) = (
        Counts::default(),
        Counts::default(),
        Counts::default(),
        Counts::default(),
    );
    for n in 0..ROUNDS {
        let req: Vec<String> = shapes[n % 2].iter().map(|s| (*s).to_owned()).collect();
        run(
            &regs,
            &map,
            "client-allowed",
            Some(&req),
            true,
            n,
            &mut allowed,
        );
        run(&regs, &map, "client-allowed", None, false, n, &mut omitted);
        run(&regs, &map, "client-denied", None, false, n, &mut denied);
        run(
            &regs,
            &map,
            "client-denied",
            Some(&req),
            false,
            n,
            &mut denied_req,
        );
    }
    assert_eq!(allowed.issued, ROUNDS, "許可されたクライアントの発行");
    assert_eq!(allowed.mapped_selected, ROUNDS, "許可された側に載った件数");
    assert_eq!(omitted.issued + denied.issued, 2 * ROUNDS, "母数");
    assert_eq!(
        omitted.mapped_selected, 0,
        "許可されても付与されなければ載らない"
    );
    assert_eq!(
        denied.mapped_selected, 0,
        "許可されていないクライアントに載った件数"
    );
    assert_eq!(denied_req.rejected, ROUNDS, "範囲外の要求の拒否");
    assert_eq!(denied_req.issued, 0, "拒否された要求の発行");
    assert_eq!(denied_req.mapped_selected, 0, "拒否された要求のクレーム");
    for c in [&allowed, &omitted, &denied] {
        assert_eq!(c.other_selected, 0, "対応づけた以外の名前");
        assert_eq!(c.standard_in_names, 0, "本人トークンの 13 個の標準の名前");
        assert_eq!(c.mapped_in_names, 0, "本人トークンの 13 個への混入");
        assert_eq!(c.profile_granted_mismatch, 0, "付与の想定との不一致");
    }
}

#[test]
fn clm_25_counter_detects_standard_key_control() {
    for n in [MAPPED, "Locale", "https://x.test/claims/locale"] {
        assert_eq!(count_standard(&[n]), 1);
    }
    assert_eq!(count_standard(&["phone"]), 0);
}
