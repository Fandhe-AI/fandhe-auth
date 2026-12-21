#![forbid(unsafe_code)]
#![no_main]

//! PLG-11・PLG-12・IDLK-1・IDLK-18: 外部アサーションの部品（空文字だけを拒否する newtype・
//! `UntrustedExternalInput`・`ExternalIdentityKey`・`AuthEvidence`）に任意の入力を渡し、性質が保たれることを確かめる。
//!
//! SECR-11・SECR-23・SECR-26: 値を panic のメッセージへ出さないため、固定の文言の `assert!` だけを使う。値の出口は次の 2 つ。
//! - libFuzzer は crash の入力を `fuzz/artifacts/` に保存する（`.gitignore` 済み。コミットしない）。
//! - crash のとき入力が stderr に出る。この出力を PR・Issue・記録に貼らない。
//!
//! `ExternalAssertion` 自体は検証済みの印（`PLG-11`）が crate 外から作れないため対象外。
//! `ACPT-38` の 6 対象（F-1〜F-6）ではない。〔仮想〕の確認で確定にしない（`ACPT-7`）。
//! 置き場は仮（`TASK-117` が本番の置き場を決める）。

use std::hash::{DefaultHasher, Hash, Hasher};

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, AuthEvidence, ConnectionId, EvidenceKind, ExternalIdentityKey,
    ExternalSubject, UntrustedExternalInput, UntrustedInputKind,
};
use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_secret::SecretString;
use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const INPUT_KINDS: [UntrustedInputKind; 4] = [
    UntrustedInputKind::IdToken,
    UntrustedInputKind::AccessToken,
    UntrustedInputKind::UserInfo,
    UntrustedInputKind::SamlResponse,
];
const EVIDENCE_KINDS: [EvidenceKind; 3] =
    [EvidenceKind::Oidc, EvidenceKind::OAuth, EvidenceKind::Saml];

fn hash_of(key: &ExternalIdentityKey) -> u64 {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    h.finish()
}

fn build_key(c: &str, i: &str, s: &str) -> Option<ExternalIdentityKey> {
    Some(ExternalIdentityKey::new(
        ConnectionId::new(c).ok()?,
        AssertionIssuer::new(i).ok()?,
        ExternalSubject::new(s).ok()?,
    ))
}

fn run(u: &mut Unstructured<'_>) -> Result<(), libfuzzer_sys::arbitrary::Error> {
    let c1: String = u.arbitrary()?;
    let i1: String = u.arbitrary()?;
    let s1: String = u.arbitrary()?;
    let mut c2: String = u.arbitrary()?;
    let mut i2: String = u.arbitrary()?;
    let mut s2: String = u.arbitrary()?;
    if u.arbitrary::<bool>()? {
        c2.clone_from(&c1);
        i2.clone_from(&i1);
        s2.clone_from(&s1);
    }
    let input_kind = INPUT_KINDS[usize::from(u.arbitrary::<u8>()?) % INPUT_KINDS.len()];
    let evidence_kind = EVIDENCE_KINDS[usize::from(u.arbitrary::<u8>()?) % EVIDENCE_KINDS.len()];

    // newtype: 空文字だけを拒否し、正規化しない。
    for x in [&c1, &i1, &s1] {
        match ConnectionId::new(x.as_str()) {
            Ok(v) => assert!(
                !x.is_empty() && v.as_str() == x,
                "ConnectionId accepted an empty value or normalized the value"
            ),
            Err(_) => assert!(x.is_empty(), "ConnectionId rejected a non-empty value"),
        }
        match PluginId::new(x.as_str()) {
            Ok(v) => assert!(
                !x.is_empty() && v.as_str() == x,
                "PluginId accepted an empty value or normalized the value"
            ),
            Err(_) => assert!(x.is_empty(), "PluginId rejected a non-empty value"),
        }
        match AssertionIssuer::new(x.as_str()) {
            Ok(v) => assert!(
                !x.is_empty() && v.as_str() == x,
                "AssertionIssuer accepted an empty value or normalized the value"
            ),
            Err(_) => assert!(x.is_empty(), "AssertionIssuer rejected a non-empty value"),
        }
        match ExternalSubject::new(x.as_str()) {
            Ok(subject) => {
                assert!(!x.is_empty(), "ExternalSubject accepted an empty value");
                assert!(
                    subject.as_str() == x,
                    "ExternalSubject normalized the value"
                );
                assert!(
                    format!("{subject:?}") == "ExternalSubject(<redacted>)",
                    "compact Debug of ExternalSubject is not fixed"
                );
                assert!(
                    format!("{subject:#?}") == "ExternalSubject(<redacted>)",
                    "pretty Debug of ExternalSubject is not fixed"
                );
            }
            Err(_) => assert!(x.is_empty(), "ExternalSubject rejected a non-empty value"),
        }
    }

    // UntrustedExternalInput: 往復し、Debug は値に依らない。
    let input = UntrustedExternalInput::new(input_kind, SecretString::new(c1.as_str()));
    let fixed = UntrustedExternalInput::new(input_kind, SecretString::new("fixed"));
    assert!(input.kind() == input_kind, "kind did not round-trip");
    // 試験専用の取り出し。比較だけに使い外へ出さない（SECR-16）。
    assert!(
        input.expose_for_verification() == c1,
        "value did not round-trip"
    );
    assert!(
        format!("{input:?}") == format!("{fixed:?}"),
        "compact Debug of UntrustedExternalInput depends on the value"
    );
    assert!(
        format!("{input:#?}") == format!("{fixed:#?}"),
        "pretty Debug of UntrustedExternalInput depends on the value"
    );

    // ExternalIdentityKey: 3 要素の全てが一致するときだけ等しい（IDLK-1）。
    if let (Some(k1), Some(k2)) = (build_key(&c1, &i1, &s1), build_key(&c2, &i2, &s2)) {
        let same = c1 == c2 && i1 == i2 && s1 == s2;
        assert!((k1 == k2) == same, "key equality is not all-three-elements");
        if k1 == k2 {
            assert!(hash_of(&k1) == hash_of(&k2), "equal keys hash differently");
        }
        assert!(
            k1.connection_id().as_str() == c1
                && k1.issuer().as_str() == i1
                && k1.subject().as_str() == s1,
            "key getters did not round-trip"
        );
        let fixed_key = build_key("c", "i", "s");
        let fixed_key = fixed_key.as_ref();
        assert!(
            fixed_key.is_some_and(|f| format!("{k1:?}") == format!("{f:?}")),
            "compact Debug of ExternalIdentityKey depends on the value"
        );
        assert!(
            fixed_key.is_some_and(|f| format!("{k1:#?}") == format!("{f:#?}")),
            "pretty Debug of ExternalIdentityKey depends on the value"
        );
    }

    // AuthEvidence: 種別が往復する。
    assert!(
        AuthEvidence::new(evidence_kind).kind() == evidence_kind,
        "evidence kind did not round-trip"
    );
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let _ = run(&mut u);
});
