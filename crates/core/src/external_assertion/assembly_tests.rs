//! 検証結果の組み立ての正の試験（`PLG-11`・`PLG-15`・`IDLK-1`。TASK-732 4/8）。
//!
//! 値は要件の値ではなく、印の文字列。拒否・fuzz・秘密値の確認・使い方の文書は #5401〜#5404、
//! 方式と根拠の種別の照合は `TASK-743` が受ける。ここでは `VerificationScope::new()` を直接呼ぶ。

use super::{
    AssertionIssuer, AuthEvidence, ConnectionId, EvidenceKind, ExternalAssertion,
    ExternalIdentityKey, ExternalSubject, VerificationScope,
};

const ALL_KINDS: [EvidenceKind; 3] = [EvidenceKind::Oidc, EvidenceKind::OAuth, EvidenceKind::Saml];

/// 列挙子を足すとここがコンパイルで落ち、`ALL_KINDS` の更新に気づける。
fn covered(kind: EvidenceKind) -> bool {
    match kind {
        EvidenceKind::Oidc | EvidenceKind::OAuth | EvidenceKind::Saml => true,
    }
}

fn assemble(c: &str, i: &str, s: &str, kind: EvidenceKind) -> ExternalAssertion {
    let scope = VerificationScope::new();
    ExternalAssertion::new(
        &scope,
        ConnectionId::new(c).unwrap(),
        AssertionIssuer::new(i).unwrap(),
        ExternalSubject::new(s).unwrap(),
        AuthEvidence::new(kind),
    )
}

#[test]
fn plg_11_assembled_items_are_kept_for_every_kind() {
    for kind in ALL_KINDS {
        assert!(covered(kind));
        let a = assemble("conn-a", "https://issuer.example/", "subj-001", kind);
        assert_eq!(a.connection_id().as_str(), "conn-a");
        assert_eq!(a.issuer().as_str(), "https://issuer.example/");
        assert_eq!(a.subject().as_str(), "subj-001");
        assert_eq!(a.evidence().kind(), kind);
    }
}

#[test]
fn plg_11_items_are_kept_without_normalization() {
    let long = "x".repeat(4096); // 上限を置かない設計の確認。4096 は要件の値ではない。
    let cases: [(&str, &str, &str); 7] = [
        ("Conn-A", "https://issuer.example", "Subj-ABC"),
        ("conn-a", "https://issuer.example/", "subj-abc"),
        (" conn ", " https://issuer.example ", " subj "),
        ("conn-a", "https://issuer.example", "\u{00e9}"),
        ("conn-a", "https://issuer.example", "e\u{0301}"),
        ("conn-a", "https://issuer.example", "1234567890"),
        (&long, &long, &long),
    ];
    for (c, i, s) in cases {
        let a = assemble(c, i, s, EvidenceKind::Oidc);
        assert_eq!(a.connection_id().as_str().as_bytes(), c.as_bytes());
        assert_eq!(a.issuer().as_str().as_bytes(), i.as_bytes());
        assert_eq!(a.subject().as_str().as_bytes(), s.as_bytes());
    }
    // 合成済みと分解形は同じ見た目でも別の値のまま。
    let composed = assemble("c", "i", "\u{00e9}", EvidenceKind::Oidc);
    let decomposed = assemble("c", "i", "e\u{0301}", EvidenceKind::Oidc);
    assert_ne!(composed, decomposed);
    // 大小文字・末尾のスラッシュも別の値のまま。
    assert_ne!(
        assemble("c", "i", "Subj-ABC", EvidenceKind::Oidc),
        assemble("c", "i", "subj-abc", EvidenceKind::Oidc)
    );
    assert_ne!(
        assemble("c", "https://issuer.example", "s", EvidenceKind::Oidc),
        assemble("c", "https://issuer.example/", "s", EvidenceKind::Oidc)
    );
}

// IDLK-1: 識別の組は、3 要素とも空白・大文字・合成と分解・全角を変えない。
#[test]
fn idlk_1_identity_key_keeps_the_form_of_every_element() {
    for mark in [" ", "A", "\u{e9}", "e\u{301}", "\u{ff41}"] {
        let [c, i, s] = ["c", "i", "s"].map(|e| format!("{mark}{e}{mark}"));
        let key = assemble(&c, &i, &s, EvidenceKind::Oidc).identity_key();
        assert_eq!(key.connection_id().as_str().as_bytes(), c.as_bytes());
        assert_eq!(key.issuer().as_str().as_bytes(), i.as_bytes());
        assert_eq!(key.subject().as_str().as_bytes(), s.as_bytes());
    }
}

#[test]
fn plg_11_clone_and_same_inputs_are_equal() {
    for kind in ALL_KINDS {
        let a = assemble("conn-a", "https://issuer.example/", "subj-001", kind);
        let b = assemble("conn-a", "https://issuer.example/", "subj-001", kind);
        assert_eq!(a.clone(), a);
        assert_eq!(a, b);
    }
}

#[test]
fn idlk_1_identity_key_matches_assembled_triple_for_every_kind() {
    for kind in ALL_KINDS {
        let a = assemble("conn-a", "https://issuer.example/", "subj-001", kind);
        let key = a.identity_key();
        assert_eq!(key.connection_id(), a.connection_id());
        assert_eq!(key.issuer(), a.issuer());
        assert_eq!(key.subject(), a.subject());
        let rebuilt = ExternalIdentityKey::new(
            ConnectionId::new("conn-a").unwrap(),
            AssertionIssuer::new("https://issuer.example/").unwrap(),
            ExternalSubject::new("subj-001").unwrap(),
        );
        assert_eq!(key, rebuilt);
    }
}

#[test]
fn plg_15_subject_is_carried_as_opaque_value_in_identity_key() {
    // 方式・出所・根拠の種別の照合は TASK-743 の担当で、ここでは確かめない。
    for (kind, sub) in [
        (EvidenceKind::Oidc, "subj-opaque-001"),
        (EvidenceKind::OAuth, "424242"),
    ] {
        let a = assemble("conn-a", "https://issuer.example/", sub, kind);
        assert_eq!(a.subject().as_str(), sub);
        assert_eq!(a.identity_key().subject().as_str(), sub);
    }
}
