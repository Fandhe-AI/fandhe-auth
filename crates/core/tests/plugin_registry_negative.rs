//! TASK-738 4/8（#5425）: Plugin 登録の負の試験。根拠は `PLG-23`・`PLG-24`・`PLG-37`。
//! SAML の拒否は暫定（`D-2026-12-02-4` の (3)(d)）。
//!
//! 範囲外: 必須の能力の欠け（`TASK-745`）、方式と出所の組の検査（`TASK-732` 3/8。登録簿の単体試験と `external_assertion_negative.rs` が持つ）、未登録の Plugin での開始・有効化（#6273）、
//! 動的ロード・探索の走査（`PLG-23`）、接続の検査（`TASK-743`）。必須の能力（`PluginCapability`）は列挙子が無いので、ここでは負例を置かない。
//!
//! 限界: 〔仮想〕の確認で、`PLG-24` を満たした根拠や確定にならない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry,
};
use std::collections::BTreeSet;

fn pid(id: &str) -> PluginId {
    PluginId::new(id).unwrap()
}

fn desc(id: &str, method: ExternalAuthMethod, v: PluginContractVersion) -> PluginDescriptor {
    PluginDescriptor::new_with_subject_source(
        pid(id),
        method,
        v,
        BTreeSet::new(),
        match method {
            ExternalAuthMethod::OAuth => {
                fandhe_auth_core::plugin_registry::SubjectSource::OauthStableId
            }
            _ => fandhe_auth_core::plugin_registry::SubjectSource::OidcSub,
        },
    )
}

fn valid(id: &str) -> PluginDescriptor {
    desc(id, ExternalAuthMethod::Oidc, PluginContractVersion::CURRENT)
}

/// 有効な 2 件（"a" Oidc・"b" OAuth）が登録済みの登録簿。
fn seeded() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.register(desc(
        "a",
        ExternalAuthMethod::Oidc,
        PluginContractVersion::CURRENT,
    ))
    .unwrap();
    r.register(desc(
        "b",
        ExternalAuthMethod::OAuth,
        PluginContractVersion::CURRENT,
    ))
    .unwrap();
    r
}

fn snapshot(r: &PluginRegistry) -> Vec<PluginDescriptor> {
    r.descriptors().cloned().collect()
}

struct NegCase {
    name: &'static str,
    descriptor: PluginDescriptor,
    /// 欠陥が 1 つなら誤りの種類。複数なら `None`（検査の順は spec に無いので固定しない）。
    expected: Option<PluginRegisterError>,
    /// 欠陥の 1 つだけを直した記述子（単一欠陥の行だけ）。
    fixed: Option<PluginDescriptor>,
}

fn cases() -> Vec<NegCase> {
    use ExternalAuthMethod::{OAuth, Oidc, Saml};
    use PluginRegisterError::{
        DuplicatePluginId, MethodNotRegistrable, UnsupportedContractVersion,
    };
    let cur = PluginContractVersion::CURRENT;
    let (maj, min) = (cur.major(), cur.minor());
    let v = PluginContractVersion::new;
    let mut out = vec![
        NegCase {
            name: "duplicate id, same content",
            descriptor: desc("a", Oidc, cur),
            expected: Some(DuplicatePluginId),
            fixed: Some(valid("x")),
        },
        NegCase {
            name: "duplicate id, different method",
            descriptor: desc("a", OAuth, cur),
            expected: Some(DuplicatePluginId),
            fixed: Some(desc("x", OAuth, cur)),
        },
        NegCase {
            name: "minor above core",
            descriptor: desc("x", Oidc, v(maj, min + 1)),
            expected: Some(UnsupportedContractVersion),
            fixed: Some(valid("x")),
        },
        NegCase {
            name: "major above core",
            descriptor: desc("x", Oidc, v(maj + 1, 0)),
            expected: Some(UnsupportedContractVersion),
            fixed: Some(valid("x")),
        },
        NegCase {
            name: "max version",
            descriptor: desc("x", Oidc, v(u16::MAX, u16::MAX)),
            expected: Some(UnsupportedContractVersion),
            fixed: Some(valid("x")),
        },
        NegCase {
            name: "saml method (provisional)",
            descriptor: desc("x", Saml, cur),
            expected: Some(MethodNotRegistrable),
            fixed: Some(valid("x")),
        },
        NegCase {
            name: "duplicate id and unsupported version",
            descriptor: desc("a", Oidc, v(maj + 1, 0)),
            expected: None,
            fixed: None,
        },
        NegCase {
            name: "duplicate id and saml",
            descriptor: desc("a", Saml, cur),
            expected: None,
            fixed: None,
        },
    ];
    if min < u16::MAX {
        out.push(NegCase {
            name: "minor u16::MAX",
            descriptor: desc("x", Oidc, v(maj, u16::MAX)),
            expected: Some(UnsupportedContractVersion),
            fixed: Some(valid("x")),
        });
    }
    if let Some(lower) = maj.checked_sub(1) {
        out.push(NegCase {
            name: "major below core",
            descriptor: desc("x", Oidc, v(lower, 0)),
            expected: Some(UnsupportedContractVersion),
            fixed: Some(valid("x")),
        });
    }
    out
}

#[test]
fn plg24_negative_cases_are_at_least_five() {
    assert!(cases().len() >= 5);
}

#[test]
fn plg24_every_negative_case_is_rejected_and_set_unchanged() {
    for c in cases() {
        let mut r = seeded();
        let before = snapshot(&r);
        let id = c.descriptor.plugin_id().clone();
        let was_registered = r.contains(&id);
        let res = r.register(c.descriptor);
        assert!(res.is_err(), "{}: must be rejected", c.name);
        if let Some(e) = c.expected {
            assert_eq!(res, Err(e), "{}: wrong error kind", c.name);
        }
        assert_eq!(snapshot(&r), before, "{}: set changed", c.name);
        assert_eq!(r.len(), before.len(), "{}: len changed", c.name);
        assert_eq!(r.contains(&id), was_registered, "{}: presence", c.name);
    }
}

// 対照: 欠陥の欄だけが拒否の原因であること。
#[test]
fn plg24_fixed_counterpart_is_accepted() {
    for c in cases() {
        let Some(fixed) = c.fixed else { continue };
        let mut r = seeded();
        let n = r.len();
        assert_eq!(r.register(fixed), Ok(()), "{}: fixed not accepted", c.name);
        assert_eq!(r.len(), n + 1, "{}", c.name);
    }
}

#[test]
fn plg24_all_negative_cases_in_sequence_never_change_set() {
    let mut r = seeded();
    let before = snapshot(&r);
    // 繰り返し回数は試験の値で、spec の値ではない。
    for _ in 0..100 {
        for c in cases() {
            assert!(r.register(c.descriptor).is_err(), "{}", c.name);
            assert_eq!(snapshot(&r), before, "{}", c.name);
        }
    }
}

// 登録順の保持は spec に無い提案（既存の試験と同じ）。
#[test]
fn plg24_interleaved_valid_and_invalid_keeps_only_valid_in_order() {
    let mut r = PluginRegistry::new();
    let saml = |id| desc(id, ExternalAuthMethod::Saml, PluginContractVersion::CURRENT);
    assert_eq!(r.register(valid("p1")), Ok(()));
    assert!(r.register(saml("bad1")).is_err());
    assert_eq!(r.register(valid("p2")), Ok(()));
    assert!(r.register(valid("p1")).is_err());
    assert_eq!(r.register(valid("p3")), Ok(()));
    let ids: Vec<_> = r.descriptors().map(|d| d.plugin_id().clone()).collect();
    assert_eq!(ids, vec![pid("p1"), pid("p2"), pid("p3")]);
}

// 拒否された記述子の識別子は予約されない（spec に無い提案）。
#[test]
fn plg24_rejected_descriptor_does_not_reserve_plugin_id() {
    let cur = PluginContractVersion::CURRENT;
    let mut r = PluginRegistry::new();
    let bad_version = PluginContractVersion::new(cur.major() + 1, 0);
    assert!(
        r.register(desc("v", ExternalAuthMethod::Oidc, bad_version))
            .is_err()
    );
    assert_eq!(r.register(valid("v")), Ok(()));
    assert!(
        r.register(desc("s", ExternalAuthMethod::Saml, cur))
            .is_err()
    );
    assert_eq!(r.register(valid("s")), Ok(()));
}

#[test]
fn plugin_id_empty_is_rejected_before_registration() {
    assert!(PluginId::new("").is_err());
}
