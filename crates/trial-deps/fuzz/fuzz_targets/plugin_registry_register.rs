#![forbid(unsafe_code)]
#![no_main]

//! PLG-15・PLG-24・PLG-37: `PluginRegistry::register` に任意の記述子の列を渡し、受理の条件が模型と一致すること、
//! 拒否したときに登録簿が変わらない（上書き 0・削除 0）ことを確かめる。欠陥が 1 つなら誤りの種類も一致させる。
//!
//! 模型の（方式, 出所）の組は `plugin_registry` の提案を写したもので、spec の値ではない。SAML の拒否は暫定
//! （`D-2026-12-02-4` の (3)(d)）。登録の成功は Plugin の安全を意味しない（`PLG-22`）。
//!
//! SECR-23・SECR-26: 固定の文言の `assert!` だけを使う。crash の入力は `fuzz/artifacts/` と stderr に出るので、
//! PR・Issue・記録に貼らない。`ACPT-38` の 6 対象ではなく、〔仮想〕の確認で確定にしない（`ACPT-7`）。置き場は仮（`TASK-117`）。

use std::collections::BTreeSet;

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry, SubjectSource,
};
use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const METHODS: [ExternalAuthMethod; 3] = [
    ExternalAuthMethod::Oidc,
    ExternalAuthMethod::OAuth,
    ExternalAuthMethod::Saml,
];
const SOURCES: [SubjectSource; 2] = [SubjectSource::OidcSub, SubjectSource::OauthStableId];

fn run(u: &mut Unstructured<'_>) -> Result<(), libfuzzer_sys::arbitrary::Error> {
    let mut registry = PluginRegistry::new();
    let mut ids: Vec<String> = Vec::new();
    let steps = u.int_in_range(1..=16_u8)?;
    for _ in 0..steps {
        let reuse = !ids.is_empty() && u.arbitrary::<bool>()?;
        let raw: String = if reuse {
            let idx = usize::from(u.arbitrary::<u8>()?) % ids.len();
            ids[idx].clone()
        } else {
            u.arbitrary()?
        };
        let Ok(id) = PluginId::new(raw.as_str()) else {
            assert!(raw.is_empty(), "PluginId rejected a non-empty value");
            continue;
        };
        let method = METHODS[usize::from(u.arbitrary::<u8>()?) % METHODS.len()];
        let source = SOURCES[usize::from(u.arbitrary::<u8>()?) % SOURCES.len()];
        let version = if u.arbitrary::<bool>()? {
            PluginContractVersion::CURRENT
        } else {
            PluginContractVersion::new(u.arbitrary()?, u.arbitrary()?)
        };
        let descriptor = if u.arbitrary::<bool>()? {
            PluginDescriptor::new_with_subject_source(
                id.clone(),
                method,
                version,
                BTreeSet::new(),
                source,
            )
        } else {
            PluginDescriptor::new(id.clone(), method, version, BTreeSet::new())
        };

        let cur = PluginContractVersion::CURRENT;
        let method_ok = method != ExternalAuthMethod::Saml;
        let pair_ok = (descriptor.method() == ExternalAuthMethod::Oidc
            && descriptor.subject_source() == SubjectSource::OidcSub)
            || (descriptor.method() == ExternalAuthMethod::OAuth
                && descriptor.subject_source() == SubjectSource::OauthStableId);
        let version_ok = version.major() == cur.major() && version.minor() <= cur.minor();
        let fresh = !registry.contains(&id);
        let ok_expected = method_ok && pair_ok && version_ok && fresh;

        let before: Vec<PluginDescriptor> = registry.descriptors().cloned().collect();
        let len_before = registry.len();
        let result = registry.register(descriptor.clone());
        assert!(
            result.is_ok() == ok_expected,
            "register result differs from the model"
        );
        match result {
            Ok(()) => {
                assert!(registry.len() == len_before + 1, "len did not grow by one");
                assert!(registry.contains(&id), "registered id is missing");
                assert!(
                    registry.descriptor(&id) == Some(&descriptor),
                    "stored descriptor differs"
                );
                ids.push(raw);
            }
            Err(e) => {
                let after: Vec<PluginDescriptor> = registry.descriptors().cloned().collect();
                assert!(
                    registry.len() == len_before && after == before,
                    "registry changed on rejection"
                );
                assert!(
                    registry.contains(&id) == !fresh,
                    "contains changed on rejection"
                );
                // SAML には許可の組が無いので、出所の欠陥は登録できる方式のときだけ数える。
                let defects: Vec<PluginRegisterError> = [
                    (!method_ok, PluginRegisterError::MethodNotRegistrable),
                    (
                        method_ok && !pair_ok,
                        PluginRegisterError::SubjectSourceNotAllowed,
                    ),
                    (!version_ok, PluginRegisterError::UnsupportedContractVersion),
                    (!fresh, PluginRegisterError::DuplicatePluginId),
                ]
                .into_iter()
                .filter_map(|(unmet, kind)| unmet.then_some(kind))
                .collect();
                if let [expected] = defects.as_slice() {
                    assert!(
                        e == *expected,
                        "error kind differs from the single unmet condition"
                    );
                } else {
                    // 検査の順は spec に無いので、欠陥が複数なら種類を 1 つに固定しない。
                    assert!(
                        defects.contains(&e),
                        "error kind does not match an unmet condition"
                    );
                }
            }
        }
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let _ = run(&mut u);
});
