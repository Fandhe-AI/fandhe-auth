//! 変異（仮称 m83-*）: 接続の登録の往復を壊した実装（TASK-800 5/6。AUDB-83 の操作 (6)・AUDB-4）。
//!
//! 3 種を足す。`put` が 1 項目を落とす 3 件、`list` が一部の登録を落とす 2 件、`put` を「読んでから書く」2 往復に分けた 1 件。
//! 「落とす」は、省略できる欄が型に無いので固定の既定値への置き換えとして書く（書き手の読み）。
//! 模擬の保存は往復ごとに順を譲り、結果は毎回同じになる（AUDB-15）。
//! 〔モック〕の検知で、AUDB-83 の充足・確定の根拠にしない（ACPT-7）。不合格の理由に ID・値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{ExternalRegistration, ExternalStore, StoreError};
use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_db_tests::contract::external::cases;
use fandhe_auth_db_tests::runner::run_cases;
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    DropsMap,
    DropsPluginId,
    DropsMethod,
    ListDropsLast,
    ListDropsSaml,
    SplitReadThenWrite,
}

/// 対照と変異の差は `mode` だけ。ロックは `await` の向こうへ持ち越さない。
struct Registrations {
    rows: Mutex<Vec<ExternalRegistration>>,
    mode: Mode,
}

impl std::fmt::Debug for Registrations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Registrations(..)")
    }
}

/// 保存のときに落とした値の置き換え先（固定の目印）。
fn dropped(reg: &ExternalRegistration, mode: Mode) -> ExternalRegistration {
    let mut plugin = reg.plugin_id().clone();
    let mut method = reg.method();
    let mut map = reg.authn_context_map().clone();
    match mode {
        Mode::DropsMap => map = BTreeMap::new(),
        Mode::DropsPluginId => {
            plugin = PluginId::new("audb83-dropped-plugin".to_owned()).expect("marker")
        }
        Mode::DropsMethod => method = ExternalAuthMethod::Oidc,
        _ => {}
    }
    ExternalRegistration::new(reg.connection_id().clone(), plugin, method, map)
}

impl Registrations {
    fn has(&self, reg: &ExternalRegistration) -> bool {
        let g = self.rows.lock().unwrap();
        g.iter().any(|r| r.connection_id() == reg.connection_id())
    }

    fn append(&self, reg: &ExternalRegistration) {
        self.rows.lock().unwrap().push(dropped(reg, self.mode));
    }
}

impl ExternalStore for Registrations {
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        yield_once().await;
        if self.mode == Mode::SplitReadThenWrite {
            // 変異: 往復 1 で有無を読み、往復 2 で無条件に足す。
            let seen = self.has(registration);
            yield_once().await;
            if !seen {
                self.append(registration);
            }
            return Ok(());
        }
        // 対照と項目の変異: 1 往復で「無ければ足す」を原子的に行う。
        let mut g = self.rows.lock().unwrap();
        if !g
            .iter()
            .any(|r| r.connection_id() == registration.connection_id())
        {
            g.push(dropped(registration, self.mode));
        }
        Ok(())
    }

    async fn list_connection_registrations(&self) -> Result<Vec<ExternalRegistration>, StoreError> {
        yield_once().await;
        let mut out = self.rows.lock().unwrap().clone();
        match self.mode {
            Mode::ListDropsLast => {
                out.pop();
            }
            Mode::ListDropsSaml => out.retain(|r| r.method() != ExternalAuthMethod::Saml),
            _ => {}
        }
        Ok(out)
    }
}

fn store(mode: Mode) -> Registrations {
    Registrations {
        rows: Mutex::new(Vec::new()),
        mode,
    }
}

fn control() -> Registrations {
    store(Mode::Control)
}

const ROUNDTRIP: &[&str] = &["AUDB-83/roundtrip"];
const LIST_CASES: &[&str] = &["AUDB-83/list-all", "AUDB-83/roundtrip"];

const DROP_MAP: Mutant = Mutant {
    id: "m83-drop-map",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const DROP_PLUGIN: Mutant = Mutant {
    id: "m83-drop-plugin",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const DROP_METHOD: Mutant = Mutant {
    id: "m83-drop-method",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const LIST_DROP_LAST: Mutant = Mutant {
    id: "m83-list-drop-last",
    shape: Shape::DropsListedEntries,
    targets: LIST_CASES,
};
const LIST_DROP_SAML: Mutant = Mutant {
    id: "m83-list-drop-saml",
    shape: Shape::DropsListedEntries,
    targets: LIST_CASES,
};
const SPLIT_PUT: Mutant = Mutant {
    id: "m83-split-put",
    shape: Shape::SplitReadThenWrite,
    targets: &["AUDB-83/concurrent-put"],
};

fn mode_of(m: &Mutant) -> Mode {
    match m.id {
        "m83-drop-map" => Mode::DropsMap,
        "m83-drop-plugin" => Mode::DropsPluginId,
        "m83-drop-method" => Mode::DropsMethod,
        "m83-list-drop-last" => Mode::ListDropsLast,
        "m83-list-drop-saml" => Mode::ListDropsSaml,
        "m83-split-put" => Mode::SplitReadThenWrite,
        other => unreachable!("未知の変異 ID: {other}"),
    }
}

fn detect(m: &Mutant) -> Detection {
    let mode = mode_of(m);
    block_on(run_mutant(
        ("control", control, &cases()),
        (m, move || store(mode), &cases()),
    ))
}

const ALL: [&Mutant; 6] = [
    &DROP_MAP,
    &DROP_PLUGIN,
    &DROP_METHOD,
    &LIST_DROP_LAST,
    &LIST_DROP_SAML,
    &SPLIT_PUT,
];

#[test]
fn control_passes_contract_table() {
    let r = block_on(run_cases("control", control, &cases()));
    assert_eq!((r.executed(), r.failed()), (6, 0), "{:?}", r.outcomes());
}

#[test]
fn control_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("control", control, &cases()),
        (&SPLIT_PUT, control, &cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn drop_map_is_detected() {
    assert_eq!(
        detect(&DROP_MAP),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/roundtrip"
            ]
        }
    );
}

#[test]
fn drop_plugin_is_detected() {
    assert_eq!(
        detect(&DROP_PLUGIN),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/roundtrip"
            ]
        }
    );
}

#[test]
fn drop_method_is_detected() {
    assert_eq!(
        detect(&DROP_METHOD),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/roundtrip"
            ]
        }
    );
}

#[test]
fn list_drop_last_is_detected() {
    assert_eq!(
        detect(&LIST_DROP_LAST),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/list-all",
                "AUDB-83/roundtrip",
                "AUDB-83/no-secret-form"
            ]
        }
    );
}

#[test]
fn list_drop_saml_is_detected() {
    assert_eq!(
        detect(&LIST_DROP_SAML),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/list-all",
                "AUDB-83/roundtrip",
                "AUDB-83/no-secret-form"
            ]
        }
    );
}

#[test]
fn split_put_is_detected() {
    assert_eq!(
        detect(&SPLIT_PUT),
        Detection::Detected {
            failed: vec!["AUDB-83/concurrent-put"]
        }
    );
}

/// 分けた put は、1 本ずつ呼べば再 put でも件数が 1 のまま（自明に壊れた変異ではない）。
#[test]
fn split_put_is_correct_sequentially() {
    let s = store(Mode::SplitReadThenWrite);
    let reg = ExternalRegistration::new(
        fandhe_auth_core::external_login::ConnectionId::new("audb83-seq".to_owned()).unwrap(),
        PluginId::new("audb83-plugin".to_owned()).unwrap(),
        ExternalAuthMethod::Oidc,
        BTreeMap::new(),
    );
    block_on(async {
        s.put_connection_registration(&reg).await.unwrap();
        s.put_connection_registration(&reg).await.unwrap();
        assert_eq!(s.list_connection_registrations().await.unwrap().len(), 1);
    });
}

/// 項目を落とす変異は最初の put から効く（再 put に限らない）。
#[test]
fn drops_are_effective_on_the_first_put() {
    for mode in [Mode::DropsMap, Mode::DropsPluginId, Mode::DropsMethod] {
        let s = store(mode);
        let reg = ExternalRegistration::new(
            fandhe_auth_core::external_login::ConnectionId::new("audb83-first".to_owned()).unwrap(),
            PluginId::new("audb83-plugin".to_owned()).unwrap(),
            ExternalAuthMethod::Saml,
            BTreeMap::from([("audb83-ctx".to_owned(), "audb83-lv".to_owned())]),
        );
        block_on(s.put_connection_registration(&reg)).unwrap();
        let listed = block_on(s.list_connection_registrations()).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0] != reg, "a field must differ after the first put");
    }
}

#[test]
fn summary_records_external_m83() {
    let mut summary = MutationSummary::default();
    for m in ALL {
        summary.push(m, detect(m));
    }
    assert_eq!(summary.executed(), 6);
    assert_eq!(summary.undetected(), 0);
}
