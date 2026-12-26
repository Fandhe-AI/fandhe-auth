//! 署名カウンタの更新と state の消費の競合を壊した実装（TASK-606 5/6。AUDB-45・AUDB-9）。
//!
//! spec に変異の ID は無いので、`Mutant.id` は説明的な名前にする。`SplitUpdate`・`SplitConsume` は順に呼ぶだけなら正しく、競合でだけ破れる。
//! `UpdateTouchesState` は競合によらず、別テーブル（state）への副作用を検出する変異。
//! 模擬の保存は往復ごとに 1 回順を譲り、`join_all` が決まった順で回すので結果は毎回同じになる（AUDB-15）。
//! 〔モック〕の確認で、`AUDB-45` の確定にも組込み先の合格にも数えない（ACPT-7）。不合格の理由に ID・本体の値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    CredentialId, CredentialName, CredentialStore, NewCredential, PrincipalHandle, PrincipalId,
    Rejection, StoreError, StoredCredential, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Correct,
    /// 更新を「読んで判定」と「無条件に書く」の 2 往復に分ける。
    SplitUpdate,
    /// 更新が未消費の state を消費済みにする。
    UpdateTouchesState,
    /// 消費を「読む」と「書く」の 2 往復に分ける。
    SplitConsume,
}

struct Row {
    principal: Vec<u8>,
    id: Vec<u8>,
    name: Option<CredentialName>,
    count: u32,
}

#[derive(Default)]
struct Inner {
    rows: Vec<Row>,
    states: HashMap<Vec<u8>, (bool, WebauthnState)>,
}

struct Sim {
    mode: Mode,
    inner: Mutex<Inner>,
}

impl Sim {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn trip<T>(&self, f: impl FnOnce(&mut Inner) -> T + Send) -> T {
        yield_once().await;
        f(&mut self.inner.lock().unwrap())
    }
}

fn rej(r: Rejection) -> StoreError {
    StoreError::Rejected(r)
}

fn copy_state(s: &WebauthnState) -> WebauthnState {
    WebauthnState::new(
        WebauthnStateId::new(s.id().as_bytes().to_vec()).expect("id"),
        s.expires_at_ms(),
        fandhe_auth_core::db_contract::WebauthnStatePayload::new(s.payload().expose())
            .expect("payload"),
    )
}

impl CredentialStore for Sim {
    async fn register_additional_credential(
        &self,
        _: &fandhe_auth_core::db_contract::CredentialAddition,
    ) -> Result<(), fandhe_auth_core::db_contract::StoreError> {
        Err(fandhe_auth_core::db_contract::StoreError::Unknown)
    }

    fn register_credential(
        &self,
        c: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let id = c.credential_id().as_bytes().to_vec();
        let principal = c.principal().as_bytes().to_vec();
        async move {
            self.trip(move |g| {
                if g.rows.iter().any(|r| r.id == id) {
                    Err(rej(Rejection::AlreadyRegistered))
                } else {
                    g.rows.push(Row {
                        principal,
                        id,
                        name: None,
                        count: 0,
                    });
                    Ok(())
                }
            })
            .await
        }
    }
    fn list_credentials(
        &self,
        p: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        let p = p.as_bytes().to_vec();
        async move {
            Ok(self
                .trip(move |g| {
                    g.rows
                        .iter()
                        .filter(|r| r.principal == p)
                        .filter_map(|r| {
                            Some(StoredCredential::new(
                                CredentialId::new(r.id.clone())?,
                                r.name.clone(),
                                r.count,
                            ))
                        })
                        .collect()
                })
                .await)
        }
    }
    fn update_sign_count(
        &self,
        p: &PrincipalId,
        c: &CredentialId,
        n: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (p, c) = (p.as_bytes().to_vec(), c.as_bytes().to_vec());
        async move {
            match self.mode {
                Mode::SplitUpdate => {
                    let (p2, c2) = (p.clone(), c.clone());
                    let fresh = self
                        .trip(move |g| {
                            g.rows
                                .iter()
                                .any(|r| r.id == c2 && r.principal == p2 && r.count < n)
                        })
                        .await;
                    if !fresh {
                        return Err(rej(Rejection::Reused));
                    }
                    self.trip(move |g| {
                        if let Some(r) = g.rows.iter_mut().find(|r| r.id == c && r.principal == p) {
                            r.count = n;
                        }
                        Ok(())
                    })
                    .await
                }
                m => {
                    self.trip(move |g| {
                        if m == Mode::UpdateTouchesState {
                            g.states.values_mut().for_each(|s| s.0 = true);
                        }
                        match g
                            .rows
                            .iter_mut()
                            .find(|r| r.id == c && r.principal == p && r.count < n)
                        {
                            Some(row) => {
                                row.count = n;
                                Ok(())
                            }
                            None => Err(rej(Rejection::Reused)),
                        }
                    })
                    .await
                }
            }
        }
    }
    fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn rename_credential(
        &self,
        p: &PrincipalId,
        c: &CredentialId,
        name: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (p, c, name) = (p.as_bytes().to_vec(), c.as_bytes().to_vec(), name.clone());
        async move {
            self.trip(
                move |g| match g.rows.iter_mut().find(|r| r.id == c && r.principal == p) {
                    Some(row) => {
                        row.name = Some(name);
                        Ok(())
                    }
                    None => Err(rej(Rejection::AlreadyConsumed)),
                },
            )
            .await
        }
    }
}

impl WebauthnStateStore for Sim {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let key = state.id().as_bytes().to_vec();
        let state = copy_state(state);
        async move {
            self.trip(move |g| {
                if let Entry::Vacant(e) = g.states.entry(key) {
                    e.insert((false, state));
                    Ok(())
                } else {
                    Err(rej(Rejection::AlreadyRegistered))
                }
            })
            .await
        }
    }
    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let key = id.as_bytes().to_vec();
        async move {
            let decide = move |g: &mut Inner, key: &[u8], write: bool| match g.states.get_mut(key) {
                None => Ok(None),
                Some((true, _)) => Err(rej(Rejection::AlreadyConsumed)),
                Some((used, s)) if now_ms < s.expires_at_ms() => {
                    if write {
                        *used = true;
                    }
                    Ok(Some(copy_state(s)))
                }
                Some(_) => Err(rej(Rejection::Expired)),
            };
            if self.mode == Mode::SplitConsume {
                let k = key.clone();
                let read = self.trip(move |g| decide(g, &k, false)).await;
                if read.is_ok() {
                    self.trip(move |g| {
                        if let Some(s) = g.states.get_mut(&key) {
                            s.0 = true;
                        }
                    })
                    .await;
                }
                read
            } else {
                self.trip(move |g| decide(g, &key, true)).await
            }
        }
    }
}

const SPLIT_UPDATE: Mutant = Mutant {
    id: "counter-race/split-update",
    shape: Shape::SplitReadThenWrite,
    targets: &["AUDB-45/counter-race"],
};
const UPDATE_TOUCHES_STATE: Mutant = Mutant {
    id: "counter-race/update-touches-state",
    shape: Shape::TouchesWebauthnState,
    targets: &["AUDB-45/counter-race"],
};
const SPLIT_CONSUME: Mutant = Mutant {
    id: "counter-race/split-consume",
    shape: Shape::SplitReadThenWrite,
    targets: &["AUDB-45/counter-race"],
};

fn correct() -> Sim {
    Sim::new(Mode::Correct)
}

fn detect(m: &Mutant, mode: fn() -> Sim) -> Detection {
    block_on(run_mutant(
        (
            "correct",
            correct,
            &contract::credential::counter_race::counter_race_cases(),
        ),
        (
            m,
            mode,
            &contract::credential::counter_race::counter_race_cases(),
        ),
    ))
}

fn split_update() -> Sim {
    Sim::new(Mode::SplitUpdate)
}
fn touches_state() -> Sim {
    Sim::new(Mode::UpdateTouchesState)
}
fn split_consume() -> Sim {
    Sim::new(Mode::SplitConsume)
}

#[test]
fn correct_store_passes_counter_race() {
    let r = block_on(run_cases(
        "correct",
        correct,
        &contract::credential::counter_race::counter_race_cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

#[test]
fn split_update_is_detected() {
    assert!(matches!(
        detect(&SPLIT_UPDATE, split_update),
        Detection::Detected { .. }
    ));
}

#[test]
fn update_touching_state_is_detected() {
    assert!(matches!(
        detect(&UPDATE_TOUCHES_STATE, touches_state),
        Detection::Detected { .. }
    ));
}

#[test]
fn split_consume_is_detected() {
    assert!(matches!(
        detect(&SPLIT_CONSUME, split_consume),
        Detection::Detected { .. }
    ));
}

#[test]
fn correct_store_as_mutant_is_undetected() {
    let d = detect(&SPLIT_UPDATE, correct);
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn mutants_behave_when_called_in_sequence() {
    // 順に呼ぶだけなら正しい（競合でだけ破れる）。
    let p = PrincipalId::new(vec![1; 16]).unwrap();
    let c = CredentialId::new(vec![2; 16]).unwrap();
    for mode in [Mode::SplitUpdate, Mode::SplitConsume] {
        let s = Sim::new(mode);
        block_on(async {
            s.register_credential(&NewCredential::new(p.clone(), c.clone()))
                .await
                .unwrap();
            assert_eq!(s.update_sign_count(&p, &c, 5).await, Ok(()));
            assert_eq!(
                s.update_sign_count(&p, &c, 5).await,
                Err(rej(Rejection::Reused))
            );
            assert_eq!(
                s.update_sign_count(&p, &c, 3).await,
                Err(rej(Rejection::Reused))
            );
            let st = WebauthnState::new(
                WebauthnStateId::new(vec![9; 33]).unwrap(),
                10,
                fandhe_auth_core::db_contract::WebauthnStatePayload::new(vec![1]).unwrap(),
            );
            s.issue_webauthn_state(&st).await.unwrap();
            assert!(matches!(
                s.consume_webauthn_state(st.id(), 1).await,
                Ok(Some(_))
            ));
            assert_eq!(
                s.consume_webauthn_state(st.id(), 1).await.err(),
                Some(rej(Rejection::AlreadyConsumed))
            );
        });
    }
}

#[test]
fn summary_records_all_mutants() {
    let mut summary = MutationSummary::default();
    summary.push(&SPLIT_UPDATE, detect(&SPLIT_UPDATE, split_update));
    summary.push(
        &UPDATE_TOUCHES_STATE,
        detect(&UPDATE_TOUCHES_STATE, touches_state),
    );
    summary.push(&SPLIT_CONSUME, detect(&SPLIT_CONSUME, split_consume));
    assert_eq!((summary.executed(), summary.undetected()), (3, 0));
}
