//! 分離の側（子）。`MemoryStore` を 1 つ持ち、stdin が閉じるまで要求の行を順に処理する。
//!
//! 受けるのは決まった操作名と型の値だけで、読めない行には `bad` を返す。標準エラーにも値を出さない。

use std::io::{BufRead, Write};

use fandhe_auth_core::db_contract::*;
use fandhe_auth_minimal_host::MemoryStore;
use fandhe_auth_secret::SecretString;

use super::codec::{self, R, W};
use super::local::Prep;
use super::{MARK, block_on, flow_cases};

/// 子の入口の本体。呼ぶのは、argv に自分の名前があるときの `placement_child_entry` だけ。
pub fn serve() {
    let store = MemoryStore::new();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { return };
        let line = SecretString::new(line);
        let Some(request) = line.expose().strip_prefix(MARK) else {
            continue;
        };
        let answer = handle(&store, &mut R::new(request)).unwrap_or_else(|| W::new("bad"));
        let answer = answer.finish();
        let mut out = std::io::stdout().lock();
        if writeln!(out, "{MARK}{}", answer.expose())
            .and_then(|()| out.flush())
            .is_err()
        {
            return;
        }
    }
}

fn reply<T>(result: Result<T, StoreError>, put: impl FnOnce(W, T) -> Option<W>) -> Option<W> {
    match result {
        Ok(v) => put(W::new("ok"), v),
        Err(e) => Some(W::new("err").word(codec::error_name(e)?)),
    }
}

fn unit(result: Result<(), StoreError>) -> Option<W> {
    reply(result, |w, ()| Some(w))
}

fn handle(store: &MemoryStore, r: &mut R) -> Option<W> {
    match r.word()? {
        "session.insert" => {
            let kinds = codec::get_kinds(r)?;
            let record = codec::recorded(codec::get_session_record(r)?, &kinds)?;
            unit(block_on(store.insert_session(record)))
        }
        "session.authenticate" => {
            let presented = PresentedSession::new(r.secret()?)?;
            let result = block_on(store.authenticate_session(&presented, r.num()?));
            reply(result, |w, found| {
                Some(w.opt(found, |w, a| {
                    codec::put_principal(w.text(a.session().expose()), a.principal())
                }))
            })
        }
        "session.scope" => {
            let kinds = codec::get_kinds(r)?;
            let id = codec::get_session_id(r)?;
            // 通常でないスコープは、読めない要求と同じ拒否にする（IDLK-16）。
            if codec::get_session_scope(r)? != SessionScope::Standard {
                return None;
            }
            let change = SessionScopeAssignment::standard(id, r.num()?);
            unit(block_on(
                store.assign_session_scope(codec::recorded(change, &kinds)?),
            ))
        }
        "session.revoke" => {
            let kinds = codec::get_kinds(r)?;
            let change = SessionRevocation::new(codec::get_session_id(r)?, r.num()?);
            unit(block_on(
                store.revoke_session(codec::recorded(change, &kinds)?),
            ))
        }
        "session.list" => {
            let principal = codec::get_principal(r)?;
            let current = r.opt(codec::get_session_id)?;
            let now = r.num()?;
            let result = block_on(store.list_principal_sessions(&principal, current.as_ref(), now));
            reply(result, |w, v| {
                Some(codec::put_list(w, &v, codec::put_summary))
            })
        }
        "auth.issue" => unit(block_on(store.issue_auth_code(&codec::get_new_code(r)?))),
        "auth.exchange" => {
            let code = codec::get_code_value(r)?;
            let binding = codec::get_binding(r)?;
            let now = r.num()?;
            let kinds = codec::get_kinds(r)?;
            let set = codec::get_token_set(r)?;
            let issued = codec::recorded(&set, &kinds)?;
            let result = block_on(store.exchange_auth_code(&code, &binding, now, issued));
            reply(result, |w, g| Some(codec::put_grant(w, &g)))
        }
        "token.rotate" => {
            let kinds = codec::get_kinds(r)?;
            let rotation = codec::recorded(codec::get_rotation(r)?, &kinds)?;
            reply(block_on(store.rotate_refresh(rotation)), |w, o| {
                Some(w.word(match o {
                    RefreshRotationOutcome::Rotated => "rotated",
                    RefreshRotationOutcome::ReuseDetected => "reuse",
                    _ => return None,
                }))
            })
        }
        "token.revoke" => {
            let kinds = codec::get_kinds(r)?;
            let presented = PresentedRefresh::new(r.secret()?)?;
            let client = codec::get_client(r)?;
            let change = RefreshLineageRevocation::new(presented, client, r.num()?);
            unit(block_on(
                store.revoke_refresh_lineage(codec::recorded(change, &kinds)?),
            ))
        }
        "pending.hold" => {
            let (pending, capacity) = codec::get_new_pending(r)?;
            unit(block_on(store.hold_pending_authz(&pending, capacity)))
        }
        op @ ("pending.find" | "pending.resume") => {
            let key = PendingAuthzKey::new(r.secret()?)?;
            let now = r.num()?;
            let result = if op == "pending.find" {
                block_on(store.find_pending_authz(&key, now))
            } else {
                block_on(store.resume_pending_authz(&key, now))
            };
            reply(result, |w, v| Some(w.opt(v.as_ref(), codec::put_held)))
        }
        "pending.purge" => reply(
            block_on(store.purge_expired_pending_authz(r.num()?)),
            |w, n| Some(w.num(n)),
        ),
        "webauthn.issue" => unit(block_on(
            store.issue_webauthn_state(&codec::get_webauthn(r)?),
        )),
        "webauthn.consume" => {
            let id = WebauthnStateId::new(r.bytes()?)?;
            let result = block_on(store.consume_webauthn_state(&id, r.num()?));
            reply(result, |w, v| Some(w.opt(v.as_ref(), codec::put_webauthn)))
        }
        "device.start" => unit(block_on(store.start_device_request(&codec::get_device(r)?))),
        "device.code" => {
            let request = codec::get_device(r)?;
            let code = UserCodeHmac::new(r.array32()?);
            unit(block_on(store.insert_unique_user_code(
                &request,
                &code,
                r.num()?,
            )))
        }
        "device.approve" => {
            let id = codec::get_device_id(r)?;
            unit(block_on(store.approve_device_request(&id, r.num()?)))
        }
        "device.deny" => {
            let id = codec::get_device_id(r)?;
            unit(block_on(store.deny_device_request(&id, r.num()?)))
        }
        "device.exchange" => {
            let id = codec::get_device_id(r)?;
            unit(block_on(store.exchange_device_request(&id, r.num()?)))
        }
        "device.state" => {
            let id = codec::get_device_id(r)?;
            let result = block_on(store.device_request_state(&id, r.num()?));
            reply(result, |w, s| {
                Some(w.opt(s, |w, s| w.word(codec::device_state_name(s))))
            })
        }
        "signing.register" => unit(block_on(
            store.register_signing_key(&codec::get_signing_key(r)?),
        )),
        "signing.switch" => {
            let key = codec::get_signing_key(r)?;
            unit(block_on(store.switch_active_signing_key(&key, r.num()?)))
        }
        "signing.active" => {
            let result = block_on(store.active_signing_keys(codec::get_signing_alg(r)?));
            reply(result, |w, v| {
                Some(codec::put_list(w, &v, |w, k| w.text(k.as_str())))
            })
        }
        "issuance.issue" => {
            let result = block_on(store.issue_with_request_id(&codec::get_issuance(r)?));
            reply(result, |w, o| {
                Some(w.word(match o {
                    IssuanceOutcome::Issued => "issued",
                    IssuanceOutcome::AlreadyIssued => "already",
                    _ => return None,
                }))
            })
        }
        "issuance.exists" => reply(
            block_on(store.issuance_exists(&codec::get_issuance_id(r)?)),
            |w, b| Some(w.num(b)),
        ),
        "issuance.clients" => {
            let principal = codec::get_principal(r)?;
            reply(
                block_on(store.issued_clients_of_principal(&principal)),
                |w, v| Some(codec::put_list(w, &v, |w, c| w.bytes(c.as_bytes()))),
            )
        }
        "external.put" => unit(block_on(
            store.put_connection_registration(&codec::get_registration(r)?),
        )),
        "external.list" => reply(block_on(store.list_connection_registrations()), |w, v| {
            Some(codec::put_list(w, &v, codec::put_registration))
        }),
        "recovery.consume" => unit(block_on(
            store.consume_recovery_code(&codec::get_presented_recovery(r)?),
        )),
        "recovery.owner" => {
            let id = codec::get_recovery_id(r)?;
            let secret = r.secret()?;
            reply(
                block_on(store.find_recovery_code_owner(&id, &secret)),
                |w, v| Some(w.opt(v.as_ref(), codec::put_principal)),
            )
        }
        "recovery.revoke" => {
            let kinds = codec::get_kinds(r)?;
            let change = RecoveryCodeRevocation::new(codec::get_principal(r)?, r.num()?);
            unit(block_on(store.revoke_unused_recovery_codes(
                codec::recorded(change, &kinds)?,
            )))
        }
        "recovery.reissue" => {
            let kinds = codec::get_kinds(r)?;
            let change = codec::recorded(codec::get_reissue(r)?, &kinds)?;
            unit(block_on(store.reissue_recovery_codes(change)))
        }
        "prep.seed_session" => {
            let id = codec::get_session_id(r)?;
            unit(block_on(store.seed_session(
                &id,
                r.num()?,
                r.num()?,
                r.num()?,
            )))
        }
        "prep.count_issued" => {
            let code = codec::get_code_value(r)?;
            reply(block_on(store.issued_counts(&code)), |w, [a, b, c]| {
                Some(w.num(a).num(b).num(c))
            })
        }
        "prep.seed_refresh" => {
            let first = codec::get_refresh(r)?;
            let client = codec::get_client(r)?;
            unit(block_on(store.seed_first_refresh(&first, &client)))
        }
        "prep.count_refresh" => {
            let jtis = r.list(|r| RefreshJti::new(r.bytes()?))?;
            let result = block_on(store.refresh_counts(&jtis, r.num()?));
            reply(result, |w, [a, b, c]| Some(w.num(a).num(b).num(c)))
        }
        "flow" => Some(W::new("ok").text(&flow_cases::run_case(&r.text()?)?)),
        _ => None,
    }
}
