//! 台帳の 1 記録の書式。固定の順の行で、読み取りは余分な行も拒む。
//!
//! 種類・対象・actor の名前は PostgreSQL の参照実装にそろえる。

use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerChange, LedgerEntryKind, LedgerId, LedgerOperatorId,
    LedgerRecord, LedgerSeq, LedgerTarget, LedgerWriterId, NewLedgerEntry, PrincipalId,
    SigningKeyId, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;

use super::{hex, unhex};

const VERSION: &str = "fandhe-local-ledger-record-v1";
const END: &str = "end";
/// 値が無いことを表す語。
const NONE: &str = "-";

fn kind_text(kind: LedgerEntryKind) -> Result<&'static str, StoreError> {
    use LedgerEntryKind as K;
    Ok(match kind {
        K::CredentialRemoval => "credential_removal",
        K::RecoveryCredentialRemoval => "recovery_credential_removal",
        K::PrincipalSuspension => "principal_suspension",
        K::PrincipalReactivation => "principal_reactivation",
        K::PrincipalDeletion => "principal_deletion",
        K::SigningKeyRetirement => "signing_key_retirement",
        K::PrincipalApiKeysRevocation => "principal_api_keys_revocation",
        K::ContactChange => "contact_change",
        K::ConnectionDisable => "connection_disable",
        K::ConnectionReenable => "connection_reenable",
        K::Mark => "mark",
        _ => return Err(StoreError::Unknown),
    })
}

fn target_text(target: &LedgerTarget) -> Result<(&'static str, String), StoreError> {
    let (kind, id): (_, &[u8]) = match target {
        LedgerTarget::Principal(id) => ("principal", id.as_bytes()),
        LedgerTarget::Credential(id) => ("credential", id.as_bytes()),
        LedgerTarget::SigningKey(id) => ("signing_key", id.as_str().as_bytes()),
        LedgerTarget::Connection(id) => ("connection", id.as_str().as_bytes()),
        LedgerTarget::NoTarget => return Ok(("none", NONE.to_owned())),
        _ => return Err(StoreError::Unknown),
    };
    Ok((kind, hex(id)))
}

fn actor_text(actor: &LedgerActor) -> Result<(&'static str, String), StoreError> {
    Ok(match actor {
        LedgerActor::Principal(id) => ("principal", hex(id.as_bytes())),
        LedgerActor::Operator(id) => ("operator", hex(id.as_bytes())),
        LedgerActor::AutomaticMark => ("automatic_mark", NONE.to_owned()),
        LedgerActor::AutomaticRecord => ("automatic_record", NONE.to_owned()),
        _ => return Err(StoreError::Unknown),
    })
}

/// 追記する 1 件をファイルの中身にする。保存できない種類・対象・actor は誤り。
pub(super) fn encode(ledger: LedgerId, entry: &NewLedgerEntry) -> Result<String, StoreError> {
    let kind = kind_text(entry.kind())?;
    let (target_kind, target) = target_text(entry.target())?;
    let (actor_kind, actor) = actor_text(entry.actor())?;
    let ledger = hex(&ledger.to_bytes());
    let at = entry.at_ms();
    let writer = hex(&entry.writer().to_bytes());
    Ok(format!(
        "{VERSION}\nledger {ledger}\nkind {kind}\ntarget {target_kind} {target}\n\
        actor {actor_kind} {actor}\nat {at}\nwriter {writer}\n{END}\n"
    ))
}

fn optional_bytes(text: &str) -> Result<Option<Vec<u8>>, StoreError> {
    if text == NONE {
        return Ok(None);
    }
    unhex(text).map(Some).ok_or(StoreError::Unknown)
}

fn fixed(text: &str) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(unhex(text)?).ok()
}

/// 種類と対象から、core の構築子で変更を組み立てる。組の食い違いは `None`。
fn change_from(kind: &str, target_kind: &str, id: Option<Vec<u8>>) -> Option<LedgerChange> {
    type C = LedgerChange;
    let Some(id) = id else {
        return (kind == "mark" && target_kind == "none").then(C::automatic_mark);
    };
    let principal = |id| PrincipalId::new(id);
    let credential = |id| CredentialId::new(id);
    let connection = |id| ConnectionId::new(String::from_utf8(id).ok()?).ok();
    match (kind, target_kind) {
        ("credential_removal", "credential") => credential(id).map(C::credential_removal),
        ("recovery_credential_removal", "credential") => {
            credential(id).map(C::recovery_credential_removal)
        }
        ("principal_suspension", "principal") => principal(id).map(C::principal_suspension),
        ("principal_reactivation", "principal") => principal(id).map(C::principal_reactivation),
        ("principal_deletion", "principal") => principal(id).map(C::principal_deletion),
        ("principal_api_keys_revocation", "principal") => {
            principal(id).map(C::principal_api_keys_revocation)
        }
        ("contact_change", "principal") => principal(id).map(C::contact_change),
        ("signing_key_retirement", "signing_key") => {
            SigningKeyId::new(String::from_utf8(id).ok()?).map(C::signing_key_retirement)
        }
        ("connection_disable", "connection") => connection(id).map(C::connection_disable),
        ("connection_reenable", "connection") => connection(id).map(C::connection_reenable),
        _ => None,
    }
}

/// actor なしはそのまま返す。知らない種別や ID との食い違いは拒み、人の actor に写さない（`ORST-13`）。
fn actor_from(kind: &str, id: Option<Vec<u8>>) -> Result<Option<LedgerActor>, StoreError> {
    let actor = match (kind, id) {
        (NONE, None) => return Ok(None),
        ("principal", Some(id)) => PrincipalId::new(id).map(LedgerActor::Principal),
        ("operator", Some(id)) => LedgerOperatorId::new(id).map(LedgerActor::Operator),
        ("automatic_mark", None) => Some(LedgerActor::AutomaticMark),
        ("automatic_record", None) => Some(LedgerActor::AutomaticRecord),
        _ => None,
    };
    actor.map(Some).ok_or(StoreError::Unknown)
}

/// ファイルの中身を番号 `seq` の記録にする。台帳の ID が `ledger` と違う・読めない中身は誤り。
pub(super) fn decode(
    ledger: LedgerId,
    seq: LedgerSeq,
    text: &str,
) -> Result<LedgerRecord, StoreError> {
    let lines: Vec<&str> = text.split('\n').collect();
    let [version, id, kind, target, actor, at, writer, end, ""] = lines[..] else {
        return Err(StoreError::Unknown);
    };
    let field = |line: &'_ str, name: &str| {
        let rest = line.strip_prefix(name).and_then(|r| r.strip_prefix(' '));
        rest.map(str::to_owned).ok_or(StoreError::Unknown)
    };
    let pair = |value: &str| {
        let (kind, id) = value.split_once(' ').ok_or(StoreError::Unknown)?;
        Ok::<_, StoreError>((kind.to_owned(), optional_bytes(id)?))
    };
    if version != VERSION || end != END || fixed(&field(id, "ledger")?) != Some(ledger.to_bytes()) {
        return Err(StoreError::Unknown);
    }
    let (target_kind, target_id) = pair(&field(target, "target")?)?;
    let change = change_from(&field(kind, "kind")?, &target_kind, target_id);
    let (actor_kind, actor_id) = pair(&field(actor, "actor")?)?;
    let actor = actor_from(&actor_kind, actor_id)?;
    let at = field(at, "at")?;
    let at_ms: i64 = at.parse().map_err(|_| StoreError::Unknown)?;
    if at_ms.to_string() != at {
        return Err(StoreError::Unknown);
    }
    let writer = match field(writer, "writer")?.as_str() {
        NONE => None,
        value => Some(LedgerWriterId::new(
            fixed(value).ok_or(StoreError::Unknown)?,
        )),
    };
    let change = change.ok_or(StoreError::Unknown)?;
    Ok(LedgerRecord::new(ledger, seq, change, actor, at_ms, writer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lid() -> LedgerId {
        LedgerId::new([1; 16])
    }

    fn seq() -> LedgerSeq {
        LedgerSeq::new(5).expect("seq")
    }

    fn principal() -> PrincipalId {
        PrincipalId::new(vec![1; 16]).expect("principal")
    }

    /// 7 行の値から中身を組み立てる。
    fn text(kind: &str, target: &str, actor: &str, writer: &str) -> String {
        format!(
            "{VERSION}\nledger {}\nkind {kind}\ntarget {target}\nactor {actor}\nat 7\nwriter {writer}\n{END}\n",
            hex(&lid().to_bytes())
        )
    }

    fn sample() -> String {
        let id = hex(principal().as_bytes());
        let who = format!("principal {id}");
        text("principal_deletion", &who, &who, &hex(&[3; 16]))
    }

    #[test]
    fn every_buildable_change_round_trips_with_human_actors() {
        type C = LedgerChange;
        let credential = CredentialId::new(vec![4; 16]).expect("credential");
        let key = SigningKeyId::new("k1".to_owned()).expect("key");
        let connection = ConnectionId::new("c1").expect("connection");
        let changes = [
            C::credential_removal(credential.clone()),
            C::recovery_credential_removal(credential),
            C::principal_suspension(principal()),
            C::principal_reactivation(principal()),
            C::principal_deletion(principal()),
            C::principal_api_keys_revocation(principal()),
            C::contact_change(principal()),
            C::signing_key_retirement(key),
            C::connection_disable(connection.clone()),
            C::connection_reenable(connection),
        ];
        let operator = LedgerOperatorId::new(vec![2; 16]).expect("operator");
        let writer = LedgerWriterId::new([3; 16]);
        for actor in [
            LedgerActor::Principal(principal()),
            LedgerActor::Operator(operator),
        ] {
            for change in &changes {
                let entry =
                    NewLedgerEntry::new(change.clone(), actor.clone(), 7, writer).expect("entry");
                let body = encode(lid(), &entry).expect("encode");
                let want = LedgerRecord::new(
                    lid(),
                    seq(),
                    change.clone(),
                    Some(actor.clone()),
                    7,
                    Some(writer),
                );
                assert_eq!(decode(lid(), seq(), &body), Ok(want));
            }
        }
    }

    #[test]
    fn mark_and_missing_or_automatic_actors_are_not_turned_into_people() {
        for (actor, want) in [
            ("- -", None),
            ("automatic_mark -", Some(LedgerActor::AutomaticMark)),
            ("automatic_record -", Some(LedgerActor::AutomaticRecord)),
        ] {
            let body = text("mark", "none -", actor, NONE);
            let record = decode(lid(), seq(), &body).expect("record");
            assert_eq!(record.kind(), LedgerEntryKind::Mark);
            assert_eq!(record.target(), &LedgerTarget::NoTarget);
            assert_eq!(record.actor(), want.as_ref());
            assert_eq!(record.writer(), None);
        }
    }

    #[test]
    fn unreadable_content_is_an_error() {
        let good = sample();
        assert!(decode(lid(), seq(), &good).is_ok());
        let who = format!("principal {}", hex(principal().as_bytes()));
        let writer = hex(&[3; 16]);
        let kind = "principal_deletion";
        let cases = [
            String::new(),
            good[..good.len() - 1].to_owned(),
            good[..good.len() / 2].to_owned(),
            format!("{good}extra\n"),
            good.replace("record-v1", "record-v2"),
            good.replace("at 7", "at +7"),
            good.replace(&hex(&lid().to_bytes()), &hex(&[9; 16])),
            text("other", &who, &who, &writer),
            text("api_key_revocation", &who, &who, &writer),
            text(kind, &who.replace("principal", "credential"), &who, &writer),
            text(kind, "none -", &who, &writer),
            text("mark", &who, &who, &writer),
            text(kind, "principal zz", &who, &writer),
            text(kind, "principal ", &who, &writer),
            text(kind, &who, "other -", &writer),
            text(kind, &who, "principal -", &writer),
            text(kind, &who, "- 01", &writer),
            text(kind, &who, "automatic_mark 01", &writer),
            text(kind, &who, &who, &hex(&[3; 15])),
            text("signing_key_retirement", "signing_key ff", &who, &writer),
            text("connection_disable", "connection ff", &who, &writer),
        ];
        for (i, case) in cases.iter().enumerate() {
            assert_eq!(
                decode(lid(), seq(), case),
                Err(StoreError::Unknown),
                "case {i}"
            );
        }
    }
}
