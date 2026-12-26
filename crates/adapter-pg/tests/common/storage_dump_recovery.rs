//! 復旧コードを発行し、照合・消費・失効・再発行を流す駆動（TASK-505 4/6。SECR-2・SECR-4。試験専用）。
//!
//! 本人 100 人に 8 本ずつ発行し（800 本）、25 人ずつの群で 消費・失効・再発行・手つかず に分ける。
//! 再発行の 25 人は新しい 8 本が増え、合計はちょうど 1,000 本。1 本につき秘密部と全体の 2 件を登録する。
//! 値は試験専用で、形は発行（`recovery_code_issue`）に合わせる（base64url の識別部 8 バイト + `.` + 秘密部 16 バイト）。
//! 識別部は ID として正当にダンプへ入るので針にしない。参照実装・〔仮想〕での合格で、確定に数えない（ACPT-7・CG-2）。

use super::recovery_acting::standard_session;
use super::storage_dump::{BEFORE, Issued, REVOKE_AT, id16};
use super::{base64url, rand_secret, sha256};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, NewRecoveryCode,
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_it_harness::scan_registry::RegistryKind;
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

pub const PRINCIPALS: usize = 100;
pub const PER_PRINCIPAL: usize = 8;
/// 本人の群の大きさ。群 0 消費・群 1 失効・群 2 再発行・群 3 手つかず。
const GROUP_PRINCIPALS: usize = 25;
/// 発行する本数（800 + 再発行の 200）。
pub const TOTAL_CODES: usize = PRINCIPALS * PER_PRINCIPAL + GROUP_PRINCIPALS * PER_PRINCIPAL;

/// 操作の結果の数（値は持たない）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryOutcomes {
    pub issued: usize,
    pub owner_found: usize,
    pub consumed: usize,
    pub replay_rejected: usize,
    pub revoked: usize,
    pub reissued: usize,
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

struct Code {
    id: Vec<u8>,
    secret: SecretString,
}

/// 8 本を作り、秘密部と全体を登録の一覧に積む。
fn mint(next: &mut usize, issued: &mut Issued) -> Vec<Code> {
    (0..PER_PRINCIPAL)
        .map(|_| {
            // 8 バイトの一意な識別部と、16 バイトの秘密部。
            let mut id = vec![0xF0; 4];
            id.extend_from_slice(&u32::try_from(*next).expect("index").to_be_bytes());
            *next += 1;
            let secret = SecretString::new(base64url(&sha256(&rand_secret())[..16]));
            let whole = SecretString::new(format!("{}.{}", base64url(&id), secret.expose()));
            issued.push((RegistryKind::RecoveryCode, secret.clone()));
            issued.push((RegistryKind::RecoveryCode, whole));
            Code { id, secret }
        })
        .collect()
}

fn new_codes(codes: &[Code]) -> Vec<NewRecoveryCode> {
    codes
        .iter()
        .map(|c| {
            let id = RecoveryCodeId::new(c.id.clone()).expect("id");
            NewRecoveryCode::new(id, c.secret.clone()).expect("new")
        })
        .collect()
}

fn reissue(
    current: &AuthenticatedSession,
    codes: &[Code],
    at: i64,
) -> Recorded<RecoveryCodeReissue> {
    let acting = ActingSessionCondition::new(current.clone(), at);
    rec(RecoveryCodeReissue::new(acting, new_codes(codes)).expect("reissue"))
}

/// 契約の trait で受け、変異の store に差し替えられる形にする（#741）。
/// 戻りの 3 つ目は陽性対照用の、手つかずの 1 本の秘密部（試験の中だけで使い、出さない）。
pub async fn recovery_codes<R: RecoveryCodeStore>(
    store: &R,
    pool: &PgPool,
) -> (Issued, RecoveryOutcomes, SecretString) {
    let (mut issued, mut o, mut next) = (Issued::new(), RecoveryOutcomes::default(), 0usize);
    let mut probe = None;
    for n in 0..PRINCIPALS {
        let p = PrincipalId::new(id16(0xF1, n)).expect("principal");
        let codes = mint(&mut next, &mut issued);
        let current = standard_session(pool, &p).await;
        store
            .reissue_recovery_codes(reissue(&current, &codes, BEFORE))
            .await
            .expect("issue");
        o.issued += PER_PRINCIPAL;
        match n / GROUP_PRINCIPALS {
            0 => {
                let c = &codes[0];
                let id = RecoveryCodeId::new(c.id.clone()).expect("id");
                let found = store.find_recovery_code_owner(&id, &c.secret).await;
                assert!(found == Ok(Some(p.clone())), "owner lookup failed");
                o.owner_found += 1;
                let presented =
                    || PresentedRecoveryCode::new(p.clone(), id.clone(), c.secret.clone());
                let first = store
                    .consume_recovery_code(&presented().expect("code"))
                    .await;
                assert_eq!(first, Ok(()));
                o.consumed += 1;
                let again = store
                    .consume_recovery_code(&presented().expect("code"))
                    .await;
                assert_eq!(again, Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
                o.replay_rejected += 1;
            }
            1 => {
                let r = Recorded::new(
                    RecoveryCodeRevocation::new(p.clone(), REVOKE_AT),
                    ChangeKind::Revocation,
                );
                assert_eq!(store.revoke_unused_recovery_codes(r).await, Ok(()));
                o.revoked += 1;
            }
            2 => {
                let fresh = mint(&mut next, &mut issued);
                let r = store
                    .reissue_recovery_codes(reissue(&current, &fresh, REVOKE_AT))
                    .await;
                assert_eq!(r, Ok(()));
                o.issued += PER_PRINCIPAL;
                o.reissued += 1;
            }
            _ => {
                probe.get_or_insert_with(|| codes[0].secret.clone());
            }
        }
    }
    (issued, o, probe.expect("untouched group"))
}
