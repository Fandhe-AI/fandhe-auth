//! 失効の通知の行と、送信 outbox の貸出・完了（`AUDB-22`・`AUDB-23`）。
//!
//! - 通知は失効と同じ単位で足す。配送は組込み先で、ここでは行わない。
//! - 貸出と完了は 1 行だけを書くので、全部を確かめた後にロックの中でその場で書く
//!   （状態を写す `atomically` を使うと、件数の 2 乗の時間になる）。

use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, StoreError,
    outbox_lease_expires_at_ms,
};

use super::digest::Digest;
use super::{MemoryStore, State};

/// 通知の宛先。
#[derive(Clone, PartialEq, Eq)]
pub(super) enum NoticeTarget {
    /// 認証セッションと、トークンを交換したクライアント。
    SessionClient(Digest, Vec<u8>),
    Agent(AgentRegistrationId),
    /// refresh の系列の番号。
    Lineage(u64),
}

#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq))]
pub(super) struct NoticeRow {
    pub(super) entry_id: OutboxEntryId,
    pub(super) jti: OutboxJti,
    /// 試験の準備で置いた行は宛先を持たない。
    pub(super) target: Option<NoticeTarget>,
    pub(super) lease: Option<(OutboxSenderId, i64)>,
    pub(super) completed_at_ms: Option<i64>,
}

/// 通知を 1 件足す。ID と `jti` は店の中の連番で、一意かつ再送で変わらない。
pub(super) fn push_notice(state: &mut State, target: NoticeTarget) -> Result<(), StoreError> {
    let seq = state.notice_seq.checked_add(1).ok_or(StoreError::Unknown)?;
    state.notice_seq = seq;
    let id = |prefix: &[u8]| [prefix, &seq.to_be_bytes()].concat();
    state.notices.push(NoticeRow {
        entry_id: OutboxEntryId::new(id(b"entry-")).ok_or(StoreError::Unknown)?,
        jti: OutboxJti::new(id(b"jti-")).ok_or(StoreError::Unknown)?,
        target: Some(target),
        lease: None,
        completed_at_ms: None,
    });
    Ok(())
}

impl MemoryStore {
    /// 貸出の無い 1 件か、期限が切れた（`期限 <= now_ms`）1 件を貸す。期限があふれるときは `Ok(None)`。
    pub(super) fn lease_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        let Some(until) = outbox_lease_expires_at_ms(now_ms, lease_ms) else {
            return Ok(None);
        };
        let mut state = self.lock()?;
        let row = state.notices.iter_mut().find(|n| {
            n.completed_at_ms.is_none() && n.lease.as_ref().is_none_or(|(_, u)| *u <= now_ms)
        });
        Ok(row.map(|row| {
            row.lease = Some((sender.clone(), until));
            LeasedOutboxNotice::new(row.entry_id.clone(), row.jti.clone(), until)
        }))
    }

    /// 未完了の行を完了にすれば `true`。完了済みと未知の ID は `false`。持ち主は照合しない（未決の暫定）。
    pub(super) fn finish_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let mut state = self.lock()?;
        let row = state
            .notices
            .iter_mut()
            .find(|n| n.entry_id == *entry_id && n.completed_at_ms.is_none());
        Ok(row.map(|row| row.completed_at_ms = Some(now_ms)).is_some())
    }
}
