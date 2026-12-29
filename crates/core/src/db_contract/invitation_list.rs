//! 未使用の招待の一覧を区切って読むための型（件数の上限と続きの位置）。
//!
//! 並びは識別子の文字列のバイト順の昇順で、続きの位置は「この識別子より後」を表す。位置は権限の証明にならない。
//! 名前・置き場・形は仮称で人の確認待ち（`ACPT-7`）。

use std::fmt;

use super::{InvitationHandle, OpenInvitation};

/// 1 ページで返す件数の上限。1 から [`Self::MAX`] までだけを持つ（仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvitationListLimit(usize);

impl InvitationListLimit {
    /// 上限の件数（100）。
    pub const MAX: Self = Self(100);

    /// 0 と [`Self::MAX`] を超える値は `None`。丸めない。
    pub fn new(limit: usize) -> Option<Self> {
        (1..=Self::MAX.0).contains(&limit).then_some(Self(limit))
    }

    /// 件数。
    pub fn get(self) -> usize {
        self.0
    }
}

/// 読み始める位置（仮称）。先頭は [`Self::first`] だけで表す。
///
/// 壊れた印は [`InvitationHandle::new`] が `None` にする。先頭と読み替えない。
#[derive(Clone, PartialEq, Eq)]
pub struct InvitationListPosition(Option<InvitationHandle>);

impl InvitationListPosition {
    /// 先頭から。
    pub fn first() -> Self {
        Self(None)
    }

    /// この識別子より後から。
    pub fn after(handle: InvitationHandle) -> Self {
        Self(Some(handle))
    }

    /// 先頭なら `None`。
    pub fn handle(&self) -> Option<&InvitationHandle> {
        self.0.as_ref()
    }
}

impl fmt::Debug for InvitationListPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitationListPosition(..)")
    }
}

/// 一覧の 1 ページ（仮称）。件数は [`InvitationListLimit::MAX`] 以下で、識別子の狭義の昇順。
#[derive(Clone)]
pub struct OpenInvitationList {
    invitations: Vec<OpenInvitation>,
    has_more: bool,
}

impl OpenInvitationList {
    /// 保存先が読んだ行から作る。`has_more` は、この後ろに対象の行がまだあること。
    ///
    /// 上限を超える件数・識別子が狭義の昇順でない並び・0 件で `has_more` が真の組は `None`。
    pub fn new(invitations: Vec<OpenInvitation>, has_more: bool) -> Option<Self> {
        let ascending = invitations
            .windows(2)
            .all(|w| w[0].handle().as_str() < w[1].handle().as_str());
        if invitations.len() > InvitationListLimit::MAX.get()
            || !ascending
            || (has_more && invitations.is_empty())
        {
            return None;
        }
        Some(Self {
            invitations,
            has_more,
        })
    }

    /// このページの行。
    pub fn rows(&self) -> &[OpenInvitation] {
        &self.invitations
    }

    /// このページの行を取り出す。
    pub fn into_rows(self) -> Vec<OpenInvitation> {
        self.invitations
    }

    /// 続きがあるときだけ、次の位置にする識別子（最後の行のもの）。
    pub fn next(&self) -> Option<&InvitationHandle> {
        self.invitations
            .last()
            .filter(|_| self.has_more)
            .map(OpenInvitation::handle)
    }
}

impl fmt::Debug for OpenInvitationList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenInvitationList(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::{Contact, PrincipalRole};

    fn handle(n: usize) -> InvitationHandle {
        InvitationHandle::new(format!("{n:021}A")).expect("handle")
    }

    fn row(n: usize) -> OpenInvitation {
        let contact = Contact::new("tst@example.invalid".to_string()).expect("contact");
        OpenInvitation::new(handle(n), contact, PrincipalRole::Member, 1)
    }

    fn rows(n: usize) -> Vec<OpenInvitation> {
        (0..n).map(row).collect()
    }

    #[test]
    fn limit_is_one_to_one_hundred() {
        assert!(InvitationListLimit::new(0).is_none());
        assert!(InvitationListLimit::new(1).is_some());
        assert!(InvitationListLimit::new(100) == Some(InvitationListLimit::MAX));
        assert!(InvitationListLimit::new(101).is_none());
    }

    #[test]
    fn page_rejects_too_many_disordered_or_empty_with_more() {
        assert!(OpenInvitationList::new(rows(100), true).is_some());
        assert!(OpenInvitationList::new(rows(101), false).is_none());
        assert!(OpenInvitationList::new(vec![row(2), row(1)], false).is_none());
        assert!(OpenInvitationList::new(vec![row(1), row(1)], false).is_none());
        assert!(OpenInvitationList::new(Vec::new(), true).is_none());
        assert!(OpenInvitationList::new(Vec::new(), false).is_some());
    }

    #[test]
    fn next_is_the_last_row_only_when_more_remain() {
        let more = OpenInvitationList::new(rows(2), true).expect("page");
        assert!(more.next() == Some(&handle(1)));
        let end = OpenInvitationList::new(rows(2), false).expect("page");
        assert!(end.next().is_none());
    }

    #[test]
    fn debug_shows_no_value() {
        let page = OpenInvitationList::new(rows(1), false).expect("page");
        assert!(format!("{page:?}") == "OpenInvitationList(<redacted>)");
        let position = InvitationListPosition::after(handle(7));
        assert!(format!("{position:?}") == "InvitationListPosition(..)");
    }
}
