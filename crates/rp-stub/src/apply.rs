//! 失効の適用の模擬。試験専用で、実物の RP ではない。
//!
//! 役割: push（`logout_token`）と pull（変更のフィード）で届いた失効を、共有の `jti` の冪等キーで
//! 1 回だけ適用し、適用のたびに適用ログへ 1 件積む（RVPG-8・RVPG-28・RVPG-38）。実際のセッションは失効させない。
//!
//! 契約:
//! - 冪等キーは `jti` の文字列の完全一致だけ。形は前提にしない（CLM-35）。中身が違っても比べない。
//! - 例外は検出力の確認の対照 [`RevocationApplier::without_idempotency_key`] だけで、同じ `jti` も毎回適用する。
//! - キーの登録は受理の後だけ。拒否・取得の失敗ではキーもログも変わらない。
//! - 本人単位の項目（RVPG-41）は `jti` があっても適用の対象外。
//!
//! この stub の試験の合格は RVPG-8 の確定の範囲を広げない（ACPT-7・A-2026-10-28-9）。実物との差は `docs/stubs/rp-stub.md`。

use std::collections::HashSet;

use crate::assertion::RpAssertionCaller;
use crate::feed::{ChangeFeedFetcher, ChangeFeedPort, FeedEntryKind, FetchError, FetchSummary};
use crate::logout::LogoutReceipt;

/// 失効の通知が届いた経路。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticePath {
    Push,
    Pull,
}

/// 適用の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    AlreadyApplied,
}

/// 適用ログの 1 件。
#[derive(Clone, PartialEq, Eq)]
pub struct AppliedRevocation {
    pub jti: String,
    pub path: NoticePath,
}

impl std::fmt::Debug for AppliedRevocation {
    /// `jti` の値は出さない（SECR-23〜27）。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppliedRevocation")
            .field("jti", &"<redacted>")
            .field("path", &self.path)
            .finish()
    }
}

/// push と pull で冪等キーを共有する、失効の適用の模擬。キーに上限・期限は無い（試験専用）。
#[derive(Default)]
pub struct RevocationApplier {
    applied_jtis: HashSet<String>,
    log: Vec<AppliedRevocation>,
    /// `true` は対照だけ。`Default` が冪等のままになる向きの名前にしている。
    ignore_key: bool,
}

impl std::fmt::Debug for RevocationApplier {
    /// 件数と経路だけを出す（SECR-23〜27）。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let paths: Vec<NoticePath> = self.log.iter().map(|a| a.path).collect();
        f.debug_struct("RevocationApplier")
            .field("applied", &self.log.len())
            .field("paths", &paths)
            .finish()
    }
}

impl RevocationApplier {
    pub fn new() -> Self {
        Self::default()
    }

    /// 検出力を確かめる対照専用。同じ `jti` を届いた回数だけ適用する。通常の試験では [`Self::new`] を使う（RVPG-8）。
    pub fn without_idempotency_key() -> Self {
        Self {
            ignore_key: true,
            ..Self::default()
        }
    }

    /// push の通知を適用する。
    /// - 前提: `receipt` は受け口が `Ok` で返した記録。検証していない値を渡さない。
    /// - 戻り値: 同じ `jti` を適用済みなら `AlreadyApplied`（記録の `duplicate` の印は見ない）。
    pub fn apply_push(&mut self, receipt: &LogoutReceipt) -> ApplyOutcome {
        self.apply(&receipt.jti, NoticePath::Push)
    }

    /// フィードを 1 回取得し、その取得で増えた認証セッションの失効の項目だけを適用する。
    /// - エラー: [`ChangeFeedFetcher::fetch`] の失敗をそのまま返し、キーもログも変えない。
    /// - `fetcher` を直接 `fetch` して取り込んだ項目は適用しない。
    pub fn fetch_and_apply<P: ChangeFeedPort>(
        &mut self,
        fetcher: &mut ChangeFeedFetcher,
        caller: &RpAssertionCaller,
        port: &mut P,
        assertion_jti: &str,
        now: u64,
    ) -> Result<FetchSummary, FetchError> {
        let before = fetcher.entries().len();
        let summary = fetcher.fetch(caller, port, assertion_jti, now)?;
        for entry in &fetcher.entries()[before..] {
            if let (FeedEntryKind::Session { .. }, Some(jti)) = (&entry.kind, &entry.jti) {
                self.apply(jti, NoticePath::Pull);
            }
        }
        Ok(summary)
    }

    /// 適用ログ（適用した順）。
    pub fn log(&self) -> &[AppliedRevocation] {
        &self.log
    }

    fn apply(&mut self, jti: &str, path: NoticePath) -> ApplyOutcome {
        let seen = !self.applied_jtis.insert(jti.to_owned());
        if seen && !self.ignore_key {
            return ApplyOutcome::AlreadyApplied;
        }
        self.log.push(AppliedRevocation {
            jti: jti.to_owned(),
            path,
        });
        ApplyOutcome::Applied
    }
}

/// 適用ログのうち、同じ `jti` の 2 回目以降の件数。
pub fn duplicate_applications(log: &[AppliedRevocation]) -> usize {
    let mut seen = HashSet::new();
    log.iter().filter(|a| !seen.insert(a.jti.as_str())).count()
}
