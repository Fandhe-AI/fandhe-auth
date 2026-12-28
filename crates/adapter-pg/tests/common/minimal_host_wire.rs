//! 子プロセスの最小の組込み先との、行のやり取りの形（試験専用。TASK-716。`D-2026-12-25-3` の (3)(h)）。
//!
//! - 要求は `mh-req <番号> <操作名> [値...]`、応答は `mh-res <番号> <語>`。番号の無い応答は `mh-res - <語>`。
//! - 番号は `[1-9][0-9]{0,8}`。子は読めた番号が増えない行を番号なしの `bad` にする。
//! - 操作名は固定の一覧、値は hex と範囲つきの数だけ。秘密値を持つ型に `Debug` は実装しない（`SECR-23`）。
//!
//! 名前・操作名は仮称で、人の確認待ち。

use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_secret::SecretString;

use super::outbox_proc::{hex, unhex};

/// 要求の行の印。
pub const REQ: &str = "mh-req ";
/// 応答の行の印。
pub const RES: &str = "mh-res ";
/// `host.stop` で指定できる上限（ミリ秒。試験の値）。
pub const MAX_STOP_MS: u32 = 30_000;

/// 子が受ける操作。
pub enum Op {
    SessionInsert {
        value: SecretString,
        now_ms: i64,
    },
    SessionAuthenticate {
        value: SecretString,
        now_ms: i64,
    },
    SessionRevoke {
        value: SecretString,
        now_ms: i64,
    },
    PendingHold {
        key: SecretString,
        now_ms: i64,
    },
    PendingFind {
        key: SecretString,
        now_ms: i64,
    },
    PendingResume {
        key: SecretString,
        now_ms: i64,
    },
    /// `issuance_stop` の seed の入力で認可コードを交換する。
    IssueExchange {
        seed: SecretString,
    },
    /// `issuance_stop` の seed の入力で refresh を回転する。
    IssueRotate {
        seed: SecretString,
    },
    /// 受付を閉じ、進行中を `limit_ms` まで待つ。
    HostStop {
        limit_ms: u32,
    },
    /// 受け付けた後、`flow.release` まで待ってからセッションを保存する（流れを途中に置く試験の操作）。
    FlowPark {
        value: SecretString,
        now_ms: i64,
    },
    /// 待っている流れを進める。流れではないので停止中も受ける。
    FlowRelease,
}

/// 要求の行を読む。印か番号が読めなければ `None`、番号だけ読めれば操作が `None`。
pub fn parse_request(line: &str) -> Option<(u32, Option<Op>)> {
    let body = line.strip_suffix('\n').unwrap_or(line).strip_prefix(REQ)?;
    let mut fields = body.split(' ');
    let number = parse_number(fields.next()?)?;
    let rest: Vec<&str> = fields.collect();
    Some((number, Op::parse(&rest)))
}

fn parse_number(s: &str) -> Option<u32> {
    let shaped =
        (1..=9).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0');
    if shaped { s.parse().ok() } else { None }
}

fn parse_secret(s: &str) -> Option<SecretString> {
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(SecretString::new(String::from_utf8(unhex(s)?).ok()?))
}

impl Op {
    /// 上限 10 秒の停止（試験の値）。
    pub fn stop() -> Self {
        Self::HostStop { limit_ms: 10_000 }
    }

    /// 番号より後ろの欄を読む。未知の操作名・欄の過不足・hex でない値・範囲外の数は `None`。
    fn parse(fields: &[&str]) -> Option<Self> {
        match *fields {
            ["flow.release"] => Some(Self::FlowRelease),
            ["host.stop", limit] => {
                if !limit.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let limit_ms: u32 = limit.parse().ok()?;
                (limit_ms <= MAX_STOP_MS).then_some(Self::HostStop { limit_ms })
            }
            ["issue.exchange", seed] => Some(Self::IssueExchange {
                seed: parse_secret(seed)?,
            }),
            ["issue.rotate", seed] => Some(Self::IssueRotate {
                seed: parse_secret(seed)?,
            }),
            [name, value, now] => {
                let value = parse_secret(value)?;
                let now_ms: i64 = now.parse().ok()?;
                match name {
                    "session.insert" => Some(Self::SessionInsert { value, now_ms }),
                    "session.authenticate" => Some(Self::SessionAuthenticate { value, now_ms }),
                    "session.revoke" => Some(Self::SessionRevoke { value, now_ms }),
                    "pending.hold" => Some(Self::PendingHold { key: value, now_ms }),
                    "pending.find" => Some(Self::PendingFind { key: value, now_ms }),
                    "pending.resume" => Some(Self::PendingResume { key: value, now_ms }),
                    "flow.park" => Some(Self::FlowPark { value, now_ms }),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// 要求の行（改行つき）。秘密値の hex を含むので包んで返す。
    pub fn line(&self, number: u32) -> SecretString {
        let timed = |name: &str, value: &SecretString, now_ms: i64| {
            let value = SecretString::new(hex(value.expose().as_bytes()));
            SecretString::new(format!(
                "{REQ}{number} {name} {} {now_ms}\n",
                value.expose()
            ))
        };
        let seeded = |name: &str, seed: &SecretString| {
            let seed = SecretString::new(hex(seed.expose().as_bytes()));
            SecretString::new(format!("{REQ}{number} {name} {}\n", seed.expose()))
        };
        match self {
            Self::SessionInsert { value, now_ms } => timed("session.insert", value, *now_ms),
            Self::SessionAuthenticate { value, now_ms } => {
                timed("session.authenticate", value, *now_ms)
            }
            Self::SessionRevoke { value, now_ms } => timed("session.revoke", value, *now_ms),
            Self::PendingHold { key, now_ms } => timed("pending.hold", key, *now_ms),
            Self::PendingFind { key, now_ms } => timed("pending.find", key, *now_ms),
            Self::PendingResume { key, now_ms } => timed("pending.resume", key, *now_ms),
            Self::FlowPark { value, now_ms } => timed("flow.park", value, *now_ms),
            Self::IssueExchange { seed } => seeded("issue.exchange", seed),
            Self::IssueRotate { seed } => seeded("issue.rotate", seed),
            Self::HostStop { limit_ms } => {
                SecretString::new(format!("{REQ}{number} host.stop {limit_ms}\n"))
            }
            Self::FlowRelease => SecretString::new(format!("{REQ}{number} flow.release\n")),
        }
    }
}

/// 応答の語。値・ID・ハッシュ・誤りの文言は返さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Ready,
    Ok,
    Found,
    None,
    /// 取り出した保留が固定の要求と、または交換で返った grant が期待と一致しない。
    Mismatch,
    /// 保存先が拒否した（新しい発行が無い再利用の検知を含む）。
    Rejected,
    /// 保存先の失敗（成否不明を含む）。
    Failed,
    /// 受け付け中でない。
    Refused,
    /// 停止が上限までに進行中を待ち切れなかった。
    TimedOut,
    /// 読めない行。
    Bad,
}

impl Reply {
    const ALL: [(Self, &'static str); 10] = [
        (Self::Ready, "ready"),
        (Self::Ok, "ok"),
        (Self::Found, "found"),
        (Self::None, "none"),
        (Self::Mismatch, "mismatch"),
        (Self::Rejected, "rejected"),
        (Self::Failed, "failed"),
        (Self::Refused, "refused"),
        (Self::TimedOut, "timed-out"),
        (Self::Bad, "bad"),
    ];

    pub fn word(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(r, _)| *r == self)
            .map_or("bad", |(_, w)| w)
    }

    fn parse(word: &str) -> Option<Self> {
        Self::ALL.iter().find(|(_, w)| *w == word).map(|(r, _)| *r)
    }

    pub fn of_error(e: StoreError) -> Self {
        match e {
            StoreError::Rejected(_) => Self::Rejected,
            _ => Self::Failed,
        }
    }
}

/// 応答の行の印より後ろ（`<番号|-> <語>`）を読む。
pub fn parse_reply(body: &str) -> Option<(Option<u32>, Reply)> {
    let (number, word) = body.split_once(' ')?;
    let number = match number {
        "-" => None,
        n => Some(parse_number(n)?),
    };
    Some((number, Reply::parse(word)?))
}
