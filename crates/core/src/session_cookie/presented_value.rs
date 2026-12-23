//! 要求の Cookie から認証 Cookie の値を読む（`SESS-4`・TASK-214）。
//!
//! ヘッダ名は持たず、値の行を受け取るのは呼び出し側（組込み先）。名前は仮称。
//! これを置いただけで `SESS-4`・`SESS-5` を満たしたことにはならない（`ACPT-7`）。

use fandhe_auth_secret::SecretString;

use super::{SessionCookieAttributes, is_cookie_octet};
use crate::db_contract::PresentedSession;

impl SessionCookieAttributes {
    /// 同名がちょうど 1 件で形が正しいときだけ `Some`。有効かは判断しない（DB の照会が決める。`SESS-9`）。
    ///
    /// - 前提: 要求の Cookie ヘッダ行の値を全部、コンマで連結せずに渡す。1 行だけを渡したり、
    ///   先に map へ畳んだりすると、同名の重複が見えなくなる。
    /// - `None`: 理由は区別しない。
    // TODO(TASK-217): 形の不正と「なし」の区別、`SessionState` への対応付け。
    pub(crate) fn read_session_value<'a>(
        &self,
        cookie_lines: impl IntoIterator<Item = &'a [u8]>,
    ) -> Option<PresentedSession> {
        let name = self.name().as_bytes();
        let mut found: Option<&[u8]> = None;
        let pairs = cookie_lines
            .into_iter()
            .flat_map(|line| line.split(|&b| b == b';'));
        for pair in pairs {
            // 数える側は広く取る（前後の空白や `=` の欠けがあっても同名なら 1 件）。
            let raw_name = pair.split(|&b| b == b'=').next().unwrap_or(pair);
            if raw_name.trim_ascii() != name {
                continue;
            }
            // 値を見る前に件数で拒む（どれが本物か判別できない）。
            if found.replace(pair).is_some() {
                return None;
            }
        }
        // 採る側は狭く取る。名前の前は OWS（SP・HTAB）だけを許し、CR・LF などは拒む。
        let mut pair = found?;
        while let [b' ' | b'\t', rest @ ..] = pair {
            pair = rest;
        }
        let value = pair.strip_prefix(name)?.strip_prefix(b"=")?;
        if value.is_empty() || !value.iter().all(|&b| is_cookie_octet(b)) {
            return None;
        }
        PresentedSession::new(SecretString::new(core::str::from_utf8(value).ok()?))
    }
}
