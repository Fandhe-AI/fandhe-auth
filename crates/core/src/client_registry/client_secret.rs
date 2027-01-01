//! client secret を使う登録の判定（`SECR-8`・`OCL-18`・`OCL-19`。TASK-507 1/4）。
//!
//! 判定は登録された種別と認証方式だけから導く。secret の値も有無も見ず、`expose` しない。
//! 真になるのは confidential で `client_secret_basic` のときだけ（`private_key_jwt` が第一で、secret は互換のための選択。`OCL-18`）。
//! `client_secret_post` は列挙子に無い（`OCL-19`）。登録の `allow_post` はこの判定では見ず、提示の方式の判定は `client_secret_auth`。
//! 種別と方式と資格情報の組み合わせの拒否は `credentials`（`OCL-5`）が持つ。
//!
//! 2/4（#697）: 使う登録の `client_secret_hash` は argon2id の PHC 文字列の形だけを受ける（平文・空・他の方式は拒否）。
//! 字句と構造だけを見る。ハッシュの計算・デコード・照合はしない（組込み先が作り、照合は `OCL-18`）。
//! 形が合っても本当にハッシュかは確かめられない。厳しさ（`v=19` 必須・長さの範囲）は案で、強さの下限は置かない。
//!
//! 3/4（#698）: 読み込んだ登録の集合で列の保存形を検査する試験は `storage_form_tests`。
//! 4/4（#699）: 全登録の全項目のダンプを client secret の平文で走査する試験は `dump_scan_tests`。

use super::{ClientRegistration, ClientType, TokenEndpointAuthMethod};

/// 登録が client secret を使うか。使わない登録の `client_secret_hash` は空でなければならない（`credentials` が拒否する）。
pub(crate) fn uses_client_secret(reg: &ClientRegistration) -> bool {
    // 網羅的な match: 列挙子が増えたらビルドが失敗して判定の見直しに気づく。
    match (reg.client_type(), reg.token_endpoint_auth_method()) {
        (ClientType::Confidential, Some(TokenEndpointAuthMethod::ClientSecretBasic)) => true,
        (ClientType::Confidential, Some(TokenEndpointAuthMethod::PrivateKeyJwt)) => false,
        (ClientType::Confidential, None) => false,
        (ClientType::Public, Some(TokenEndpointAuthMethod::ClientSecretBasic)) => false,
        (ClientType::Public, Some(TokenEndpointAuthMethod::PrivateKeyJwt)) => false,
        (ClientType::Public, None) => false,
    }
}

const ITEM: &str = "client_secret_hash";
/// 検査の手間の上限（バイト）。
const MAX_LEN: usize = 256;
/// RFC 9106 の定義域の上限（並列度）。
const MAX_LANES: u64 = (1 << 24) - 1;

/// 拒否の理由。入力の値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientSecretFormReason {
    /// 使う登録なのに無い。
    Missing,
    /// 空。
    Empty,
    /// PHC 文字列の形でない（平文・他の方式・範囲外を含む）。
    NotPhcForm,
    /// 使わない登録に値がある。
    NotUsed,
}

/// 項目名と理由だけを持つ拒否（`SECR-11`・`SECR-13`・`SECR-30`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClientSecretFormRejected {
    reason: ClientSecretFormReason,
}

impl ClientSecretFormRejected {
    /// 拒否した項目名。
    pub(crate) fn item(&self) -> &'static str {
        ITEM
    }
    /// 拒否の理由。
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn reason(&self) -> ClientSecretFormReason {
        self.reason
    }
}

impl std::fmt::Display for ClientSecretFormRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match self.reason {
            ClientSecretFormReason::Missing => "required by the registered authentication method",
            ClientSecretFormReason::Empty => "must not be empty",
            ClientSecretFormReason::NotPhcForm => "must be an argon2id PHC string",
            ClientSecretFormReason::NotUsed => "not used by the registered authentication method",
        };
        write!(f, "{}: {why}", self.item())
    }
}

impl std::error::Error for ClientSecretFormRejected {}

/// 保存値の形を検査する（`SECR-8`・`OCL-18`）。`load::load_registrations` が `check_credentials` の後に必ず呼ぶ。
/// 値は検査の中だけで読み、返さず、保持しない。
pub(crate) fn check_client_secret_storage(
    reg: &ClientRegistration,
) -> Result<(), ClientSecretFormRejected> {
    let reject = |reason| Err(ClientSecretFormRejected { reason });
    let stored = reg.client_secret_hash();
    if !uses_client_secret(reg) {
        return match stored {
            None => Ok(()),
            Some(_) => reject(ClientSecretFormReason::NotUsed),
        };
    }
    let Some(stored) = stored else {
        return reject(ClientSecretFormReason::Missing);
    };
    let v = stored.expose();
    if v.is_empty() {
        reject(ClientSecretFormReason::Empty)
    } else if is_phc_form(v) {
        Ok(())
    } else {
        reject(ClientSecretFormReason::NotPhcForm)
    }
}

/// `$argon2id$v=19$m=<M>,t=<T>,p=<P>$<salt>$<hash>` の 1 形だけを字句で判定する。
fn is_phc_form(v: &str) -> bool {
    if v.len() > MAX_LEN {
        return false;
    }
    let parts: Vec<&str> = v.split('$').collect();
    let [lead, id, version, params, salt, hash] = parts.as_slice() else {
        return false;
    };
    lead.is_empty()
        && *id == "argon2id"
        && *version == "v=19"
        && params_in_range(params)
        && is_b64(salt, 11, 64)
        && is_b64(hash, 6, 86)
}

fn params_in_range(p: &str) -> bool {
    let fields: Vec<&str> = p.split(',').collect();
    let [m, t, l] = fields.as_slice() else {
        return false;
    };
    let (Some(m), Some(t), Some(l)) = (
        m.strip_prefix("m=").and_then(decimal),
        t.strip_prefix("t=").and_then(decimal),
        l.strip_prefix("p=").and_then(decimal),
    ) else {
        return false;
    };
    t >= 1 && (1..=MAX_LANES).contains(&l) && m >= 8 * l
}

/// 10 進の `u32`。空・符号・先頭の 0 を許さない。
fn decimal(s: &str) -> Option<u64> {
    if s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().map(u64::from)
}

/// 詰め（`=`）なしの B64。長さ mod 4 が 1 のものは正しい符号長でない。
fn is_b64(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.len() % 4 != 1
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// 試験用: 実行時に組み立てる PHC 形の値（`SECR-23`。リテラルのハッシュを置かない）。
#[cfg(test)]
pub(crate) fn phc_fixture(i: usize) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let part = |n: usize, salt: usize| -> String {
        (0..n)
            .map(|k| B64[(i * 31 + salt * 17 + k * 7 + k * k) % B64.len()] as char)
            .collect()
    };
    format!(
        "$argon2id$v=19$m=19456,t=2,p=1${}${}",
        part(22, 1),
        part(43, 2)
    )
}

#[cfg(test)]
mod dump_scan_tests;
#[cfg(test)]
mod storage_form_tests;
#[cfg(test)]
mod tests;
