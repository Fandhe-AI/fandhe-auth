//! 復旧コード 8 本の生成（`LIFE-24`・`LIFE-28`・`SECR-2`）。
//!
//! 1 本は `<識別部>.<秘密部>`（どちらもパディングなしの base64url）。識別部と秘密部は別々の乱数から作る。
//! 秘密部は 128 ビットの固定で、長さと本数を変える口を置かない。保存とハッシュ化は持たない。
//! 提示された文字列の解析も同じ形の定数で行う。
//! 形・名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::db_contract::{NewRecoveryCode, RecoveryCodeId};
use crate::dpop::base64url;
use crate::ports::{Rng, RngError};

#[cfg(test)]
mod tests;

/// 本人に発行する本数（`LIFE-24`）。
const RECOVERY_CODE_COUNT: usize = 8;
/// 識別部のバイト数。秘密の長さに数えない。
const ID_BYTES: usize = 8;
/// 秘密部のバイト数。128 ビットの固定（`SECR-2`）。
const SECRET_BYTES: usize = 16;
const SEPARATOR: char = '.';
const ID_CHARS: usize = 11;
const SECRET_CHARS: usize = 22;
const CODE_CHARS: usize = ID_CHARS + 1 + SECRET_CHARS;

const _: () = assert!(SECRET_BYTES * 8 == 128);
const _: () = assert!(ID_CHARS == (ID_BYTES * 4).div_ceil(3));
const _: () = assert!(SECRET_CHARS == (SECRET_BYTES * 4).div_ceil(3));

/// 本人に渡す平文の組。所有権を消費して 1 回だけ取り出す。
/// `Clone`・`PartialEq`・`Display` を持たず、`Debug` は固定の文字列（`SECR-11`・`SECR-23`）。
pub(crate) struct IssuedRecoveryCodes(Vec<SecretString>);

impl IssuedRecoveryCodes {
    /// コード全体の平文を move で渡す。
    pub(crate) fn into_plaintexts(self) -> Vec<SecretString> {
        self.0
    }
}

impl fmt::Debug for IssuedRecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedRecoveryCodes(..)")
    }
}

/// 生成した 1 組。保存に回す形と本人に渡す形を同じ順で持つ。
pub(crate) struct GeneratedRecoveryCodes {
    stored: Vec<NewRecoveryCode>,
    issued: IssuedRecoveryCodes,
}

impl GeneratedRecoveryCodes {
    /// （保存に回す組, 本人に渡す組）に分ける。
    pub(crate) fn into_parts(self) -> (Vec<NewRecoveryCode>, IssuedRecoveryCodes) {
        (self.stored, self.issued)
    }
}

/// 8 本を作る。識別部の重複は見ない（保存の操作の型が拒否する）。
///
/// # Errors
///
/// `rng` の失敗。途中まで作った分も捨てる（`HOST-2`）。
pub(crate) fn generate_recovery_codes(rng: &dyn Rng) -> Result<GeneratedRecoveryCodes, RngError> {
    let mut stored = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut issued = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let (code, plaintext) = generate_one(rng)?;
        stored.push(code);
        issued.push(plaintext);
    }
    Ok(GeneratedRecoveryCodes {
        stored,
        issued: IssuedRecoveryCodes(issued),
    })
}

fn generate_one(rng: &dyn Rng) -> Result<(NewRecoveryCode, SecretString), RngError> {
    // 作業用のバッファは消去しない（`SECR-22` は最善努力。消去されるのは `SecretString` だけ）。
    let mut id = [0u8; ID_BYTES];
    rng.fill(&mut id)?;
    let mut random = [0u8; SECRET_BYTES];
    rng.fill(&mut random)?;
    let secret = base64url::encode(&random);
    let mut full = String::with_capacity(CODE_CHARS);
    full.push_str(&base64url::encode(&id));
    full.push(SEPARATOR);
    full.push_str(&secret);
    // どちらも空でないので `None` にならない。到達しない分岐は失敗に畳む（fail-closed）。
    let code = RecoveryCodeId::new(id.to_vec())
        .and_then(|id| NewRecoveryCode::new(id, SecretString::new(secret)))
        .ok_or(RngError::Unavailable)?;
    Ok((code, SecretString::new(full)))
}

/// 提示された文字列を（識別部, 秘密部）に分ける。生成する形と完全に一致するものだけを受ける。
///
/// 大小の変換・空白の除去・似た文字の置き換えはしない。失敗は `None` で、入力を運ばない（`SECR-23`）。
/// 識別部は復号したバイト列、秘密部は保存に回すときと同じ base64url の文字列。
pub(crate) fn parse_recovery_code(
    presented: &SecretString,
) -> Option<(RecoveryCodeId, SecretString)> {
    let code = presented.expose();
    if code.len() != CODE_CHARS || !code.get(ID_CHARS..=ID_CHARS)?.starts_with(SEPARATOR) {
        return None;
    }
    let id = base64url::decode(code.get(..ID_CHARS)?.as_bytes())?;
    let secret = code.get(ID_CHARS + 1..)?;
    // 秘密部は復号せずに文字と末尾の正準さだけを見る（消去されない写しを作らない）。
    // 長さは上の全体の長さと区切りの位置で 22 文字に決まり、正準なら 16 バイトになる。
    if id.len() != ID_BYTES || !base64url::is_canonical(secret.as_bytes()) {
        return None;
    }
    Some((
        RecoveryCodeId::new(id)?,
        SecretString::new(secret.to_owned()),
    ))
}
