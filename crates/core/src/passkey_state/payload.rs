//! 保存する state の本体の符号化（TASK-190 2/8。`PKEY-9`・`PKEY-14`）。名前・形は仮称で人の確認待ち（ACPT-7）。
//!
//! 形: 版 `0x01`、種類のタグ（1〜4）、再認証・追加登録だけ本人の長さ（u32 big-endian、1 以上）と本人、残りが不透明な本体（空は不可）。
//! 版・タグ・長さが合わないものは全て `None`（厳格に読む）。作業用のバイト列は関数の中の一時の値に限る（SECR-30・SECR-33）。

use crate::db_contract::{PrincipalId, WebauthnStatePayload};
use crate::passkey_state::StateBinding;
use fandhe_auth_secret::SecretString;

const VERSION: u8 = 1;
const TAG_REGISTER: u8 = 1;
const TAG_LOGIN: u8 = 2;
const TAG_REAUTH: u8 = 3;
const TAG_ADD_PASSKEY: u8 = 4;

/// 読み戻した種類・本人・本体。`Debug` は固定の文字列で、`PartialEq`・`Display` は持たない（SECR-23）。
pub(crate) struct DecodedState {
    binding: StateBinding,
    body: SecretString,
}

impl DecodedState {
    /// 種類と本人。
    pub(crate) fn binding(&self) -> &StateBinding {
        &self.binding
    }

    /// 不透明な本体。
    pub(crate) fn body(&self) -> &SecretString {
        &self.body
    }
}

impl std::fmt::Debug for DecodedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DecodedState(..)")
    }
}

/// 種類・本人・本体を保存用の本体にする。本体が空、または本人が長すぎるときは `None`。
pub(super) fn encode(binding: &StateBinding, body: &SecretString) -> Option<WebauthnStatePayload> {
    let body = body.expose().as_bytes();
    if body.is_empty() {
        return None;
    }
    let mut out = vec![VERSION];
    match binding {
        StateBinding::Register => out.push(TAG_REGISTER),
        StateBinding::Login => out.push(TAG_LOGIN),
        StateBinding::Reauth(p) | StateBinding::AddPasskey(p) => {
            out.push(if matches!(binding, StateBinding::Reauth(_)) {
                TAG_REAUTH
            } else {
                TAG_ADD_PASSKEY
            });
            let len = u32::try_from(p.as_bytes().len()).ok()?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(p.as_bytes());
        }
    }
    out.extend_from_slice(body);
    WebauthnStatePayload::new(out)
}

/// [`encode`] の逆。形が合わなければ `None`。
pub(crate) fn decode(payload: &WebauthnStatePayload) -> Option<DecodedState> {
    let raw = payload.expose();
    let (&version, rest) = raw.split_first()?;
    if version != VERSION {
        return None;
    }
    let (&tag, rest) = rest.split_first()?;
    let (principal, body) = match tag {
        TAG_REGISTER | TAG_LOGIN => (None, rest),
        TAG_REAUTH | TAG_ADD_PASSKEY => {
            let (len, rest) = rest.split_first_chunk::<4>()?;
            let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
            if len == 0 || rest.len() <= len {
                return None;
            }
            let (p, body) = rest.split_at(len);
            (Some(PrincipalId::new(p.to_vec())?), body)
        }
        _ => return None,
    };
    if body.is_empty() {
        return None;
    }
    let binding = match (tag, principal) {
        (TAG_REGISTER, None) => StateBinding::Register,
        (TAG_LOGIN, None) => StateBinding::Login,
        (TAG_REAUTH, Some(p)) => StateBinding::Reauth(p),
        (TAG_ADD_PASSKEY, Some(p)) => StateBinding::AddPasskey(p),
        _ => return None,
    };
    let body = String::from_utf8(body.to_vec()).ok()?;
    Some(DecodedState {
        binding,
        body: SecretString::new(body),
    })
}
