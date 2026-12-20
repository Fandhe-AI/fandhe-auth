//! 標準の検出力の対照（TASK-500 5/6。AAUD-31）。メモリの面だけで完結し、ファイルを作らない。
//!
//! 役割: 後処理（試験の末尾・CI）が `checked_scan` に渡す [`PowerControl`] を作る。値は実行時の乱数で、固定の値を置かない。
//! 契約: 模擬のログは試験専用の入力で、実物の出力ではない。環境変数・引数・feature で外せない（DPOL-28〜32）。
//! 合格は AAUD-30・AAUD-31 の確定ではない（ACPT-7）。名前は仮置きで、人が確認する。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_secret::SecretString;

use super::{PowerControl, Surface, SurfaceKind, encode};
use crate::scan_registry::{RegistryKind, StageLabel, ValueRegistry};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789>?";

/// 実行時の乱数（`RandomState` の種）から 32 文字の値を作る。標準と url の符号化が分かれるまで引き直す。
pub(super) fn random_value() -> Vec<u8> {
    let state = RandomState::new();
    let mut n = 0u64;
    loop {
        let mut v = Vec::with_capacity(32);
        while v.len() < 32 {
            let mut h = state.build_hasher();
            h.write_u64(n);
            n += 1;
            for b in h.finish().to_le_bytes() {
                v.push(ALPHABET[usize::from(b) % ALPHABET.len()]);
            }
        }
        if encode::b64(&v, false) != encode::b64(&v, true) {
            return v;
        }
    }
}

fn log(leak: Option<Vec<u8>>) -> Vec<Surface> {
    let mut out = b"starting issuer\nlistening\nrequest handled\n".to_vec();
    if let Some(text) = leak {
        out.extend(b"refresh_token=");
        out.extend(text);
        out.push(b'\n');
    }
    out.extend(b"stopping\n");
    vec![Surface::bytes(SurfaceKind::Log, out)]
}

/// 対照用の登録簿（主の値 `v` と別の 2 値）と段。
pub(super) fn stage_registry(v: &[u8]) -> (ValueRegistry, StageLabel) {
    let stage = StageLabel::new("control").expect("fixed stage label");
    let mut registry = ValueRegistry::new();
    for (kind, value) in [
        (RegistryKind::RefreshToken, v.to_vec()),
        (RegistryKind::AccessToken, random_value()),
        (RegistryKind::ClientSecret, random_value()),
    ] {
        registry
            .record_bytes(kind, &stage, &value)
            .expect("non-empty value");
    }
    (registry, stage)
}

/// 生・base64・base64url・16 進の各 1 行と、出さない構成 2 つ（値なし・`SecretString` の `{:?}`）の対照を作る。
#[must_use]
pub fn builtin_control() -> PowerControl {
    let v = random_value();
    let (registry, stage) = stage_registry(&v);
    let redacted = {
        let s = SecretString::new(String::from_utf8(v.clone()).unwrap_or_default());
        format!("{s:?}").into_bytes()
    };
    PowerControl {
        registry,
        stage,
        leaked: RegistryKind::RefreshToken,
        raw: log(Some(v.clone())),
        base64: log(Some(encode::b64(&v, false))),
        base64url: log(Some(encode::b64(&v, true))),
        hex: log(Some(encode::hex(&v, false))),
        negatives: [log(None), log(Some(redacted))],
    }
}
