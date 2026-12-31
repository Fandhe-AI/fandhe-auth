//! 暗号の口の契約ケースが使う、合成値と、秘密値を読む比較・書き換え。秘密値の比較と取り出しはこのファイルに
//! まとめ、外へは真偽と秘密値の型だけを返す（`SECR-16`）。

use fandhe_auth_client::pending_port::{PendingContext, PendingSealPort, SealedPending};
use fandhe_auth_secret::SecretString;

use crate::contract::pending_start_store::synthetic_text;
use crate::contract::plugin::inspect::{contains, same};

/// 平文の中を探す断片の長さと、ずらす幅。
const PIECE: usize = 16;
const STEP: usize = 8;

/// 実行ごと・呼び出しごとに違う、長さ `len` の合成の文字列（全て base64url の文字）。
pub(super) fn synthetic(len: usize) -> String {
    let mut text = String::from("-_Az");
    text.push_str(&synthetic_text(len.saturating_sub(text.len())));
    text
}

pub(super) fn context(text: String) -> PendingContext {
    PendingContext::from_secret(SecretString::new(text))
}

/// `value`（暗号文か、試験が作った合成の関連データ）を書き換えた形の全部。各位置の 1 文字の置き換え・全ての
/// 長さへの切り詰め（空を含む）・先頭の 1 文字の欠け・末尾と先頭への `0` の 1〜4 文字の追加。
/// 読んだ中身はこの関数の外へ出さず、書き換えた形だけを秘密値の型に入れて返す。
pub(super) fn changed_forms(value: &SecretString) -> impl Iterator<Item = SecretString> + '_ {
    let text = value.expose();
    let changed = (0..text.chars().count()).map(move |at| {
        text.chars()
            .enumerate()
            .map(|(i, c)| match (i == at, c) {
                (false, c) => c,
                // 16 進（大小の区別なし）でも、base64 の末尾の余りのビットを見ない復号でも、違う値になる文字。
                // 小文字の 16 進は小文字の 16 進のままにし、数字の位置も認証まで届かせる。
                (true, 'A'..='Z' | 'a'..='v') => '0',
                (true, _) => 'a',
            })
            .collect::<String>()
    });
    let cut = text
        .char_indices()
        .map(move |(end, _)| text[..end].to_owned());
    let headless = text.chars().skip(1).collect();
    // 1 文字だけでは、半端な文字を捨てる復号で、後ろを読まない欠陥が隠れる。
    let added = (1..=4).flat_map(move |n| {
        let extra = "0".repeat(n);
        [format!("{text}{extra}"), format!("{extra}{text}")]
    });
    changed
        .chain(cut)
        .chain([headless])
        .chain(added)
        .map(SecretString::new)
}

pub(super) fn seal<C: PendingSealPort>(
    port: &C,
    context: &PendingContext,
    plaintext: &SecretString,
) -> Result<SealedPending, &'static str> {
    port.seal(context, plaintext).map_err(|_| "seal failed")
}

pub(super) fn opens<C: PendingSealPort>(
    port: &C,
    context: &PendingContext,
    sealed: &SealedPending,
) -> bool {
    port.open(context, sealed).is_ok()
}

/// `open` が元の平文を返すか。
pub(super) fn restores<C: PendingSealPort>(
    port: &C,
    context: &PendingContext,
    sealed: &SealedPending,
    plaintext: &SecretString,
) -> bool {
    port.open(context, sealed)
        .is_ok_and(|opened| same(&opened, plaintext))
}

/// 2 つの暗号文が同じか。
pub(super) fn identical(a: &SealedPending, b: &SealedPending) -> bool {
    same(a.as_secret(), b.as_secret())
}

/// 暗号文に `needle` があるか。
pub(super) fn shows(sealed: &SealedPending, needle: &SecretString) -> bool {
    contains(sealed.as_secret(), needle)
}

/// 平文の断片の、そのまま・16 進・base64・base64url の形。
pub(super) fn visible_forms(plaintext: &str) -> impl Iterator<Item = SecretString> + '_ {
    let bytes = plaintext.as_bytes();
    let last = bytes.len().saturating_sub(PIECE);
    (0..=last)
        .step_by(STEP)
        .chain([last])
        .flat_map(move |start| {
            let piece = &bytes[start..bytes.len().min(start + PIECE)];
            encodings(piece).into_iter().map(SecretString::new)
        })
}

fn encodings(piece: &[u8]) -> Vec<String> {
    let lower: String = piece.iter().map(|b| format!("{b:02x}")).collect();
    let mut forms = vec![
        String::from_utf8_lossy(piece).into_owned(),
        lower.to_ascii_uppercase(),
        lower,
    ];
    for alphabet in [b"+/", b"-_"] {
        // base64 は、平文の中の位置（3 で割った余り）で綴りが変わる。前後の文字に左右される分は落とす。
        for shift in 0..3 {
            let mut shifted = vec![0; shift];
            shifted.extend_from_slice(piece);
            let text = base64(&shifted, *alphabet);
            let from = (shift * 4).div_ceil(3);
            let to = shifted.len() * 4 / 3;
            forms.push(text[from..to].to_owned());
        }
    }
    forms
}

/// 詰め文字の無い base64。`tail` は 63 番目と 64 番目の文字。
pub(super) fn base64(bytes: &[u8], tail: [u8; 2]) -> String {
    let digit = |n: u32| {
        let n = u8::try_from(n & 63).unwrap_or(0);
        char::from(match n {
            0..=25 => b'A' + n,
            26..=51 => b'a' + (n - 26),
            52..=61 => b'0' + (n - 52),
            62 => tail[0],
            _ => tail[1],
        })
    };
    let mut out = String::new();
    for group in bytes.chunks(3) {
        let mut word = 0_u32;
        for at in 0..3 {
            word = (word << 8) | u32::from(group.get(at).copied().unwrap_or(0));
        }
        for at in 0..=group.len() {
            out.push(digit(word >> (18 - 6 * at)));
        }
    }
    out
}
