//! バックアップのテキストから列の値を取り出し、登録簿の全件を掛ける部品（TASK-510 7/8。SECR-24・SECR-6。試験専用）。
//!
//! `COPY` の行を列の値へ戻し、`bytea` は元のバイト列にも復号する。ダンプの文字列の走査では見えない
//! 「符号化した文字列を `bytea` に入れた値」を検知する。ほどくのは 1 回だけ。
//! 値はメモリだけで扱い、失敗の文言は固定の語・件数・`summary()` だけ（SECR-23）。

use super::base64url;
use super::ops_registry::{is_clean, scan_plan, table_rows};
use super::outbox_proc::{hex, unhex};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CheckedScan, Detail, Form, Surface, SurfaceKind, builtin_control, checked_scan,
};

/// 登録簿に 1 件も無ければ走査が空振りになる種類。
pub const REQUIRED: [RegistryKind; 5] = [
    RegistryKind::SessionValue,
    RegistryKind::RefreshToken,
    RegistryKind::AuthorizationCode,
    RegistryKind::Kek,
    RegistryKind::DbPassword,
];

/// 陽性対照に使う合成の表の名前。
const CONTROL_TABLE: &str = "public.zz_control";

/// ダンプの表ごとに、NULL でない列の値を「改行 + 値」で連ねる。`bytea` の値は復号したバイト列も続ける。
///
/// - 改行は、値の先頭が圧縮形式の印でも面が検査不能にならないためと、値の区切り。
/// - `None`: `table_rows` が読めない、未知の逃がし、同じ表で列の数が揃わない（読めないものを 0 件にしない）。
pub fn extract_values(dump: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    table_rows(dump)?
        .into_iter()
        .map(|(name, rows)| Some((name, table_values(&rows)?)))
        .collect()
}

fn table_values(rows: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut columns = None;
    for line in rows.split_inclusive(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let fields: Vec<&[u8]> = line.split(|b| *b == b'\t').collect();
        if *columns.get_or_insert(fields.len()) != fields.len() {
            return None;
        }
        for field in fields.into_iter().filter(|f| *f != b"\\N") {
            let value = unescape(field)?;
            out.push(b'\n');
            out.extend_from_slice(&value);
            if let Some(bytes) = decode_bytea(&value) {
                out.push(b'\n');
                out.extend_from_slice(&bytes);
            }
        }
    }
    Some(out)
}

/// `COPY` のテキスト形式の逃がしを戻す。
fn unescape(field: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(field.len());
    let mut bytes = field.iter().copied();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        out.push(match bytes.next()? {
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            b'\\' => b'\\',
            _ => return None,
        });
    }
    Some(out)
}

/// `\x` + 偶数桁の 16 進なら復号する。列の型は見ない。空の `bytea` は `None`。
fn decode_bytea(value: &[u8]) -> Option<Vec<u8>> {
    let digits = value.strip_prefix(b"\\x")?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    unhex(std::str::from_utf8(digits).ok()?)
}

/// 走査する値の合計バイト数（`is_clean` に渡す）。
pub fn value_bytes(values: &[(String, Vec<u8>)]) -> usize {
    values.iter().map(|t| t.1.len()).sum()
}

/// 取り出した値に登録簿の全件を掛ける。面の順は `values` と同じ。`REQUIRED` の種類が欠ければ `None`。
///
/// 値の無い表は許す。全ての表が空の場合は、呼び出し元が `is_clean` に `value_bytes` を渡して落とす。
pub fn scan_values(registry: &ValueRegistry, values: &[(String, Vec<u8>)]) -> Option<CheckedScan> {
    let present = |k: &RegistryKind| registry.entries().iter().any(|e| e.kind() == *k);
    if !REQUIRED.iter().all(present) {
        return None;
    }
    let surfaces: Vec<Surface> = values
        .iter()
        .map(|(_, v)| Surface::bytes(SurfaceKind::DbDump, v.clone()).allow_empty())
        .collect();
    Some(checked_scan(
        registry,
        &scan_plan(None),
        &surfaces,
        &builtin_control(),
    ))
}

/// `kind` の最初の 1 件の値。
pub fn representative(registry: &ValueRegistry, kind: RegistryKind) -> Vec<u8> {
    registry
        .entries()
        .iter()
        .find(|e| e.kind() == kind)
        .and_then(|e| unhex(e.hex_value().expose()))
        .expect("value of kind")
}

/// `value` を走査の 4 形のどれかに符号化する。
pub fn encoded(value: &[u8], form: Form) -> Vec<u8> {
    match form {
        Form::Raw => value.to_vec(),
        Form::Base64 => base64url(value)
            .replace('-', "+")
            .replace('_', "/")
            .into_bytes(),
        Form::Base64Url => base64url(value).into_bytes(),
        Form::Hex => hex(value).into_bytes(),
    }
}

/// `COPY` の出力の中の `bytea` の欄。
pub fn bytea_field(bytes: &[u8]) -> Vec<u8> {
    format!("\\\\x{}", hex(bytes)).into_bytes()
}

/// `dump` の写しの末尾に、1 列の合成の表を足す。`fields` は逃がし済みの欄。
pub fn with_table(dump: &[u8], fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = dump.to_vec();
    out.extend_from_slice(format!("\nCOPY {CONTROL_TABLE} (v) FROM stdin;\n").as_bytes());
    for field in fields {
        out.extend_from_slice(field);
        out.push(b'\n');
    }
    out.extend_from_slice(b"\\.\n");
    out
}

/// `dump` の末尾の合成の表に `fields` を足すと、`kinds` が `form` の形と表の位置つきで検知され、合格にならない。
pub fn assert_detected_in_table(
    registry: &ValueRegistry,
    dump: &[u8],
    fields: &[Vec<u8>],
    kinds: &[RegistryKind],
    form: Form,
) {
    let values = extract_values(&with_table(dump, fields)).expect("values");
    let table = values.len() - 1;
    assert!(values[table].0 == CONTROL_TABLE, "control table position");
    let checked = scan_values(registry, &values).expect("required kinds");
    for kind in kinds {
        let found = checked.main.detections.iter().any(|d| {
            d.secret_kind == *kind
                && d.form == form
                && d.detail == Detail::Primary
                && !d.wrapped
                && d.surface_index == table
        });
        assert!(found, "{}: {}", kind.label(), checked.summary());
    }
    assert!(checked.exit_code() == 1, "{}", checked.summary());
    assert!(
        !is_clean(&checked, value_bytes(&values)),
        "{}",
        checked.summary()
    );
}
