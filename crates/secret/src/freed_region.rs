//! 破棄後のメモリ領域を読む試験の道具（TASK-517 2/4・SECR-22）。試験の build の Linux だけに入り、公開 API には出ない。
//!
//! `unsafe` は使わず、`/proc/self/mem` を位置指定で読む。使い方は 2 段で、破棄の前に [`RegionReader::prepare`] で
//! 領域を控え（`SecretString` の領域は `expose()` が返す参照の先頭と長さで呼び出し側が作り、この道具は内部のバッファへ直接触れない）、破棄の後に [`RegionReader::read`] だけを呼ぶ（間に確保を挟むと再利用で結果が乱れる）。
//! 読めないときは `Err` を返し、「値が残っていない」と区別する。
//! 限界: 解放直後のチャンク先頭にアロケータが管理用の値を書くため値の全体では探せず、部分の窓で探す
//! （[`count_value_windows`]）。他スレッドの確保・複製・スタック・コアダンプ・スワップには及ばない。

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// 控えた領域（開始アドレスとバイト数）。
#[derive(Clone, Copy)]
pub(crate) struct Region {
    addr: u64,
    len: usize,
}

impl Region {
    /// 任意のバイト列の領域。
    pub(crate) fn of_bytes(bytes: &[u8]) -> Self {
        Self {
            addr: u64::try_from(bytes.as_ptr().addr()).expect("address fits in u64"),
            len: bytes.len(),
        }
    }
}

/// `/proc/self/mem` の手元と読み出し先のバッファ。`Debug` は実装しない（読んだ値を出さない）。
pub(crate) struct RegionReader {
    mem: File,
    buf: Vec<u8>,
    region: Region,
}

impl Drop for RegionReader {
    /// SECR-22: 読んだ値の写しを手元に残さない（試験の道具の後始末。最適化で消える可能性は限界に含む）。
    fn drop(&mut self) {
        self.buf.fill(0);
    }
}

impl RegionReader {
    /// 破棄の前に呼ぶ。開くことと読み出し先の確保をここで済ませる。
    pub(crate) fn prepare(region: Region) -> io::Result<Self> {
        Ok(Self {
            mem: File::open("/proc/self/mem")?,
            buf: vec![0; region.len],
            region,
        })
    }

    /// 破棄の後に呼ぶ。確保せず位置指定で読む。読めなければ `Err`。
    pub(crate) fn read(&mut self) -> io::Result<&[u8]> {
        if self.region.len > 0 {
            self.mem.read_exact_at(&mut self.buf, self.region.addr)?;
        }
        Ok(&self.buf)
    }
}

/// `value` の長さ `window` の連続する部分列のうち、`haystack` に現れるものの数。
/// 偶然の一致で件数が増えないよう、窓は値の長さの半分以上に限る。
/// `window` が `value.len().div_ceil(2)..=value.len()` の外なら panic する（試験の書き誤りを隠さない）。
pub(crate) fn count_value_windows(haystack: &[u8], value: &[u8], window: usize) -> usize {
    assert!(
        (value.len().div_ceil(2).max(1)..=value.len()).contains(&window),
        "window out of range: {}..={}",
        value.len().div_ceil(2).max(1),
        value.len()
    );
    value
        .windows(window)
        .filter(|w| haystack.windows(window).any(|h| h == *w))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| u8::try_from((i * 7 + 13) % 251).unwrap())
            .collect()
    }

    /// 読めない環境（seccomp 付きのコンテナ等）では、環境由来と分かる理由で失敗させる。期待は緩めない。
    fn read_or_env_fail(r: &mut RegionReader) -> &[u8] {
        match r.read() {
            Ok(b) => b,
            Err(e) => panic!(
                "environment cannot read /proc/self/mem (kind={:?}); run where ptrace-style memory reads are allowed",
                e.kind()
            ),
        }
    }

    #[test]
    fn reads_live_bytes_back() {
        let v = sample(64);
        let mut r = RegionReader::prepare(Region::of_bytes(&v)).expect("prepare");
        assert!(
            read_or_env_fail(&mut r) == v.as_slice(),
            "live bytes differ"
        );
    }

    #[test]
    fn unmapped_address_is_error() {
        let region = Region { addr: 8, len: 16 };
        let mut r = RegionReader::prepare(region).expect("prepare");
        assert!(r.read().is_err());
    }

    #[test]
    fn empty_region_is_empty() {
        let mut r = RegionReader::prepare(Region::of_bytes(&[])).expect("prepare");
        assert!(r.read().expect("read").is_empty());
    }

    #[test]
    fn freed_region_is_readable() {
        let v = sample(64);
        let region = Region::of_bytes(&v);
        let mut r = RegionReader::prepare(region).expect("prepare");
        drop(v);
        assert_eq!(read_or_env_fail(&mut r).len(), 64);
    }

    #[test]
    fn window_count_detects_and_misses() {
        let value = sample(16);
        let mut hay = vec![0u8; 8];
        hay.extend_from_slice(&value[4..12]);
        assert_eq!(count_value_windows(&hay, &value, 8), 1);
        assert_eq!(count_value_windows(&[0u8; 32], &value, 8), 0);
        assert_eq!(count_value_windows(&value, &value, 16), 1);
    }

    #[test]
    #[should_panic(expected = "window out of range")]
    fn window_zero_panics() {
        count_value_windows(&[0u8; 4], &sample(4), 0);
    }

    #[test]
    #[should_panic(expected = "window out of range")]
    fn window_below_half_panics() {
        count_value_windows(&[0u8; 32], &sample(16), 7);
    }

    #[test]
    #[should_panic(expected = "window out of range")]
    fn window_too_long_panics() {
        count_value_windows(&[0u8; 4], &sample(4), 5);
    }

    // --- SECR-22: 破棄後の領域に元の値が残らない試験と陽性対照（TASK-517 3/4）---

    /// 0 を含まず、窓の繰り返しが少ない ASCII の値（94 バイト以内なら全バイトが異なる）。
    fn ascii_value(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| u8::try_from(0x21 + (i * 37 + 11) % 94).unwrap())
            .collect()
    }

    /// 破棄の前に領域を控えて全窓の存在を確かめ、破棄し、確保を挟まず読んで残った窓の数を返す。
    fn windows_after_drop<T>(value: &[u8], holder: T, bytes_of: impl Fn(&T) -> &[u8]) -> usize {
        let window = value.len().div_ceil(2);
        let mut reader =
            RegionReader::prepare(Region::of_bytes(bytes_of(&holder))).expect("prepare");
        let before = count_value_windows(read_or_env_fail(&mut reader), value, window);
        assert!(
            before == value.len() - window + 1,
            "value not found before drop: {before}"
        );
        drop(holder);
        count_value_windows(read_or_env_fail(&mut reader), value, window)
    }

    fn secret_string_windows_after_drop(len: usize) -> usize {
        let expected = ascii_value(len);
        let s = String::from_utf8(expected.clone()).expect("ascii");
        windows_after_drop(&expected, crate::SecretString::new(s), |s| {
            s.expose().as_bytes()
        })
    }

    fn plain_string_windows_after_drop(len: usize) -> usize {
        let expected = ascii_value(len);
        let s = String::from_utf8(expected.clone()).expect("ascii");
        windows_after_drop(&expected, s, |s| s.as_bytes())
    }

    /// SECR-22: 消去しない素の `String` では値が見つかる（陽性対照。検出力の根拠）。
    #[test]
    fn plain_string_value_is_found_after_drop() {
        for len in [64, 160] {
            let n = plain_string_windows_after_drop(len);
            assert!(n >= 1, "positive control found no windows (len={len})");
        }
    }

    /// SECR-22: 同じ手順で `SecretString` の破棄後は値の窓が 0 件。
    #[test]
    fn secret_string_value_is_not_found_after_drop() {
        for len in [64, 160] {
            let n = secret_string_windows_after_drop(len);
            assert!(n == 0, "remaining windows: {n} (len={len})");
        }
    }
}
