//! 破棄後のメモリ領域を読む試験の道具（TASK-517 2/4・SECR-22）。試験の build の Linux だけに入り、公開 API には出ない。
//!
//! `unsafe` は使わず、`/proc/self/mem` を位置指定で読む。使い方は 2 段で、破棄の前に [`RegionReader::prepare`] で
//! 領域を控え、破棄の後に [`RegionReader::read`] だけを呼ぶ（間に確保を挟むと再利用で結果が乱れる）。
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

    /// `SecretString` が保持するバッファの領域。長さは容量（消去が容量全体に及ぶのに合わせる）。
    pub(crate) fn of_secret(s: &crate::SecretString) -> Self {
        Self {
            addr: u64::try_from(s.inner.as_ptr().addr()).expect("address fits in u64"),
            len: s.inner.capacity(),
        }
    }
}

/// `/proc/self/mem` の手元と読み出し先のバッファ。`Debug` は実装しない（読んだ値を出さない）。
pub(crate) struct RegionReader {
    mem: File,
    buf: Vec<u8>,
    region: Region,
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
/// `window` が `1..=value.len()` の外なら panic する（試験の書き誤りを隠さない）。
pub(crate) fn count_value_windows(haystack: &[u8], value: &[u8], window: usize) -> usize {
    assert!(
        (1..=value.len()).contains(&window),
        "window out of range: 1..={}",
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
    use crate::SecretString;

    fn sample(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| u8::try_from((i * 7 + 13) % 251).unwrap())
            .collect()
    }

    #[test]
    fn reads_live_bytes_back() {
        let v = sample(64);
        let mut r = RegionReader::prepare(Region::of_bytes(&v)).expect("prepare");
        assert!(r.read().expect("read") == v.as_slice(), "live bytes differ");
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
        assert_eq!(r.read().expect("read").len(), 64);
    }

    #[test]
    fn window_count_detects_and_misses() {
        let value = sample(16);
        let mut hay = vec![0u8; 8];
        hay.extend_from_slice(&value[4..12]);
        assert_eq!(count_value_windows(&hay, &value, 8), 1);
        assert!(count_value_windows(&hay, &value, 1) >= 8);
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
    fn window_too_long_panics() {
        count_value_windows(&[0u8; 4], &sample(4), 5);
    }

    #[test]
    fn secret_region_matches_exposed_buffer() {
        let s = SecretString::new(String::from_utf8(vec![b'q'; 24]).unwrap());
        let region = Region::of_secret(&s);
        assert_eq!(
            region.addr,
            u64::try_from(s.expose().as_ptr().addr()).unwrap()
        );
        assert!(region.len >= s.expose().len());
    }
}
