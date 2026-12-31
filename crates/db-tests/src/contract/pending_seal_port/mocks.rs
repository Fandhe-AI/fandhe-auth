//! 暗号の口の正しい模擬と、欠陥ごとに不合格の件が決まることの確かめ。模擬の合格は確定の根拠にしない（ACPT-7）。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use fandhe_auth_client::pending_port::{
    PendingContext, PendingSealFailed, PendingSealPort, SealedPending,
};
use fandhe_auth_secret::SecretString;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use super::harness::{base64, changed_forms, shows, synthetic, visible_forms};
use super::{EnvironmentFailed, PendingSealEnvironment, seal_cases};
use crate::contract::session_token_store::Verdict;
use crate::suite::pending_seal_report;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SealFlaw {
    None,
    AlwaysFails,
    /// 2,000 バイトを超える平文を切り詰める。
    TruncatesLong,
    /// 末尾の半端な文字を捨てて復号する。
    IgnoresAppended,
    /// 長さの欄が示す分だけ読み、後ろを読まない。
    IgnoresTrailingBytes,
    /// 1 回失敗した後は全部を断る。関連データは先頭 64 バイトしか認証しない。
    StopsAfterFailure,
    /// 関連データの先頭 64 バイトだけを認証する。
    ContextPrefixOnly,
    KeyIgnored,
    KeyPerInstance,
    /// 暗号化せず、認証だけする。
    MacOnly,
    /// 前の半分だけ暗号化しない。
    HalfPlain,
    FixedNonce,
    CounterNonce,
    /// 関連データを暗号文に結び付けず、前に暗号化に使った値なら通す。
    KnownContext,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    assert!(SystemRandom::new().fill(&mut out).is_ok(), "no randomness");
    out
}

/// 鍵の材料は欄に持たず、すぐ `ring` の鍵の型にする（`SECR-30`）。
fn fresh_key() -> Arc<LessSafeKey> {
    let Ok(key) = UnboundKey::new(&AES_256_GCM, &random::<32>()) else {
        panic!("no key");
    };
    Arc::new(LessSafeKey::new(key))
}

struct SealMock {
    flaw: SealFlaw,
    key: Arc<LessSafeKey>,
    other: Arc<LessSafeKey>,
    known: Arc<Mutex<Vec<SecretString>>>,
}

impl SealMock {
    fn new(flaw: SealFlaw) -> Self {
        let key = fresh_key();
        let other = if flaw == SealFlaw::KeyIgnored {
            Arc::clone(&key)
        } else {
            fresh_key()
        };
        SealMock {
            flaw,
            key,
            other,
            known: Arc::default(),
        }
    }

    fn mock_port(&self, key: &Arc<LessSafeKey>) -> SealMockPort {
        let key = if self.flaw == SealFlaw::KeyPerInstance {
            fresh_key()
        } else {
            Arc::clone(key)
        };
        SealMockPort {
            flaw: self.flaw,
            key,
            known: Arc::clone(&self.known),
            counter: AtomicU64::new(0),
            failed: AtomicBool::new(false),
        }
    }
}

impl PendingSealEnvironment for SealMock {
    type Port = SealMockPort;

    fn open_port(&self) -> Result<SealMockPort, EnvironmentFailed> {
        Ok(self.mock_port(&self.key))
    }

    fn open_other_key(&self) -> Result<SealMockPort, EnvironmentFailed> {
        Ok(self.mock_port(&self.other))
    }
}

struct SealMockPort {
    flaw: SealFlaw,
    key: Arc<LessSafeKey>,
    known: Arc<Mutex<Vec<SecretString>>>,
    counter: AtomicU64,
    failed: AtomicBool,
}

impl SealMockPort {
    fn nonce(&self) -> [u8; NONCE_LEN] {
        match self.flaw {
            SealFlaw::FixedNonce => [0; NONCE_LEN],
            SealFlaw::CounterNonce => {
                let mut nonce = [0; NONCE_LEN];
                let next = self.counter.fetch_add(1, Ordering::Relaxed);
                nonce[..8].copy_from_slice(&next.to_be_bytes());
                nonce
            }
            _ => random(),
        }
    }

    /// 認証する関連データ。
    fn aad(&self, context: &[u8], clear: &[u8]) -> Vec<u8> {
        match self.flaw {
            SealFlaw::ContextPrefixOnly | SealFlaw::StopsAfterFailure => {
                context[..context.len().min(64)].to_vec()
            }
            SealFlaw::KnownContext => Vec::new(),
            _ => [context, clear].concat(),
        }
    }

    /// 平文のまま置く先頭の長さ。
    fn clear_len(&self, total: usize) -> usize {
        match self.flaw {
            SealFlaw::MacOnly => total,
            SealFlaw::HalfPlain => total / 2,
            _ => 0,
        }
    }
}

impl PendingSealPort for SealMockPort {
    fn seal(
        &self,
        context: &PendingContext,
        plaintext: &SecretString,
    ) -> Result<SealedPending, PendingSealFailed> {
        if self.flaw == SealFlaw::AlwaysFails {
            return Err(PendingSealFailed);
        }
        let written = context.as_secret().expose();
        let context = written.as_bytes();
        let mut plain = plaintext.expose().as_bytes().to_vec();
        if self.flaw == SealFlaw::TruncatesLong {
            plain.truncate(2000);
        }
        let clear = self.clear_len(plain.len());
        let mut hidden = plain.split_off(clear);
        let nonce = self.nonce();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(context, &plain)),
                &mut hidden,
            )
            .map_err(|_| PendingSealFailed)?;
        self.known
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(SecretString::new(written.to_owned()));
        let counted = if self.flaw == SealFlaw::IgnoresTrailingBytes {
            hidden.len()
        } else {
            plain.len()
        };
        let clear = u32::try_from(counted).map_err(|_| PendingSealFailed)?;
        let bytes = [&nonce[..], &clear.to_be_bytes(), &plain, &hidden].concat();
        let text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Ok(SealedPending::new(SecretString::new(text)))
    }

    fn open(
        &self,
        context: &PendingContext,
        sealed: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed> {
        if self.flaw == SealFlaw::StopsAfterFailure && self.failed.load(Ordering::Relaxed) {
            return Err(PendingSealFailed);
        }
        let opened = self.open_value(context, sealed);
        if opened.is_err() {
            self.failed.store(true, Ordering::Relaxed);
        }
        opened
    }
}

impl SealMockPort {
    fn open_value(
        &self,
        context: &PendingContext,
        sealed: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed> {
        let context = context.as_secret().expose().as_bytes();
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if self.flaw == SealFlaw::KnownContext
            && !known.iter().any(|old| old.expose().as_bytes() == context)
        {
            return Err(PendingSealFailed);
        }
        drop(known);
        let text = sealed.as_secret().expose().as_bytes();
        if !text.len().is_multiple_of(2) && self.flaw != SealFlaw::IgnoresAppended {
            return Err(PendingSealFailed);
        }
        let digit = |c: u8| char::from(c).to_digit(16).ok_or(PendingSealFailed);
        let mut bytes = Vec::with_capacity(text.len() / 2);
        for pair in text.as_chunks::<2>().0 {
            let byte = digit(pair[0])? * 16 + digit(pair[1])?;
            bytes.push(u8::try_from(byte).map_err(|_| PendingSealFailed)?);
        }
        let (nonce, rest) = bytes.split_at_checked(NONCE_LEN).ok_or(PendingSealFailed)?;
        let (clear, rest) = rest.split_at_checked(4).ok_or(PendingSealFailed)?;
        let clear = u32::from_be_bytes(clear.try_into().map_err(|_| PendingSealFailed)?);
        let len = usize::try_from(clear).map_err(|_| PendingSealFailed)?;
        let (plain, hidden) = if self.flaw == SealFlaw::IgnoresTrailingBytes {
            (&rest[..0], rest.get(..len).ok_or(PendingSealFailed)?)
        } else {
            rest.split_at_checked(len).ok_or(PendingSealFailed)?
        };
        let mut hidden = hidden.to_vec();
        let opened = self
            .key
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).map_err(|_| PendingSealFailed)?,
                Aad::from(self.aad(context, plain)),
                &mut hidden,
            )
            .map_err(|_| PendingSealFailed)?;
        let whole = [plain, opened].concat();
        String::from_utf8(whole)
            .map(SecretString::new)
            .map_err(|_| PendingSealFailed)
    }
}

const ALL: [&str; 8] = [
    "seal round trip",
    "sealed change",
    "context change",
    "other key",
    "same key other instance",
    "plaintext hidden",
    "sealed differs",
    "mixed pairs",
];

/// 欠陥と、不合格になる件の全部。
const BROKEN: &[(SealFlaw, &[&str])] = &[
    (SealFlaw::AlwaysFails, &ALL),
    (SealFlaw::TruncatesLong, &["seal round trip"]),
    (SealFlaw::IgnoresAppended, &["sealed change"]),
    (SealFlaw::IgnoresTrailingBytes, &["sealed change"]),
    (
        SealFlaw::StopsAfterFailure,
        &[
            "sealed change",
            "context change",
            "other key",
            "mixed pairs",
        ],
    ),
    (SealFlaw::ContextPrefixOnly, &["context change"]),
    (SealFlaw::KeyIgnored, &["other key"]),
    (SealFlaw::KeyPerInstance, &["same key other instance"]),
    (SealFlaw::MacOnly, &["plaintext hidden"]),
    (SealFlaw::HalfPlain, &["plaintext hidden"]),
    (SealFlaw::FixedNonce, &["sealed differs"]),
    (SealFlaw::CounterNonce, &["sealed differs"]),
    (SealFlaw::KnownContext, &["mixed pairs"]),
];

#[test]
fn a_correct_port_passes_every_case() {
    let report = pending_seal_report("mock", &SealMock::new(SealFlaw::None));
    report.assert_clean();
    assert_eq!(report.executed(), ALL.len());
}

#[test]
fn each_broken_port_fails_exactly_its_cases() {
    let mismatches: Vec<_> = BROKEN
        .iter()
        .filter_map(|&(flaw, expected)| {
            let report = pending_seal_report("mock", &SealMock::new(flaw));
            let failed: Vec<_> = report
                .outcomes()
                .iter()
                .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
                .map(|&(name, _)| name)
                .collect();
            (failed != expected).then_some((flaw, failed))
        })
        .collect();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn removing_a_case_lets_its_broken_port_pass() {
    let mut covered = Vec::new();
    for &(flaw, expected) in BROKEN {
        let [only] = expected else { continue };
        let mock = SealMock::new(flaw);
        for (name, case) in seal_cases::<SealMock>() {
            if name != *only {
                assert_eq!(case(&mock), Ok(()), "{flaw:?}: {name}");
            }
        }
        covered.push(*only);
    }
    // どの件にも、その件だけが見つける欠陥がある。
    for name in ALL {
        assert!(covered.contains(&name), "{name}");
    }
}

#[test]
#[should_panic(expected = "failed: sealed differs")]
fn a_failed_report_panics() {
    pending_seal_report("mock", &SealMock::new(SealFlaw::FixedNonce)).assert_clean();
}

#[test]
fn a_changed_lowercase_hex_value_stays_lowercase_hex() {
    let original = "0123456789abcdef";
    let value = SecretString::new(original.to_owned());
    for changed in changed_forms(&value) {
        let text = changed.expose();
        assert!(text != original);
        assert!(text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
}

/// 前に何バイトあっても、base64・base64url の平文は「見える」になる。
#[test]
fn encoded_plaintext_is_visible_at_every_offset() {
    assert_eq!(base64(b"foobar", *b"+/"), "Zm9vYmFy");
    assert_eq!(base64(b"fo", *b"+/"), "Zm8");
    assert_eq!(base64(&[0xfb, 0xff], *b"-_"), "-_8");
    let plaintext = synthetic(64);
    for alphabet in [*b"+/", *b"-_"] {
        for prefix in 0..3 {
            let bytes = [&vec![b'>'; prefix][..], plaintext.as_bytes()].concat();
            let sealed = SealedPending::new(SecretString::new(base64(&bytes, alphabet)));
            assert!(
                visible_forms(&plaintext).any(|form| shows(&sealed, &form)),
                "{prefix}"
            );
        }
    }
}
