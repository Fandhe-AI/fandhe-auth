//! 第三者の組込み先に見立てた、開始した値の暗号の口の実装と、契約ケースの実行（`OCL-49`・LIB-11・#8097）。
//!
//! - 本体の公開 API と試験の依存（`ring`）だけで書く。`client` は試験だけの依存なので、実装は `src/` に置かない。
//! - 鍵は実行ごとに作る。模擬の合格は確定の根拠にしない（ACPT-7）。

use std::sync::Arc;

use fandhe_auth_client::pending_port::{
    PendingContext, PendingSealFailed, PendingSealPort, SealedPending,
};
use fandhe_auth_db_tests::contract::pending_seal_port::{
    EnvironmentFailed, PendingSealEnvironment,
};
use fandhe_auth_db_tests::suite::{Verdict, pending_seal_port_report};
use fandhe_auth_secret::SecretString;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

struct Cipher {
    key: Arc<LessSafeKey>,
    /// わざと入れる欠陥: 関連データを認証しない。
    drop_context: bool,
}

impl Cipher {
    fn aad<'a>(&self, context: &'a PendingContext) -> Aad<&'a [u8]> {
        Aad::from(if self.drop_context {
            &[]
        } else {
            context.as_secret().expose().as_bytes()
        })
    }
}

impl PendingSealPort for Cipher {
    fn seal(
        &self,
        context: &PendingContext,
        plaintext: &SecretString,
    ) -> Result<SealedPending, PendingSealFailed> {
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| PendingSealFailed)?;
        let mut body = plaintext.expose().as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                self.aad(context),
                &mut body,
            )
            .map_err(|_| PendingSealFailed)?;
        let text: String = nonce
            .iter()
            .chain(&body)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(SealedPending::new(SecretString::new(text)))
    }

    fn open(
        &self,
        context: &PendingContext,
        sealed: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed> {
        let text = sealed.as_secret().expose().as_bytes();
        // 書いた形（小文字の 16 進）だけを読む。
        let digit = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(PendingSealFailed),
        };
        if !text.len().is_multiple_of(2) {
            return Err(PendingSealFailed);
        }
        let mut bytes = Vec::with_capacity(text.len() / 2);
        for pair in text.as_chunks::<2>().0 {
            bytes.push(digit(pair[0])? * 16 + digit(pair[1])?);
        }
        let (nonce, body) = bytes
            .split_at_mut_checked(NONCE_LEN)
            .ok_or(PendingSealFailed)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| PendingSealFailed)?;
        let opened = self
            .key
            .open_in_place(nonce, self.aad(context), body)
            .map_err(|_| PendingSealFailed)?;
        String::from_utf8(opened.to_vec())
            .map(SecretString::new)
            .map_err(|_| PendingSealFailed)
    }
}

struct Host {
    key: Arc<LessSafeKey>,
    other: Arc<LessSafeKey>,
    drop_context: bool,
}

impl Host {
    fn new(drop_context: bool) -> Self {
        // 鍵の材料は欄に持たず、すぐ `ring` の鍵の型にする（`SECR-30`）。
        let fresh = || {
            let mut bytes = [0; 32];
            assert!(
                SystemRandom::new().fill(&mut bytes).is_ok(),
                "no randomness"
            );
            let Ok(key) = UnboundKey::new(&AES_256_GCM, &bytes) else {
                panic!("no key");
            };
            Arc::new(LessSafeKey::new(key))
        };
        Host {
            key: fresh(),
            other: fresh(),
            drop_context,
        }
    }

    fn cipher(&self, key: &Arc<LessSafeKey>) -> Cipher {
        Cipher {
            key: Arc::clone(key),
            drop_context: self.drop_context,
        }
    }
}

impl PendingSealEnvironment for Host {
    type Port = Cipher;

    fn open_port(&self) -> Result<Cipher, EnvironmentFailed> {
        Ok(self.cipher(&self.key))
    }

    fn open_other_key(&self) -> Result<Cipher, EnvironmentFailed> {
        Ok(self.cipher(&self.other))
    }
}

#[test]
fn the_third_party_cipher_passes_every_case() {
    let report = pending_seal_port_report("third-party", &Host::new(false));
    report.assert_clean();
    assert_eq!(report.executed(), 8);
}

#[test]
fn a_cipher_that_drops_the_context_is_caught() {
    let report = pending_seal_port_report("drops context", &Host::new(true));
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
        .map(|&(name, _)| name)
        .collect();
    assert_eq!(failed, ["context change", "mixed pairs"]);
}
