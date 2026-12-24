//! 模擬の受け口の CA と末端の証明書を実行時に作る（鍵を repo に置かない。`SECR-23`・`SECR-26`）。
//!
//! 鍵と署名は `ring`（P-256・SHA-256）に任せ、ここは X.509 v3 の最小の DER を組むだけ（`DPOL-47`）。
//! 有効期間は固定の幅。試験専用で、本番の証明書の形を定めるものではない。

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const DNS_NAME: u8 = 0x82;
const VERSION: u8 = 0xa0;
const EXTENSIONS: u8 = 0xa3;

/// 作れなかった。原因は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CertError;

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let length = content.len().to_be_bytes();
        let skip = length.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (length.len() - skip) as u8);
        out.extend_from_slice(&length[skip..]);
    }
    out.extend_from_slice(&content);
    out
}

fn signature_algorithm() -> Vec<u8> {
    // ecdsa-with-SHA256。parameters は置かない。
    tlv(
        SEQUENCE,
        &[&tlv(
            OID,
            &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]],
        )],
    )
}

fn name(common_name: &str) -> Vec<u8> {
    let attribute = tlv(
        SEQUENCE,
        &[
            &tlv(OID, &[&[0x55, 0x04, 0x03]]),
            &tlv(UTF8_STRING, &[common_name.as_bytes()]),
        ],
    );
    tlv(SEQUENCE, &[&tlv(SET, &[&attribute])])
}

fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let flag = if critical {
        tlv(BOOLEAN, &[&[0xff]])
    } else {
        Vec::new()
    };
    tlv(
        SEQUENCE,
        &[&tlv(OID, &[id]), &flag, &tlv(OCTET_STRING, &[value])],
    )
}

fn new_key(rng: &SystemRandom) -> Result<(EcdsaKeyPair, PrivatePkcs8KeyDer<'static>), CertError> {
    let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, rng).map_err(|_| CertError)?;
    let key = EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), rng).map_err(|_| CertError)?;
    Ok((key, PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())))
}

fn certificate(
    rng: &SystemRandom,
    signer: &EcdsaKeyPair,
    issuer: &str,
    subject: &str,
    public_key: &[u8],
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>, CertError> {
    let mut serial = [0u8; 8];
    rng.fill(&mut serial).map_err(|_| CertError)?;
    serial[0] = (serial[0] & 0x3f) | 0x40; // 正で、先頭の 0 が要らない形。
    let validity = tlv(
        SEQUENCE,
        &[
            &tlv(UTC_TIME, &[b"200101000000Z"]),
            &tlv(UTC_TIME, &[b"491231235959Z"]),
        ],
    );
    let spki = tlv(
        SEQUENCE,
        &[
            &tlv(
                SEQUENCE,
                &[
                    // id-ecPublicKey・prime256v1
                    &tlv(OID, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]]),
                    &tlv(OID, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]]),
                ],
            ),
            &tlv(BIT_STRING, &[&[0], public_key]),
        ],
    );
    let extensions: Vec<u8> = extensions.concat();
    let tbs = tlv(
        SEQUENCE,
        &[
            &tlv(VERSION, &[&tlv(INTEGER, &[&[2]])]),
            &tlv(INTEGER, &[&serial]),
            &signature_algorithm(),
            &name(issuer),
            &validity,
            &name(subject),
            &spki,
            &tlv(EXTENSIONS, &[&tlv(SEQUENCE, &[&extensions])]),
        ],
    );
    let signature = signer.sign(rng, &tbs).map_err(|_| CertError)?;
    Ok(tlv(
        SEQUENCE,
        &[
            &tbs,
            &signature_algorithm(),
            &tlv(BIT_STRING, &[&[0], signature.as_ref()]),
        ],
    ))
}

/// 実行ごとに作る CA。秘密鍵を持つので `Debug` を付けない。
pub(super) struct TestCa {
    rng: SystemRandom,
    key: EcdsaKeyPair,
    name: String,
    der: Vec<u8>,
}

impl TestCa {
    pub(super) fn generate(common_name: &str) -> Result<Self, CertError> {
        let rng = SystemRandom::new();
        let (key, _) = new_key(&rng)?;
        // basicConstraints（cA）と keyUsage（keyCertSign・cRLSign）。
        let extensions = [
            extension(
                &[0x55, 0x1d, 0x13],
                true,
                &tlv(SEQUENCE, &[&tlv(BOOLEAN, &[&[0xff]])]),
            ),
            extension(&[0x55, 0x1d, 0x0f], true, &tlv(BIT_STRING, &[&[1, 0x06]])),
        ];
        let der = certificate(
            &rng,
            &key,
            common_name,
            common_name,
            key.public_key().as_ref(),
            &extensions,
        )?;
        Ok(Self {
            rng,
            key,
            name: common_name.to_owned(),
            der,
        })
    }

    pub(super) fn der(&self) -> &[u8] {
        &self.der
    }

    /// `dns_name` 向けのサーバー証明書と秘密鍵。
    pub(super) fn issue(
        &self,
        dns_name: &str,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), CertError> {
        let (key, pkcs8) = new_key(&self.rng)?;
        // SAN・keyUsage（digitalSignature）・EKU（serverAuth）。
        let extensions = [
            extension(
                &[0x55, 0x1d, 0x11],
                false,
                &tlv(SEQUENCE, &[&tlv(DNS_NAME, &[dns_name.as_bytes()])]),
            ),
            extension(&[0x55, 0x1d, 0x0f], true, &tlv(BIT_STRING, &[&[7, 0x80]])),
            extension(
                &[0x55, 0x1d, 0x25],
                false,
                &tlv(
                    SEQUENCE,
                    &[&tlv(
                        OID,
                        &[&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]],
                    )],
                ),
            ),
        ];
        let der = certificate(
            &self.rng,
            &self.key,
            &self.name,
            dns_name,
            key.public_key().as_ref(),
            &extensions,
        )?;
        Ok((CertificateDer::from(der), PrivateKeyDer::Pkcs8(pkcs8)))
    }
}
