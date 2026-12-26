//! 模擬の受け口の CA と末端の証明書を実行時に作る（鍵を repo に置かない。`SECR-23`・`SECR-26`）。
//!
//! 符号化は `rcgen`、鍵と署名は `rcgen` を通した `ring`（P-256・SHA-256）に任せる（`DPOL-47`）。
//! 有効期間は固定の幅。試験専用で、本番の証明書の形を定めるものではない。

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
    date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// 作れなかった。原因は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CertError;

fn new_key() -> Result<KeyPair, CertError> {
    // 曲線は明示する（`rcgen` の既定に任せない）。
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| CertError)
}

fn params(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    // 既定の CN を残さない。
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(2049, 12, 31);
    params
}

/// 実行ごとに作る CA。秘密鍵を持つので `Debug` を付けない。
pub(super) struct TestCa(CertifiedIssuer<'static, KeyPair>);

impl TestCa {
    pub(super) fn generate(common_name: &str) -> Result<Self, CertError> {
        let mut params = params(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        CertifiedIssuer::self_signed(params, new_key()?)
            .map(Self)
            .map_err(|_| CertError)
    }

    pub(super) fn der(&self) -> &[u8] {
        self.0.as_ref().der()
    }

    /// `dns_name` 向けのサーバー証明書と秘密鍵。
    pub(super) fn issue(
        &self,
        dns_name: &str,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), CertError> {
        let key = new_key()?;
        let mut params = params(dns_name);
        // IP に読める文字列も DNS 名として扱うため、SAN は直接作る。
        params.subject_alt_names = vec![SanType::DnsName(
            dns_name.try_into().map_err(|_| CertError)?,
        )];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params.signed_by(&key, &self.0).map_err(|_| CertError)?;
        Ok((certificate.der().clone(), PrivateKeyDer::from(key)))
    }
}
