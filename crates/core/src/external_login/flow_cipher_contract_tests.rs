//! 暗号の口 [`FlowCipherPort`] の契約テスト（crate 内。公開は #8216。`AUDB-73`）。
//!
//! 見るのは、往復・平文が暗号文に出ないこと・改変・関連データの違い・2 回の暗号化の違い。
//! nonce の再利用と鍵の扱いは見ない。下の偽の口は暗号を実装しない（`DPOL-47`）。

use std::sync::Mutex;

use fandhe_auth_secret::SecretString;

use super::flow_seal::{FlowCipherFailed, FlowCipherPort, SealContext, SealedValue, text};
use super::flow_store::StateKey;
use super::{ConnectionId, FlowId, PluginId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    Failed,
    PlaintextVisible,
    SameCiphertext,
    RoundTrip,
    TamperAccepted,
    OtherContextAccepted,
}

fn state_context(key: &str) -> SealContext {
    SealContext::flow_state(&StateKey::new(text(key)).unwrap())
}

fn verifier_context(flow: &str, connection: &str, plugin: &str) -> SealContext {
    SealContext::code_verifier(
        &FlowId::new(flow).unwrap(),
        &ConnectionId::new(connection).unwrap(),
        &PluginId::new(plugin).unwrap(),
    )
}

/// 状態の全体は保存の鍵、`code_verifier` は処理 ID・接続・Plugin のどれか 1 つが違う関連データ。
/// 用途だけが違う組は無い（用途の文字列は `flow_seal_tests` が固定する）。
fn contexts() -> [SealContext; 6] {
    [
        state_context("row-a"),
        state_context("row-b"),
        verifier_context("flow-a", "conn-a", "plugin-a"),
        verifier_context("flow-b", "conn-a", "plugin-a"),
        verifier_context("flow-a", "conn-b", "plugin-a"),
        verifier_context("flow-a", "conn-a", "plugin-b"),
    ]
}

/// `at` 文字目だけを別の文字にする。
fn changed_at(sealed: &SealedValue, at: usize) -> SealedValue {
    let changed: String = sealed
        .as_secret()
        .expose()
        .chars()
        .enumerate()
        .map(|(i, c)| match (i == at, c) {
            (false, c) => c,
            // 16 進（大小の区別なし）でも、base64 の末尾の余りのビットを見ない復号でも、違う値になる文字。
            (true, 'A'..='Z' | 'a'..='v') => '0',
            (true, _) => 'A',
        })
        .collect();
    SealedValue::new(text(&changed)).unwrap()
}

fn check(port: &dyn FlowCipherPort) -> Result<(), Violation> {
    let sample = text("contract-sample-plain-value");
    let all = contexts();
    for (own, context) in all.iter().enumerate() {
        let seal = || port.seal(context, &sample).map_err(|_| Violation::Failed);
        let (first, second) = (seal()?, seal()?);
        let body = first.as_secret().expose();
        if body.contains(sample.expose()) {
            return Err(Violation::PlaintextVisible);
        }
        if body == second.as_secret().expose() {
            return Err(Violation::SameCiphertext);
        }
        for sealed in [&first, &second] {
            let opened = port
                .open(context, sealed)
                .map_err(|_| Violation::RoundTrip)?;
            if opened.expose() != sample.expose() {
                return Err(Violation::RoundTrip);
            }
        }
        let length = body.chars().count();
        for at in [0, length / 2, length - 1] {
            if port.open(context, &changed_at(&first, at)).is_ok() {
                return Err(Violation::TamperAccepted);
            }
        }
        let cut = (1..length).map(|n| body.chars().take(n).collect::<String>());
        let mut altered = cut.chain(std::iter::once(format!("{body}A")));
        if altered
            .any(|v| SealedValue::new(text(&v)).is_some_and(|v| port.open(context, &v).is_ok()))
        {
            return Err(Violation::TamperAccepted);
        }
        for (other, wrong) in all.iter().enumerate() {
            if other != own && port.open(wrong, &first).is_ok() {
                return Err(Violation::OtherContextAccepted);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    PassThrough,
    IgnoresContext,
    FixedCiphertext,
    IgnoresTamper,
    IgnoresCut,
}

/// 表で引くだけの偽の口。暗号文は行番号で、`fault` の分だけ壊れる。
struct TableCipher {
    fault: Fault,
    rows: Mutex<Vec<(SecretString, SecretString)>>,
}

impl TableCipher {
    fn new(fault: Fault) -> Self {
        Self {
            fault,
            rows: Mutex::default(),
        }
    }
}

impl FlowCipherPort for TableCipher {
    fn seal(
        &self,
        context: &SealContext,
        plaintext: &SecretString,
    ) -> Result<SealedValue, FlowCipherFailed> {
        let mut rows = self.rows.lock().unwrap();
        rows.push((context.as_secret().clone(), plaintext.clone()));
        let body = match self.fault {
            Fault::PassThrough => plaintext.expose().to_owned(),
            Fault::FixedCiphertext => "row-fixed".to_owned(),
            _ => format!("row-{}.end", rows.len() - 1),
        };
        SealedValue::new(text(&body)).ok_or(FlowCipherFailed)
    }

    fn open(
        &self,
        context: &SealContext,
        sealed: &SealedValue,
    ) -> Result<SecretString, FlowCipherFailed> {
        let body = sealed.as_secret().expose();
        let rows = self.rows.lock().unwrap();
        let index = match self.fault {
            Fault::PassThrough => return Ok(text(body)),
            Fault::FixedCiphertext => (body == "row-fixed").then(|| rows.len() - 1),
            Fault::IgnoresTamper => Some(
                body.strip_prefix("row-")
                    .and_then(|rest| rest.split('.').next())
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0),
            ),
            Fault::IgnoresCut => body
                .strip_prefix("row-")
                .map(|rest| rest.strip_suffix(".end").unwrap_or(rest))
                .and_then(|n| n.parse().ok()),
            _ => body
                .strip_prefix("row-")
                .and_then(|rest| rest.strip_suffix(".end"))
                .and_then(|n| n.parse().ok()),
        };
        let (kept, plain) = index.and_then(|i| rows.get(i)).ok_or(FlowCipherFailed)?;
        if self.fault != Fault::IgnoresContext && kept.expose() != context.as_secret().expose() {
            return Err(FlowCipherFailed);
        }
        Ok(plain.clone())
    }
}

// AUDB-73: 義務を守る口は通り、守らない口はそれぞれ別の理由で落ちる。
#[test]
fn audb73_cipher_port_contract_passes_a_good_port_and_fails_broken_ones() {
    assert_eq!(check(&TableCipher::new(Fault::None)), Ok(()));
    for (fault, expected) in [
        (Fault::PassThrough, Violation::PlaintextVisible),
        (Fault::IgnoresContext, Violation::OtherContextAccepted),
        (Fault::FixedCiphertext, Violation::SameCiphertext),
        (Fault::IgnoresTamper, Violation::TamperAccepted),
        (Fault::IgnoresCut, Violation::TamperAccepted),
    ] {
        assert_eq!(check(&TableCipher::new(fault)), Err(expected));
    }
}
