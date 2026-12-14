//! 自社発行クライアントの整合検査の入力の型（TASK-790 の 2/6。`OCL-62`・`OCL-45`）。
//!
//! 登録と正本の一覧を借りて束ねるだけで、判定・結果の型・検査関数は持たない（3/6 以降）。
//! 周期の実行と通知は組込み先が持つ。I/O・時刻・環境変数を読まず、設定で検査を外す口も置かない。
//! 名前・公開の範囲・日付の表し方は仮称・仮の表現で、人が決める。crate の外には出さない。

use super::{ClientId, ClientRegistration, SectorId};

/// 照合に使う登録側の項目の借り物。秘密値のハッシュなど照合に要らない項目は持ち込まない。
///
/// 有効/無効は登録の型に無いため、作るときの引数で受ける（置き場は未決。`OCL-3`・`OCL-62`）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct RegisteredClient<'a> {
    client_id: &'a ClientId,
    sector_identifier: &'a SectorId,
    first_party_rp: bool,
    enabled: bool,
}

impl<'a> RegisteredClient<'a> {
    /// 登録から照合に要る項目だけを借りる。
    pub(crate) fn new(registration: &'a ClientRegistration, enabled: bool) -> Self {
        Self {
            client_id: registration.client_id(),
            sector_identifier: registration.sector_identifier(),
            first_party_rp: registration.first_party_rp(),
            enabled,
        }
    }
    /// `client_id`。
    pub(crate) fn client_id(&self) -> &'a ClientId {
        self.client_id
    }
    /// sector の識別子。
    pub(crate) fn sector_identifier(&self) -> &'a SectorId {
        self.sector_identifier
    }
    /// 「自社 RP 向け」の印。
    pub(crate) fn first_party_rp(&self) -> bool {
        self.first_party_rp
    }
    /// 有効か。
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }
}

/// 正本の一覧の 1 件（`OCL-45`・`OCL-62` の 4 項目）。
///
/// 組込み先が渡す値で、検証済みを意味しない。日付 2 項目は UTC ミリ秒の仮の表現（未決）で、
/// 比較・計算をしない。生成の口は置かない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListedClient {
    client_id: ClientId,
    enabled: bool,
    affiliation_confirmed_at_ms: i64,
    registered_at_ms: i64,
}

impl ListedClient {
    /// `client_id`。
    pub(crate) fn client_id(&self) -> &ClientId {
        &self.client_id
    }
    /// 有効か。
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }
    /// 所属の確認日（仮の表現）。
    pub(crate) fn affiliation_confirmed_at_ms(&self) -> i64 {
        self.affiliation_confirmed_at_ms
    }
    /// 登録日（仮の表現）。
    pub(crate) fn registered_at_ms(&self) -> i64 {
        self.registered_at_ms
    }
}

/// 照合の入力。登録と一覧を借りるだけで変更しない。
///
/// スライスのまま持ち、同じ `client_id` の重複や順序を黙って畳まない（見逃しの防止）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConsistencyInput<'a> {
    registrations: &'a [RegisteredClient<'a>],
    listed: &'a [ListedClient],
}

impl<'a> ConsistencyInput<'a> {
    /// 登録側と一覧側を引数で受ける。
    pub(crate) fn new(
        registrations: &'a [RegisteredClient<'a>],
        listed: &'a [ListedClient],
    ) -> Self {
        Self {
            registrations,
            listed,
        }
    }
    /// 登録側。
    pub(crate) fn registrations(&self) -> &'a [RegisteredClient<'a>] {
        self.registrations
    }
    /// 一覧側。
    pub(crate) fn listed(&self) -> &'a [ListedClient] {
        self.listed
    }
}

#[cfg(test)]
mod tests {
    use super::super::ClientType;
    use super::super::tests::base;
    use super::*;
    use fandhe_auth_secret::SecretString;

    fn listed(id: &str, enabled: bool, a: i64, r: i64) -> ListedClient {
        ListedClient {
            client_id: ClientId(id.to_owned()),
            enabled,
            affiliation_confirmed_at_ms: a,
            registered_at_ms: r,
        }
    }

    #[test]
    fn ocl62_input_exposes_registrations_and_listed() {
        let mut a = base("a", ClientType::Public);
        a.first_party_rp = true;
        let b = base("b", ClientType::Public);
        let regs = [
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&b, false),
        ];
        let l = [listed("a", true, 11, 22)];
        let input = ConsistencyInput::new(&regs, &l);
        assert_eq!(input.registrations().len(), 2);
        let r0 = &input.registrations()[0];
        assert_eq!(r0.client_id().as_str(), "a");
        assert_eq!(r0.sector_identifier().as_str(), "a.example");
        assert!(r0.first_party_rp() && r0.enabled());
        let r1 = &input.registrations()[1];
        assert!(!r1.first_party_rp() && !r1.enabled());
        let l0 = &input.listed()[0];
        assert_eq!(l0.client_id().as_str(), "a");
        assert!(l0.enabled());
        assert_eq!(l0.affiliation_confirmed_at_ms(), 11);
        assert_eq!(l0.registered_at_ms(), 22);
    }

    #[test]
    fn empty_input_is_representable() {
        let input = ConsistencyInput::new(&[], &[]);
        assert!(input.registrations().is_empty() && input.listed().is_empty());
    }

    #[test]
    fn duplicates_are_kept_in_order() {
        let a = base("a", ClientType::Public);
        let regs = [
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&a, false),
        ];
        let l = [listed("x", true, 1, 2), listed("x", false, 3, 4)];
        let input = ConsistencyInput::new(&regs, &l);
        assert_eq!(input.registrations().len(), 2);
        assert!(input.registrations()[0].enabled());
        assert!(!input.registrations()[1].enabled());
        assert_eq!(input.listed().len(), 2);
        assert_eq!(input.listed()[1].registered_at_ms(), 4);
    }

    #[test]
    fn secr23_debug_does_not_show_secret_hash() {
        // 値は実行時に組み立て、失敗時の文言にも出さない。
        let secret: String = (0..16)
            .map(|k| (b'a' + (k * 7 % 26) as u8) as char)
            .collect();
        let mut c = base("c", ClientType::Confidential);
        c.client_secret_hash = Some(SecretString::new(secret.as_str()));
        let regs = [RegisteredClient::new(&c, true)];
        let input = ConsistencyInput::new(&regs, &[]);
        for out in [
            format!("{:?}", regs[0]),
            format!("{:#?}", regs[0]),
            format!("{input:?}"),
            format!("{input:#?}"),
        ] {
            assert!(
                !out.contains(secret.as_str()),
                "debug output shows the hash"
            );
        }
    }
}
