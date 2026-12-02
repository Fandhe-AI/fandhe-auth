//! 2 サービスの SSO の構成（TASK-662 1/4。`DPOL-6` の前提部分）を、検査済みの値として持つ。
//!
//! 役割: 「2 つ以上のサービスが、ただ 1 つの発行者（`iss`）に登録済みのクライアントである」構成を型で表す。
//! 各サービスは `client_id` だけを持ち、自分専用の本人 DB・ログイン実装・発行者を持たない。
//! 呼び出し元は結合試験（試験ビルド）だけで、stub の設定へ同じ `iss` を配る入口として使う。
//!
//! 範囲外: 2 サービスへ順に遷移するログインと SSO の成立の試験（2/4）、`iss` が 1 つであること・本人を作るのが
//! 発行者だけであることの確認（3/4）、結果の記録（4/4）、`iss` を引数で受ける規則（`TASK-780`・`DPOL-48`）、
//! 複数インスタンス（Hub の `ARUN`）。
//!
//! 未達: 発行者の実体（最小の組込み先。`TASK-716`）は未起動で、Fake の発行者は置かない（`ACPT-7`）。
//! stub の合格を実物の合格に数えない（`A-2026-10-28-9`）。
//!
//! 安全: 誤り・`Debug` に設定の値を載せない（`SECR-11`・`SECR-23`）。名前はすべて仮称で、人が確定する。

use std::fmt;

use fandhe_auth_hub_stub::presentation::PresentationExpectations;

/// 登録済みクライアントとしてのサービス 1 件（`DPOL-6`）。`client_id` だけを持つ。
///
/// 本人 DB・接続先・発行者を表す欄を持たないので、サービスが自前の本人 DB を持つ構成はこの型では書けない。
/// これは型の形の制約で、`DPOL-6` の「別の本人 DB を持たない」ことの担保ではない（確認は #1023）。
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceClient {
    client_id: String,
}

impl ServiceClient {
    /// `client_id` は試験用の仮の値（`A-2026-10-28-1`）。検査は [`TwoServiceSso::new`] が行う。
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
        }
    }

    /// 登録済みの `client_id`。
    pub fn client_id(&self) -> &str {
        &self.client_id
    }
}

impl fmt::Debug for ServiceClient {
    /// 値を出さない（SECR-11・SECR-23）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServiceClient { .. }")
    }
}

/// 本人を作る元。構成上は発行者だけで、サービスは本人を作らない（DPOL-6。実際の確認は 3/4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySource {
    /// 発行者（`fandhe-auth`）。
    Issuer,
}

/// 発行者の実体の状態。`TASK-716` の完了まで起動していない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerInstance {
    /// 未起動。Fake の発行者を置かず、達成に数えない（ACPT-7）。
    // TODO(TASK-716): 最小の組込み先の完了後に、起動して登録した状態を足す
    NotStarted,
}

/// 構成の検査の誤りの種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoCompositionErrorKind {
    /// サービスが 2 件未満（DPOL-6 の「2 つ以上」）。
    TooFewServices,
    /// `client_id` が重複した。
    DuplicateClientId,
    /// 発行者が空。
    EmptyIssuer,
    /// `client_id` が空。
    EmptyClientId,
    /// 値に ASCII の制御文字（改行を含む）がある。後の記録へ偽の行を差し込ませない。
    ControlCharacter,
    /// 渡された `iss` が構成の発行者と一致しない。
    IssuerMismatch,
}

/// 構成の検査の誤り。種類だけを持ち、値を載せない（SECR-11・SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsoCompositionError {
    kind: SsoCompositionErrorKind,
}

impl SsoCompositionError {
    fn new(kind: SsoCompositionErrorKind) -> Self {
        Self { kind }
    }

    /// 誤りの種類。
    pub fn kind(&self) -> SsoCompositionErrorKind {
        self.kind
    }
}

impl fmt::Display for SsoCompositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use SsoCompositionErrorKind as K;
        f.write_str(match self.kind {
            K::TooFewServices => "at least two services are required",
            K::DuplicateClientId => "duplicate client id",
            K::EmptyIssuer => "issuer is empty",
            K::EmptyClientId => "client id is empty",
            K::ControlCharacter => "value contains a control character",
            K::IssuerMismatch => "issuer does not match the composition",
        })
    }
}

impl std::error::Error for SsoCompositionError {}

/// 1 つの発行者に登録済みの 2 つ以上のサービス（DPOL-6）。発行者はここに 1 つだけ持つ。
#[derive(Clone, PartialEq, Eq)]
pub struct TwoServiceSso {
    issuer: String,
    services: Vec<ServiceClient>,
}

impl TwoServiceSso {
    /// 構成を検査して作る。値の範囲（https の要求など）は本体の設定の検証の担当で、ここでは見ない。
    ///
    /// # Errors
    /// サービスが 2 件未満、`client_id` の重複、空の値、制御文字を含む値。
    pub fn new(
        issuer: impl Into<String>,
        services: Vec<ServiceClient>,
    ) -> Result<Self, SsoCompositionError> {
        use SsoCompositionErrorKind as K;
        let issuer = issuer.into();
        let err = |k| Err(SsoCompositionError::new(k));
        if issuer.is_empty() {
            return err(K::EmptyIssuer);
        }
        if issuer.chars().any(|c| c.is_ascii_control()) {
            return err(K::ControlCharacter);
        }
        if services.len() < 2 {
            return err(K::TooFewServices);
        }
        for (i, s) in services.iter().enumerate() {
            if s.client_id.is_empty() {
                return err(K::EmptyClientId);
            }
            if s.client_id.chars().any(|c| c.is_ascii_control()) {
                return err(K::ControlCharacter);
            }
            if services[..i].iter().any(|p| p.client_id == s.client_id) {
                return err(K::DuplicateClientId);
            }
        }
        Ok(Self { issuer, services })
    }

    /// 唯一の発行者（`iss`）。
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// 登録済みのサービス。
    pub fn services(&self) -> &[ServiceClient] {
        &self.services
    }

    /// 本人を作る元の宣言。構成上は発行者だけ。
    pub fn identity_source(&self) -> IdentitySource {
        IdentitySource::Issuer
    }

    /// 発行者の実体の状態。`TASK-716` まで常に未起動。
    pub fn issuer_instance(&self) -> IssuerInstance {
        IssuerInstance::NotStarted
    }

    /// Hub の stub の本人トークンの提示の期待値へ、構成の `iss` を配る。
    pub fn presentation_expectations(&self, audience: String) -> PresentationExpectations {
        PresentationExpectations {
            issuer: self.issuer.clone(),
            audience,
        }
    }

    /// stub の設定（`ConsoleStubConfig.issuer` 等）の `iss` が構成と一致することを確かめる。
    ///
    /// # Errors
    /// 一致しないとき [`SsoCompositionErrorKind::IssuerMismatch`]。
    pub fn check_issuer(&self, issuer: &str) -> Result<(), SsoCompositionError> {
        if self.issuer == issuer {
            Ok(())
        } else {
            Err(SsoCompositionError::new(
                SsoCompositionErrorKind::IssuerMismatch,
            ))
        }
    }
}

impl fmt::Debug for TwoServiceSso {
    /// 件数だけを出し、値を出さない（SECR-11・SECR-23）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwoServiceSso")
            .field("services", &self.services.len())
            .finish()
    }
}
