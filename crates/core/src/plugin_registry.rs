//! Plugin の登録簿の入口（骨組み）。
//!
//! 役割: 組込み先が起動時に、明示的に Plugin を登録する口を本体に置く（`PLG-23`・`LIB-1`・`LIB-22`）。呼び出し元は
//! 組込み先の起動処理だけで、本体は Plugin を探さず、読み込まず、自動で登録しない（`PLG-23`・`HOST-22`・`DPOL-1`）。
//! 登録簿は I/O・時刻・乱数・ログを持たない。
//!
//! 登録の入口は [`PluginRegistry::register`] の 1 つで、`&mut self` だけで受ける。内部に共有の可変状態を持たず、
//! グローバルな登録簿も置かない。組込み先が共有の参照にした後は登録できない（`compile_fail` の例を参照）。
//! 同じ [`PluginId`] の 2 重登録は拒否し、登録済みの集合を変えない。登録済みの記述子の上書き 0・削除 0
//! （公開 API に口が無い。追加は `&mut` を持つ側ならできる）。
//!
//! 登録時に、方式・subject の出所・契約の版・識別子の重複を検査する（`PLG-24`・`PLG-15`・`D-2026-11-21-9` の (4)(a)〜(e)）。
//! 不適格なら拒否し、登録済みの集合を変えない。必須の能力（`TASK-745`）はまだ検査しないので、
//! 登録の成功は記述子の検査の全てに合格した保証にならない。
//! subject の出所は [`SubjectSource`] で宣言し、閉じた 2 値だけを受ける（`D-2026-12-19-4` の (3)(c)）。
//!
//! 信頼の範囲（`PLG-22`）: 登録する Plugin は、本体と同じプロセスで動く信頼済みのコードとして扱う。
//! - 型や trait で渡すものを絞るのは誤りを防ぐためで、悪意のあるコードからの隔離にはならない。
//! - 守る手段は、本体と同じ依存監査・レビューと契約テスト（`PLG-36`）である。この登録簿はどちらも確かめない。
//! - 契約テストに合格していない Plugin を本番に登録しないのは、組込み先の責務である。
//!
//! やらないことと受け先:
//! - 提供元ごとの項目の対応: `D-2026-12-19-4` の (5)(d)。SAML の暫定を解く扱い: 同 (5)(c)
//! - 完了のときに、結果と記述子の出所を突き合わせる照合: `TASK-743`
//! - 必須の能力が 0 件の間の検査（`PLG-24`）: `TASK-745`
//! - 接続の方式との一致と方式ごとの検査（`PLG-42`・`PLG-43`）: crate 内の `external_login/connection_validate.rs`。公開の口は `TASK-743`
//! - 契約の版と本体の版の対応: `plugin-contract-versions.md` に記録し `tests/plugin_contract_version_table.rs` が検査する（`LIB-10`・#5217）
//! - Plugin の実体の保持・`begin`・`complete` の型: `TASK-714` の選定待ち（`D-2026-11-21-8` の D7）
//! - 登録を凍結する型（起動後に追加を型で止める形）が要るかの判断: #5421（`TASK-738`）で人が決める（未決）
//! - 接続の重複の検査: crate 内の `external_login/connection_registry.rs`。公開の口は `TASK-743`
//! - 未登録の Plugin の接続での開始の拒否（`PLG-23`）は開始の入口 `begin_external_login` が `contains` で引く。有効化の側の拒否は `connection_validate`（crate 内）
//!
//! 状態: 名前・置き場は提案で、人の確認待ち（`D-2026-11-21-9` の (4)(n)・ACPT-7）。
//! この module があることは `PLG-23`・`PLG-24` を満たしたことを意味しない。
//! ```
//! use fandhe_auth_core::external_login::PluginId;
//! use fandhe_auth_core::plugin_registry::{
//!     ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
//! };
//! use std::collections::BTreeSet;
//!
//! let mut registry = PluginRegistry::new();
//! let id = PluginId::new("p").unwrap();
//! let d = PluginDescriptor::new_with_subject_source(
//!     id.clone(),
//!     ExternalAuthMethod::Oidc,
//!     PluginContractVersion::CURRENT,
//!     BTreeSet::new(),
//!     SubjectSource::OidcSub,
//! );
//! registry.register(d).unwrap();
//! let shared = &registry;
//! assert!(shared.contains(&id));
//! ```
//! 共有の参照からは登録できない。
//! ```compile_fail
//! use fandhe_auth_core::external_login::PluginId;
//! use fandhe_auth_core::plugin_registry::{
//!     ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
//! };
//! use std::collections::BTreeSet;
//!
//! let registry = PluginRegistry::new();
//! let shared = &registry;
//! let d = PluginDescriptor::new_with_subject_source(
//!     PluginId::new("p").unwrap(),
//!     ExternalAuthMethod::Oidc,
//!     PluginContractVersion::CURRENT,
//!     BTreeSet::new(),
//!     SubjectSource::OidcSub,
//! );
//! shared.register(d).unwrap();
//! ```
//! 欄が非公開のため、構造体リテラルでは作れない。
//! ```compile_fail
//! use fandhe_auth_core::plugin_registry::PluginRegistry;
//!
//! let _ = PluginRegistry { descriptors: Vec::new() };
//! ```

//! 記述子は構造体リテラルでも `Default` でも作れない（合格する既定値を置かない）。
//! ```compile_fail
//! use fandhe_auth_core::external_login::PluginId;
//! use fandhe_auth_core::plugin_registry::{
//!     ExternalAuthMethod, PluginContractVersion, PluginDescriptor, SubjectSource,
//! };
//! use std::collections::BTreeSet;
//!
//! let _ = PluginDescriptor {
//!     plugin_id: PluginId::new("p").unwrap(),
//!     method: ExternalAuthMethod::Oidc,
//!     contract_version: PluginContractVersion::CURRENT,
//!     capabilities: BTreeSet::new(),
//!     subject_source: SubjectSource::OidcSub,
//! };
//! ```
//! ```compile_fail
//! use fandhe_auth_core::plugin_registry::PluginDescriptor;
//!
//! let _ = PluginDescriptor::default();
//! ```
//! ```compile_fail
//! use fandhe_auth_core::plugin_registry::PluginContractVersion;
//!
//! let _ = PluginContractVersion { major: 1, minor: 0 };
//! ```
//! 出所は 2 値だけで、メール・表示名・ログイン名は表せない（`PLG-15`）。先に陽性対照を置く。
//! ```
//! use fandhe_auth_core::plugin_registry::SubjectSource;
//!
//! let _ = (SubjectSource::OidcSub, SubjectSource::OauthStableId);
//! ```
//! ```compile_fail
//! use fandhe_auth_core::plugin_registry::SubjectSource;
//!
//! let _ = SubjectSource::Email;
//! ```
//! ```compile_fail
//! use fandhe_auth_core::plugin_registry::SubjectSource;
//!
//! let _ = SubjectSource::DisplayName;
//! ```
//! ```compile_fail
//! use fandhe_auth_core::plugin_registry::SubjectSource;
//!
//! let _ = SubjectSource::LoginName;
//! ```
//! 出所を渡さない `new` は方式から決まる出所を使う（互換のため。下の `new` の説明）。

// TODO(TASK-745): 必須の能力の検査を足す（`PLG-24` の期待は緩めない）。
use std::collections::BTreeSet;
use std::fmt;

use crate::external_login::PluginId;

/// 外部ログインの方式（`D-2026-11-21-9` の (4)(e)(n)。名前は提案）。閉じた列挙で、方式の追加は minor（`PLG-37`）。
///
/// 方式を足す変更は、検査表の行と契約テストの組を同じ変更で足す（`D-2026-11-21-9` の (4)(f)。検査は `make method-add`）。
/// 検査表は crate 内の `external_login/method_check.rs`。
///
/// 接続の方式との一致と方式ごとの検査は crate 内の `external_login/connection_validate.rs`。この型の置き場を移すかは未定（`TASK-743` で決める）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExternalAuthMethod {
    Oidc,
    OAuth,
    Saml,
}

/// Plugin 契約の版（`PLG-37`・`D-2026-11-21-9` の (4)(c)）。欄は非公開で、`Default`・`Ord` は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PluginContractVersion {
    major: u16,
    minor: u16,
}

impl PluginContractVersion {
    /// 本体が受ける契約の版。初期値 `1.0` と数の型は spec に無い提案。
    /// 本体の版との対応は `plugin-contract-versions.md` に記録し、試験が検査する（`LIB-10`）。
    pub const CURRENT: Self = Self::new(1, 0);

    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    pub const fn major(self) -> u16 {
        self.major
    }

    pub const fn minor(self) -> u16 {
        self.minor
    }

    /// 本体の版 `core` が、この版の Plugin を受けるか。major が同じで、minor が本体以下のときだけ受ける。
    /// 範囲外・未知の版は拒否する。
    pub(crate) fn is_accepted_by(self, core: Self) -> bool {
        self.major == core.major && self.minor <= core.minor
    }
}

/// subject の出所の宣言（`PLG-15`・`D-2026-12-02-4`・`D-2026-12-19-4` の (3)(c)）。閉じた許可の集合で、値は 2 つだけ。
///
/// メール・表示名・ログイン名の値は置かない（識別は `IDLK-1` の 3 つ組だけ）。値を足すのは minor（`LIB-8`）で、
/// 人が決めて記録した後に限る（`D-2026-12-11-1` の (3)(問3)）。
/// 本体は宣言を信じるだけで、外部 IdP が実際に再割り当てしないかは確かめられない。確かめるのは Plugin と組込み先で、
/// 提供元の文書による。提供元ごとの項目の対応は未決（`D-2026-12-19-4` の (5)(d)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectSource {
    /// OIDC の ID トークンの `sub`。
    OidcSub,
    /// OAuth 型の提供元が持つ、再割り当てされない識別子。
    OauthStableId,
}

/// 方式と出所の組を受けるか。全組を網羅の `match` で書き、値を足すと選択を強制される（fail-closed）。
/// 組の対応は提案で spec に無い（`D-2026-12-19-4` の (5) の外の未決）。SAML は方式の検査で先に落ちる暫定（同 (5)(c)）。
pub(crate) fn subject_source_allowed(method: ExternalAuthMethod, source: SubjectSource) -> bool {
    match (method, source) {
        (ExternalAuthMethod::Oidc, SubjectSource::OidcSub) => true,
        (ExternalAuthMethod::Oidc, SubjectSource::OauthStableId) => false,
        (ExternalAuthMethod::OAuth, SubjectSource::OauthStableId) => true,
        (ExternalAuthMethod::OAuth, SubjectSource::OidcSub) => false,
        (ExternalAuthMethod::Saml, SubjectSource::OidcSub) => false,
        (ExternalAuthMethod::Saml, SubjectSource::OauthStableId) => false,
    }
}

/// Plugin が宣言する能力。spec に値の定めが無いため、列挙子は置かない（`PLG-37`・`D-2026-11-21-9` の (4)(c)(d)。名前は提案）。
/// 列挙子の追加は minor。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PluginCapability {}

/// 登録する Plugin の記述子。検証前のデータで、登録が済んでも検査に合格した印にならない
/// （`D-2026-11-21-9` の (4)(a)）。自己申告で検査を省く欄は持たない（同 (b)・`PLG-43`）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginDescriptor {
    plugin_id: PluginId,
    method: ExternalAuthMethod,
    contract_version: PluginContractVersion,
    capabilities: BTreeSet<PluginCapability>,
    subject_source: SubjectSource,
}

impl PluginDescriptor {
    /// 出所を方式から決めて作る（互換のため。`TASK-732` 3/8）。OIDC 型は `OidcSub`、OAuth 型は `OauthStableId` で、
    /// 登録の検査が許す組だけを選ぶ（権限を緩めない）。SAML は方式の検査で先に拒否される暫定で、出所は `OidcSub` とする。
    /// 出所を明示するときは [`Self::new_with_subject_source`] を使う。
    pub fn new(
        plugin_id: PluginId,
        method: ExternalAuthMethod,
        contract_version: PluginContractVersion,
        capabilities: BTreeSet<PluginCapability>,
    ) -> Self {
        let subject_source = match method {
            ExternalAuthMethod::OAuth => SubjectSource::OauthStableId,
            ExternalAuthMethod::Oidc | ExternalAuthMethod::Saml => SubjectSource::OidcSub,
        };
        Self::new_with_subject_source(
            plugin_id,
            method,
            contract_version,
            capabilities,
            subject_source,
        )
    }

    /// 全ての欄を引数で明示して作る。合格する既定値は置かない（`PLG-24`）。
    pub fn new_with_subject_source(
        plugin_id: PluginId,
        method: ExternalAuthMethod,
        contract_version: PluginContractVersion,
        capabilities: BTreeSet<PluginCapability>,
        subject_source: SubjectSource,
    ) -> Self {
        Self {
            plugin_id,
            method,
            contract_version,
            capabilities,
            subject_source,
        }
    }

    /// Plugin の識別子。
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// 方式。
    pub fn method(&self) -> ExternalAuthMethod {
        self.method
    }

    /// 宣言した契約の版。
    pub fn contract_version(&self) -> PluginContractVersion {
        self.contract_version
    }

    /// 宣言した能力。
    pub fn capabilities(&self) -> &BTreeSet<PluginCapability> {
        &self.capabilities
    }

    /// 宣言した subject の出所（`PLG-15`）。
    pub fn subject_source(&self) -> SubjectSource {
        self.subject_source
    }
}

/// 登録の失敗。種別だけを持ち、識別子・版の値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginRegisterError {
    /// 同じ識別子が登録済み。登録済みの集合は変えない。
    DuplicatePluginId,
    /// 契約の版を本体が受けない。
    UnsupportedContractVersion,
    /// 方式を今は登録できない（名前は提案）。
    MethodNotRegistrable,
    /// subject の出所が方式に対して許可の外（`PLG-15`）。
    SubjectSourceNotAllowed,
}

impl fmt::Display for PluginRegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePluginId => f.write_str("plugin id is already registered"),
            Self::UnsupportedContractVersion => {
                f.write_str("plugin contract version is not supported")
            }
            Self::MethodNotRegistrable => f.write_str("plugin method is not registrable"),
            Self::SubjectSourceNotAllowed => {
                f.write_str("plugin subject source is not allowed for the method")
            }
        }
    }
}

impl std::error::Error for PluginRegisterError {}

/// Plugin の登録簿。組込み先が起動時に [`register`](Self::register) で足す（`PLG-23`）。
///
/// 登録順に持つ。[`PluginId`] は順序を持たないため `Vec` で保つ。
/// 上書き 0・削除 0 で、追加は `&mut` を持つ側ならできる。凍結した型が要るかは #5421（`TASK-738`）で人が決める（未決）。
///
/// `#[non_exhaustive]` は付けない。欄が非公開で外から構築できないため（`LIB-22`）。
#[derive(Debug, Default)]
pub struct PluginRegistry {
    descriptors: Vec<PluginDescriptor>,
}

impl PluginRegistry {
    /// 空の登録簿。
    pub fn new() -> Self {
        Self::default()
    }

    /// 記述子を検査して登録する。方式・subject の出所・契約の版・識別子の重複のどれかが不適格なら `Err` で、集合を変えない
    /// （上書き 0・削除 0）。追加は `&mut self` を持つ側ならいつでもできる（凍結はしない）。
    /// 成功は、Plugin が安全であることや監査・契約テストに合格したことを意味しない（信頼の範囲は module の説明。`PLG-22`）。
    pub fn register(&mut self, descriptor: PluginDescriptor) -> Result<(), PluginRegisterError> {
        // SAML は扱いを決めるまで登録できない（`D-2026-12-02-4` の (3)(d)）。外す口は置かない（`DPOL-30`）。
        // 方式を追加したら、ここで受けるか拒否するかを選ぶ（網羅の match で、既定で受ける形にしない）。
        match descriptor.method() {
            ExternalAuthMethod::Oidc | ExternalAuthMethod::OAuth => {}
            ExternalAuthMethod::Saml => return Err(PluginRegisterError::MethodNotRegistrable),
        }
        if !subject_source_allowed(descriptor.method(), descriptor.subject_source()) {
            return Err(PluginRegisterError::SubjectSourceNotAllowed);
        }
        if !descriptor
            .contract_version()
            .is_accepted_by(PluginContractVersion::CURRENT)
        {
            return Err(PluginRegisterError::UnsupportedContractVersion);
        }
        if self.contains(descriptor.plugin_id()) {
            return Err(PluginRegisterError::DuplicatePluginId);
        }
        self.descriptors.push(descriptor);
        Ok(())
    }

    /// 識別子で記述子を引く。未登録なら `None`。
    pub fn descriptor(&self, id: &PluginId) -> Option<&PluginDescriptor> {
        self.descriptors.iter().find(|d| d.plugin_id() == id)
    }

    /// 登録済みか。
    pub fn contains(&self, id: &PluginId) -> bool {
        self.descriptor(id).is_some()
    }

    /// 登録順の記述子（`PLG-24` の、登録に成功した記述子を組込み先が参照する口）。
    pub fn descriptors(&self) -> impl Iterator<Item = &PluginDescriptor> {
        self.descriptors.iter()
    }

    /// 登録の件数。
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// 1 件も無いか。
    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::PluginContractVersion as V;
    use super::{
        ExternalAuthMethod, PluginDescriptor, PluginId, PluginRegisterError, PluginRegistry,
        SubjectSource,
    };
    use std::collections::BTreeSet;

    fn src(m: ExternalAuthMethod) -> SubjectSource {
        match m {
            ExternalAuthMethod::OAuth => SubjectSource::OauthStableId,
            _ => SubjectSource::OidcSub,
        }
    }

    fn d(id: &str, m: ExternalAuthMethod) -> PluginDescriptor {
        ds(id, m, src(m))
    }

    fn ds(id: &str, m: ExternalAuthMethod, s: SubjectSource) -> PluginDescriptor {
        PluginDescriptor::new_with_subject_source(
            PluginId::new(id).unwrap(),
            m,
            V::CURRENT,
            BTreeSet::new(),
            s,
        )
    }

    // 網羅の match: 方式を足すと、ここで受けるか拒否するかの選択を強制される（PLG-24）。
    // 方式を足したら下の ALL にも足す（ALL は手書きで、漏れは型では検知できない）。
    fn expected(m: ExternalAuthMethod) -> Result<(), PluginRegisterError> {
        match m {
            ExternalAuthMethod::Oidc | ExternalAuthMethod::OAuth => Ok(()),
            ExternalAuthMethod::Saml => Err(PluginRegisterError::MethodNotRegistrable),
        }
    }

    // 全方式の一覧。ExternalAuthMethod に列挙子を足したら expected と一緒に更新する。
    const ALL: [ExternalAuthMethod; 3] = [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ];

    // PLG-24: 全ての方式に、受けるか拒否するかの明示の結果がある。拒否では集合が変わらない。
    #[test]
    fn plg24_every_method_has_explicit_registration_outcome() {
        for m in ALL {
            let mut r = PluginRegistry::new();
            r.register(d("keep", ExternalAuthMethod::Oidc)).unwrap();
            let want = expected(m);
            assert_eq!(r.register(d("x", m)), want);
            let id = PluginId::new("x").unwrap();
            if want.is_err() {
                assert_eq!(r.len(), 1);
                assert!(!r.contains(&id));
            } else {
                assert_eq!(r.len(), 2);
                assert!(r.contains(&id));
            }
        }
    }

    // 全出所の一覧。SubjectSource に列挙子を足したら expected_source と一緒に更新する（手書きで、漏れは型では検知できない）。
    const ALL_SOURCES: [SubjectSource; 2] = [SubjectSource::OidcSub, SubjectSource::OauthStableId];

    // 網羅の match: 出所を足すと、ここで受けるか拒否するかの選択を強制される（PLG-15）。
    // 方式と出所の組の対応は提案で spec に無い。
    fn expected_source(m: ExternalAuthMethod, s: SubjectSource) -> Result<(), PluginRegisterError> {
        match (m, s) {
            (ExternalAuthMethod::Saml, _) => Err(PluginRegisterError::MethodNotRegistrable),
            (ExternalAuthMethod::Oidc, SubjectSource::OidcSub)
            | (ExternalAuthMethod::OAuth, SubjectSource::OauthStableId) => Ok(()),
            (ExternalAuthMethod::Oidc, SubjectSource::OauthStableId)
            | (ExternalAuthMethod::OAuth, SubjectSource::OidcSub) => {
                Err(PluginRegisterError::SubjectSourceNotAllowed)
            }
        }
    }

    // PLG-15: 全ての方式 x 出所の組に明示の結果がある（組の規則は提案。spec に無い）。拒否では集合が変わらない。
    #[test]
    fn plg15_every_method_source_pair_has_explicit_outcome() {
        for m in ALL {
            for s in ALL_SOURCES {
                let mut r = PluginRegistry::new();
                r.register(d("keep", ExternalAuthMethod::Oidc)).unwrap();
                let want = expected_source(m, s);
                assert_eq!(r.register(ds("x", m, s)), want);
                let id = PluginId::new("x").unwrap();
                if want.is_err() {
                    assert_eq!(r.len(), 1);
                    assert!(!r.contains(&id));
                } else {
                    assert_eq!(r.len(), 2);
                    assert!(r.contains(&id));
                }
            }
        }
    }

    // 出所で拒否された識別子は予約されない（提案。spec に無い）。
    #[test]
    fn rejected_subject_source_does_not_reserve_plugin_id_proposal_not_in_spec() {
        let mut r = PluginRegistry::new();
        let bad = ds("a", ExternalAuthMethod::Oidc, SubjectSource::OauthStableId);
        assert_eq!(
            r.register(bad),
            Err(PluginRegisterError::SubjectSourceNotAllowed)
        );
        assert_eq!(r.register(d("a", ExternalAuthMethod::Oidc)), Ok(()));
    }

    // PLG-15: 出所を渡さない new は、方式から決まる許可の組を選ぶ（互換のため）。
    #[test]
    fn plg15_new_without_source_picks_allowed_pair() {
        for m in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
            let desc =
                PluginDescriptor::new(PluginId::new("a").unwrap(), m, V::CURRENT, BTreeSet::new());
            assert_eq!(desc.subject_source(), src(m));
            assert_eq!(PluginRegistry::new().register(desc), Ok(()));
        }
    }

    // PLG-15: getter は宣言した出所を返す。
    #[test]
    fn plg15_descriptor_keeps_declared_source() {
        for s in ALL_SOURCES {
            assert_eq!(ds("a", ExternalAuthMethod::Oidc, s).subject_source(), s);
        }
    }

    // 拒否された方式の識別子は予約されない（提案。spec に無い）。
    #[test]
    fn rejected_method_does_not_reserve_plugin_id_proposal_not_in_spec() {
        let mut r = PluginRegistry::new();
        assert!(r.register(d("a", ExternalAuthMethod::Saml)).is_err());
        assert_eq!(r.register(d("a", ExternalAuthMethod::Oidc)), Ok(()));
    }

    // PLG-24・PLG-37: 同じ major で minor が本体以下なら受ける（本体 1.1 に Plugin 1.0）。
    #[test]
    fn lower_or_equal_minor_is_accepted_and_higher_is_rejected() {
        let core = V::new(1, 1);
        assert!(V::new(1, 0).is_accepted_by(core));
        assert!(V::new(1, 1).is_accepted_by(core));
        assert!(!V::new(1, 2).is_accepted_by(core));
        assert!(!V::new(2, 0).is_accepted_by(core));
        assert!(!V::new(0, 1).is_accepted_by(core));
    }
}
