//! Plugin の登録簿の入口（骨組み）。
//!
//! 役割: 組込み先（Hub）が起動時に、明示的に Plugin を登録する口を本体に置く（`PLG-23`・`LIB-1`・`LIB-22`）。
//! 呼び出し元は組込み先の起動処理だけで、本体は Plugin を探さず、読み込まず、自動で登録しない
//! （`PLG-23`・`HOST-22`・`DPOL-1`）。登録簿は I/O・時刻・乱数・ログを持たない。
//!
//! 登録の入口は [`PluginRegistry::register`] の 1 つで、`&mut self` だけで受ける。内部に共有の可変状態を持たず、
//! グローバルな登録簿も置かない。組込み先が共有の参照にした後は登録できない（`compile_fail` の例を参照）。
//!
//! 保証の範囲: 登録済みの記述子の上書き 0・削除 0（公開 API に上書き・削除の口が無い）。追加は `&mut` を持つ側ならできる。
//! 登録を凍結する型（起動後に追加を型で止める形）が要るかは、#5424・#5425 で人が決める。
//!
//! 同じ [`PluginId`] の 2 重登録は拒否し、登録済みの集合を変えない（上書き 0）。
//!
//! 暫定: この段階の登録は識別子の重複しか検査しない。登録が済んだことは、記述子の検査に合格したことの
//! 保証にならない。方式・契約の版・能力の欄と検査は #5423（`TASK-738` 2/8）で足す。
//!
//! やらないことと受け先:
//! - 記述子の検査（方式・契約の版・能力）: #5423
//! - subject の出所の欄と値の集合: `TASK-732`
//! - 必須の能力が 0 件の間の検査（`PLG-24`）: `TASK-745`
//! - Plugin の実体の保持・`begin`・`complete` の型: `TASK-714` の選定待ち（`D-2026-11-21-8` の D7）
//! - 未登録の方式の扱いの網羅の試験: #5424
//! - 未登録の Plugin の接続での開始の拒否（`PLG-23`。開始の入口 `begin_external_login` 側）: #6273（`TASK-738`）
//!
//! 状態: 名前・置き場は提案で、人の確認待ち（`D-2026-11-21-9` の (4)(n)・ACPT-7）。
//! この module があることは `PLG-23`・`PLG-24` を満たしたことを意味しない。
//!
//! ```
//! use fandhe_auth_core::external_login::PluginId;
//! use fandhe_auth_core::plugin_registry::{PluginDescriptor, PluginRegistry};
//!
//! let mut registry = PluginRegistry::new();
//! let id = PluginId::new("p").unwrap();
//! registry.register(PluginDescriptor::new(id.clone())).unwrap();
//! let shared = &registry;
//! assert!(shared.contains(&id));
//! ```
//!
//! 共有の参照からは登録できない。
//!
//! ```compile_fail
//! use fandhe_auth_core::external_login::PluginId;
//! use fandhe_auth_core::plugin_registry::{PluginDescriptor, PluginRegistry};
//!
//! let registry = PluginRegistry::new();
//! let shared = &registry;
//! shared.register(PluginDescriptor::new(PluginId::new("p").unwrap())).unwrap();
//! ```
//!
//! 欄が非公開のため、構造体リテラルでは作れない。
//!
//! ```compile_fail
//! use fandhe_auth_core::plugin_registry::PluginRegistry;
//!
//! let _ = PluginRegistry { descriptors: Vec::new() };
//! ```

// TODO(#6273): 開始の入口で未登録の Plugin の接続を拒否する（PLG-23）。この登録簿は引く口だけを持つ。
use std::fmt;

use crate::external_login::PluginId;

/// 登録する Plugin の記述子。検証前のデータで、登録が済んでも検査に合格した印にならない
/// （`D-2026-11-21-9` の (4)(a)）。自己申告の欄は持たない（同 (b)・`PLG-43`）。
// TODO(TASK-738): 方式・契約の版・能力の欄と検査を足す（#5423）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginDescriptor {
    plugin_id: PluginId,
}

impl PluginDescriptor {
    /// 識別子だけの記述子を作る。
    ///
    /// 注意: #5423 で方式・版・能力の欄を足すときは、引数で明示させる形に変え、合格する既定値を置かない
    /// （`PLG-24`・`D-2026-11-21-9` の (4)(a)）。
    // TODO(#5423): 欄を足すときに引数で明示させる形へ変える。
    pub fn new(plugin_id: PluginId) -> Self {
        Self { plugin_id }
    }

    /// Plugin の識別子。
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }
}

/// 登録の失敗。種別だけを持ち、識別子の値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginRegisterError {
    /// 同じ識別子が登録済み。登録済みの集合は変えない。
    DuplicatePluginId,
}

impl fmt::Display for PluginRegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePluginId => f.write_str("plugin id is already registered"),
        }
    }
}

impl std::error::Error for PluginRegisterError {}

/// Plugin の登録簿。組込み先が起動時に [`register`](Self::register) で足す（`PLG-23`）。
///
/// 登録順に持つ。[`PluginId`] は順序を持たないため `Vec` で保つ。
/// 上書き 0・削除 0 で、追加は `&mut` を持つ側ならできる。凍結した型が要るかは #5424・#5425 で人が決める。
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

    /// 記述子を登録する。同じ識別子が登録済みなら `Err` で、集合を変えない（上書き 0・削除 0）。
    /// 追加は `&mut self` を持つ側ならいつでもできる（凍結はしない）。
    pub fn register(&mut self, descriptor: PluginDescriptor) -> Result<(), PluginRegisterError> {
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
