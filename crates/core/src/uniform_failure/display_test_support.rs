//! 表示面の試験の共通ヘルパー（login・recovery・reinvite の各 display 試験が共有する）。
//! 文言は試験用の仮の表を鍵で引いた結果で、本体は文言を持たない。

use super::{FailureMessageKey, UniformFailure};
use core::hash::{Hash, Hasher};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};

// 本体が外へ出す表示の面。文言は試験用の仮の表を鍵で引いた結果。
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct Surface {
    pub(super) failure_debug: String,
    pub(super) failure_debug_alt: String,
    pub(super) failure_hash: u64,
    pub(super) key: FailureMessageKey,
    pub(super) key_debug: String,
    pub(super) key_debug_alt: String,
    pub(super) text: &'static str,
}

pub(super) fn text_table() -> HashMap<FailureMessageKey, &'static str> {
    HashMap::from([(
        UniformFailure::new().message_key(),
        "test-only-uniform-failure-text",
    )])
}

pub(super) fn surface_with(f: UniformFailure, text: Option<&'static str>) -> Surface {
    let mut h = DefaultHasher::new();
    f.hash(&mut h);
    let key = f.message_key();
    Surface {
        failure_debug: format!("{f:?}"),
        failure_debug_alt: format!("{f:#?}"),
        failure_hash: h.finish(),
        key,
        key_debug: format!("{key:?}"),
        key_debug_alt: format!("{key:#?}"),
        text: text.unwrap_or_else(|| text_table()[&key]),
    }
}

pub(super) fn surface(f: UniformFailure) -> Surface {
    surface_with(f, None)
}

pub(super) fn distinct<T: Hash + Eq>(items: impl IntoIterator<Item = T>) -> usize {
    items.into_iter().collect::<HashSet<T>>().len()
}
