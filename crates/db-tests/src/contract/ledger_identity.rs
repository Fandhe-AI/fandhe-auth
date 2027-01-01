//! 適用の DB が台帳の ID を照らすことの表（名前は仮称で Claude の案。#8234。`D-2026-12-30-4`・`D-2026-12-30-6`）。
//!
//! `factory` は、呼ぶたびに **ID を登録していない新しい保存先** を返す（台帳と適用の DB の組）。各ケースは始めに
//! 未登録を確かめるので、使い回した保存先は落ちる。登録はこの表が運用担当の役で呼ぶ。本体は呼ばない。
//!
//! 状態と操作の組（再開と起動し直しは core の番号の比較の試験が見る）:
//!
//! | 状態 | 再適用・欠番の記録・印の適用 | 番号の比較の操作 |
//! |---|---|---|
//! | 一致 | 各ケースの対照 | 各ケースの対照 |
//! | 違う | `other-ledger` | `other-ledger` |
//! | 未登録 | `unregistered` | `unregistered` |
//! | 台帳の番号が小さい | `ledger_application` の表 | `behind` |
//!
//! 違う・未登録は、空の並びと欠番の無い値でも拒み、状態と 2 つの番号を変えないことを見る。
//!
//! 記録を添えた削除・復旧の完了の照合は `ledger_backed` の表が見る。
//!
//! 合格しても次は見つからない: 台帳の ID が同じ古い写し・複製、DB から読んだ ID を記録に付ける呼び出し元、
//! 登録する経路が人の手順だけであること（コードと運用の手順で確かめる）。
//! 次も見つからない: 番号の比較が、適用済みの番号を追い付かせて確定してから ID を拒む形（契約の操作はどれも番号を
//! その場で進めるので、追い付いていない状態を作れない）、照合と適用を別のトランザクションで行う形、登録の行の欠けや
//! 壊れた値を未登録と返す形。コードで確かめる。

pub(super) mod cases;

use super::ledger_effects::{LedgerEffectReadBack, LedgerEffectSeed};
use crate::runner::Case;
use fandhe_auth_core::db_contract::{LedgerApplicationStore, TombstoneLedger};

/// 台帳の ID の照合のケース表。
pub fn cases<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-68/ledger-id-unregistered",
            run: cases::missing_id_is_refused::<S>,
        },
        Case {
            id: "AUDB-68/ledger-id-other-ledger",
            run: cases::other_ledger_is_refused::<S>,
        },
        Case {
            id: "AUDB-68/ledger-id-register-once",
            run: cases::id_is_written_once::<S>,
        },
        Case {
            id: "AUDB-68/ledger-id-concurrent-registration",
            run: cases::concurrent_registration::<S>,
        },
        Case {
            id: "AUDB-70/ledger-behind-is-not-confirmed",
            run: cases::behind_is_not_confirmed::<S>,
        },
    ]
}
