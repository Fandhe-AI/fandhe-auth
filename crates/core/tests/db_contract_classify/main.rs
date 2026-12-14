//! DB ごとの実装で誤りを 3 分類へ写す枠の試験（TASK-586 3/6。AUDB-5・AUDB-30。〔モック〕）。
//!
//! 実際の DB ごとの分類は組込み先の担当で、この repo には作らない（LIB-14）。
//! `sim` は試験の中の模擬実装、`contract_side` は契約側に分類と DB 固有の語が無いことの走査。
//! 一意制約の違反の写しと模擬の登録は #709 で足した。成否不明の扱いの試験は #710 で足した。拒否を再試行しない試験は #711 で足した（`rejection_not_retried`）。この試験の合格を AUDB-5・AUDB-28・AUDB-30 の充足の根拠にしない（ACPT-7・CG-2）。

mod contract_side;
mod credential_sim;
mod rejection_not_retried;
mod sim;
mod unknown_outcome;
