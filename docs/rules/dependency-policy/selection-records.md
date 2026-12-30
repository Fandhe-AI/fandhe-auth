# 依存の選定の記録（feature と道具）

`.claude/rules/dependency-policy.md` から原文のまま移した部分（「依存を足す・更新するときの確認手順」の節の「選定の結果」のうち、「版と feature の選び方」の続き以降（元の行 148〜155））。「上の」「下の」などの位置の表現は、元の「依存を足す・更新するときの確認手順」の節の順序で読む。文中の `./<rule>.md` は `.claude/rules/<rule>.md`。文中の「(4)(a)」は `D-2026-11-20-14` の (4)(a)。

    口は `tracing` が `std` だけ・`metrics` が既定。試験の道具は `tracing-subscriber` が `fmt` だけ・`proptest` が `std` だけ（`fork`・`timeout` を外す）・`syn` が `full`・`parsing` だけ・`libfuzzer-sys` が既定
    試験の道具の feature は試し実装（`crates/trial-deps`）で選んだ組で、`log` の記録は `fmt` だけでは捕獲に届かない。`TASK-518` で `log` を捕まえるために要る feature（例: `tracing-subscriber` の `tracing-log`。または試験専用の別の捕獲の経路）は、(4)(a) の「要るものだけを足す」として足してよい。足すときは K11 の 4 つで確かめる。`tracing-log` を採る場合、feature を足すだけでは `log` から `tracing` への転送は始まらない（試し実装の捕獲は `with_default` の局所の subscriber）。試験の中で転送を初期化し、`log` を経由した陽性対照が捕獲先に届くことを確かめる（SECR-23・AAUD-30・AAUD-31。経路ごとの陽性対照は `./coding-rust.md` の TASK-518 の箇条）
  - ログの出す口 `tracing`・計測の出す口 `metrics`（本体の依存）。`tracing-subscriber` は dev-dependencies だけ（`D-2026-11-20-8`）
  - property test は `proptest`、fuzz は `cargo-fuzz`（`libfuzzer-sys` を使う）。いずれも本番の依存の木に入れない（K7）。
    fuzz の nightly は日付で固定せず最新を追う。実行の記録に nightly の版を残すかは **未定**（`D-2026-11-20-9`）
  - `SECR-21` の構文木の走査は `syn` を使う自前の検査（`D-2026-11-20-10`）。置き場は spec に記録が無く **未定**。
    マクロ呼び出しの中の型を見落とすかは `TASK-514` の試し実装で確かめる（main の読み）
  - 最小の試し実装（TASK-4 の成果物）は実装 repo に入った（`crates/trial-deps`。`D-2026-11-20-14` の (1)）。引き継ぎ先の TASK は spec の `TASK-4` の追記で引く

2026-12-26 の追記（個別の承認の索引。上の文は記録した時点のもの）: 試験用の証明書の `rcgen`（0.14.12・`default-features = false`・feature は `ring`）を、試験専用の `crates/minimal-host` だけに足す承認は `D-2026-12-26-1` の (3)(p)（`docs/spec` の pin より後の決定）。常設の承認（`D-2026-12-14-1`）の対象外で、本体・公開する crate の依存には及ばない。別の版・feature・crate には広げない。「検証済み」の判定ではない。記録は TASK-401 の外向き通信の記録（`docs/records/`）の末尾の節。

2026-12-30 の追記（個別の承認の索引。上の文は記録した時点のもの）: 試験専用の `crates/third-party-host` の試験（dev）の依存に `fandhe-auth-plugin-oidc` を足した（`D-2026-12-30-3` の (3)(b)。`D-2026-12-24-9` の (3)(a) の一部を改める。緩める向き。#8271）。通常の依存は変えず、許可は `scripts/check-crate-deps.sh` の dev の許可表にある。`.claude/rules/coding-rust.md` の crate の表の `third-party-host` の行は記録した時点のままである（同ファイルは 30 KB の上限まで空きが無いので、ここに置く）。
