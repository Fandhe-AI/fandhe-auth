# 依存の feature の選び方と K11

`.claude/agents/implement/infra-builder.md` から原文のまま移した部分（実装の要点の「依存の feature と K11」（行 55〜60））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

- **依存の feature と K11**（`D-2026-11-20-14` (4)）: 版は安全な最新の安定版（pre-release を除く）、
  最新の安定版が依存の `rust-version` で MSRV を超える、または既知の advisory があるときは、条件を満たす旧版を勝手に選ばず、上げずに呼び出し元（利用者）へ報告する（扱いは未定。`../../rules/dependency-policy.md` の「版と feature の選び方」）、
  → 2026-12-24: この未定は `D-2026-11-21-2` で答えが出ている（MSRV の範囲内で `DPOL-34` の検査を満たす最新の版に固定し、そういう版が無ければ止めて利用者に伺い、自分で版・例外を選ばない〔同決定の (3)(b)〕）。
  版の待ちの例外は `../../rules/dependency-policy.md` の 2026-12-24 の追記（「版と feature の選び方」の直下）を見る（この行は移した原文ではなく 2026-12-24 に足した）。
  feature は `default-features = false` から要るものだけを足す。
  口は `tracing` が `std` だけ・`metrics` が既定。試験の道具は、試し実装（`crates/trial-deps`）で選んだ組として `tracing-subscriber` が `fmt` だけ・`proptest` が `std` だけ・`syn` が `full`・`parsing` だけ・`libfuzzer-sys` が既定。
  `TASK-518` で `log` を捕まえるために要る feature は、K11 の 4 つで確かめて足してよい（`../../rules/dependency-policy.md` の「版と feature の選び方」）。
  K11 は数の閾値ではなく「最新の安定版・既知の advisory 0 件・feature は必要最小・依存の `rust-version` が MSRV 以下」の 4 つで見る。ここに無い crate の選びは決まっていないため、利用者に確かめる
