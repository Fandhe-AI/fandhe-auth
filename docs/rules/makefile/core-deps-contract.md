# `core-deps` の契約（`.claude/rules/makefile.md` の「ターゲットの契約」の表から移した原文）

移し元: `.claude/rules/makefile.md` の「ターゲットの契約」の表の `core-deps` の行の 3 列目（context 予算）。要約・言い換えはしていない。

検査のみ。`fandhe-auth-core` の依存に DPOL-1 の禁止の crate と検索・LLM の禁止（SECR-28）が 0 件かを `cargo tree` と自己試験で確かめる（DPOL-1・TASK-659 2/8・4/8）。cargo が要り `check` には入れない（check ジョブに Rust が無い）。`lint` の末尾から呼ばれる（#1673）。終了コードの 1・2 の区別は直接実行に適用される。名前は暫定
