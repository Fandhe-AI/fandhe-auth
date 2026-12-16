# 参考結果の扱いの補足（Step 1）

`.claude/agents/quality/dependency-auditor.md` から原文のまま移した部分（Step 1 の 4 行目（設定ファイル名・暫定の対象））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

cargo-deny・cargo-audit の結果は、どの設定が読まれたかを確かめる手順が決まるまで（TASK-668・TASK-679）、すべて参考結果とする。DPOL-18・DPOL-20・DPOL-21・DPOL-22・DPOL-24・DPOL-25・DPOL-33・DPOL-34 の判定は未評価とする。`deny.toml` の有無にかかわらず、報告の結果は参考結果・未評価と書く（有無の確認の手順と設定の確かめ方は TASK-668 で決める）。読まれ得る設定ファイルの名前は未確認の例として、`deny.toml`・`.deny.toml`・`.cargo/deny.toml`・`audit.toml` がある（確かめ方は決めていない。親ディレクトリの設定を探すかも未確認）。暫定の報告の対象はルートの `Cargo.lock` だけで、`crates/trial-deps/fuzz/Cargo.lock` は未実施と記録する。その結果を DPOL-34 の合格として扱わない（`../../rules/dependency-policy.md` の暫定の手順と同じ扱い）。
