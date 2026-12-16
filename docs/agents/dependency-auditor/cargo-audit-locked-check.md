# cargo-audit の Cargo.lock 書き換え確認（Step 3）

`.claude/agents/quality/dependency-auditor.md` から原文のまま移した部分（Step 3 の末尾（90〜95 行目））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

`--locked` は `Cargo.lock` を書き換えない指定（DPOL-33）。cargo-audit には `--locked` が無いため、QP-2 の記録どおり `--file` で `Cargo.lock` を渡し、
流し終えたら書き換えが無いことを確かめる。

```bash
git diff --exit-code Cargo.lock
```
