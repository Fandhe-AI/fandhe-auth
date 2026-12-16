# 検証コマンドの例

`.claude/agents/implement/backend-builder.md` から原文のまま移した部分（Step 3 の行 89〜101）。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

```bash
make check
```

```bash
cargo build --workspace --locked
```

```bash
cargo tree --locked -p fandhe-auth-backend -e normal,build --features "<本番で有効にする feature>" -i web-sys
```

`-e normal` だけでは build-dependencies が抜ける。`--all-features` は試験用の feature も有効にするため使わない（`../../rules/dependency-policy.md`）。
