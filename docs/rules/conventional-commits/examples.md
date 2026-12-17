# コミットメッセージの例とコミット実行の例

`.claude/rules/conventional-commits.md` から原文のまま移した部分（73〜80 行・113〜120 行）。「上の」「下の」などの位置の表現は、元の `conventional-commits.md` の節の順序（形式 → type の使い分け → scope の候補 → 慣習 → 破壊的変更 → フックの迂回禁止 → コミットの実行）で読む。文中の `./<rule>.md` は `.claude/rules/<rule>.md`。

例:

```
feat(secret): 秘密値の型の Debug を固定文字列にする
build(deps): webauthn-rs を 0.5.5 に固定する
chore(claude): 委譲ルールを追加
fix(db-pg)!: 時刻の列を UTC ミリ秒の整数に変更
```

```bash
git commit -m "$(cat <<'EOF'
feat(secret): 秘密値の型の Debug を固定文字列にする

SECR-11・SECR-12 に従い、値・長さ・ハッシュを出さない。TASK-N。
EOF
)"
```
