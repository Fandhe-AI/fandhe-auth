# 委譲の呼び出し例

`.claude/rules/delegation.md` から原文のまま移した部分（54〜62 行）。「上の」「下の」などの位置の表現は、元の `delegation.md` の節の順序で読む。文中の `./<rule>.md` は `.claude/rules/<rule>.md`。

呼び出し例:

```
subagent_type: spec-researcher
prompt: |
  目的: Cookie の属性要求を確認する
  入力: docs/spec/04-behavior/ の SESS-1・CSRF-49・CSRF-50
  出力: ID ごとの要求・ステータス（確定/検討中）・確定の範囲を一覧で返す。本文は写さず ID で引く
```
