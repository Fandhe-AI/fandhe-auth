# CSP の値の正本が未決のときの扱い

`.claude/agents/implement/frontend-builder.md` から原文のまま移した部分（CSP の正本と no-store の読みの段落（行 24））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

CSP の値の正本を `csrf-ssr.md` の行と `ui-safety.md` の `UISF` の行のどちらにするかは未決です（同 (5)(i)）。決まるまでどの行も有効で、どの行の要求値も満たします（`../../rules/security.md` の「CSP とヘッダ」）。`no-store` など行が重なるものは、厳しい側としてすべての行を満たします（main の読みで、決定ではありません）。
