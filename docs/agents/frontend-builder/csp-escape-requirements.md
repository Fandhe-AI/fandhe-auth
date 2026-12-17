# CSP とエスケープの要求値

`.claude/agents/implement/frontend-builder.md` から原文のまま移した部分（実装の要点の「CSP」「エスケープ」（行 56〜58））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

- **CSP**: `script-src 'self'`・`form-action 'self'`・`frame-ancestors 'none'`。インラインスクリプトを書かず、`'unsafe-inline'` に頼らない。
  `'wasm-unsafe-eval'` と `connect-src 'self'` は wasm を読む画面だけ（CSRF-28〜30・CSRF-51 と `UISF-10`・`UISF-23`・`UISF-36`。正本は未決で、どの行の要求値も満たし、片方を理由にもう片方を外さない）
- **エスケープ**: 利用者入力と攻撃者が選べる値（`redirect_uri`・`client_id` 等）は HTML エスケープする。fandhe-frontend の既定エスケープを外す API を使わない（`LGUI-14`・`IRUI-21`。本体に残る行。画面が守る安全条件は `ui-safety.md` の `UISF` の行も有効で、行ごとの置き場の予定は `../../rules/library-boundary.md` に従う）
