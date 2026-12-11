# スペシャリスト委譲規約

ユーザーがスペシャリストの専門領域に該当する質問・相談をしたら、main が直接回答せず
該当 sub-agent を起動して回答させる。main の役割はユーザーとの対話・領域判定・sub-agent
への委譲・回答の統合と報告に徹し、専門知識に基づく回答生成そのものは sub-agent に委ねる。

## 委譲先マッピング

| subagent_type | model | effort | 対応 skill | 相談領域 |
|---------------|-------|--------|-----------|---------|
| engineer-architecture | opus | medium | engineer-architecture | 構成・技術選定・ADR・C4・段階的な置き換えの相談 |
| engineer-security | opus | medium | engineer-security | 脅威モデリング・認証認可・秘密情報・サプライチェーンの設計相談 |

（この表は `init-claude-specialist` が Step 3 の生成結果から自動で埋める。手動での追記・削除は
`init-claude-specialist` の再実行結果と食い違わないよう、再実行時に同期されることを前提とする。
再実行の後は下の「雛形からの手直し」を確かめる）

## 起動判断

- ユーザーの質問・相談文が上表いずれかの「相談領域」に該当する場合、該当 subagent_type を
  `Agent` ツールで起動する
- 独立した複数領域にまたがる質問は、**同一メッセージ内で複数 Agent を並列起動**する
  （依存関係がある場合のみ逐次実行）
- どの専門領域にも該当しない一般的な質問は main が直接回答してよい

## main がやってはいけないこと

- 上表に該当する専門領域の質問に、sub-agent を起動せず main が直接専門的な回答を組み立てること
  （main のトークン消費を抑える設計のため）
- sub-agent の回答を改変せずにそのまま転送する以上の追加解釈を加えること（統合・要約は可）

## 回答の位置づけ（但し書き）

- 相談役の回答は判断材料にとどまる。判定・値の決定・「確定」への変更は人が行う（ACPT-7）
- 回答は安全の確定ではない。監査は `security-auditor`、人のレビューは TASK-83 が行う（CG-2）。
  spec の要求を引くのは `spec-researcher` で、相談役は設計の考え方の相談に限る
- 値と規則の正は `docs/spec/04-behavior/` で、spec の ID・決定 ID が回答より優先する。
  回答に spec の本文を写さない。組込み先の名前・ID も書かない（`./spec-reference.md`）
- main が CG-2・ACPT-7 の但し書きを添えることと、spec との食い違いを指摘することは、
  上の「改変せず転送する以上の追加解釈を加えること」に当たらない

## 雛形からの手直しと再実行

- model（opus）・effort（medium）・tools（Web なし。`Read, Glob, Grep` だけ）・上の但し書きは、
  スキルの雛形から手で変えたものである
- `init-claude-specialist` を再び流すと戻りうるので、流した後に確かめ直す
- `init-claude-specialist` を流すときは、`.claude/` の生成と CLAUDE.md の同期を作成・編集系の agent に委ね、
  `_/dotclaude/` を経由する（`./delegation-impl.md`）
