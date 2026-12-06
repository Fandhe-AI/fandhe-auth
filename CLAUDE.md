# CLAUDE.md

## Overview

`fandhe-auth` は Keycloak を使わない Rust 製の共通認証基盤の実装リポジトリ（public、`MIT OR Apache-2.0`）。
組込み先が組み込むライブラリ（本体）で、型・判定・拡張契約・ストレージ契約・安全条件を持つ（`D-2026-10-30-1`・`LIB-1`）。
passkey・認証セッション・失効・復旧・登録済み自社クライアント向けの OIDC・ローカルエージェント認可を担う。
実行・運用（HTTP の受付・Gate の登録・Cookie の発行・DB の実装と migration・配送）は組込み先の担当で、本体は作らない。
2026-12-03 の線引き（`D-2026-12-03-20`）で、core は誰もが使う判定・型・契約・安全の要求値に絞る向きになった。OIDC Provider（署名と鍵・エージェントの認可を含む）・
passkey・TOTP／コード／API Key は任意の別 crate、試行の制限は組込み先の前段、トークン交換は範囲外へ出す向き。置き場は予定で、受け先の行が同じ強さで持つことを
人が確かめて記録するまでは今の行の要求を守る（同 (4)(c)(i)。`.claude/rules/library-boundary.md`）

- 仕様は private の `Fandhe-AI/fandhe-auth-spec` を `docs/spec/` に submodule で置いている（`update = none`。
  取得手順と読み方は `.claude/rules/spec-reference.md`）。**仕様の正は `docs/spec/04-behavior/`**
- spec 中の「`fandhe-auth-backend` の repo／workspace」は本リポジトリを指す（`D-2026-10-29-1` の読み替え）
- 現在地: Phase 1〜6（仕様・PoC）は完了。2026-10-30 の方針変更（`D-2026-10-30-1`）で Phase 4〜6 をやり直し、
  2026-11-04 に着手判定（`D-2026-11-04-6`）。マイルストーンは MS-1〜MS-12（MS-12 はトークン交換。`D-2026-11-06-4` で延期 → `D-2026-12-03-20` で本体の範囲外。行は有効なまま実装の対象外）。MS-12 と交換だけの TASK は今の扱いを保つ（行は有効なまま実装の対象外。`D-2026-12-05-1` の (3)(i)）。`D-2026-12-03-20` の (5)(k) の残り（作り直しが要る TASK の洗い出しなど。`D-2026-12-05-1` の (5)(a)）は未決で、決める人は利用者。試行の制限の TASK のうち対象が全て組込み先の行（または組込み先が主）の 10 件には、受け先の確認まで保留の注が spec に付いた（`D-2026-12-05-1` の (3)(i)・(4)(d)。要求値は今の行が有効で、件数・工数は変えない）。この 10 件と、これを直接の前提に持つ 16 件（`D-2026-12-05-1` の 15 件に移管済みの `TASK-179` を足した数）は implement-issue-tree で飛ばす（`D-2026-12-05-4`。利用者の決定で、`D-2026-12-05-1` の (5)(b) への答え。件数・工数と行の要求値は変えない）。飛ばし方は、26 件の各 TASK の親と open の子の issue にラベル `hold:boundary` を付け、implement-issue-tree の `skipLabels` に加える（`D-2026-12-06-1` の (3)(b)。利用者の決定。`skipLabels` は付いた issue にだけ効き、子孫へ継承しないため子にも付ける。この決定は `D-2026-12-05-4` の (3)(i) の飛ばし方を補うもので〔同 (4)(b)。記録者の読み〕、`D-2026-12-05-4` の (5)(b) への答えではない）。保留の 10 件に間接にだけ依存するタスクは、前提が open のまま残るので待つ扱いで、追加の仕組みは置かない（`D-2026-12-06-1` の (3)(c)。`D-2026-12-05-4` の (5)(i) への答え）。ただし実行時に後続が前提の待ちで止まるかは確かめておらず、`TASK-36`・`TASK-109`・`TASK-228`・`TASK-491` は前提が open のまま残らない可能性がある（同 (4)(d)。記録者の読み）。ランの前に dryRun で確かめるかは未決で、決める人は利用者（同 (5)(c)）。一覧と扱いは `.claude/rules/library-boundary.md` の「見直し 1」。
  次は `06-roadmap.md` の MS-1「決定と土台」（TASK-3 雛形・TASK-5 契約テスト用 DB）。
  TASK-4 の成果物（選定の記録 `D-2026-11-20-7`〜`13`・試し実装の結果 `D-2026-11-20-14`。feature の選び・K11）は spec に記録済みで、#29 は 2026-11-20 に閉じた。MSRV 1.100・edition 2024 は `Cargo.toml` に反映済み
  ルートの `Cargo.toml`（workspace）と段階 1 の crate の雛形（TASK-3 等）は入っている。実装は利用者の指示で Issue ツリーから進める。`deny.toml` はまだ無い（TASK-668）
- Issue: 2026-11-15 に spec の全 712 TASK を Issue ツリーとして起票し、2026-11-18〜19 に最新の spec（`1df12ad`）へ再同期済み。
  ルートは #8、Phase N = MS-N（12 Phase。Phase 12 は MS-12 のトークン交換。`D-2026-11-06-4` で延期 → `D-2026-12-03-20` で本体の範囲外。行は有効なまま実装の対象外）。MS-12 と交換だけの TASK は今の扱いを保つ（行は有効なまま実装の対象外。`D-2026-12-05-1` の (3)(i)）。`D-2026-12-03-20` の (5)(k) の残り（作り直しが要る TASK の洗い出しなど。`D-2026-12-05-1` の (5)(a)）は未決で、決める人は利用者。有効な TASK は 680 件で、
  各 TASK の下に 2h ごとの sub-issue があり合計 4,382 件（移管・置き換えの TASK は not planned で閉じてある）。
  担当が人間の TASK には `owner:human`、共同の TASK には `owner:joint` のラベルが付いている
- 利用者の指示で `implement-issue-tree` を回すときは、ルート #8 に `skipLabels: ["owner:human","owner:joint","hold:boundary"]` を必ず付ける。
  `hold:boundary` は試行の制限の保留で飛ばす 26 件（上の 10 件と 16 件）の印（`D-2026-12-06-1` の (3)(b)）。ラベルの付与は spec の記録の外の作業で（同 (4)(d)）、
  付いていなければ `skipLabels` は効かない。回す前に、26 件のうち open の 25 件の TASK の issue と、その open の子に `hold:boundary` が付いていることを確かめる
  （Claude の読み。移管済みの `TASK-179` の issue は閉じていて対象外）。dryRun の返却で `skippedLabels.absent` が空で、`skippedLabels.matched` に
  対象の issue が全部入っていることも確かめる。付いていなければ回さずに利用者に確かめる。
  間接にだけ依存するタスク（`TASK-36`・`TASK-109`・`TASK-228`・`TASK-491` を含む）が前提の待ちで止まるかを dryRun で確かめるかは未決（`D-2026-12-06-1` の (5)(c)）で、
  決まるまでは回す前に dryRun の扱いを利用者に確かめる。
  回す前に、対象に受け先が console の 25 行を引く TASK の MS が入るなら、持ち主が決まっているかを利用者に確かめる。決まっていなければ、その MS に着手する前に利用者の判断を待つ（持ち主は、その行を引く TASK の MS に着手する前に決めると記録された。`D-2026-12-05-5` の (3)(d)。持ち主と、一部の行の時期の扱いは同 (5)(d) で未決で、決める人は利用者。決まるまで元の行が有効で、同 (5)(d)）。
  sub-issue のタイトルと受け入れ条件は目安で、正は spec の原文
- crate は repo ルートの 1 つの workspace に置く。crate 名は接頭辞 `fandhe-auth-` 付き、ディレクトリは接頭辞を除いた
  `crates/<名前>`（`D-2026-10-27-8`・`D-2026-10-28-1`）。作る範囲は段階 1（`core`・`secret`・`db-tests`・`client`、
  OIDC 共通部品 `plugin-oidc`〔`D-2026-11-20-2`〕）、段階 2（`backend`・`webauthn-wasm`・`frontend` 等）は作る前に利用者へ確かめる。
  `db-pg`・`db-fandhe`・`db-migrate`・`server` は組込み先の担当で、この repo では作らない。段階は〔提案〕で、決定済みなのは名前
  （`LIB-14`・`D-2026-10-29-2`）。Provider・passkey・方式の任意の別 crate は、名前・段階と `LIB-15` の判定が未決（`D-2026-12-03-20` の (5)(d)）で、
  人が判定を記録するまで足さない。既存の crate を線引きを理由に消す・移す・名前を変えるかは利用者が決める。詳細は `.claude/rules/coding-rust.md`・`.claude/rules/library-boundary.md`
- `crates/backend` は TASK-9 の暫定の置き場（`D-2026-11-20-1`）。`interim` に最初の中身を足す前、または `fandhe-backend` への依存を足す前の
  早い方で、人が `LIB-15` の判定を記録する（`D-2026-11-20-3`）。記録するまでは、`crates/backend` のどこにも（`interim` の外も含めて）中身を足さない。最初のリリースから除く仕組みは未決（`Q-2026-11-20-1`）
- 判定・値の決定・例外の承認・「確定」への変更は人が行う。Claude Code は手順・仕組み・試験を作って流すところまで（ACPT-7）

開発基盤（Makefile・lefthook・CI・ツール導入）の説明は [README.md](README.md) を参照する。

## 委譲方針（必読）

main の役割は **対話・計画・委譲・報告** に徹する。token を消費する作業（調査・実装・試験・レビュー・文書作成）は
サブエージェントへ委譲する。詳細は `.claude/rules/delegation.md`（調査）・`.claude/rules/delegation-impl.md`（作成・編集）。

### パスベースの目安

| 操作対象パス | モード | 適用ルール |
|---|---|---|
| `docs/`・`_/`・`.claude/`・`crates/` の**閲覧のみ** | 調査・設計 | `delegation.md` |
| `crates/`・`Cargo.toml`・`deny.toml`・`scripts/`・`Makefile`・`.github/`・`.claude/agents/`・`.claude/rules/`・`CLAUDE.md`・`README.md`・`AGENTS.md` の**作成・編集** | 作成・編集 | `delegation-impl.md` |

### model 配分

| tier | alias | 用途 |
|---|---|---|
| 最上位 | `opus` | セキュリティ監査・横断的な設計判断 |
| 標準 | `sonnet` | 調査・実装・試験・文書作成・レビュー |
| 軽量 | `haiku` | 機械的な集計・ツール出力と規約の照合 |

独立したタスクは同一メッセージ内で複数 Agent を起動して並列実行する。

## Conventions

- 日本語でやりとりする（技術用語・識別子は原語）
- Conventional Commits（`<type>[(<scope>)][!]: <要約>`）。`--no-verify` は使わない
- 実装は `implement-issue` で計画（`_/local-plans/`）を作り、**利用者の承認後**に着手する
- コミット・PR の前にセキュリティ確認（`security-auditor`）。AI のレビュー合格を安全の確定として扱わない（CG-2・TASK-83）。人のセキュリティレビュー（TASK-83）の記入済みの記録票は private の spec repo に置き（`D-2026-11-21-20` の (4)(d)。人の評価の記録票〔`TASK-127`〕の記入済みも同じ扱いで、`D-2026-11-30-1` の (3)。パスなどの未決は同 (5)）、その repo での `TASK-83` の記録票の記入のコミットとその PR に限り、セキュリティ監査とコミット前の検出は `D-2026-11-25-1` の (3)(c)(d) による（`D-2026-11-25-2` の (3)(e)。空の様式のコミットは今までどおり監査する。この例外を人の評価の記録票に当てるかは未決で、`D-2026-11-30-1` の (5)(c)）。この例外は、この repo のコミット・PR には及ばない
- 根拠は spec の ID（`SECR-11`・`D-2026-10-29-1` 等）で示し、他所有者の値は写さない
- repo の設定変更・外部への投稿・spec repo への PR は利用者の明示の指示を待つ
- `_/` は git 管理外の作業領域（計画・`.claude/` の一時作成）
- 外部取得のスキル（`.agents/skills/`・`.claude/skills/`）は `skills-lock.json` で管理し、編集しない。改修は `contribute-skill` で upstream へ
- `.claude/workflows/implement-issue-tree.js` は `../skills/implement-issue-tree/scripts/implement-issue-tree.js` への symlink であり、実体を直接編集しない（更新は skills-lock の追従で入る）
