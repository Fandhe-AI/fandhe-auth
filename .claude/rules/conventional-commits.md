---
description: >
  Conventional Commits 規約の正本。commit-msg フック（scripts/hooks/commit-msg-check.sh）が検証する形式・
  type 一覧と、フックが検証しない慣習（scope の候補・要約の長さ・本文・footer）を分けて定める。
  PR タイトルも同じ検証を通る（squash merge）。--no-verify 禁止。
---

# Conventional Commits 規約

## 形式（フックが検証する）

```
<type>[(<scope>)][!]: <要約>

[本文]

[footer]
```

`scripts/hooks/commit-msg-check.sh` が件名（コメント行・空行を除いた最初の行）を次で検証する。
これが形式の正であり、本ファイルと食い違う場合はフックを読んで本ファイルを直す。

| 項目 | フックの判定 |
| --- | --- |
| type | `feat` `fix` `docs` `style` `refactor` `perf` `test` `build` `ci` `chore` `revert` のいずれか |
| scope | 任意。1 つだけ、英小文字・数字・ハイフンのみ（`[a-z0-9-]+`）。カンマ区切りの複数指定は不可 |
| `!` | 任意。破壊的変更の印 |
| 区切りと要約 | `: `（コロン + 半角空白）の後に 1 文字以上 |
| 素通り | `Merge `・`Revert `（git 既定の文言）・`fixup! `・`squash! ` で始まる件名 |

PR タイトルも CI の `pr-title` ジョブ（`.github/workflows/pr-title.yml`）で同じスクリプトに通す。squash merge では PR タイトルがそのまま
`main` のコミットの件名になるため、PR タイトルも同じ形式で書く。

## type の使い分け

| type | 用途 |
| --- | --- |
| `feat` | 振る舞いの追加（spec の振る舞い ID を満たす実装） |
| `fix` | 不具合の修正 |
| `docs` | 文書のみの変更（README・rustdoc のみ） |
| `style` | 振る舞いを変えない書式のみの変更（rustfmt・空白） |
| `refactor` | 振る舞いを変えない構造の変更 |
| `perf` | 性能の改善 |
| `test` | 試験の追加・修正のみ |
| `build` | Cargo 設定・依存・`deny.toml`・ビルド手順の変更 |
| `ci` | `.github/workflows/` の変更 |
| `chore` | 上記に当たらない補助的な変更（Makefile・scripts・`.claude/` の整備等） |
| `revert` | 取り消し |

## scope の候補（慣習。フックは検証しない）

- crate のディレクトリ名（段階は〔提案〕で、`./coding-rust.md` の表が正）: 段階 1 は `core` `secret` `db-tests` `client` `plugin-oidc`（`D-2026-11-20-2`）。
  段階 2 は `backend` `frontend` `webauthn-wasm`。位置が未定のものは `webauthn` `provider` `keys` `db-contract` `types`。
  SAML 等の外部ログイン Plugin（段階 2）の crate の scope は、名前の決定後に足す（未定。決める人は利用者。追跡先の TASK・Q は spec に無い）。
  2026-12-03 の線引きで予定の任意の別 crate（Provider・passkey・方式。Web 向けの部品）の scope も、名前の決定後に足す（`D-2026-12-03-20` の (5)(d)）。
  仮の呼び名（`crate-provider` 等）を scope に使わない。それまでは変更する既存の crate の scope を使う。
  組込み先の担当の crate（`db-pg` `db-migrate` `db-fandhe` `server`）は作らない前提のため通常は使わない（scope 名は残す）
  試験専用の stub は `rp-stub` `console-stub`（仮称。TASK-7・TASK-8）、結合試験のハーネスは `it-harness`（仮称。TASK-10）、passkey の E2E のハーネスは `e2e-harness`（仮称。TASK-11）、計測・負荷のハーネスは `load-harness`（仮称。TASK-12）、依存選定の試し実装は `trial-deps`（仮称。TASK-4・#35）、最小の組込み先・メモリの代替アダプター・模擬 Plugin は `minimal-host`（仮称。TASK-716）
- 既存の scope 名は消さない。ただし試験用の RP の stub は、利用者の回答（2026-12-05）で `rp-stub` に名前を変え、旧名は scope の候補から外した。作る前の crate の scope は、その crate を作る変更の中で足す
- それ以外: `skills`（外部取得スキルの更新）・`claude`（`.claude/` の agents・rules 等）・`ci`・`hooks`
  （`lefthook.yml`・`scripts/hooks/`）・`deps`（依存の更新）
- 複数 crate にまたがる場合は scope を省略する。新しい crate を足したら同じ変更で本リストに足す

## 慣習（フックは検証しない）

- 要約は **72 文字以下**、末尾に句点・ピリオドを付けない。日本語可（`./japanese-style.md`）
- 要約は「〜を追加」「〜を修正」のように何をしたかを短く書く
- 本文は件名から 1 行空け、背景・理由と根拠の spec ID・決定 ID（例: `SECR-11`・`D-2026-10-29-1`）・
  対応する `TASK-N` を書く
- footer: `Refs #<issue>` で Issue を参照する。共同著者の行はその時点の attribution の指示に従う
- 秘密値（`./secret-values.md`）・実機の名前・ホームのパス・内部のアドレスを書かない

例:

```
feat(secret): 秘密値の型の Debug を固定文字列にする
build(deps): webauthn-rs を 0.5.5 に固定する
chore(claude): 委譲ルールを追加
fix(db-pg)!: 時刻の列を UTC ミリ秒の整数に変更
```

## 破壊的変更

件名の `type!` / `type(scope)!`、または本文の `BREAKING CHANGE:` footer で表す。両方書いてもよい。
公開 crate（`client`・`secret`・`types` 等）の公開 API・設定の型・DB の列の形を変える場合が該当する。

2026-12-12 追記（#6214。答えがあった事実は `D-2026-12-12-1` の (1) と `D-2026-12-12-3` の (1)、範囲は `D-2026-12-12-1` の (4)(a)（一括の答え「1. ok」で、範囲は示した表の推奨の欄と補足の文まで。項ごとの確認ではない）。2 回目の答えは一括の逐語「全て推奨で」で、範囲は会話で示した表の「伺っていること」と「推奨と理由」の欄まで。中身は spec に無く、この規約の追記が記録する。上の文は記録した時点のもので、書き換えない）:
公開 API の、互換を保つ追加（例: 公開の関数を足すだけの変更。この例は Claude の案で、#6202 の 2026-11-28 の判断に同じ例がある）は、破壊的変更の印（`!`・`BREAKING CHANGE:`）の対象外とする（利用者の決定。2026-11-28 の利用者の判断〔#6202〕と同じ向き）。対象外は公開 API の追加だけで、設定の型・DB の列の形には広げない（狭い側に読む。Claude の読み）。
以下は Claude の説明で、決定ではない: 互換を壊す追加（例: 公開の列挙〔`non_exhaustive` でない〕への列挙子の追加、全欄が公開の構造体〔`non_exhaustive` でない〕への欄の追加、trait の必須メソッドの追加）は、今までどおり印が要る。
既定の実装つきの trait メソッドの追加は、既定が安全側のときだけ対象外（`HOST-23`・`D-2026-11-21-8`・`docs/records/task-717-versioning.md` の 4 章）。安全側でない既定は、印の有無によらず置かない（`HOST-23`）。ほかの壊れる形のうち、既存の型・シグネチャの変更は 4 章の表が major としている（表に無い形はここで挙げない）。
契約テストの追加は組込み先に厳しくなる変更なので、この対象外に入らないとするのは Claude の案で、決定ではない（`LIB-12` が言うのは、minor 扱いにしないことと、変更記録に書くことまで。4 章の表）。判断に迷ったら印を付ける側に倒す、も Claude の案で、決定ではない。
この規約の文言は Claude の案で、同じ変更で `AGENTS.md` のレビュー観点 4 の該当の行にも、対象外を 1 文で書いた（追跡先は #6214）。

## フックの迂回禁止

**`--no-verify`・`LEFTHOOK=0` によるフックの迂回は禁止**（詳細は `./git-hooks.md`）。フックが失敗したら
原因を調べて直し、新しいコミットを作り直す。フック自体の不具合は `scripts/hooks/` を直して `make test-hooks` を通す。

## コミットの実行

HEREDOC で渡し、引用符・特殊文字を安全に扱う。コミット・push・PR 作成は利用者の指示があるときだけ行う。

```bash
git commit -m "$(cat <<'EOF'
feat(secret): 秘密値の型の Debug を固定文字列にする

SECR-11・SECR-12 に従い、値・長さ・ハッシュを出さない。TASK-N。
EOF
)"
```
