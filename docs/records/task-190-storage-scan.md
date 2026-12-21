# TASK-190 6/8: ブラウザ側のストレージ API の走査（動作確認の記録）

対象: `TASK-190` 6/8・#728・`PKEY-9`（関連 `LGUI-30`・`UISF-11`）。範囲は `D-2026-12-19-6` の (3)(d)「本体で確かめられる分だけ」。
実体は `scripts/check-storage-api.sh`（`make storage-api`。名前は暫定）。`make check`（CI の `check` ジョブ）の末尾から呼ぶ。`.github/workflows/` は変えていない。

## 規則

- B1: ブラウザの保存 API の名前（`crates/` の全ファイル。大文字小文字を無視）。
- B2: web-sys・gloo・IndexedDB の型と API（全ファイル。大文字小文字を区別）。
- B3: web-sys の feature 名（`Cargo.toml` のみ）。
- 生の行を走査し、コメント・文字列も除かない。出力は規則 ID・パス・行・パターン名だけ。除外・許可の一覧は無い。

## 実行結果（実装時に実際に流した値）

| コマンド | 結果 |
| --- | --- |
| `bash scripts/check-storage-api.sh` | 自己試験の合格、`scan crates/: 0`、終了コード 0 |
| `bash scripts/hooks/test-hooks-29.sh` | `passed 14, failed 0`（SA0〜SA9 と `check.sh` の結線 4 件） |

## 違反を入れると失敗する対照

- part 29: `.rs` の B1・`.js` の `document.cookie`・`.rs` の web-sys の呼び出し（B2）・`Cargo.toml` の feature（B3）・NUL を含むバイナリで、それぞれ 1。シンボリックリンク・`crates/` の欠落で 2。引数は拒否。`Set-Cookie`・`set_cookie`・`idbytes` だけなら 0。
- 実物の木での注入: `crates/core/src/lib.rs` の末尾に B1 の語を 1 行足して直接流すと `violation: B1 crates/core/src/lib.rs:244 [local-storage]`・`scan crates/: 1`・`FAIL` で終了コード 1。元に戻すと 0 になり、`git status --short crates` は空だった。

## 空振りの注

今の `crates/` の追跡ファイルは `.rs` 940 件のほかは `.toml`・`.md`・`.txt`・`.json`・`.lock` 等だけで、ブラウザ向けの資産（`.js`・`.html`・`.wasm`）は 0 件。走査はほぼ空振りで、資産が足されたときに効く。

## 限界

- 実行時に組み立てる名前、圧縮・難読化された資産、依存先の crate の中、組込み先の最終の成果物・画面は見ない。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

## PKEY-9 の残り

`PKEY-9` を満たしたとは書かず、確定にもしない（`ACPT-7`）。組込み先で確かめる残り:

- `start` の応答の実物の `Set-Cookie`。
- ブラウザの `localStorage`・`sessionStorage`・`document.cookie` の実物。
- 組込み先のブラウザ側のコードとアセットの走査。
