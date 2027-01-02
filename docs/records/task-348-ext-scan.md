# TASK-348 7/8（#1188）: 拡張点の走査

事実と案の記録で、決定ではない。`SIGN-42`・`SIGN-62` を満たしたことにはならない。実装が無い（対象 0 の）合格は特にそうで、判定は人が行う（`ACPT-7`）。
規則 ID・語の一覧は Claude の案で、人の確認待ち。

## 1. 置き場と範囲

- `crates/core/tests/extension_point_scan/`。`scripts/ci-test-group.sh` の組 1 に自動で入る（workflow・`Makefile`・script の変更なし）。
- `crates/` の全 crate の `src`（試験専用の crate を含む。`#[cfg(test)]` を除く）。字句の解析は `attempt_gate_scan` の部品を変えずに共有する。
- 拡張点の trait は `Middleware`・`RequestGate`・`Interceptor`・`UpgradeHandler` と `use .. as` の別名。`fandhe-backend` の版を上げるときに見直す。

## 2. 規則

| ID | 違反とするもの |
|---|---|
| X0 | 固定の表 `IMPLS`（今は空）に無い実装、表に残った古い行 |
| X1 | 本体の DB・ネットワーク・ファイルの語。`use` で取り込んだ名前・別名・`*` を含む（ファイルは「I/O」を受けた案） |
| X2 | 本体の鍵の保存の口と鍵の読み書き |
| X3 | 本体の鍵の生成・署名 |
| X4 | 本体の同期の待ちと `await` |

語の一覧は走査の `IO_CRATES`・`IO_NAMES`・`IO_PATHS`・`STORE_NAMES`・`SIGN_NAMES`・`WAIT_NAMES`。本体を決められない実装は「検査不能」で落とす。
`std::net` は、通信しない型に当たるので語にしない。

## 3. 結果（ローカル。〔仮想〕）

基準は `origin/main` の `57f3c6c6b`。

- `cargo test -p fandhe-auth-core --test extension_point_scan --locked -- --nocapture`: 終了コード 0。12 件成功。`対象 0・走査したファイル 667`。試験の実行は約 5 秒（debug。1 回の実測）。
- 対照（実ファイル）: `crates/core/src/` に一時の違反の実装を置くと終了コード 101（X0・X1）。消して、コミットしていない。
- 対照（検出力）: 判定の結果を空にする変異で 7 件が落ちた（終了コード 101）。変異は戻した。
- `make lint`・`make check`・`make test`: 終了コード 0（`make test` は成功 8775・失敗 0・除外 488）。`attempt_gate_scan`・`key_port_scan` も成功。この行は Review の指摘を直す前の実行（直した後は、上の対象の試験・`make lint`・`cargo fmt --check` を流し直した）。
- `security-auditor` の監査: 未実施（実装の担当から呼べない）。
- `cargo metadata --locked --no-deps --format-version 1` の出力を `<metadata.json>` に保存し、`scripts/ci-test-group.sh plan 1 <metadata.json>` に渡すと、`test fandhe-auth-core extension_point_scan` が出る（終了コード 0）。

CI のログでの確認（受け入れ条件 (a)）は、PR の `build-test` で行う。

## 4. 限界

- `impl` の本体だけを見る。呼び出し先の関数の中の I/O は見えない（表に足すときに人が確かめる）。
- 型の欄に置いた接続（例: `pool: PgPool`）を、本体で `self.pool.acquire()` のように使う形は、語が本体の外にあるので当たらない。
- マクロの変数で trait 名を受ける `impl`、別のファイルの再輸出・型の別名を通した語、値として受け取る関数は見えない。
- 6/8 の引き継ぎ（`task-348-key-management.md` の 11 節）が違反とする案だった「ハンドラの側」の呼び出しのうち、状態遷移の判定と公開鍵の集合の組み立て（`publish`・`switch`・`retire`・`from_ring` など）は語に入れていない。11 節のとおり I/O が無く、この走査は I/O・鍵の読み書きと生成・署名・同期の待ちを対象にした（Claude の案）。
- X4 の語は `WAIT_NAMES` の 4 つだけで、`std::thread::sleep(..)` などのほかの同期の待ちは当たらない。
- 型名などの語を本体に書かないファイル操作（例: `Path::new(p).exists()`）は、X1 に当たらない。
- 語の一覧に無い crate・型、拡張点でない独自の同期の trait、`crates/*/src` の外は見ない。

## 5. 残り（受け先は人が決める）

- `SIGN-62` の「鍵の読み込みと状態の変更は鍵管理部だけ」の走査は含めていない。候補は 8/8（#1189）で、未決。
- 本番の接続部品での確かめは `LIB-15` の判定の後。

## 6. 受け入れ条件

| 受け入れ条件 | 今の状態 | 判定 |
|---|---|---|
| (a) 走査が CI で流れる | 組 1 の割り当てに出る。CI のログは未確認 | |
| (b) 違反を足した対照で失敗する | ローカルで失敗を確かめ、対照の試験を置いた | |
