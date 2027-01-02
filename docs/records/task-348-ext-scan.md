# TASK-348 7/8（#1188）: 拡張点の走査

事実と案の記録で、決定ではない。`SIGN-42`・`SIGN-62` を満たしたことにはならない。実装が無い（対象 0 の）合格は特にそうで、判定は人が行う（`ACPT-7`）。
規則 ID・語の一覧は Claude の案で、人の確認待ち。

## 1. 置き場と範囲

- `crates/core/tests/extension_point_scan/`。`scripts/ci-test-group.sh` の組 1 に自動で入る（workflow・`Makefile`・script の変更なし）。
- `crates/` の全 crate の `src`（試験専用の crate を含む。`#[cfg(test)]` を除く）。字句の解析は `attempt_gate_scan` の部品を共有する。部品の変更は、`lex.rs` の `impl_for` を `pub` にしただけで、動きは変えていない。
- 拡張点の trait は `Middleware`・`RequestGate`・`Interceptor`・`UpgradeHandler` と `use .. as` の別名。`fandhe-backend` の版を上げるときに見直す。

## 2. 規則

| ID | 違反とするもの |
|---|---|
| X0 | 固定の表 `IMPLS`（今は空）に無い実装、表に残った古い行 |
| X1 | 本体の DB・ネットワーク・ファイルの語。`use` で取り込んだ名前・別名・`*`、下の別名、DB の契約の trait とメソッドの名前を含む（ファイルは「I/O」を受けた案） |
| X2 | 本体の鍵の保存の口と鍵の読み書き。引数がメモリ順序（`Relaxed`・`Acquire`・`SeqCst`）の `load` は、アトミックの読み取りとして除く（別名で増えた語は除かない） |
| X3 | 本体の鍵の生成・署名 |
| X4 | 本体の同期の待ちと `await` |

語の一覧は走査の `IO_CRATES`（8）・`IO_NAMES`（14）・`IO_PATHS`（2）・`STORE_NAMES`（9）・`SIGN_NAMES`（14）・`WAIT_NAMES`（13）。本体を決められない実装は「検査不能」で落とす。

DB の契約の語は一覧に書かず、`core/src/db_contract` で始まるファイルの全 trait の名前とメソッドを宣言から集める（`STORE_NAMES` の語は X2 が持つので除く）。
書いた時点は 118 語（trait 24・メソッド 94）で、100 以上あることを試験で固定する。

別名は、同じファイルの次の形を追い、元の語の規則（X1〜X4）を引き継ぐ。別名の別名は、宣言の順によらず追う。本体で使わない別名は違反にしない。

- `use .. as`、および別名を根にした `use`（根にするのは、道の先頭か `self`・`crate`・`super` の次だけ）
- `type`（型引数と右辺に、見張る crate の根・見張る語・先に増えた語が出るもの。関連型を含む）
- `extern crate <見張る crate の根> as <名前>`

署名・生成・保存の 5 つの trait（`SigningKeyRingPort`・`SigningKeyStore`・`SigningKeyGeneratePort`・`Es256SignPort`・`Rs256SignPort`）は、
宣言を読み、全部のメソッド名が `STORE_NAMES` か `SIGN_NAMES` の対応する側にあることを試験で確かめる。trait 自体の追加は検知しない。
`std::net` は、通信しない型に当たるので語にしない。

## 3. 結果（ローカル。〔仮想〕）

### 独立の監査（AI）の指摘（中 1・低 6）を直した後

基準は枝の `8f9bb4587` に、指摘の直しを重ねた形。直した後の再監査は、この記録の時点では流していない。

- `cargo test -p fandhe-auth-core --test extension_point_scan --locked -- --nocapture`: 終了コード 0。18 件成功（`selftest.rs` 13 件・`main.rs` 5 件）。`対象 0・走査したファイル 668`。
- CI は出力を捕捉するので `対象 0` の行は出ない。試験の名前 `zero_targets_so_the_scan_proves_nothing_yet` で示す。
- 同じ指定の `--test attempt_gate_scan`（36 件）・`--test key_port_scan`（8 件）: 終了コード 0。
- `cargo clippy -p fandhe-auth-core --tests --locked -- -D warnings`・`cargo fmt --all -- --check`: 終了コード 0。
- 直す前の版に対照を先に足すと、契約のメソッドの呼び出し、`accept_rs256_key`、足した待ちの語 9 個が当たらず、アトミックの `load` が違反になった（終了コード 101）。
- 対照（検出力）: 今回足した処理と語を 1 つずつ外す 24 通りで、どれも終了コード 101。変異は戻した。

### 前の回（`8f9bb4587`）の変異（今回は流していない）

- 別名の追跡の処理・表の行・語を 1 つずつ外す 19 通りで、どれも終了コード 101。重複を足さない判定は、繰り返しを止めるためのもので、対象に入れていない。

### 指摘を直す前の実行（流し直していない）

基準は `origin/main` の `57f3c6c6b`。

- 対照（実ファイル）: `crates/core/src/` に一時の違反の実装を置くと終了コード 101（X0・X1）。消して、コミットしていない。
- 対照（検出力）: 判定の結果を空にする変異で 7 件が落ちた（終了コード 101）。変異は戻した。
- `make lint`・`make check`・`make test`: 終了コード 0（`make test` は成功 8775・失敗 0・除外 488）。この行は Review の指摘を直す前の実行。
- `security-auditor` の監査: この時点では未実施（実装の担当から呼べない）。
- `cargo metadata --locked --no-deps --format-version 1` の出力を `<metadata.json>` に保存し、`scripts/ci-test-group.sh plan 1 <metadata.json>` に渡すと、`test fandhe-auth-core extension_point_scan` が出る（終了コード 0）。

CI のログでの確認（受け入れ条件 (a)）は、PR の `build-test` で行う。

## 4. 限界

- `impl` の本体だけを見る。呼び出し先の関数の中の I/O は見えない（表に足すときに人が確かめる）。表に載せた後の呼び先・欄の変更は検知しない。
- 型の欄に置いた接続（例: `pool: PgPool`）を、本体で `self.pool.acquire()` のように使う形は、語が本体の外にあるので当たらない。包む型（例: `struct C(PgConnection)`）や `const`・`static` を通した形も同じ。
- マクロの変数で trait 名を受ける `impl`、別のファイルの再輸出・別名（`lib.rs` の `extern crate` を含む）を通した語、値として受け取る関数は見えない。
- 過検出（違反にする側に倒れる。Claude の案）:
  - 引数の無い `load`（`ArcSwap` など）と、`save` は、I/O の無い呼び出しにも当たる。`public_modulus` は、受理した鍵が持つ値を返すだけの同名の関数にも当たる。
  - 契約の語は名前だけで見るので、同じ名前の別のものにも当たる。`principal_state` は mod の名前でもあり、変数や欄にも付けやすい。
  - 別名は mod などの範囲を区別しない。関連型も区別しないので、別の `impl` の `type Error = sqlx::Error;` があると、同じファイルの本体の `Error` が当たる。
  - `type Result<T> = core::result::Result<T, sqlx::Error>;` のように右辺に見張る根が出る別名は、その名前が当たる。
- 6/8 の引き継ぎ（`task-348-key-management.md` の 11 節）が違反とする案だった「ハンドラの側」の呼び出しのうち、状態遷移の判定と公開鍵の集合の組み立て（`publish`・`switch`・`retire`・`from_ring` など）は語に入れていない。11 節のとおり I/O が無く、この走査は I/O・鍵の読み書きと生成・署名・同期の待ちを対象にした（Claude の案）。
- X4 の語は `WAIT_NAMES` の 13 だけで、`Future::poll` の直接の呼び出し、`JoinHandle::join`、`Condvar::wait`、`Mutex::lock` は当たらない。
- 型名などの語を本体に書かないファイル操作（例: `Path::new(p).exists()`）は、X1 に当たらない。
- 語の一覧に無い crate・型、拡張点でない独自の同期の trait、`crates/*/src` の外は見ない。
- `db_contract` の外の保存・通信の口（`OutboundHttp`・`ReplayStore`・`FlowStateStore`・`client` の `SessionTokenStore` など）の呼び出しは、語に入れていないので当たらない。
- `std::process::Command`・`std::io::stdin` などの、ファイルと通信以外の標準の I/O と、`println!` の出力は当たらない。
- 属性マクロ・`derive` が作る実装は、`impl` の字句が無いので X0 にも当たらない。

## 5. 残り（受け先は人が決める）

- `SIGN-62` の「鍵の読み込みと状態の変更は鍵管理部だけ」の走査は含めていない。候補は 8/8（#1189）で、未決。
- 本番の接続部品での確かめは `LIB-15` の判定の後。

## 6. 受け入れ条件

| 受け入れ条件 | 今の状態 | 判定 |
|---|---|---|
| (a) 走査が CI で流れる | 組 1 の割り当てに出る。CI のログは未確認 | |
| (b) 違反を足した対照で失敗する | ローカルで失敗を確かめ、対照の試験を置いた | |
