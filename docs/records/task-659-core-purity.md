# TASK-659 認証コアの依存の純度の記録

`TASK-659`（親 Issue #1668）の記録の置き場。根拠は `DPOL-1`（認証コアの依存を `cargo tree -e normal` で列挙し、非同期ランタイム・DB ドライバ・
HTTP サーバー・`fandhe-backend`・`fandhe-frontend`・`web-sys` への依存が 0 件）。1/8（Issue #1669）の節を埋め、2/8 以降は各 Issue で追記する。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。

## 1/8 列挙の手順と禁止する依存の一覧（#1669）

### 1. 目的と範囲

- 対象は `fandhe-auth-core`（推移の依存を含む。`fandhe-auth-secret` は `core` の依存として木に入る）。
- 後続の検査（2/8 #1670 の依存の検査、3/8 #1671 のソース走査）の土台として、列挙の手順と禁止する依存の一覧を定める。
- 範囲外: 検査スクリプト（#1670）、ソースの走査（#1671）、make・CI（#1672・#1673）、property test（#1674・#1675）、期限の根拠（#1676）。
- `DPOL-1` の合否は `TASK-659` が主に持つ。`TASK-714`（`make lib-deps`）の結果は材料で、合否を重ねて判定しない（`D-2026-12-19-2` の (3)(c)(i)・(4)(f)。この決定は spec の pin より後で、pin には入っていない）。

### 2. 基準

- 実行時の base: `origin/main` の `28be1ad5`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`）。
- `cargo 1.100.0`・`rustc 1.100.0`。
- `scripts/check-lib-deps.sh` の最終変更 commit: `077057b6`。

### 3. 列挙の手順

全て `--locked` を付け、`Cargo.lock` の外を解決しない。`--target all` は実行した OS で有効な依存だけを見て見落とすのを防ぐために付ける。

| 記号 | コマンド（`cargo tree --locked -p fandhe-auth-core` に続く引数） | 役割 | 終了コード・件数 |
| --- | --- | --- | --- |
| A | `-e normal` | `DPOL-1` の操作の字句どおりの形 | 0・5 行 |
| B | `-e normal --target all --prefix none --format '{p}'` | 一覧を取る基準の形 | 0・5 件 |
| C | `-e features,normal,build --target all --prefix none` | `check-lib-deps.sh` と同じ厳しい側 | 0・B と同じ 5 件（feature の行 2 を除く） |
| D | `-e normal,build --all-features --target all --prefix none --format '{p}'` | 参考（合否の案に入れない） | 0・B と同じ 5 件 |
| E | `-e normal,build,dev --target all --prefix none --format '{p}'` | 参考（試験の依存） | 0・`ring` とその推移が加わる |
| F | `-e normal,build --target all -i <名前>` | 1 つの名前の逆引き | `web-sys` は 101・`did not match any packages` |

- B の 5 件: `fandhe-auth-core`・`fandhe-auth-secret`・`psl`・`psl-types`・`subtle`。直接の依存は `fandhe-auth-secret`・`psl`・`subtle`。
- 読み方: path 依存の行はローカルの絶対パスを含むので、先頭の名前と版だけを使う。根の行（`fandhe-auth-core v…`）が無い出力、終了コードが 0 以外の A〜E は「0 件」と読まず検査不能とする。F の 101 は、診断が `did not match any packages` のときだけ「一致なし」と読む。
- stdout と stderr は分けて取り、パイプの後ろの終了コードを使わない。

### 4. 禁止する依存の一覧（`DPOL-1`）

名前の正は `scripts/check-lib-deps.sh` の `FORBIDDEN` の表とする（〔提案〕・暫定）。ここには分類の対応・行数・代表名だけを書き、名前を二重に持たない。

| `DPOL-1` の分類 | 表の区分 | 行数 | 当たった代表名 |
| --- | --- | --- | --- |
| 非同期ランタイム | `runtime` | 8 | `tokio`・`async-std` |
| DB ドライバ | `db` | 14 | `sqlx`・`tokio-postgres` |
| HTTP サーバー | `http` | 13（`fandhe-backend` の 2 行を含む） | `axum`・`hyper` |
| `fandhe-backend` | `http`（完全一致と前方一致 `fandhe-backend-`） | 上に含む | `fandhe-backend` |
| `fandhe-frontend` | `host` の `family` の行 `fandhe-` | `host` 7 のうち 1 | `fandhe-frontend` |
| `web-sys` | `browser` | 1 | `web-sys` |

- `fandhe-frontend` に専用の行は無く、末尾の `host|family|fandhe-` の行だけで当たる。この行を消す・狭めると `DPOL-1` の分類が 1 つ抜ける。
- 同じ表の `plugin`（4）・`sdk`（9）・`http-client`（4）と `host` の残りは `LIB-2`・`HOST-7` 由来で、`DPOL-1` の 6 分類の外。`core` には今も `make lib-deps` で効いており、緩めない。
- 表の採用と `web-sys` の追加の出どころは `D-2026-12-12-1` の (3)(c)、`DPOL-1` を `TASK-714` の対象に足したのは `D-2026-12-12-3`。
- 時刻・乱数を直接読む呼び出しの 0 件は依存の表に入らず、#1671 のソース走査が受け持つ。

### 5. 今の結果

- B の 5 件を表に照合した結果: 当たり 0 件（`match_forbidden` を各名前に呼んだ。表の読み込みは `source scripts/check-lib-deps.sh` で、本体は走らない）。
- 6 分類の代表名（上の表の列）は全て表に当たることを同じ方法で確かめた。当たらない名前の例: `mio`・`h2`・`tiny_http`・`tonic`（足すかは人が決める。表の候補は `TASK-668` の一覧を作るとき等に見直す扱い。`D-2026-12-12-4`）。
- `make lib-deps`: 終了コード 0（`ok: no forbidden dependency in body crates`）。

この範囲でこのコマンドが 0 件だった、という事実のみを記録する。

### 6. #1670 への引き継ぎ（Claude の案。決定ではない）

- 表を二重に持たず、`check-db-deps.sh` と同じく `check-lib-deps.sh` を `source` して `DPOL-1` の分類の行を導く。導いた分類に行が 0 件なら検査不能（2）にする。
- `fandhe-frontend` が `family` の行で当たることを自己試験に入れる。
- 既存の `lib-deps` が `core` を同じ表で見ているので、新しいスクリプトにするか既存の検査に分類の確かめを足すかは、重なりを見て #1670 の計画で決める。

### 7. 未決（人が決める）

- dev の依存（E）と `--all-features`（D）を合否に入れるか（今は見ない。`DPOL-1` の字句は normal）。
- `build` を含める厳しい側（C）の範囲の確認。
- 表に当たらない名前を足すか。
- 判定: （人が記入）

## 2/8 依存の禁止を検査するスクリプト（#1670）

### 1. 目的と範囲

- `scripts/check-core-deps.sh`（名前は暫定）を足した。`fandhe-auth-core` の木に `DPOL-1` の分類の禁止の依存が 0 件かを検査する。
- 範囲外: ソースの走査（#1671）、make・`scripts/help.sh`・`make check` への結線（#1672）、`scripts/lint.sh`・CI（#1673）、property test（#1674・#1675）。
- `DPOL-1` の合否は `TASK-659` が主に持つ（`D-2026-12-19-2` の (3)(c)(i)・(4)(f)。spec の pin より後の決定）。

### 2. `make lib-deps` との重なり

- `make lib-deps`（`TASK-714`）は `core` を含む 4 crate をより広い表で既に検査している。このスクリプトは検出力を増やさない。
- 足したのは 3 点: `DPOL-1` の群が表から抜けたら検査不能（2）にする確かめ、`core` だけの `DPOL-1` の結果、依存の名前と件数の出力。
- 表は `check-lib-deps.sh` を `source` して導く（二重に持たない）。導いた群: runtime・db・http・browser の全行と、`fandhe-frontend` に当たる `host` の行。

### 3. 基準

- base: `origin/main` の `a161dc8c`。spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`。

### 4. 実行したコマンドと結果

| コマンド | 終了コード・結果 |
| --- | --- |
| `scripts/check-core-deps.sh`（repo ルート・別の cwd） | 0。自己試験 C1〜C8 ok、依存 4 件（`fandhe-auth-secret`・`psl`・`psl-types`・`subtle`）、`scan fandhe-auth-core: 0` |
| 陽性対照: 複製した repo で `core` に `tokio` の path 依存を足し lock を更新 | 検出（`violation: fandhe-auth-core -> tokio [runtime]`・`scan: 1`・`FAIL`） |
| 引数を渡す | 2 |
| `make lib-deps`・`make db-deps`・`make check`・`make lint` | いずれも 0 |
| `make test-hooks` | `failed: 0`（part 12 に core-deps の試験を追加） |

### 5. 自己試験（毎回先に流す）

C1 normal の直接・C2 推移・C3 `package =` の別名（実名で検出）・C4 build は検出。C5 dev だけ・C6 依存なしは 0 件。C7 壊れた manifest と C8 群が 1 つ欠けた表（群ごと）は 2。

### 6. 限界と未決（人が決める）

- dev の依存・既定でない feature は合否に入らない。`secret` の本番 feature の後ろの依存は `lib-deps` が見る。表に無い名前は見つけない。
- 辺に `build` を含める厳しい側（`DPOL-1` の字句は normal だけ）の確認、dev・`--all-features` の扱い、禁止の名前の追加は未決のまま。
- `host` の `fandhe-` 前方一致の行を導くため、`core` が `fandhe-frontend` 以外の `fandhe-*`（本体の 4 crate を除く）に依存しても失敗する（`lib-deps` と同じ強さ）。
- #1672 で結線すると `core` の木を `lib-deps` と二重に見る。時間を測って判断する。
- 判定: （人が記入）

## 3/8 ソースの走査（#1671）

本文は `task-659-purity-scan.md` に原文のまま移した（文書の大きさの予算のため）。

## 4/8 make ターゲットへのまとめ（#1672）

目的と範囲: 2/8・3/8 の検査を make から流せるようにする（`DPOL-1`・`D-2026-12-19-2`）。範囲外は `scripts/lint.sh`・CI の明示の結線（#1673）、property test（#1674・#1675）、期限の根拠（#1676）。

足したもの:

- `make core-deps`（`scripts/check-core-deps.sh`）・`make core-calls`（`scripts/check-core-calls.sh`）。`Makefile`・`scripts/help.sh`・README・`.claude/rules/makefile.md` に載せた。名前は暫定（人が決める）。
- `make check`（`scripts/check.sh`）の末尾に `core-calls` を結線した。結線の試験は `scripts/hooks/test-hooks-24.sh`（stub の列挙は part 22・23 にも足した）。
- `core-deps` は cargo が要り、CI の `check` ジョブに Rust が無いため `check` に入れない。結線は #1673。
- CI の `check` ジョブ（`make check`）が `core-calls` を流すようになる。`.github/` は変えていない。
- `.claude/rules/makefile.md` は 30,413 バイトから 28,801 バイトへ縮めた（here-string の注記ありの表を `docs/rules/makefile/here-string-annotated.md` へ原文のまま移した。移した先は 2,876 バイト）。

実行した検査（ローカル、温かいキャッシュ。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `make core-deps` | 終了コード 0（`scan fandhe-auth-core: 0`） |
| `make core-calls` | 終了コード 0（K1〜K6 が 0 件。約 0.5 秒） |
| `make check` | 終了コード 0 |
| `make test-hooks` | `# passed: 2772, failed: 0` |
| `make lint` | 終了コード 0 |
| 陽性対照（複製した木の core に `SystemTime::now()` を足す） | `check-core-calls.sh` が 1 |
| 引数つきの直接実行 | 2 スクリプトとも 2 |

未決（人が決める）: ターゲット名、両検査を 1 つで流す集約ターゲットの要否、`core-deps` と `lib-deps` の二重走査の扱い（#1673）。

走査は発見的で、通っても `DPOL-1` を満たしたとも「確定」とも読まない（`ACPT-7`・`CG-2`）。

判定: （人が記入）

## 5/8 CI への結線（#1673）

目的と範囲: `core-deps` を CI で流す（`DPOL-1`・`D-2026-12-19-2`）。`core-calls` は 4/8 で `make check` に入っており、CI の `check` ジョブで既に流れる。範囲外は property test（#1674・#1675）、期限の根拠（#1676）。

足したもの:

- `scripts/lint.sh` の末尾に `check-core-deps.sh` を裸の行で結線した（fail-closed。1・2 のどちらでも lint が失敗する）。CI の `lint` ジョブは `make lint` を呼ぶため、`.github/` は変えていない（ジョブ名・required の登録も変えない）。
- `scripts/hooks/test-hooks-12.sh` に、stub の 0・1・2 の試験と lint.sh の行一致の試験を足した。
- `Makefile`・`scripts/help.sh`・README・`.claude/rules/makefile.md` の説明を直した。

実行した検査（ローカル。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `make lint` | 終了コード 0（`selftest ok (C1-C8)`・`scan fandhe-auth-core: 0`・ok 行あり。温かいキャッシュで約 26 秒、うち core-deps は数秒） |
| `make test-hooks` | `# passed: 2891, failed: 0` |
| `make check` | 終了コード 0 |

CI で流れた証拠: 未検証（PR の CI の `lint` ジョブのログの `ok: no DPOL-1 forbidden dependency in fandhe-auth-core` と、`check` ジョブの `core-calls` の行を見るまで）。

陽性対照: lint.sh の複製から core-deps の行を消すと、行一致の検査（`grep -Fxq`）が不一致になる（試験が fail になる条件）。実行後に `target/` に `core-deps.*` の作業ディレクトリは残らない。

未決（人が決める）: `core-deps` と `lib-deps` の二重走査の扱い（今回は両方流す）、集約ターゲットの要否、ターゲット名（暫定）。

走査は発見的で、通っても `DPOL-1` を満たしたとも「確定」とも読まない（`ACPT-7`・`CG-2`）。

判定: （人が記入）

## 6/8 property test の枠（#1674）

目的と範囲: 時刻・乱数・ID を引数で受ける判定を、同じ入力から 2 回流して出力が一致することで確かめる枠を置く（`DPOL-3`）。範囲外は 10,000 例の実行と反例 0 件の記録（#1675）、期限の判定と時刻の列の根拠（#1676。`TASK-593` から引く）、継続（`TASK-116`）。この段では 10,000 例の設定・「反例 0 件」の主張・`TASK-593` の参照は足していない。

足したもの（いずれも試験ビルドだけ。本番の型・関数の可視性と derive は変えていない）:

- 枠 `purity_frame`（名前は暫定）: 例数の置き場 `PURITY_CASES`・設定 `config()`・失敗の表示を固定文字列にする包み型 `Generated`・2 回流して比べる `same_output`。
- 乱数の再生器 `ScriptedRng`（`ports/fixed.rs`）: 生成したバイト列を乱数の出力として入れる。予測できる値で、暗号論的な乱数ではない。
- 対象 4 つ: 招待の判定（`invitation::decide_reason`。時刻・期限・一度だけの消費）、貸出の期限（`db_contract::outbox_lease_expires_at_ms`）、乱数から作る ID（`access_claims::jti::new_access_jti`）、外部ログインの期限（`FlowTtl::expires_at`。private の module のため `external_login` の子の試験に置いた）。
- 扱わなかった対象（7/8 以降か `TASK-116` で足すかを人が決める。Claude の案）: `passkey_state::StateId::generate`（比較に `expose()` が要り `SECR-16` の呼び出し箇所に関わる）、`api_key` の ID 生成、外部ログインの state・nonce・`code_verifier` の生成、再使用の検知・再認証の要否の判定関数。

守り方（`SECR-23`・`SECR-26`）: `failure_persistence: None`（回帰の記録ファイルを木にもディスクにも残さない）、生成値は `Generated` に入れる、assert は固定の文言で値を書式に入れない。

例数: 256 を `PURITY_CASES` の 1 箇所に置いた。proptest の既定と同じで、PoC のパラメータであり要件の値ではない。

依存の追加: core の dev-dependencies に proptest 1.12.0（feature `std` だけ）。理由は `DPOL-3` の property test。承認は `D-2026-12-14-1` の (3)(c) の常設で、期限は 2027-06-14。`Cargo.lock` の差分は core の依存の並びの 1 行だけ（新しい package・版の追加なし）。本番の依存の木は 1/8 と同じ 4 件のまま。

実行した検査（ローカル。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `cargo test --locked -p fandhe-auth-core --lib purity` | 10 件成功（自己試験 5・対象 5） |
| `make lint`（`core-deps` を含む） | ok |
| `make core-calls` | ok（K1〜K6 が 0 件。新しい 3 ファイルは試験専用） |
| `make secret-impl`・`make crate-deps` | ok |
| `cargo tree --locked -i proptest -e normal,build --target all` | 本番の辺からの逆依存なし |

陽性対照: `same_output` が、隠れたカウンタと、閉包の外で共有した状態を持つ乱数で不一致（`false`）を返すことを自己試験で確かめた（`f(x) == f(x)` が常に通る空振りの検査になっていないこと）。

限界: core に `IdGen` は無く、ID は `&dyn Rng` から作る生成器で扱った。proptest の入力の生成は試験側の乱数で、本番の純粋性とは別。この枠があっても `DPOL-3` を満たしたことにはならない（`ACPT-7`・`CG-2`）。

未決（人が決める）: 対象の広げ方、module 名、例数（7/8）。

判定: （人が記入）

## 7/8 10,000 例の実行（#1675）

目的と範囲: 6/8 の枠の例数を 10,000 に上げ、実際に 10,000 例が流れたことと、この実行での反例の件数を記録する（`DPOL-3`）。範囲外は新しい対象の追加、期限の判定と時刻の列の根拠（#1676。`TASK-593` から引く）、継続（`TASK-116`）。

基準: base は `c8ba197c`、cargo・rustc は 1.100.0。

変更点: `PURITY_CASES` を 256 から 10,000 にした（置き場は 1 箇所のまま。6/8 の節の「256」は記録した時点の値で書き換えない）。`config()` を使う 5 つの property（4 対象）が全て 10,000 例になる。いずれも `prop_filter`・`prop_assume` を使わず、棄却で例数は減らない。

例数の確かめ: 自己試験 `config_runs_exactly_purity_cases_examples` を足した。`config()` で作った `TestRunner` に何もしない property を流し、呼ばれた回数が `PURITY_CASES` と一致すること、別の例数（3）では 3 になること（数え方が空振りでない陽性対照）を見る。`PROPTEST_CASES`: proptest 1.12.0 は環境変数を `Config::default()` の中で読み、`config()` は `cases` を明示の欄で上書きするため、環境変数では下がらない。`PROPTEST_CASES=1` で流しても同じ試験が通ることを確かめた。

実行した検査（ローカル・温かいキャッシュ。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `cargo test --locked -p fandhe-auth-core --lib purity` | 12 件成功（自己試験 7・対象 5）。試験の実行時間は 0.21 秒（debug ビルド） |
| `PROPTEST_CASES=1` を付けた同上 | 12 件成功 |

結果: 5 property（4 対象）× 10,000 例で、この実行の範囲では反例 0 件。シードは固定しておらず、恒久の性質としては読まない。

注記: 例数 10,000 は PoC のパラメータで要件の値ではない（`DPOL-3`・`HOST-22`）。

限界と未決（人が決める）: `DPOL-3` の前提のうち再使用の検知・再認証の要否は対象外のまま。6/8 で保留した対象（`StateId::generate` ほか）の扱い、シードを固定するか、例数の見直しは未決。CI で 10,000 例が流れた証拠（PR の `build-test` ジョブ）は未検証。この結果で `DPOL-3` を満たしたとも「確定」とも読まない（`ACPT-7`・`CG-2`）。

判定: （人が記入）

## 8/8 期限判定と時刻の列の根拠（#1676）

目的と範囲: 期限の判定が呼び出し元の渡した時刻だけで決まることと、時刻・期限の列が UTC ミリ秒の整数であることは、認証コアの側の試験では確かめない。`TASK-659` の内容と `DPOL-2` に従い、契約 trait の側の `TASK-593`（`AUDB-16`・`AUDB-36`）の根拠を引く。範囲外は新しい試験・コードの追加、6/8 で保留した対象、CI への結線。文書だけの変更で、1/8〜7/8 の文は書き換えない。

基準: base は `aa41655d`、spec の pin は `503b0ee7`、cargo・rustc は 1.100.0。

認証コアの側で確かめたこと: 招待の判定・貸出の期限・外部ログインの期限・ID の生成の 4 対象を、同じ入力から同じ出力になる性質として property test で流している（6/8・7/8 を参照）。期限の境界や列の型を確かめるものではない。

`TASK-593` から引く根拠（親 #1422。記録は `docs/records/` 配下の `593-consume-expiry-types.md` で、前に `task-` が付く）:

| 性質 | 根拠の行 | 段（Issue） | 置き場 | 層 |
| --- | --- | --- | --- | --- |
| 期限の判定が渡した時刻だけで決まる（境界 3 点・時刻の 3 配置） | `AUDB-16`・`ADB-8` | 4/8〜6/8（#1426〜#1428） | `crates/db-tests/src/contract/expiry_boundary.rs`・`crates/db-tests/tests/expiry_boundary_frame.rs`・`expiry_boundary_fake.rs`・`crates/adapter-pg/tests/expiry_boundary_pg.rs`（`expiry_is_judged_from_the_passed_time_only`） | 模擬・PG |
| 期限の判定の変異の検知（M8-1） | 同上 | 同上 | `crates/db-tests/tests/mutation/expiry_m8_1.rs`・`expiry_boundary_pg.rs`（`m8_1_state_is_detected`） | 模擬・PG |
| 時刻・期限の列が `BIGINT` で時刻の型が無い | `AUDB-36`・`ADB-21` | 7/8〜8/8（#1429・#1430） | `crates/db-tests/src/contract/type_roundtrip.rs`・`crates/adapter-pg/tests/type_roundtrip_pg.rs`（`time_columns_are_bigint_and_no_timestamp_types`） | PG |
| uuid・bytea・ミリ秒・text の 10,000 件の往復 | 同上 | 同上 | `type_roundtrip_pg.rs`（`uuid_bytea_millis_text_round_trip_10000_each`・`contract_cases_pass_on_reference`）・`crates/db-tests/tests/type_roundtrip_frame.rs` | 模擬・PG |
| 列の型の変異の検知（M21-2） | 同上 | 同上 | `crates/db-tests/tests/mutation/type_roundtrip_m21_2.rs`・`type_roundtrip_pg.rs`（`m21_2_is_detected`） | 模擬・PG |

引くときの限界（`TASK-593` の記録の境界）:

- 確定の範囲は、PostgreSQL 17 系の参照実装と `crates/db-tests` の模擬に限る。
- M8-1 の検知は state の契約だけで、他の契約へ当てるのは `TASK-627`。復旧コードの契約は時刻を受けず、期限の試験に流せない。
- 型の往復の試験の置き場は外へ移る予定で、受け先の確認は人が記録する（`AUDB-36` の追記・規則 1）。
- 参照実装・模擬での合格と検知は、組込み先の実装の合格にも、`AUDB-16`・`AUDB-36`・`DPOL-2`・`DPOL-3` の充足や「確定」にも数えない（`ACPT-7`・`CG-2`）。

実行した確認（ローカル。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test expiry_boundary_frame --test expiry_boundary_fake --test type_roundtrip_frame --test mutation` | 終了コード 0。14・2・6・200 件成功、失敗 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test expiry_boundary_pg --test type_roundtrip_pg -- --ignored`（Docker） | 終了コード 0。2 件・4 件成功、失敗 0 |

CI で流れるかの事実: PG 側の試験は `#[ignore]` で、CI の `it-db-ci`（`scripts/it-db-ci.sh`）は枠の試験だけを流す。`TASK-593` の PG 試験は CI で確かめていない（未検証）。

継続: property test の継続は `TASK-116`（`ACPT-37`）。ただし `TASK-116` が受け持つのは DB の契約の不変条件で、6/8・7/8 で保留した core の対象（`StateId::generate`・`api_key` の ID 生成・外部ログインの state・nonce・`code_verifier` の生成・再使用の検知・再認証の要否）を受け持つとは書かない。

未決（人が決める）: 保留した core の対象の扱い先、`TASK-593` の PG 試験を CI に載せるか、型の往復の置き場が移った後の引き先。

判定: （人が記入）
