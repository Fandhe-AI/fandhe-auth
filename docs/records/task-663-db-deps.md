# TASK-663 RP 向け・共有型・画面の crate の DB への依存の記録

`TASK-663`（親 Issue #292）の記録の置き場。根拠は `DPOL-7`（RP 向け・共有型・frontend の crate がストレージ契約の実装へ依存 0 件）・
`LIB-16`・`DPOL-39`・`LIB-14`。1/4（Issue #293）の節を埋め、2/4 以降は各 Issue で追記する。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。

## 1/4 crate ごとの DB への依存（#293）

### 1. 目的と範囲

- workspace の全メンバーについて、DB への依存の有無を辺の種類（normal・build と dev）ごとに一覧にする。
- 「DB への依存」を次の 3 つの観点に分けて数える（観点の分け方は Claude の案で、決定ではない）。
  - (a) 名前が `fandhe-auth-db` で始まる crate への辺。`fandhe-auth-db-tests`（契約テストの crate で、DB の実装ではない）自身と、その crate への辺にも当たる。
  - (b) ストレージ契約の実装を持つ workspace の crate への辺。候補は `adapter-pg`（試験専用の PostgreSQL 参照実装）。`minimal-host` のメモリの代替アダプターは今は中身が無い。どれを実装とみなすかは人が決める。
  - (c) 外部の DB ドライバー。照合の表は `scripts/check-lib-deps.sh` の区分 `db` の行（14 行。完全一致 13・前方一致 1〔`sqlx-`〕）。名前の一覧はスクリプトを正とする。スクリプトの最終変更 commit は `077057b6`。
- 参考: ストレージ契約の trait を持つ `core` への辺も数える。数えるだけで判定しない。
- 範囲外: 表への書き込みの走査（#295）、CI への結線と検出力の確認（#296）、組込み先の最終バイナリ、`crates/trial-deps/fuzz`（workspace の exclude）。

### 2. 基準

- 実行時の base: `origin/main` の `6de52936`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`）。
- `cargo 1.100.0`・`rustc 1.100.0`。

### 3. 測り方

| 手順 | コマンド | 終了コード |
| --- | --- | --- |
| メンバーの列挙 | `cargo metadata --no-deps --format-version 1 --locked`（14 件） | 0 |
| normal・build の辺 | `cargo tree --locked --all-features -e normal,build --target all -p <crate> --prefix none --format '{p}'` | 全 14 件で 0 |
| 全ての辺 | 上の `-e` を `normal,build,dev` にしたもの | 全 14 件で 0 |

- 出力の先頭の欄（crate 名）だけを使い、測っている crate 自身を除く。dev の欄は「全ての辺の結果から normal・build の結果を引いた差」で、dev の辺だけで現れるものを指す。
- (a)(b)(c) の照合は完全一致か前方一致で行った。0 件は照合に当たらなかったことを指し、検査不能（終了コード 0 以外）の crate は無かった。

### 4. 結果 1: DPOL-7 の対象と実在する crate

| 対象 | 実在する crate | 備考 |
| --- | --- | --- |
| RP 向け | `client` | normal・build・dev とも依存先 0 件（deps 0） |
| 共有型 | 無い | scope 名の候補は `types`。crate が無いので依存 0 件とは書かない |
| 画面（frontend） | 無い | 段階 2。crate が無いので依存 0 件とは書かない |

- `rp-stub`（試験専用の RP の stub）を RP 向けに含めるかは判断の欄を空けて置く: （人が記入）

### 5. 結果 2: 全メンバーの一覧

当たった名前を列に書く。「-」は 0 件。核（`core`）への辺は参考の欄。判定の欄は人が記入する。

| crate | 段階・用途 | DPOL-7 の区分 | (a) normal・build | (a) dev | (b) normal・build | (b) dev | (c) normal・build | (c) dev | `core` への辺 | 判定 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `core` | 段階 1・本体 | 判断待ち | - | - | - | - | - | - | （自身） | |
| `secret` | 段階 1・秘密値の型 | 判断待ち | - | - | - | - | - | - | - | |
| `db-tests` | 段階 1・契約テスト | 判断待ち | - | - | - | - | - | - | normal・build | |
| `client` | 段階 1・RP 向け | 該当 | - | - | - | - | - | - | - | |
| `plugin-oidc` | 段階 1・OIDC 共通部品 | 判断待ち | - | - | - | - | - | - | normal・build | |
| `rp-stub` | 試験専用 | 判断待ち | - | - | - | - | - | - | - | |
| `console-stub` | 試験専用 | 非該当 | - | - | - | - | - | - | - | |
| `it-harness` | 試験専用 | 非該当 | - | - | - | - | - | - | - | |
| `e2e-harness` | 試験専用 | 非該当 | - | - | - | - | - | - | - | |
| `load-harness` | 試験専用 | 非該当 | - | - | - | - | - | - | - | |
| `backend` | 暫定の置き場 | 非該当 | - | - | - | - | - | - | - | |
| `trial-deps` | 試験専用 | 非該当 | - | - | - | - | - | - | - | |
| `minimal-host` | 試験専用 | 非該当 | - | - | - | - | - | - | - | |
| `adapter-pg` | 試験専用・PostgreSQL 参照実装 | 非該当 | - | `fandhe-auth-db-tests` | - | - | `sqlx`・`sqlx-core`・`sqlx-postgres` | - | normal・build | |

- 「DPOL-7 の区分」の列は Claude の案で、決定ではない。段階・用途は `.claude/rules/coding-rust.md` の表と各 `Cargo.toml` の注記による。
- `backend` と `minimal-host` は依存先が 0 件（全ての辺で deps 0）。

### 6. 結果 3: 気付いた点（事実のみ）

- `fandhe-auth-db` という crate は workspace に無い。(a) で当たったのは `adapter-pg` の dev の辺から `db-tests` への 1 辺だけで、`db-tests` は DB の実装ではない。
- 前方一致 `fandhe-auth-db*` は `fandhe-auth-db-tests` 自身にも当たる。
- 外部の DB ドライバーを持つのは `adapter-pg` だけで、normal の辺から `sqlx` 系の 3 件。ほかの 13 メンバーは (c) が 0 件。
- (b) の候補（`adapter-pg`・`minimal-host`）への辺を持つメンバーは無い。
- `adapter-pg` から `core` への normal の辺が 1 件ある。`core` への辺を持つのは `db-tests`・`plugin-oidc`・`adapter-pg`。

### 7. #294 への引き継ぎ（Claude の案。決定ではない）

- RP 向け・共有型・frontend の区分を、crate 名の一覧で持つか、`Cargo.toml` の注記で持つかを決める。共有型・frontend の crate は今は無いため、足されたときに検査が自動で効く形にする。
- (a) の照合は `fandhe-auth-db-tests` を除外する規則が要る。
- (c) は `scripts/check-lib-deps.sh` の区分 `db` を再利用するか、別の表を持つかを決める。
- 辺の種類（normal・build と dev）の扱いは人が決める。dev だけで依存する辺を数えるかは未決。

## 2/4 DB 実装への依存を検出する検査（#294）

### 1. 目的と範囲

- `scripts/check-db-deps.sh`（入口 `make db-deps`。名前は暫定）を作った。`DPOL-7` の対象の crate の推移の依存に、ストレージ契約の実装・DB ドライバーが 0 件かを `cargo tree` で確かめる。
- 範囲外: 表への書き込みの走査（#295）、CI への結線と、依存を足すと失敗する対照の test-hooks への追加（#296）、組込み先の最終バイナリ、`crates/trial-deps/fuzz`。

### 2. 対象の区分（Claude の案。決定は人）

- 合否に入れる（gate）: `client`・`rp-stub`。`types`・`frontend` は今は無く、足されたら自動で効く。無いときは `not present (not inspected)` と出し、0 件とは書かない。
- 対象外（out）: ほかの 12 メンバー（1/4 の表の「判断待ち」「非該当」）。
- 区分の表に無いメンバー、`client` が workspace に無い形、gate が 1 件も走査されない形は、検査不能（終了コード 2）。

### 3. 禁止の表の出どころ

- `db-impl`: `fandhe-auth-db`（完全一致）と `fandhe-auth-db-`（前方一致。`db-tests` にも当たる。厳しい側）。
- `storage-impl`: `adapter-pg`・`minimal-host`（完全一致。厳しい側）。
- `db`: `scripts/check-lib-deps.sh` を source して区分 `db` の行だけを導く（二重に持たない。導いた行が 0 件、または完全一致・前方一致以外が混じれば検査不能）。

### 4. 基準

- base: `origin/main` の `0629493a`。`cargo 1.100.0`・`rustc 1.100.0`。

### 5. 流した結果

| コマンド | 結果 |
| --- | --- |
| `scripts/check-db-deps.sh`（`make db-deps` も同じ） | 終了コード 0。`selftest ok (D1-D12)`・`scan fandhe-auth-client: 0`・`scan fandhe-auth-rp-stub: 0`・`types`・`frontend` は not present |
| `client` へ `db-tests` の dev の依存を一時的に足した陽性対照（コミットしていない。戻して差分なしを確認） | 終了コード 1。`violation: fandhe-auth-client -> fandhe-auth-db-tests [db-impl]`。lockfile が変わると `--locked` で終了コード 2 |
| 根の行の確かめの見直し後の再実行（`cargo tree --format '{p}'` の先頭行は `fandhe-auth-client v0.0.0 (<パス>)` の形で版を含む。先頭の 1 行だけを `<crate> v<数字>` の前方一致で見る形にした） | 終了コード 0（2 にならない）。陽性対照（`client` へ `db-tests` の dev の依存を足して `Cargo.lock` を更新）は終了コード 1 |
| `make check`・`make lint`・`make test-hooks` | いずれも終了コード 0（test-hooks は `# passed: 2394, failed: 0`） |

- 自己試験 D1〜D12: D1 normal 直接・D2 推移・D3 dev のみ・D4 build のみ・D5 既定でない feature の optional（`--all-features`）は検出、D6 前方一致は検出し近い名前は当たらない、D7 依存なしは 0 件、D8 壊れた manifest・D9 空の表・D10 区分の無いメンバー・D11 導いた db 行が空はいずれも 2、D12 実の表の照合（`cargo` を使わない）。

### 6. 未決（人が決める。Claude の案は上の厳しい側）

- `rp-stub` を対象に含めるか。`minimal-host` を実装とみなすか。
- dev の辺と全 feature を合否に入れるか（`check-lib-deps.sh` は見ない）。
- `types`・`frontend` の crate 名と新設（段階 2。`LIB-15` の判定による）。
- 判定の欄: （人が記入）

## 3/4 表への書き込みの走査（#295）

### 1. 目的と範囲

- 対象の crate（`client`・`rp-stub`。`types`・`frontend` は足されたら効く）のソースに、表への書き込みが 0 件であることを走査で確かめる（DPOL-7）。入口は `scripts/check-db-writes.sh`（`make db-writes`。名前は暫定）。
- 表の名前は組込み先が持つので、名前では決めない。SQL の書き込み・DDL は表を問わず全て数える（Claude の案。決定は人）。書き込むのがストレージ実装だけであることの点検は組込み先へ移る部分で、範囲外。CI への結線と対照は #296。

### 2. 規則（Claude の案。判定の欄は空）

- W1: SQL の書き込み・DDL の語（insert into・delete from・update 〜 set・merge into・replace into・on conflict・copy 〜 from stdin・create/alter/drop table・truncate・upsert）。
- W2: `db_contract` と core の `pub trait` の名前（実行のたびに core から導く。改名に気付くため 4 種類の表に当たる 4 つの名前が無ければ 2）。
- W3: `*.sql` ファイル（W3a）、同じ行の include 系マクロと `.sql`（W3b）。
- 生の行を走査し、コメント・文字列も除かない（厳しい側）。cargo は使わない。

### 3. 基準と流した結果

- base: `origin/main` の `497386ac`。

| コマンド | 結果 |
| --- | --- |
| `scripts/check-db-writes.sh` | 終了コード 0。`selftest ok`・`scan fandhe-auth-client: 0`・`scan fandhe-auth-rp-stub: 0`・`types`・`frontend` は not present |
| `client` に SQL の書き込みの文字列を一時的に足した対照（戻して差分なしを確認） | W1 の違反が 1 件（`insert-into`） |
| `client` に契約の trait の名前を含むコメントを足した対照 | W2 の違反が 1 件 |
| `rp-stub` に `x.sql` を置いた対照 | W3a の違反が 1 件 |

- 自己試験: 陽性（W1 の大文字・小文字 21 形・W2・W3b）、陰性（`payload.insert(`・`seen.insert(`・`s.truncate(`・`delete_from_cache` 等）、検査不能（trait 欠け・members の glob・閉じない・区分に無いメンバー・`*.rs` 0 件・改行を含むパス・シンボリックリンク）、実物の陽性（`adapter-pg`。読み取りのみ）。

### 4. 限界

行をまたぐ文・マクロやビルダーが作る SQL・実行時に読む SQL・依存先の中の書き込み（依存は `db-deps`）・FFI・`#[path]`・workspace の外・BSD awk での動作（未検証）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、DPOL-7 を確定にしない。

### 5. 未決（人が決める）

- 全ての SQL の書き込みを数える読み方と語の一覧・コメントも数える扱い。
- 契約の trait の名前による改名の検知を置くか。`rp-stub` を対象に含めるか。
- `types`・`frontend` の新設（`LIB-15`）。ターゲット名 `db-writes`。
- 判定の欄: （人が記入）

## 4/4（#296）

事実だけを書く。判定は人（ACPT-7）。

- 範囲: 2 つの検査を CI の既存ジョブに結線し、検出力の対照を `make test-hooks` に足した。`ci.yml` は変えていない（ジョブ名・required の登録名は不変）。
- 結線先: `check-db-deps.sh` は `scripts/lint.sh` の末尾（lint ジョブ。`cargo tree --locked` が要り、toolchain とキャッシュを持つのが lint ジョブだけのため）。`check-db-writes.sh` は `scripts/check.sh` の末尾（check ジョブ。cargo 不要）。どちらも裸の行で、外す引数・環境変数は無い。
- 対照: `scripts/hooks/test-hooks-22.sh`（part 22）。使い捨ての workspace・git の木で本物の script を流し、終了コードと出力の断片の両方で判定する。DW0〜DW5（db-writes。足す前 0・足した後 1・区分に無い crate は 2）、DD0〜DD6（db-deps。normal・dev・storage-impl・外部ドライバー・推移・古い lock は 2）、`check.sh` の結線（スタブで 0・1・2）。part 12 の `lint.sh` の試験にも `check-db-deps.sh` を足した。
- 基準: `origin/main` の `3b526a03`。cargo 1.100.0・rustc 1.100.0。
- 流した結果（2026-12-19、ローカル）:

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `make lint` | 0 | 末尾で db-deps の selftest ok（D1-D12）・`scan fandhe-auth-client: 0`・`scan fandhe-auth-rp-stub: 0`・ok の行（types・frontend は not present） |
| `make check` | 0 | 末尾で db-writes の selftest ok・`scan fandhe-auth-client: 0`・`scan fandhe-auth-rp-stub: 0`・ok の行 |
| `make test-hooks` | 0 | `# passed: 2416, failed: 0`。part 22 は 19 件が全て ok、所要は part 単体で約 5 秒、全体で約 2 分 43 秒 |
| 変異（`lint.sh` の呼び出しに `|| true`・`check.sh` から db-writes の行を消す） | - | part 12 と part 22 の該当ケースが `not ok` になることを確かめ、戻して差分 0 |

- CI での結果: 未検証（CI の結果を読む前）。
- 限界: macOS・bash 3.2 の 2 ジョブは PR では流れず main への push で初めて流れる。BSD awk は未検証。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、`DPOL-7` を確定にしない。PR の head が script を書き換えれば検査を外せる（既存の検査と同じ構造の限界）。
- 結線で合否を左右するようになった未決（人が決める。Claude の案は今の厳しい側）: `rp-stub` を gate に含めるか / dev の辺・全 feature を合否に入れるか / W2（契約の trait の名前）とコメントも数える扱い / `minimal-host` を実装とみなすか / ターゲット名 `db-deps`・`db-writes` / `types`・`frontend` の新設（`LIB-15`）。workspace に crate を足すときは `dpol7_class` への追記が要る（無いと lint・check が 2 で止まる。fail-closed）。
- 判定の欄: （人が記入）
