# TASK-714 crate の段階と切り出し基準の記録

2026-12-05 追記: `host-stub`（`fandhe-auth-host-stub`）は `rp-stub`（`fandhe-auth-rp-stub`）へ名前替えした（利用者の回答）。以下の記録中の名前は、この追記の文を含め、2026-12-09 に中立の名前（`host-stub` など）へ置き換えた。記録中の出力・パスの名前は記録した時点の実在の名前ではない。結果・判定・数値は変えていない。

`TASK-714`（親 Issue #5157）の記録の置き場。根拠は `LIB-14`（crate の段階）と `LIB-15`（切り出しの基準）。
5/8（Issue #5162）と 8/8（Issue #5165）の節を埋める。末尾の追記は非同期ポートの `dyn` の取り方の比較（#6354）。

この文書は時点の記録で、規則の正本ではない。段階の区分の正は `.claude/rules/coding-rust.md` の「workspace と crate」の表で、
ここはそれを引くだけにする。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。

## 5/8 段階 1 の crate 一覧と段階 2 を足す基準（#5162）

### 1. 目的と範囲

- 段階 1 の crate 一覧と、段階 2 を足す基準の所在を記録する（根拠 `LIB-14`・`LIB-15`）。
- 「一致」は「記録の一覧と workspace の members が同じ集合である」の意味で使う。「workspace が `LIB-14` を満たす」の意味ではない。
  `backend` と試験専用の 6 件は members に入っており、最初のリリースから除く仕組みは未決である（`Q-2026-11-20-1`）。
- 段階は〔提案〕で、`LIB-14`・`LIB-15` は検討中である。決まっているのは名前だけ（`D-2026-10-27-8`・`D-2026-10-28-1`・`D-2026-10-29-2`・`D-2026-11-20-2`）。
- 出力中の絶対パスは書かない。

### 2. 基準

- 実行時の base: `origin/main` の `41cd4cd`。
- spec の pin: `7674f48e95206d86bc98701ac9a22cb8110840da`（`docs/spec`）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 測り方

| 順 | コマンド | 終了コード |
|---|---|---|
| 1 | `cargo metadata --no-deps --format-version 1 --locked`（`packages[].name`） | 0 |
| 2 | `ls crates` と、ルート `Cargo.toml` の `members`・`exclude` の読み取り | 0 |
| 3 | `grep -n '^publish' crates/*/Cargo.toml` | 0 |
| 4 | 置かない名前ごとの `grep -c '"crates/<名前>"' Cargo.toml` と `ls crates \| grep -cx '<名前>'` | 0 |
| 5 | `grep -n '判定 ([1-4])' docs/interim/README.md \| grep -c 未記入` | 0 |
| 6 | `awk '/^## /{s=$0} /判定 \([1-4]\)/ && /未記入/{c[s]++} END{for(k in c) print c[k], k}' docs/interim/README.md`（節ごとの件数） | 0 |

### 4. 結果 1: workspace のメンバーの分類（12 件）

区分名は `coding-rust.md` の表に合わせる。

| crate | ディレクトリ | 区分 | 本体（`LIB-1`・`LIB-14` の 4 crate） | 最初のリリースの扱い | 根拠 |
|---|---|---|---|---|---|
| `fandhe-auth-core` | `crates/core` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-secret` | `crates/secret` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-db-tests` | `crates/db-tests` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-client` | `crates/client` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-plugin-oidc` | `crates/plugin-oidc` | 段階 1（同梱の Plugin） | いいえ（別枠） | 含む（案） | `PLG-26`・`D-2026-11-20-2` |
| `fandhe-auth-backend` | `crates/backend` | 段階 2（暫定の置き場） | いいえ | 含めない扱い。除く仕組みは未決 | `D-2026-11-20-1`・`D-2026-11-20-3`・`Q-2026-11-20-1` |
| `fandhe-auth-host-stub` | `crates/host-stub` | 試験専用（`TASK-7`） | いいえ | 未決（案: 含めない。`coding-rust.md` の表による） | `coding-rust.md` の表・`Q-2026-11-20-1` |
| `fandhe-auth-console-stub` | `crates/console-stub` | 試験専用（`TASK-8`） | いいえ | 同上 | 同上 |
| `fandhe-auth-it-harness` | `crates/it-harness` | 試験専用（`TASK-10`） | いいえ | 同上 | 同上 |
| `fandhe-auth-e2e-harness` | `crates/e2e-harness` | 試験専用（`TASK-11`） | いいえ | 同上 | 同上 |
| `fandhe-auth-load-harness` | `crates/load-harness` | 試験専用（`TASK-12`） | いいえ | 同上 | 同上 |
| `fandhe-auth-trial-deps` | `crates/trial-deps` | 試験専用（`TASK-4`・#35） | いいえ | 同上 | 同上 |

- 試験専用の名前は仮称である。
- `publish` の設定（実測）: `trial-deps` だけ `publish = false`。ほかの 11 件は `publish.workspace = true` で、ルートの `[workspace.package]` の `publish = false` を継ぐので公開されない。
- `crates/trial-deps/fuzz` は `exclude` に入っており、`cargo metadata` の packages に出ない。

### 5. 結果 2: 一致の確認

| 集合 | 件数 |
|---|---|
| (a) ルート `Cargo.toml` の `members` | 12 |
| (b) `cargo metadata --no-deps` の packages（接頭辞 `fandhe-auth-` を除く） | 12 |
| (c) `crates/` 直下のディレクトリ | 12 |
| (d) 上の結果 1 の表 | 12 |

(a)〜(d) の名前の差は 0 件だった（目視で全件を照合した）。

### 6. 結果 3: 置かない crate の件数

`task-3-build-check.md` と同じ形で、members の件数とディレクトリの件数を数えた。

| 名前 | 区分 | members | ディレクトリ |
|---|---|---|---|
| `frontend`・`webauthn-wasm` | 段階 2 | 各 0 | 各 0 |
| `server`・`db-pg`・`db-fandhe`・`db-migrate` | 組込み先の担当 | 各 0 | 各 0 |
| `db-contract`・`types`・`webauthn`・`provider`・`keys` | 位置が未定 | 各 0 | 各 0 |

SAML 等の外部ログイン Plugin の crate は名前が未決のため数えられない。

### 7. 段階 2 を足す基準（`LIB-15`）と記録の所在

- 基準は `LIB-15` の (1)〜(4) で引く（本文は写さない）。公開の `.claude/rules/library-boundary.md` に短い言い換えがある。
- 判定の記録欄は `docs/interim/README.md` にある。判定 (1)〜(4) の「未記入」の件数は次のとおり。

| 節 | 未記入の件数 |
|---|---|
| backend の切り出しの記録 | 4 |
| frontend の枠 | 4 |
| db の枠 | 4 |

- 手順の所在（引くだけで、言い換えない）:
  - `README.md` の「ビルド」の約束（members・許可表・`LIB-15` の基準の記録を同じ変更で行う）
  - `.claude/rules/coding-rust.md`（表に無い crate、段階 2・組込み先の crate は作る前に利用者へ確かめる）
  - `.claude/rules/library-boundary.md`（判定の記録まで `crates/backend` に中身を足さない）
- 既存の検査: `scripts/check-crate-deps.sh` は許可表に無い member を失敗にする（fail-closed）。
  `scripts/check-crypto-primitives.sh` は分類の無い member を検査不能として止める。

### 8. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 記録の一覧と workspace の一致を確かめた | 未記入 | | |
| 分類（〔提案〕）の確認 | 未記入 | | |

### 9. 限界・人の確認待ち

- `Q-2026-11-20-1`（試験専用と暫定の置き場を最初のリリースのメンバーから除くか）は未決。
- 記録と workspace の自動の突き合わせは作っていない。作るかは人が決める。
- この記録は時点のもので、members を変える変更では更新が要る。

## 8/8 検査全体の結果と手順（#5165）

### 1. 目的と範囲

- 本体の依存の検査（`TASK-714` の 1/8〜4/8 と #5164 の結線）の流し方・見るもの・限界・変えるときの手順を 1 か所に書き、検査全体を新規に流した結果を記録する。
- 根拠: `LIB-2`（本体の依存の禁止）・`LIB-14`〜`LIB-16`（crate の段階と `client` の向き）・`DPOL-1`・`HOST-7`（依存の表の分だけ。HTTP クライアントの具象 crate 0 件）。
- 検査は発見的で、人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。合格は「この範囲でこのコマンドが 0 件だった」の証拠で、spec の行を「確定」にしない（`ACPT-7`）。
  禁止の表は〔提案〕・暫定で、集合の判定は人が行う。
- この記録は時点のもの。出力中の絶対パスは書かない。

### 2. 検査の一覧と流し方

| 検査 | コマンド | 見るもの | 見ないもの（限界） |
|---|---|---|---|
| 本体の禁止の依存 | `make lib-deps`（`scripts/check-lib-deps.sh`） | `core`・`secret`・`db-tests`・`client` の `cargo tree --locked -e features,normal,build --target all`（既定 feature と `PROD_FEATURES`）に、禁止の表（60 行）の名前が 0 件か。推移を含む。先に自己試験 L1〜L13 を流す | dev の依存・別 workspace の fuzz・組込み先の最終バイナリ・`plugin-oidc`・`backend`・試験専用の crate。非既定の feature の後ろの依存は合否に入れない（参考の警告だけ。下の 4）。表に無い名前の crate は検出しない。`--all-features` の参考の走査は、走査自体が失敗しても `warn: scan <crate> all-features (info, not gated) could not run` を出すだけで 0 になる（実物で確かめた） |
| crate 間の辺 | `make crate-deps`（`scripts/check-crate-deps.sh`） | workspace の member ごとに、許可表にある辺だけか（normal・build・dev・全 target・`--all-features`）。表に無い member は失敗（fail-closed）。`client` が `core`・`db-tests` に依存しないこと（`LIB-16`）もここで見る | 外部の crate（lib-deps が持つ） |
| vendored | `make no-vendored`（`scripts/check-openssl-vendored.sh`） | `openssl-sys` の `vendored`（`DPOL-13`）。TASK-667 の範囲で、ここでは lint に入ることの確認だけ | 本節の対象外 |
| 全部 | `make lint` | rustfmt → clippy → crate-deps → no-vendored → lib-deps の順（`scripts/lint.sh`）。lib-deps は末尾。CI の `lint` ジョブが呼ぶ | 上と同じ |
| 検査の回帰 | `make test-hooks` の part 12（lib-deps）と part 7（crate-deps） | part 12: 表の照合（`ld_expect`）・使い捨ての workspace で本物のスクリプトを流す `ld_run` 19 件（禁止の検出 10・合格 4・検査不能 5）・`lint.sh` が各検査の失敗で失敗すること・`lint.sh` が `check-lib-deps.sh` を呼ぶ行があること。part 7: crate-deps の許可表 | cargo が無いとローカルは SKIP（合格に数えない）、CI は失敗 |

`make lint`・`make lib-deps` は引数を取らない（引数があると 2）。検査を外す引数・環境変数は作らない（`DPOL-30`〜`DPOL-32`）。

終了コード（スクリプトを直接実行したとき。`scripts/check-lib-deps.sh` を実物で確かめた。`make` 経由では失敗が 1 でも 2 でも `make` の終了コードは 2 になる）:

| 値 | lib-deps の意味 | crate-deps の意味 |
|---|---|---|
| 0 | 合格 | 合格 |
| 1 | 禁止の依存あり・自己試験の異常 | 許可表に無い辺・表に無い member・member が 0 件 |
| 2 | 検査不能（fail-closed）: 引数あり・cargo が無い・表が空・表が本体の crate 自身に当たる・対象の crate が無い・`PROD_FEATURES` の形式違いか対象外の crate 名・`cargo tree` の失敗・作業場所を作れない | 引数ありだけ |

`check-crate-deps.sh` は cargo が無いとき 1（`require_cmd` の失敗が `set -e` で出る）、`cargo tree` が失敗するとその終了コード（101 など）で終わる。lib-deps は同じ場合を 2 にする。食い違いとして残りに書く。

### 3. 変えるときの手順

同じ PR で次を直す。表・許可表の中身の判定は人が行う（`ACPT-7`）。

| 変更 | 直す所 |
|---|---|
| 禁止の名前を足す・消す | `scripts/check-lib-deps.sh` の `FORBIDDEN`（1 行 1 件で、区分・種別（exact・prefix・family）・名前の 3 つを縦線で区切る。照合は先勝ちで、区分 host の family の `fandhe-` の行は末尾）。表の上のコメントに出典（ID）を書く。`scripts/hooks/test-hooks-12.sh` の `ld_expect`（表の照合）と、実行の試験（NG の fixture）に足す。消す・狭めるは緩める向きなので利用者に伺う。名前は `ld_bad`（`tokio`）が表に残る前提 |
| 本体の crate を足す・外す | `BODY_PKGS`（`check-lib-deps.sh`）。表が本体の名前に当たると 2 になる。part 12 の `ld_bodies` と fixture、`README.md` の `make lib-deps` の行も見る。外すのは緩める向きなので利用者に伺う。足し忘れは検出されない（その crate は走査されないまま合格になる） |
| workspace に crate を足す | `check-crate-deps.sh` の `allowed_deps`（足さないと失敗）。`task-714-crate-stages.md` の 5/8 の節（表は書き換えず、日付付きの追記で足す）、`coding-rust.md` の表、`README.md`。分類表 3 つ（`check-openssl-vendored.sh` の `TEST_ONLY_PKGS`・`PROD_PKGS`、`check-crypto-primitives.sh` の `PROD_DIRS`・`TEST_ONLY_DIRS`、`check-safe-html.sh` の `PROD_DIRS`・`TEST_ONLY_DIRS`）。分類表に無い member は 2 になる。本番の crate を試験専用に分類すると合否の走査から外れるので緩める向きで、利用者に伺う。段階 2・組込み先の crate は作る前に利用者へ確かめる |
| 本体の 4 crate に本番の feature を足す | `PROD_FEATURES`（`<crate>/<feature>` のカンマ区切り）を、検査を呼ぶ側に足す。足さないと、その feature の後ろの禁止の依存は合否に入らない（下の 4） |
| 本体の 4 crate 以外（`plugin-oidc`・`backend`）に本番の feature を足す | `check-lib-deps.sh` は対象外の crate 名が `PROD_FEATURES` にあると 2 で止まる一方、`check-openssl-vendored.sh` の本番の表（`PROD_PKGS`）には 2 つとも入る。`PROD_FEATURES` から外す形や `check_feature_targets` を緩める形で通さない。渡し方を決めるまで止めて利用者に伺う |
| `lint.sh` の呼び出しを変える | part 12 の `lint.sh` の試験（呼び出しの行は `"${DIR}/check-lib-deps.sh"` の 1 行で、行全体の一致を見る） |

### 4. `PROD_FEATURES` の注意

- 合否は既定の feature と `PROD_FEATURES` で足した feature だけを見る。`--all-features` の走査は参考で、当たっても `warn: forbidden dependency behind a non-default feature (<crate>)` を出すだけで終了コードは 0（`DPOL-31`。自己試験 L6 が、`PROD_FEATURES` なしは 0 件、あり・`--all-features` は検出を確かめている）。
- 本番で有効にする非既定の feature に禁止の依存を引くものを足し、`PROD_FEATURES` に足さないと、合否は 0 のまま通り、警告だけが残る。警告を見落とすと素通りする。
- 今は本体の 4 crate に `[features]` が無く、`make`・`lint.sh`・CI のどこも `PROD_FEATURES` を渡していない（空）。feature を足すときに、呼び出し側へ渡す形を決める（`check-openssl-vendored.sh` も同じ変数を読む。本体の 4 crate の feature は両方に渡す。それ以外の crate の feature は上の 3 の表のとおり止めて伺う）。
- `PROD_FEATURES` は検査を足すだけで外す効果は無い。形式違いと対象外の crate 名は 2。

### 5. 結果

- 基準: `origin/main` の `077057b`（worktree）。spec の pin: `93db69f68b0aaea9cc43a33620c9b1f4d8d05a51`（`docs/spec`）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。
- 実行日: 2026-12-12。各コマンドを新規に流した。`PROD_FEATURES` は未設定。
- 出力の絶対パスは `<repo>` に置き換えた（記録した出力には含まれない）。

| コマンド | 終了コード | 件数・出力の要点 |
|---|---|---|
| `make lint` | 0 | fmt・clippy 通過。crate-deps 13 members ok、no-vendored の走査 A R1〜R4 が各 0、lib-deps の自己試験 L1-L13 ok・4 crate の走査が各 0 |
| `make lib-deps` | 0 | `selftest ok (L1-L13)`。`scan fandhe-auth-{core,secret,db-tests,client}: 0`。`all-features (info, not gated)` も各 0 で、`warn:` は 0 件。`ok: no forbidden dependency in body crates (LIB-2)` |
| `make crate-deps` | 0 | `crate dependency direction ok (13 members)` |
| `make no-vendored` | 0 | `selftest ok`・走査 A R1〜R4 が各 0・`ok: no vendored openssl (DPOL-13)` |
| `make build` | 0 | `Finished` |
| `make test` | 0 | 99 個の `test result` 行、passed 967・failed 0・ignored 11 |
| `make test-hooks` | 0 | `# passed: 1997, failed: 0`。part 12 は 192・0、part 7 は 237・0。SKIP は 0 件 |
| `make check` | 0 | editorconfig-checker・shellcheck・crypto-scan（violations 0）・ci-needs（9 jobs）が通過 |
| `make secret-scan` | 0 | `total: 0 finding(s) (2435 tracked file(s) checked)` |

受け入れ条件: (1) 手順の文書 = 本節の 2〜4。(2) 全検査が通る = 上の表。(3) 結果の出力の記録 = 上の表（件数と要点）。
判定の欄は下に空けてある。人が確かめるまで、本節は「合格を確定した」記録ではない。

### 6. 残り

- 食い違い: `check-crate-deps.sh` の cargo 欠落・`cargo tree` 失敗の終了コードが lib-deps（2）と揃っていない。直すかは利用者が決める（このコミットでは scripts を変えない）。
- 表の見直し: #6213 は 2026-12-12 に利用者が今の試験のままと答えた。`dyn` の取り方は #6354・#6355。区分への対応表は #6356。`publish` の照合は #6510。`deny.toml` の bans の一覧は `TASK-668`。`plugin-oidc` の依存の検査は `TASK-739`。
- `PROD_FEATURES` を呼び出し側へ渡す形は、本番の feature を足す変更で決める（上の 4）。
- `ci.yml` の lint ジョブの名前・説明は lib-deps を含まない古い形のまま（`make lint (rustfmt + clippy + crate-deps)`）。更新は workflow の調整の後。
- 5/8 の表は 12 件で、workspace の member は 13 件（`minimal-host` が表に無い）。5/8 は時点の記録で書き換えない。

### 7. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 検査の手順（2〜4）の確認 | 未記入 | | |
| 結果（5）の確認 | 未記入 | | |
| 禁止の表（〔提案〕）の集合の判定 | 未記入 | | |

## 追記: 非同期ポートの `dyn` の取り方の候補の比較（#6354）

`D-2026-11-21-8`（`HOST-21` の追記）が `TASK-714` に足した「非同期ポートの `dyn` の取り方を、許可リスト・advisory を確かめて選ぶ」の材料。
`D-2026-12-19-2` の (3)(c)(i) により、`HOST-7` の合否は `TASK-723`、`DPOL-1` の合否は `TASK-659` が主に持ち、ここは材料にとどまる。
実測は origin/main の `e47fa2ed` で、2026-12-21 に行った（時点の記録）。採用は #6355 で人が決める（`ACPT-7`）。リポジトリの `Cargo.toml`・`Cargo.lock`・`deny.toml` は変えていない。

### 1. 測り方

- 一時の場所に独立した `[workspace]` の試しの crate を作った（edition 2024・`rust-version = "1.100"`、rustc 1.100.0）。候補ごとに最小の trait（`call(&self, u32) -> Result<u32, E>` 相当）を書き、`Arc` で持って 1 回 poll し、返る future が `Send` かを確かめた。実行器の crate は使わず、std の `Waker::noop()` だけで poll した。
- 依存の木は `cargo tree -e normal,build --target all -p <crate>`、ライセンス・`rust-version`・source は `cargo metadata`。
- 検査は `.claude/rules/dependency-policy.md` の手順（DB の取得 1 回の後、取得なしで照合）。deny の設定は、リポジトリの `deny.toml` を試しの crate にそのまま使った。試しの crate は版を固定した（`async-trait` 0.1.92・`dynosaur` 0.3.1）。
- 結果は参考結果で、`DPOL-18`・`DPOL-20`〜`DPOL-25`・`DPOL-33`・`DPOL-34` は未評価。advisory DB の版と取得日は未記録（`TASK-679` で決める）。

### 2. 候補

| 記号 | 候補 | 試しのコンパイルの結果 |
|---|---|---|
| A | ジェネリクスのまま（今の RPITIT。`dyn` は取らない） | 通る。型引数で受ける関数に future を渡し `Send`、poll は `Ready`。`dyn` は取れない |
| B1 | 手書きの `Pin<Box<dyn Future + Send + 'a>>` を返す trait | `Arc<dyn Port>` で通る。`Send`、poll は `Ready` |
| B2 | RPITIT の trait と、boxed を返す消去用の trait（blanket impl） | `Arc<dyn DynPort>` で通る。`Send`、poll は `Ready`。本体の trait の形は変わらない |
| C | `async-trait` 0.1.92 | `Arc<dyn Port>` で通る。`Send`、poll は `Ready` |
| D | `dynosaur` 0.3.1（RPITIT から `dyn` 用の型を生成） | `Arc<Box<DynPort>>` で通る（`Arc<DynPort>` と書くと E0308。生成型は `Box` で包む）。`Send`、poll は `Ready` |
| E | 言語の機能（そのまま `dyn`） | RPITIT の trait・`async fn` の trait とも `Arc<dyn Port>` は E0038（dyn 互換でない）。rustc 1.100.0 では候補にならない |

`trait-variant` は `Send` の変種を作る crate で `dyn` の取り方ではない（crate の説明は確かめていない。候補に入れない）。

### 3. 軸ごとの事実

| 軸 | A | B1・B2 | C `async-trait` | D `dynosaur` |
|---|---|---|---|---|
| 増える crate | 0 | 0 | 1（`async-trait`。proc-macro。`proc-macro2`・`quote`・`syn` 3.0.10・`unicode-ident` を引く） | 2（`dynosaur`・`dynosaur_derive`。後者は proc-macro。`syn` 2.0.119 ほかを引く） |
| `Cargo.lock` に新しく入る項目 | 0 | 0 | 1（残りは既にある版） | 2（同） |
| ライセンス | - | - | `MIT OR Apache-2.0` | `MIT OR Apache-2.0`（2 crate とも） |
| `rust-version` | - | - | 1.71 | 1.84 |
| 許可リスト・sources の照合（`deny.toml`） | - | - | licenses ok・sources ok | 同左 |
| advisory（deny・cargo-audit の取得なしの照合） | - | - | 0 件 | 0 件 |
| bans（リポジトリの `deny.toml`） | - | - | ok | ok |
| 割り当て | なし | 呼び出しごとに 1 回の `Box` | 同左 | 同左（`Box` 版。生成型の持ち方による） |
| `Send` の書き方 | trait に `+ Send` | 戻り型に `+ Send` | 既定で `Send`（`?Send` で外す） | trait の `+ Send` を引き継ぐ |

- 試しの木の全体（`Cargo.lock` 9 項目）で、deny は advisories・bans・licenses・sources が ok、`cargo-audit` は 0 件（終了コード 0）。deny の警告は `syn` の重複 1 件（候補 C が `syn` 3、候補 D が `syn` 2 を使うため。本体の `Cargo.lock` には両方ある）。
- 本体の `Cargo.lock` に `async-trait`・`dynosaur`・`trait-variant` は無く、`syn` 2.0.119・3.0.10・`proc-macro2`・`quote`・`unicode-ident` は既にある。
- 2 つの候補とも `futures-util` を引かないため、`futures-util` の既存の項目は当たらない。

### 4. `DPOL-1` の照合（材料）

- 増える crate 名（`async-trait`・`dynosaur`・`dynosaur_derive`・`proc-macro2`・`quote`・`syn`・`unicode-ident`）は、`scripts/check-lib-deps.sh` の禁止の表（全区分の完全一致・接頭辞）に当たらない。同スクリプトの注も `async-trait` は当たらないと書く。当たりは 0 件。
- 候補 crate のソースで、`tokio`・`block_on`・`futures_executor`・`async_std`・`smol`・`spawn` を探した。`async-trait`・`dynosaur` は 0 件、`dynosaur_derive` は doc コメント内の例 1 件（`#[tokio::main]`。実行時の依存ではない）。いずれも実行器・ランタイムを呼ばず、実際の依存の木にも現れない。
- `make lib-deps` は本体に足した場合の流し直しを行っていない（足していないため）。採用時に流す。

### 5. 移行のコスト（origin/main の数え直し）

- `-> impl Future` の出現（trait 宣言と、実装側で同形に書く箇所の両方）: `crates/*/src` で 465 件・107 ファイル（core 302・adapter-pg 79・db-tests 81・client 2・plugin-oidc 1）。`crates/*/tests` は 982 件。`async fn` の実装は `crates/*/src` で 107 件。
- 手書きの `dyn Future` は `crates/*/src` に 27 件、`crates/*/tests` に 13 件（主に試験の中）。
- 本番コードの `dyn` は同期のポートだけ。`HostDeps` はまだ無く（`TASK-720`）、`dyn` で持つ箇所は無い。
- A は変更 0。B1・C は全ポートの trait の形が変わる。B2・D は既存の trait を残して消去用の層を足せる。trait の形や必須メソッドの変更は、公開 API の破壊的変更の印の対象になりうる（`HOST-23`・`LIB-8`、`.claude/rules/conventional-commits.md`）。

### 6. 推奨案（Claude の案。決定ではない）

1. 今は A を基本にし、依存の追加 0・ランタイム 0・既存 RPITIT の維持を取る。`dyn` が要る箇所は今 0 件で、E は rustc 1.100.0 では使えない。
2. `HostDeps` の形（`TASK-720`）や Plugin の登録で `dyn` が実際に要るとき、その trait だけに B2 を当てる。依存が増えず、`DPOL-1` の照合も要らない。boxing の費用は呼び出しごとに 1 回。
3. 消去用の層の記述が多くなるときだけ D か C を比べ直す。両方とも許可リスト・advisory・`DPOL-1` に当たらない（上の 3・4）が、proc-macro がビルド時にコードを実行し、依存が 1〜2 件増える。`syn` の版の重複は本体の `Cargo.lock` に既にある。
4. どの案でも、ポートの誤り型が種別だけを持つ規則（`HOST-5` の追記）は変えない。
5. 一般の慣行は出典を取っていない（未調査）。

### 7. 工数の増分（`D-2026-12-12-3` の (5)(c)。見積もりで、決めるのは人）

0.5 日（`TASK-714` の推定工数 2 日は変えない）。内訳は、`HOST-7` の具象 crate 0 件の照合に 0.25 日（#5164 は閉じている。実績相当）、`DPOL-1` のランタイム 0 件・`web-sys` 0 件の照合と本件の候補への照合に 0.25 日。

### 8. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 候補の比較の事実の確認 | 未記入 | | |
| 採用する取り方（#6355） | 未記入 | | |

### 9. 限界・人の確認待ち

- 実測の時点は上のとおりで、版・advisory は変わりうる。advisory DB の版・取得日の記録の様式は `TASK-679` で未定。`deny.toml` の例外は 0 件のまま。
- `HostDeps`（`TASK-720`）の形が決まると比較が変わりうる。
- 試しは最小の trait 1 つで、全ポートの `Send` 境界・ライフタイムの組合せは流していない。
- `DPOL-1`・`HOST-7` の合否は `TASK-659`・`TASK-723` が持つ。採用は #6355 で人が決める。

## 追記: crate の区分の対応表を依存の向きの検査に渡す（#6356）

時点の記録。上の節は書き換えない。基準の commit は `4c20b55a`。

### 1. 目的と範囲

- `D-2026-11-21-7`・`D-2026-11-21-8`・`LIB-14`・`LIB-15`。crate から段階（段階 1・段階 2・試験専用）への対応を、`.claude/rules/coding-rust.md` の「workspace と crate」の表から `scripts/check-crate-deps.sh` が直接読む。複製は作らない。
- 範囲は crate から段階の区分まで。module から責務表への対応と公開 API の分類は `TASK-717`、`publish` の照合は #6510 で、ここでは扱わない。許可表（`allowed_deps`）・段階・`LIB-15` の判定は変えない。
- 合格は「この範囲で照合が通った」という証拠で、`LIB-14`・`LIB-15` を確定にしない（`ACPT-7`・`CG-2`）。

### 2. 検査の中身と終了コード

- 表が読めない・節が無い・`crates/` の行が 0 件・同じディレクトリが 2 行以上は 2（検査不能）。crate-deps の 2 は、上の 8/8 の 2 節では引数ありだけだったが、これらが加わる。
- member が表に無い・表のディレクトリが member に無い・区分が `段階 1`・`段階 2`・`試験専用` のどれでもない member は 1。
- 区分が試験専用でない member から試験専用の member への辺は、許可表で許していても 1（許可表を緩めない追加の拒否。`LIB-2`・`LIB-4`・`LIB-6`）。
- 8/8 の 3 節「workspace に crate を足す」の手順に、`coding-rust.md` の表へ `crates/<名前>` の行を足すことが加わる。

### 3. 結果

- `make crate-deps`: 終了コード 0、14 members・表 14 行。
- `make test-hooks`: `# passed: 3577, failed: 0`。part 7 に対応表の試験 9 件（正 1・負 8）を追加。
- 負の試験は、member が表に無い（受け入れ条件 1）・表のディレクトリが member に無い（同 2）・表の欠落 4 形・区分の不許可・区分による辺の拒否。

### 4. 工数の増分（`D-2026-12-12-3` の (5)(c)。見積もりで、決めるのは人）

- 増分 0 日。前の節の 0.5 日（`HOST-7`・`DPOL-1`）に足さない。本件の作業量は約 0.5 日（スクリプト 0.25 日・試験 0.25 日）で、`TASK-714` の推定工数 2 日の内。

### 5. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 対応表の読み取りと照合の確認 | 未記入 | | |

### 6. 限界

- 表の読み取りは書式（見出し・2 列目の `crates/<名前>`）に依る発見的なもので、人のレビュー（`TASK-83`）の代わりにならない。
- 表の区分の正しさ（段階の判断）は検査しない。`cargo` が無い・`cargo tree` が失敗するときの終了コードは変えていない（8/8 の 6 節）。

## 利用者の決定: 非同期ポートの `dyn` の取り方（2026-12-22。#6355）

「追記: 非同期ポートの `dyn` の取り方の候補の比較」の 6 節の案への答え。選択肢への回答で、伺ったのは Claude、問いと説明の文も Claude が書いた。

- 決定: 普段は候補 A（ジェネリクスのまま）とし、`dyn` が要る trait にだけ候補 B2（変換用の trait を手で足す）を当てる。`async-trait`・`dynosaur` は足さない。
- 見直し: `HostDeps` の形が決まったとき（選ばれた説明文の要点）。
- 承認したのは利用者で、AI・自動処理が承認した件数は 0。`HOST-5` の追記の規則は変えない。
