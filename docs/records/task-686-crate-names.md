# TASK-686 crate の置き場所と名前の記録

`TASK-686`（親 Issue #1064）の記録の置き場。対象のビヘイビアは `DPOL-41`（検討中）。
1/6（Issue #1065）・2/6（Issue #1066）・3/6（Issue #1067）の節を持ち、4/6（Issue #1068）と 6/6（Issue #1070）は別ファイルへの索引を持つ。後続の段は節を足す。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実を書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。`LIB-15` の判定の記録にも、置き場の移し替えの確認（`D-2026-12-03-20` の (4)(c)(i)）の記録にも当たらない。
`DPOL-41`・`LIB-14` のステータスは変えない。spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。

## 1/6 置き場所と名前の照合表（#1065）

### 1. 目的と範囲

- 利用者が決めた crate の名前と置き場所を 1 つの表に並べ、今の workspace と照合する。
- 範囲外: 食い違いと付け替えの判定（#1066）、秘密値の型の crate の依存の検査（#1067）、切り出しの判断（#1068 以降）。
  crate の作成・移動・名前の変更、許可表・規約・spec の変更はしない。

### 2. 基準

- base: `origin/main` の `2678f547`。
- spec の pin: `e28b49f`（`docs/spec`）。引いた行は `DPOL-41`・`LIB-14` と、その日付付きの追記。
- `cargo 1.100.0`。

### 3. 測り方

| 手順 | コマンド | 終了コードと結果 |
|---|---|---|
| 1 | `cargo metadata --no-deps --format-version 1 --locked` の package 名とディレクトリ | 0。14 件。全件で「接頭辞 `fandhe-auth-` を除いた名前 = `crates/` 直下の名前」 |
| 2 | ルート `Cargo.toml` の `members`・`exclude`、`ls crates` | `members` 14 件、`exclude` は `crates/trial-deps/fuzz` の 1 件 |
| 3 | 表 1 の名前ごとの `grep -c '"crates/<名前>"' Cargo.toml`・`ls crates \| grep -cx <名前>`・`grep -c 'name = "fandhe-auth-<名前>"' Cargo.lock` | 下の表 1 の「件数」の列（0 件の `grep -c` は終了コード 1） |
| 4 | `make crate-deps` | 0。member 14・区分の表の行 14・`publish` を見た manifest 14 |

### 4. 表 1: `DPOL-41` の名前と、後の決定で加わった名前（18 件）

ディレクトリは接頭辞 `fandhe-auth-` を除いた `crates/<名前>`（`D-2026-10-27-8`）。
件数は members・`crates/` 直下・`Cargo.lock` の順。段階の区分は spec 上〔提案〕で、決まっているのは名前（`LIB-14`）。ただし `fandhe-auth-totp` の段階 1 は利用者の決定（`D-2026-12-22-11` の (3)(b)）。

| 名前 | 名前の決定 | 区分 | 今の所在 | 件数 |
|---|---|---|---|---|
| `fandhe-auth-core` | `D-2026-10-27-8` | 段階 1 | `crates/core` | 1・1・1 |
| `fandhe-auth-secret` | `D-2026-10-27-8` | 段階 1 | `crates/secret` | 1・1・1 |
| `fandhe-auth-db-tests` | `D-2026-10-27-8`（`DPOL-38`） | 段階 1 | `crates/db-tests` | 1・1・1 |
| `fandhe-auth-client` | `D-2026-10-27-8` | 段階 1 | `crates/client` | 1・1・1 |
| `fandhe-auth-plugin-oidc` | `D-2026-11-20-2` | 段階 1（同梱の Plugin。本体に含めない） | `crates/plugin-oidc` | 1・1・1 |
| `fandhe-auth-totp` | `D-2026-12-22-11` の (3)(b) | 段階 1（`totp-rs` の別の人の承認〔#6325〕の後に作る） | 無い | 0・0・0 |
| `fandhe-auth-backend` | `D-2026-10-29-2` | 段階 2（`D-2026-11-20-1` の暫定の置き場） | `crates/backend` | 1・1・1 |
| `fandhe-auth-frontend` | `D-2026-10-27-8` | 段階 2 | 無い | 0・0・0 |
| `fandhe-auth-webauthn-wasm` | `D-2026-10-28-1`（`DPOL-40`） | 段階 2 | 無い | 0・0・0 |
| `fandhe-auth-db-contract` | `D-2026-10-27-8`（`DPOL-38`） | 位置が未定（独立か core の中か） | 独立の crate は無い。契約 trait は core の `db_contract` | 0・0・0 |
| `fandhe-auth-types` | `D-2026-10-27-8` | 位置が未定（`DPOL-39`） | 無い | 0・0・0 |
| `fandhe-auth-webauthn` | `D-2026-10-27-8` | 位置が未定 | 無い | 0・0・0 |
| `fandhe-auth-provider` | `D-2026-10-27-8` | 位置が未定 | 無い | 0・0・0 |
| `fandhe-auth-keys` | `D-2026-10-27-8` | 位置が未定 | 無い | 0・0・0 |
| `fandhe-auth-db-pg` | `D-2026-10-27-8`（`DPOL-38`） | 組込み先の担当 | 無い | 0・0・0 |
| `fandhe-auth-db-fandhe` | `D-2026-10-27-8`（`DPOL-38`） | 組込み先の担当 | 無い | 0・0・0 |
| `fandhe-auth-db-migrate` | `D-2026-10-27-8`（`DPOL-38`） | 組込み先の担当 | 無い | 0・0・0 |
| `fandhe-auth-server` | `D-2026-10-27-8` | 組込み先の担当 | 無い | 0・0・0 |

- 置き場所の根拠は `D-2026-10-17-35` の (1)。「`fandhe-auth-backend` の workspace」は `D-2026-10-29-1` で `fandhe-auth` の repo と読む。
- `fandhe-auth-totp`: 最初の公開に含めるのは利用者の決定（`D-2026-12-22-11` の (3)(b)）で、実際に公開するかは別に決める。
  `LIB-15` の判定は同 (3)(a) に記録がある。この記録で crate を足す条件を満たすと扱うかは同 (5)(c) で未決。
- `db-contract` の所在は `ls crates/core/src/db_contract.rs crates/core/src/db_contract` と `crates/core/src/lib.rs` の `pub mod db_contract` による。
- `crates/backend` の中身は、`lib.rs` と `interim` module の枠（子 module 4 件）で、各子 module は中身を持たない（`lib.rs`・`interim/mod.rs` の doc コメント）。

### 5. 表 2: 表 1 の外にあるもの

名前や置き場が決まったものとして扱わない。

| もの | 事実 |
|---|---|
| 試験専用のメンバー 8 件: `rp-stub`・`console-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`・`minimal-host`・`adapter-pg`（名前は接頭辞 `fandhe-auth-` 付き） | 名前・置き場は仮称（`.claude/rules/coding-rust.md`・ルート `Cargo.toml` の注記） |
| `crates/trial-deps/fuzz`（`fandhe-auth-trial-deps-fuzz`） | ルートの `exclude` に入る別の workspace。`cargo metadata` の 14 件に出ない |
| `crate-provider`・`crate-passkey`・`crate-amth`・`crate-web` | 仮の呼び名で crate 名ではない。名前と段階は `D-2026-12-03-20` の (5)(d)。`crate-amth` のうち TOTP の分は `D-2026-12-22-11` で答えが出た |
| SAML の Plugin、ID トークンを使わない SNS の OAuth の Plugin | 名前は未決 |

workspace の 14 件は、表 1 の 6 件（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`）と表 2 の試験専用 8 件に、1 回ずつ現れる。

### 6. 1 つの workspace に収まるか

事実。

- 今あるメンバー 14 件は、全て repo ルートの 1 つの workspace にある。`crates/` の下の例外は、メンバーではない別の workspace の `crates/trial-deps/fuzz` 1 件。
- 表 1 の 18 件のうち 4 件（`db-pg`・`db-fandhe`・`db-migrate`・`server`）は組込み先の担当で、本体の workspace のメンバーにしない（`DPOL-41` の追記・`LIB-14`）。

`DPOL-41` の「置き場所」の照合には、次の 2 つの読みがある。どちらを取るかはこの段で決めない。
`TASK-684` には範囲を本体に絞る利用者の決定がある（`D-2026-12-22-5` の (3)(c)）。`TASK-686` について同じ決定は、調べた範囲では見つからない。

| 読み | 内容 | 今の状態との対応 |
|---|---|---|
| A | 表の全ての名前が 1 つの workspace に収まる | 組込み先の担当の 4 件は当てはまらない |
| B | 本体の crate に限る（`DPOL-41` の 2026-10-30 の追記） | 今あるメンバーは 1 つの workspace にある。未作成の名前は、作るときの予定の置き場だけがある |

読みの出所は次のとおり。

- A は、`05-tasks.md` の `TASK-686` の内容が置き場所を「全て」1 つの workspace とする文と、Issue #1065 の受け入れ条件の「全て」に当たる。
- `04-behavior/` の `DPOL-41` の今の期待（2026-11-04 改訂）は、組込み先へ移る crate と段階 2 の crate を、本体の workspace の最初のリリースのメンバーに含めない。
  「全 crate が workspace にある」は、同じ行の中で 2026-11-04 より前の期待（履歴）とされている。

読み B で数える「本体」の範囲にも未決がある。`fandhe-auth-totp` を本体に含めるかは `D-2026-12-22-11` の (5)(b) で未決。

### 7. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 受け入れ条件の「1 つの workspace」の読み（A・B） | | | |
| 表 1 が利用者の決めた名前と置き場所に食い違わない | | | |

### 8. 限界

- 表 1 は `DPOL-41`・`LIB-14` と関係する決定の ID で組んだもので、spec の全ての決定を走査していない。
- 6 節の「同じ決定」は、spec の `05-tasks.md` の `TASK-686` の節、`01-brainstorm.md` の `TASK-686` の語の検索（0 件）、Issue #1064・#1065 の本文とコメント（コメントは無かった）の範囲で探した。
- crates.io の名前の空きは、この段では照会していない（`D-2026-10-27-8` の (3) の時点の確認は一部の名前だけ）。
- 件数は base の時点のもの。`fandhe-auth-totp` の承認（#6325）の今の状態は確かめていない。

### 9. 関連する記録と後続への申し送り

重なる内容は写さず引く。

- DB の層: `docs/records/task-684-db-crates.md` の 1/8 の 4 節。`TASK-824` の担当表の記録（`docs/records/task-824-*.md`。store の契約の担当。ファイル名の全体は秘密情報の検査の既知の誤検知（#6293）に当たるため書かない）。
- crate の段階: `docs/records/task-714-crate-stages.md` の 5/8（メンバーが 12 件だった時点の分類）。雛形の確認は `docs/records/task-3-build-check.md`。
- `-types`: `docs/records/task-685-shared-types.md`。TOTP の置き場の材料: `docs/records/task-762-crate-split.md`（利用者の欄は空欄）。
- `LIB-15` の記入欄: `docs/interim/README.md`。

| 宛先 | 申し送り（この段では直さない） |
|---|---|
| #1066 | `.claude/rules/coding-rust.md` の表に、名前 `fandhe-auth-totp` の行は無い。同じ表の「予定（未作成）」の行は TOTP を名前が未決の群に含んでいる |
| #1066 | 試験専用の stub には `rp-stub` への名前替えの記録がある（`task-714-crate-stages.md` の冒頭。仮称の範囲） |
| #1066 | `docs/interim/README.md` は契約 trait の置き場を未定としている |
| #1067 | 秘密値の型の crate の依存と、各 crate が同じ crate を参照しているかの検査 |
| #1068・#1069 | RP 向け crate（`fandhe-auth-client`）の切り出しと公開の名前 |
| #1070 | 表現の確認の依頼の下書き |
| 人 | 6 節の読み（A・B） |

## 2/6 決定との食い違いと付け替えの確かめ（#1066）

### 1. 目的・範囲・基準

- 名前と置き場所が利用者の決定と食い違わないか、名前が `Cargo.toml`・依存の検査の設定・コードに入る前に決まっていたかの事実を並べる。判定はしない。
- 範囲外: #1067 以降、規約・spec の修正。
- 基準: base `815a6f37`、spec の pin `e28b49f`、`cargo 1.100.0`。repo の最初の commit は 2026-10-29（`bcac4d25`）。

### 2. 測り方

| コマンド | 終了コードと結果 |
|---|---|
| `cargo metadata --no-deps --format-version 1 --locked` | 0。14 件全て「`fandhe-auth-` + `crates/` 直下の名前」 |
| `grep -rn 'package *= *"fandhe' --include=Cargo.toml crates Cargo.toml` | 1（別名の依存 0 件） |
| `git log origin/main --reverse -p -- 'crates/*/Cargo.toml' Cargo.toml` の `name`・`members` の行 | 0。下の 4 節の時点 |
| 同じ範囲の `-p` で、`name = "fandhe-auth…"` を削除した行 | 1 行 |
| `git log origin/main --diff-filter=R -M --name-status -- crates/` | 0。`crates/` 直下の名前が変わったのは `7d634547` の 1 件 |
| 履歴の `*Cargo.toml`・`Cargo.lock` の package 名と、今の manifest の名前の差（`comm`） | 履歴 16・今 15（`trial-deps-fuzz` を含む）。今に無い名前 1 |
| その旧名の `git grep -il`（ハイフン形・下線形。`docs/spec` を除く） | どちらも 0 ファイル |
| `git log origin/main --reverse -G'fandhe-auth-<名前>([^a-z0-9-]\|$)' -- scripts deny.toml Makefile lefthook.yml .github` | 表 1 の名前ごとの最初の commit。前後の比べに要る分を 4 節に載せた |
| `git log 815a6f37 --reverse -G'fandhe(-auth-<名前>\|_auth_<下線形>)([^A-Za-z0-9_-]\|$)' -- 'crates/*.rs'` を表 1 の名前と試験専用の 8 件ごとに | 0。今あるメンバー 14 件は、`.rs` の最初の commit が 4 節の manifest の時点より前のものは 0 件。未作成の名前で現れるのは `db-contract` の 1 件（4 節） |
| `make crate-deps` | 0 |
| `LC_ALL=C.UTF-8 git grep -n -E 'TOTP\|crate-amth\|任意の別 ?crate\|fandhe-auth-totp\|D-2026-12-22-11' -- . ':!docs/spec' ':!docs/records' ':!.agents'`（3 節の TOTP の候補を探した走査） | 0。53 行。`fandhe-auth-totp`・`D-2026-12-22-11` は 0 行。一致した行のうち、TOTP を含みうる別 crate の名前・段階・`LIB-15` の判定を未決（または記録の後）とする記載と、TOTP の置き場を `crate-amth` とする記載を 3 節に挙げた。挙げていない行の種類は 8 節 |

数え方: 「名前が入った」は、git で追跡する `Cargo.toml` の package 名・`members`、`Cargo.lock`、検査スクリプトの表、`crates/` の Rust ソース（`*.rs`。コメント・文字列を含む）に現れること。
自己試験の合成の名前と、一時ファイル・記録の接頭辞は crate 名に数えない。

### 3. 決定との照合

- workspace のメンバー 14 件のうち、表 1 の名前は 6 件。6 件の名前と置き場所は 1/6 の表 1 の決定の形と一致する。未作成の 12 件に crate は無い。
- 食い違いの候補（記載の側。直していない）:

| 所在 | 事実 |
|---|---|
| `.claude/rules/coding-rust.md` の「予定（未作成）」の行 | TOTP を名前・段階が未決の群に含む。`D-2026-12-22-11` の (3)(b) で名前・置き場所・段階は決まっている |
| `CLAUDE.md` の crate の項目（34 行） | 方式の任意の別 crate の名前・段階と `LIB-15` の判定を未決と書く。`D-2026-12-22-11` の (3)(a) に TOTP の `LIB-15` の判定の記録があり、(3)(b) で名前・置き場所・段階は決まっている（(5)(c) は未決） |
| `.claude/rules/library-boundary.md` の 184 行（「未決」の (5)(d)） | `crate-amth`（TOTP を含む仮の呼び名）の名前・段階と `LIB-15` の判定を未決の扱いにする。TOTP は `D-2026-12-22-11` の (3)(a) に判定の記録があり、(3)(b) で名前・置き場所・段階は決まっている（(5)(c) は未決） |
| `.claude/agents/implement/infra-builder.md` の 31 行 | TOTP を挙げて、名前と段階を未決と書く |
| `.claude/rules/library-boundary.md` の 43・202 行、`docs/agents/core-builder/candidate-crates-table.md` の 7 行 | TOTP の検証の置き場を仮の呼び名 `crate-amth` で書く。(3)(b) の置き場所は `crates/totp` |
| TOTP を名指ししない総称の記載: `.claude/agents/implement/` の `core-builder.md` の 42 行・`db-builder.md` の 30 行・`frontend-builder.md` の 42 行、`.claude/rules/` の `delegation-impl.md` の 29 行・`library-boundary.md` の 174・263 行、`docs/rules/conventional-commits/scope-candidates.md` の 10 行 | 任意の別 crate の名前・段階・`LIB-15` の判定のいずれかが未決、または記録の後とする。TOTP の分を含むと読むかで扱いが分かれる |
| `docs/interim/README.md` | 契約 trait の置き場を未定と書く。今の所在は core の `db_contract`。1/6 の表 1 では独立の crate にするかの位置が未定 |
| `scripts/check-lib-deps.sh`・`scripts/check-db-deps.sh` の禁止の表 | `fandhe-auth-db` の行がある。名前の表に無いが `DPOL-41` の期待が DB の層を指して使う語。crate は無く、禁止側の表 |
| 1/6 の表 2 の「仮称」と `D-2026-12-22-7` の (3)(m) | (3)(m) は今ある crate の `fandhe-auth-` で始まる名前を最終とする。試験専用 8 件を含むと読むかで扱いが分かれる（6 節） |

### 4. 決定と、名前が入った時点

| 名前 | 決定 | 最初に入った commit | 前後 |
|---|---|---|---|
| `core`・`secret`・`db-tests`・`client` | `D-2026-10-27-8` | `0f1ddcb0`（2026-11-19、#5912） | 決定が先 |
| `backend` | `D-2026-10-29-2` | `c2b3f674`（2026-11-20、#5929） | 決定が先 |
| `plugin-oidc` | `D-2026-11-20-2` | `77d44d4e`（2026-11-19、#5915）。検査の表は `1bb17983`（同日） | **名前が先**。仮称で入り、同じ名前で決まった（同決定の (1) に経緯） |
| `totp` | `D-2026-12-22-11` の (3)(b) | 入っていない | 決定が先 |
| `frontend`・`types` | `D-2026-10-27-8` | crate は無い。検査の表に `a91f8fcc`（2026-12-19） | 決定が先 |
| `db-pg`・`db-fandhe`・`db-migrate`・`server` | `D-2026-10-27-8` | crate は無い。禁止の表に `a9a02de9`（2026-11-27） | 決定が先 |
| `db-contract` | `D-2026-10-27-8` | crate は無い。`crates/core/src/db_contract.rs` のコメントに `b5f071ca`（2026-12-02） | 決定が先 |
| `webauthn-wasm` ほかの未作成の名前 | 1/6 の表 1 | 2 節の範囲に現れない | 入っていない |

試験専用の 8 件は 2026-11-19 から 12-14 の間に入った。`rp-stub` は `D-2026-12-05-3` の (3)(e) が仮称の改名を利用者の決定として記録する（`7d634547` と同じ日付で、日付だけでは前後を比べられない）。
ほかの 7 件に、`D-2026-12-22-7`（2026-12-22）より前の名前の決定は、この段と 1/6 の調べた範囲では見つからない。

### 5. 名前の付け替えの件数

| 数える範囲 | 件数 |
|---|---|
| 表 1 の名前 | 0 |
| 試験専用の仮称を含む workspace 全体 | 1 |

1 件は RP の stub で、`7d634547`（2026-12-05、#6384）で旧名から `rp-stub` になった（`D-2026-12-05-3` の (3)(e)）。`Cargo.toml`・`Cargo.lock`・検査スクリプト・コードに及んだ。旧名はこの記録に書かない。

### 6. 読みが分かれる点（どちらを取るかは決めない）

- `plugin-oidc` が決定より先に仮称で入ったことを、「入る前に決まる」に照らしてどう扱うか。
- `D-2026-12-22-7` の (3)(m) が試験専用の 8 件を含むか。含む場合、`rp-stub` を除く 7 件は名前が先になり、上の 1 件の名前替えは (3)(m) より前になる。含まない場合、7 件は仮称のままで前後を比べられない。同じ決定の (4)(l) は、(3)(m) を `D-2026-10-23-8`・`D-2026-10-27-8` で決まった値を最終として記録し直したものと読む（記録者の読みで、決定ではない）。
- 試験専用の仮称の名前替えを「付け替え」に数えるか。

### 7. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 名前と置き場所が決定と食い違わない | | | |
| 名前が入る前に決まっていた | | | |
| 付け替えが 0 件（数える範囲も） | | | |

### 8. 限界と残り

- squash merge のため、PR の中の途中の名前替えは見えない。決定の日付は決定 ID によるもので、spec への記録の commit 時刻ではない。spec の全ての決定は走査していない。
- `.rs` の走査は `fandhe-auth-<名前>` と `fandhe_auth_<下線形>` の形だけで、接頭辞の無い呼び方は数えていない。
- 2 節の TOTP の走査は、挙げた語を含む行だけを見る。語を含まない言い換えの記載は拾わない。3 節の `docs/interim/README.md`・禁止の表・「仮称」の行は、この走査とは別に挙げた。
- 2 節の走査で一致して 3 節に挙げていないのは、次の種類の行。Provider・passkey・鍵・store の契約だけの行、API Key と配信コードの置き場の行（`crates/core/src/lib.rs` の doc・`expect` の理由など）、任意の別 crate へ置く向きや規則の掛かり方だけを書いて名前・段階・判定の未決を書かない行、TOTP の語はあるが置き場や未決を述べない行、日付付きの記録の `review-1-d-2026-12-07-6.md` の 38 行（`TASK-764` の置き場）。
- `library-boundary.md` の 43・184 行は、節の見出しが `D-2026-12-03-20` を持つ。行そのものに「書き換えない」の注は無い（184 行と同じ節の (5)(e) の追記には「上の文は…書き換えない」がある）。日付付きの記録として扱うか（追記で直すか）は決めていない。
- 3 節に挙げた規約・文書の記述は、この段では直していない。直すかと直し方は利用者に伺う。

## 3/6 秘密値の型の crate の依存と参照（#1067）

### 1. 目的・範囲・基準

- 秘密値の型の実装が 1 つでその crate の依存が小さなものに限られるか、各層が同じ crate を参照するかを確かめる（`DPOL-41`、関連 `SECR-15`・`SECR-31`・`DPOL-1`）。
- 足した検査は `make secret-deps`（`scripts/check-secret-deps.sh`。名前は暫定）。`make lint` の末尾でも流れる。`crates/` と manifest は変えていない。
- 基準: base `8fd1da8f`、spec の pin `e28b49f`、`cargo 1.100.0`。

### 2. 測り方

| コマンド | 終了コードと結果 |
|---|---|
| `make secret-deps` | 0。表に無い依存 0、禁止の依存 0、同名の package 1 件（`crates/secret`） |
| 同じ検査で許可の表から `serde` を一時的に外す | 1（陰性の確かめ。戻した） |
| `make secret-impl` | 0。S1=1（`crates/secret`）、S2=0。参考の R1=23・R2=3 |
| `make lib-deps` | 0。`fandhe-auth-secret` は 0 件（全 feature の参考の走査も 0 件） |
| `make crate-deps` | 0 |

### 3. `fandhe-auth-secret` の依存（normal・build・推移）

| 条件 | 件数と名前 |
|---|---|
| 既定の feature（host と `--target all`） | 0 件 |
| 全 feature（host と `wasm32-unknown-unknown`） | 2 件: `serde`・`serde_core` |
| 全 feature・`--target all` | 7 件: 上と `serde_derive`・`proc-macro2`・`quote`・`syn`・`unicode-ident` |

後ろの 5 件は、`serde_core` の manifest の常に偽の `cfg(any())` の下の依存で木に出るだけで、ビルドされない。検査の許可の表はこの 7 件（〔提案〕・暫定）。

表の名前だけを見ると、後ろの 5 件が実際にビルドされる形で足されても区別できない。このため検査は `cargo metadata` で、`crates/secret` の直接の normal・build の宣言が `serde`（`default-features = false` で、`features` に挙げるのは `alloc` だけ）に限られることと、`[features]` が依存の feature を有効にしないことも見る。

### 4. workspace のメンバーから `fandhe-auth-secret` への辺

| 辺 | メンバー（接頭辞 `fandhe-auth-` を除く） |
|---|---|
| normal | `core`・`client`・`db-tests`・`plugin-oidc`・`minimal-host`・`rp-stub`・`it-harness`・`e2e-harness`・`trial-deps` |
| dev だけ | `adapter-pg`・`load-harness`（ほかに `secret` 自身の試験用の辺） |
| 無し | `backend`・`console-stub` |

### 5. 満たしていない点と読みが分かれる点

- `fandhe-auth-backend` は枠だけで `secret` への辺が無い。受け入れ条件の「backend が同じ crate を参照」は満たしていない。辺と中身は `LIB-15` の判定の記録（`D-2026-11-20-3`）の後の TASK が足す。検査は合否に入れない。
- `fandhe-auth-db` という crate は無い。DB の層を `core` の `db_contract` と `db-tests` と読めば辺はある。`adapter-pg` は試験専用で dev の辺だけ。DB の実装は組込み先の担当で、この repo では確かめられない。
- `secret-impl` の R1・R2（秘密値を扱いうる型の参考の数え）を「別の実装」とみなすかは決めていない。一覧は `make secret-impl` の出力。

### 6. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 依存が「小さなもの」に当たる（許可の表の 7 件） | | | |
| backend・RP 向け・DB の層が同じ crate を参照する（5 節の読みを含む） | | | |
| 別の実装を持つ crate が 0 件 | | | |

### 7. 限界

- `serde`・`serde_core` の新しい版が、許可の表の名前を実際にビルドする形に変わった場合は見つけない。
- dev の依存（`serde_json` など）、別 workspace の `crates/trial-deps/fuzz`、組込み先の最終バイナリは対象外。
- 検査の合格は `DPOL-41`・`SECR-31` の確定の根拠にせず、人のレビュー（`TASK-83`）の代わりにしない。

## 4/6 切り出しの判断の材料（#1068）

本体は `task-686-client-split.md`（RP 向け crate を切り出すときの論点と、伺う時期・相手）。このファイルの大きさの上限のため分けた。

## 6/6 frontend-spec への確認依頼の下書き（#1070）

経過と未投稿の下書きは `task-686-frontend-ask.md` にある。投稿は利用者の指示を待つ。
