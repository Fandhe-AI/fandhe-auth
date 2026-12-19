# TASK-665 openssl の依存の記録

`TASK-665`（親 Issue #304）の記録の置き場。根拠は `DPOL-10`・`DPOL-11`（関連は `DPOL-13`・`TASK-667`・`TASK-660`）。
1/6（Issue #305）の節を埋め、2/6〜6/6 は見出しだけ置く。

この文書は実行したコマンドと出力の事実だけを書く。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。

## 1/6 openssl の逆依存を調べる（#305）

### 1. 目的と範囲

- `cargo tree -i openssl` の現状の結果を記録する。後続の段（#306〜#310）の基準線に使う。
- 「本番メンバー」の範囲は書き手の読みで、人が確かめる。`scripts/check-openssl-vendored.sh` の `PROD_PKGS`（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`）と同じ。
  試験専用の 8 メンバー（`rp-stub`・`console-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`・`adapter-pg`・`minimal-host`）は参考として別に書く。
- この段は記録だけで、検査スクリプト・Makefile・CI は変えない。

### 2. 基準

- base: `origin/main` の `b0f506b77ff3e6b92b46733994356fc6a69e7938`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`。submodule は取得しておらず、spec 本文は読んでいない）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。
- `PROD_FEATURES`: 未設定（空文字）で流した。

### 3. 測り方

出力はパイプを通さず、stdout・stderr を別に受け、終了コードを直後に取った。

| 記号 | コマンド | 終了コード | stdout | stderr |
|---|---|---|---|---|
| A | `cargo tree --locked --workspace -e normal,build --target all --features "" -i openssl` | 101 | 空 | `package ID specification 'openssl' did not match any packages` の 1 行 |
| B | A に試験専用 8 メンバーの `--exclude` を足した形 | 101 | 空 | A と同じ 1 行 |
| C | A の `-e normal,build,dev` 版 | 101 | 空 | A と同じ 1 行 |
| D1 | A の `-i openssl-sys` | 101 | 空 | 対象 `openssl-sys` についての同種の 1 行 |
| D2 | A の `-i native-tls` | 101 | 空 | 対象 `native-tls` についての同種の 1 行 |
| D3 | A の `-i webauthn-rs` | 101 | 空 | 対象 `webauthn-rs` についての同種の 1 行 |
| E | `grep -c '^name = "<名前>"' Cargo.lock`（`openssl`・`openssl-sys`・`native-tls`・`webauthn-rs`・`webauthn-rs-core`）と `grep -c '^name = ' Cargo.lock` | 名前ごとに 1（0 件） | 件数のみ | なし |
| F | E と同じ grep を `crates/trial-deps/fuzz/Cargo.lock` に | 同上 | 件数のみ | なし |
| G | `git grep -nE '^\s*openssl(-sys)?\s*=' -- '*Cargo.toml'`（パイプを通さない） | 1（0 件のとき） | 空 | なし |

- `grep -c` は 0 件のとき終了コード 1 を返す。
- 別の誤り（lockfile・manifest・feature 等）の診断は stderr に無かった。

### 4. 結果

- A・B・C は、指定した `-i` の対象（`openssl`）についての `did not match any packages` の診断だけで、一致なし（`absent`）。
  B は試験専用を除いた絞り込みの結果（`filtered`）で、A・C の `absent` とは別に読む。A・C は workspace 全体で、`--exclude` していない。
- D1〜D3 も同じく一致なし。
- E: `Cargo.lock`（総数 208）に `openssl`・`openssl-sys`・`native-tls`・`webauthn-rs`・`webauthn-rs-core` の項は各 0 件。`Cargo.lock` は全 feature の解決を含むので、`--all-features` を使わずに feature の全域でも不在と読める。
- F: 別 workspace の `crates/trial-deps/fuzz/Cargo.lock`（総数 12）も同じ 5 名が各 0 件。nightly の別 workspace のため `cargo tree` は流していない。
- G: どの `Cargo.toml` にも `openssl`・`openssl-sys` の直接宣言は 0 件（参考。本格の検査は #307）。
- 逆依存の根は現状なし。`webauthn-rs` 系もまだ依存に入っていない。

### 5. 後続の段への引き継ぎ

- #306（根の許可範囲の判定の検査）: 今は根が空のため、判定の対象が空。
- #307（`openssl` の直接宣言の検出）: G が参考の基準線（0 件）。
- #308（JWT の backend の確認）・#309（CI への搭載）・#310（検出力の対照）: この記録の A〜F が「一致なし」の基準線。

### 6. 未決・人が決めること

- 「本番メンバー」の範囲の読み（上の 1）。
- `webauthn-rs` を足したときに許す根の名前の範囲（`webauthn-rs` 系の定義）。
- dev 依存（C）を合否に含めるか。
- 別 workspace（`crates/trial-deps/fuzz`）を対象にするか。

### 7. 判定

- 判定者:
- 日付:
- 結果:

## 2/6 根の許可範囲の判定の検査（#306）

`scripts/check-openssl-roots.sh`（`make ssl-roots`。名前は暫定）を足した。根拠は `DPOL-10`・`DPOL-11`。以下の読みと案は Claude のもので、決めるのは人（`ACPT-7`）。

### 1. 目的と範囲

- 根は直接の親で読む。`openssl`・`openssl-sys` に辺を持つ package が許可表に正確な名前で載っていることを求める（〔提案〕）。経路のどこかに許可の crate があれば許す読みは採っていない。
- 許可表: `openssl` の親は `webauthn-rs-core`・`webauthn-attestation-ca`、`openssl-sys` の親は `openssl`・`webauthn-rs-core`・`webauthn-attestation-ca`。出典は spec の `03-poc/` の `Cargo.lock` の実測（`webauthn-rs` 0.5 系を使う PoC）。比較用の `alt/` と SAML の候補は `DPOL-10` が除くため入れていない。
- `openssl-sys` も合否に入れる。親は crates.io 由来に限り、path・git の来源の親は表の名前でも `non-registry` の違反。
- 範囲は `check-openssl-vendored.sh` の走査 A と同じ（試験専用メンバーを除く本番メンバー・normal と build・`--target all`・既定 feature + `PROD_FEATURES`）。分類表はそのスクリプトのものを使い、増やしていない。全 feature・全メンバーの走査は参考の警告。
- 検査を外す引数・環境変数は無い。毎回、合成の木（J1-J10）と偽 crate（K1-K7）の自己試験を先に流す。

### 2. 基準

- base: `3b526a03`。spec の pin は `6a17f406`（ローカルの checkout は別の commit で、`DPOL-10`・`DPOL-11`・`TASK-665` の行に差は無い）。
- cargo 1.100.0・rustc 1.100.0。`PROD_FEATURES` は空。

### 3. 実行の結果

- `scripts/check-openssl-roots.sh`: 終了コード 0。`selftest ok (J1-J10, K1-K7)`・`scan A openssl: 0`・`scan A openssl-sys: 0`・参考の走査 B・C の違反は各 0。
- 陰性の確かめ（一時的に判定の比較を反転）: 自己試験が `FAIL selftest J2` で止まることを 1 回見て、元に戻した。

### 4. 未決・人が決めること

- 「根」を直接の親で読むか経路で読むか
- 許可表の名前の集合
- `openssl-sys` を合否に入れること
- 来源を crates.io に限ること
- dev の辺・別 workspace の `crates/trial-deps/fuzz`（1/6 からの持ち越し）
- ターゲット名 `ssl-roots`
- CI への結線は #309。検出力の対照は #310。

判定者・日付・結果: （空。人が記入する）

## 3/6 openssl の直接宣言の検出（#307）

`scripts/check-openssl-direct.sh`（`make ssl-direct`。名前は暫定）を足した。根拠は `DPOL-10`・`DPOL-11`。以下の読みと案は Claude のもので、決めるのは人（`ACPT-7`）。

### 1. 目的と範囲

- `ssl-roots` は解決後の木を見るため、dev 依存・無効の feature の後ろの optional・試験専用メンバー・未使用の `[workspace.dependencies]` 項・別 workspace・`[patch]`・`[replace]` は見えない。本段は `Cargo.toml` を tomllib で構造として読み、宣言そのものを数える。
- 数える名前は `openssl`・`openssl-sys`（小文字にし `_` を `-` に揃えて完全一致。`openssl-probe`・`-macros`・`-src` は当てない）。キーか `package` の値のどちらかが当たれば 1 件。
- 節: `dependencies`・`dev-dependencies`・`build-dependencies`・古い綴り・`target.*` 下の同じ種類・`workspace.dependencies`・`patch.*`・`replace`。
- 合否（gate）はルートの `Cargo.toml` と本番メンバーの manifest。試験専用メンバーと別 workspace（`crates/trial-deps/fuzz`）は参考の警告（info）。`.agents/`・`.claude/` の下は対象外。
- 2 層目として `cargo metadata --no-deps` の依存名（別名を解いた package 名）も数える。
- 分類できない manifest・読めない TOML・シンボリックリンクの manifest・列挙に無いメンバーの manifest は検査不能（2）。検査を外す引数・環境変数は無い。毎回、偽 manifest の自己試験（D1-D34）を先に流す。

### 2. 基準

- base: `32164692`。spec の `DPOL-10`・`DPOL-11`・`TASK-665` の行は ID で引いた（本文は写していない）。
- cargo 1.100.0・rustc 1.100.0・Python 3.14.4。

### 3. 実行の結果

- `scripts/check-openssl-direct.sh`: 終了コード 0。`selftest ok (D1-D34)`・直接宣言 0 件・info 0 件。
- 陰性の確かめ（一時的に差し込み、終わったら `git checkout` で戻した）: 本番メンバー `crates/core` の `[dev-dependencies]` に別名 `package = "openssl"` を足すと終了コード 1（tomllib と metadata の両層で違反）。試験専用メンバー `crates/rp-stub` に足すと gate 0・info 2 の警告になり、その後 `Cargo.lock` が合わず `cargo tree` が失敗して終了コード 2（registry の依存を足したため。合否は変わらない）。どちらも `Cargo.lock` は変わっていない。

### 4. 未決・人が決めること

- gate と info の分け方（全 manifest を合否に入れる案もある）
- `.agents/`・`.claude/` の除外
- `openssl-sys` を入れること、`_` と `-` を揃えること、別名のキーを数えること
- `[patch]`・`[replace]` を数えること
- 2 層目（metadata）を合否に入れること
- ターゲット名 `ssl-direct`
- CI への結線は #309。検出力の対照は #310。

判定者・日付・結果: （空。人が記入する）

## 4/6 JWT の backend の確認（#308）

## 5/6 CI への搭載（#309）

## 6/6 検出力の対照（#310）
