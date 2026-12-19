# TASK-665 openssl の依存の記録

`TASK-665`（親 Issue #304）の記録の置き場。根拠は `DPOL-10`・`DPOL-11`（関連は `DPOL-13`・`TASK-667`・`TASK-660`）。
各段（1/6〜6/6）の節を順に埋める。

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

`scripts/check-jwt-backend.sh`（`make jwt-backend`。名前は暫定）を足した。根拠は `DPOL-10`・`DPOL-11`。以下の読みと案は Claude のもので、決めるのは人（`ACPT-7`）。

### 1. 目的と範囲

- 本番の木で、JWT の署名・検証が `aws-lc-rs`・`ring` に限られ、JWT の周りが openssl を引かないことを確かめる。規則は完全一致の名前の表による〔提案〕。
  - W1: JWT の crate（表 `JWT_CRATES`）で許可の表（`JWT_ALLOWED` = `jsonwebtoken` だけ）に無いものがある。
  - W2: JWT の crate の下（推移閉包）に openssl 系（`openssl`・`openssl-sys`・`boring`・`boring-sys`・`native-tls`）がある。
  - W3: JWT の crate の下に別の暗号 backend（`rsa`・`p256`・`ecdsa`・`ed25519-dalek` 等）がある。木全体では見ない（webauthn 系が JWT と無関係に引くため）。
  - W4: JWT の crate の下に `aws-lc-rs`・`ring` が無い。
  - W5: 本番メンバーの直接の依存に openssl 系か別の暗号 backend がある（口の実装が JWT の crate を通さず直に使う道）。
- `cargo tree` は 2 回目以降の package の子を `(*)` で省くため、全行から辺の集合を作り JWT の crate ごとに推移閉包を取る（自己試験 P9 が陽性）。
- 範囲は `ssl-roots` の走査 A と同じ。B（全 feature）・C（全メンバー）は参考の警告。JWT の crate が 0 件でも合格とする（署名は口で受ける）。
- `jsonwebtoken` の feature の検査は `DPOL-17`・`TASK-669`（#329）の担当で、ここでは作らない。
- 毎回、先に合成の木（P1-P15）と偽 crate の `cargo tree`（Q1-Q3）の自己試験を流す。検査を外す引数・環境変数は無い。

### 2. 基準

- base: `9543bf8e`。spec の `DPOL-10`・`DPOL-11`・`DPOL-17`・`TASK-665` の行は ID で引いた（本文は写していない）。
- cargo 1.100.0・rustc 1.100.0。`PROD_FEATURES` は未設定。

### 3. 実行の結果

- `scripts/check-jwt-backend.sh`: 終了コード 0。`selftest ok (P1-P15, Q1-Q3)`・走査 A は JWT の crate 0 件・違反 0 件・B と C も 0 件。出力は `ok: no JWT crate in production tree`。本番の木に JWT の crate も署名の backend も今は無い。
- 判定の反転の確かめ（W2 の比較を一時的に逆にした）: `FAIL selftest P1` で終了コード 1。戻した後は 0。
- 陰性の対照（`crates/plugin-oidc` の `[dependencies]` に lock 内の `ring` を一時的に足し、終わったら戻した）: 違反 0 のまま、事実の行が `ok backends=1` になった。`Cargo.lock` は変わらなかった。
- 本物の openssl を引く依存を足して失敗することの対照は #310 に残す。

### 4. 限界

- 自社の署名・検証は口で受けており、口の実装（#436）が使う backend は今の木に現れない。W5 は本番メンバーに入った時点で初めて効く。
- 組込み先の最終バイナリは対象外（`DPOL-11` の 2026-10-30 の分け方による）。dev 依存と別 workspace も対象外。
- 名前の表に頼る発見的な検査で、人のレビュー（`TASK-83`）の代わりにならない。`DPOL-11` を満たしたとは書かない（`ACPT-7`）。

### 5. 未決・人が決めること

- 表の名前の集合、`JWT_ALLOWED` を `jsonwebtoken` だけにすること
- W5 を直接の依存に限ること、来源によらず名前で当てること
- B・C を合否に入れないこと
- ターゲット名 `jwt-backend`
- CI への結線は #309。検出力の対照は #310。

判定者・日付・結果: （空。人が記入する）

## 5/6 CI への搭載（#309）

`scripts/lint.sh`（`make lint`。CI の `lint` ジョブ）の末尾に `check-openssl-roots.sh`・`check-openssl-direct.sh`・`check-jwt-backend.sh` を素の行として足した。根拠は `DPOL-10`・`DPOL-11`。以下の読みは Claude のもので、決めるのは人（`ACPT-7`）。

### 1. 結線先

- `lint.sh` の末尾（`check-db-deps.sh` の後）。3 検査とも cargo が要り、CI の `check` ジョブは Rust の toolchain を入れないため、`check.sh` にはしない。
- `ci.yml`・ジョブの名前・required の登録は変えていない。
- `test-hooks-12.sh` の `lint.sh` の試験に 3 検査のスタブ（1・2 で失敗すると `lint.sh` も失敗）と、素の行の完全一致の試験を足した。

### 2. 基準

- base: `4d079ec7`。cargo 1.100.0・rustc 1.100.0・Python 3.14.4。

### 3. 実行の結果

- ローカルの `make lint`: 3 検査とも自己試験が通り、違反 0 件で `ok:` の行が出た。
- `make test-hooks`: `# passed: 2425, failed: 0`（終了コード 0）。`make check`: 終了コード 0。
- CI での結果: push 後に PR の `lint`・`test-hooks` ジョブを読んで追記する。今は未検証。
- 追記（6/6 で確認。記録時点の文は書き換えない）: #7108 の `make lint (rustfmt + clippy + crate-deps)` と `ci-complete` は `gh pr checks 7108` で pass。

### 4. 限界

- 今の木には openssl も JWT の crate も無く、`ssl-roots`・`jwt-backend` は対象 0 件で合格する。CI で通っても `DPOL-10`・`DPOL-11` を満たしたとは書かない（`ACPT-7`）。
- 検出力の対照（openssl を引く依存を足すと CI が落ちること）は #310。

### 5. 未決・人が決めること

- `check` でなく `lint` に載せること、並べる順番、ターゲット名（暫定）。

判定者・日付・結果: （空。人が記入する）

## 6/6 検出力の対照（#310）

`TASK-665` の最後の段。openssl を引く依存を足すと検査が失敗することを、使い捨ての clone で足して対照した。根拠は `DPOL-10`・`DPOL-11`。スクリプト・Makefile・CI は変えない。以下の読みは Claude のもので、決めるのは人（`ACPT-7`）。

### 1. 目的と範囲

- 3 検査（`ssl-roots`・`ssl-direct`・`jwt-backend`）が、実際に openssl を引く依存で違反（終了コード 1 と `violation:` の行）を返すことを示す。検査不能（2）や他の段の失敗とは区別する。
- 構成は repo の外の使い捨ての clone の中だけで作った。repo の `Cargo.toml`・`Cargo.lock` は変えていない。常設の試験にはしていない（crates.io が要るため）。
- 足した先は `crates/core` の `[dependencies]`（本番メンバー）。例外は L1（`[dev-dependencies]`）と L2（`crates/rp-stub`）。

### 2. 基準

- base: `5bd63d69`。cargo 1.100.0・rustc 1.100.0・Python 3.14.4。`PROD_FEATURES` は未設定。
- clone の祖先とホームに `.cargo/config*` は無かった。足した crate は `cargo add` で crates.io から取得（取得日 2026-12-19）。
- 作業後の repo 側: `git status --porcelain` は空（この記録の追加前）。`Cargo.lock` の blob は base と同じ。

### 3. 構成と結果

終了コードは `roots`／`direct`／`jwt` の順。lock の package 数は N0 が 208。

| 構成 | 足したもの（解決の版） | lock 数 | roots | direct | jwt | 違反の行（抜粋） |
|---|---|---|---|---|---|---|
| N0 | なし | 208 | 0 | 0 | 0 | なし |
| N1 | `hex 0.4.3`（lock に既にある crate） | 208 | 0 | 0 | 0 | なし |
| P1 | `openssl 0.10.83`（`openssl-sys 0.9.119`） | 214 | 1 | 1 | 1 | `openssl <- fandhe-auth-core (not-allowed)`・direct の 2 件・`W5 openssl` |
| P2 | `native-tls 0.2.18` | 226 | 1 | 0 | 1 | `openssl <- native-tls`・`openssl-sys <- native-tls`・`W5 native-tls` |
| P3 | `hyper-tls 0.6.0`（推移で `native-tls` → openssl） | 238 | 1 | 0 | 0 | `openssl <- native-tls`・`openssl-sys <- native-tls` |
| P4 | `josekit 0.11.1`（JWT の表にあり許可の外） | 225 | 1 | 0 | 1 | `openssl <- josekit`・W1・W2（openssl・openssl-sys）・W4 |
| L1 | `openssl 0.10.83` を `[dev-dependencies]` | 214 | 0 | 1 | 0 | direct のみ（`dev-dependencies openssl`） |
| L2 | `openssl 0.10.83` を `crates/rp-stub` | 214 | 0 | 0 | 0 | roots の scan C と direct の info の警告だけ（合否に入らない） |
| A1 | `webauthn-rs 0.6.3`（既定の feature） | 323 | 0 | 0 | 0 | なし（lock に openssl 系の項は入らなかった） |

- 全構成で 3 検査の自己試験（`selftest ok`）が通り、失敗した行は検査の違反（`FAIL:` と `violation:`）で、検査不能の 2 は出なかった。
- P3 は `jwt-backend` が 0。`hyper-tls` が表に無く、W5 は直接の依存だけを見るため。表に無い推移の依存は `ssl-roots` の逆依存の検査だけが捕らえる。
- A1 の版は計画の「0.5 系」でなく、`cargo add` が解決した 0.6.3。許可表の親（`webauthn-rs-core` 等）の外れは出ず、openssl の項も入らなかった。
- `make lint`（clone 内）:
  - N0: 終了コード 0。fmt・clippy・`crate-deps`・`openssl-vendored`・`lib-deps`・`db-deps`・3 検査が通った。
  - P1: 終了コード 2（make が子の失敗で返す値）。clippy は `openssl-sys` の build まで通り、最初に止まったのは `check-openssl-roots.sh`（`violation: openssl <- fandhe-auth-core`）。後ろの 2 検査は流れない。

### 4. CI への証拠の連なり（書き手の読み）

- 3 検査が違反で 1 を返すことは、この段で新たに見た。
- `lint.sh` が検査の 1・2 で失敗することは `test-hooks-12.sh` の試験（5/6）。
- CI の `lint` ジョブは `make lint` を流し、`ci-complete` は `needs` で `lint` を見る（`make ci-needs`）。陰性の CI 側は #7108 の `lint`・`ci-complete` が pass。
- 陽性の CI 側（実際に CI が赤くなること）は見ていない。未検証。わざと失敗させる push・PR は作っていない。

### 5. 限界

- L1（dev 依存）は `ssl-direct` だけが捕らえ、L2（試験専用メンバー）と別 workspace は合否に入らない。組込み先の最終バイナリは対象外。
- 名前の表に頼る発見的な検査で、人のレビュー（`TASK-83`）の代わりにならない。`DPOL-10`・`DPOL-11` を満たしたとは書かない（`ACPT-7`）。
- 版は取得日の解決の事実で、将来の版で同じ結果になる保証は無い。

### 6. 未決・人が決めること

- 実際の CI での陽性の確かめの要否。
- 対照を常設の検査にするか（ネットワークが要る。`TASK-680` 等）。
- L1・L2 を合否に入れるか。
- P3 のような表に無い推移の依存を `jwt-backend` が見ないことの扱い。

判定者・日付・結果: （空。人が記入する）
