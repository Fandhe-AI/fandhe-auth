# TASK-660 本番 crate の暗号関連の依存の記録

`TASK-660`（親 Issue #284）の記録の置き場。根拠は `DPOL-4`・`DPOL-47`（関連は `LIB-21`・`TASK-715`）。
1/4（Issue #285）の節を埋め、2/4〜4/4 は見出しだけ置く。
（→ 2026-12-19 追記: 2/4・3/4 の節を埋めた。上の文は記録した時点のもので、書き換えない）
（→ 2026-12-19 追記: 4/4 の節を埋めた。上の文は記録した時点のもので、書き換えない）

この文書は実行したコマンドと出力の事実だけを書く。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。

## 1/4 本番 crate の暗号関連の直接依存を一覧にする（#285）

### 1. 目的と範囲

- 署名・検証・乱数・ハッシュ（パスワードハッシュを含む）・WebAuthn の検証に使う直接依存を、本番の crate ごとに一覧にする。
  区分には「その他の暗号に関わる処理（定数時間の比較など）」を足した。
- 「本番 crate」の範囲は書き手の読みで、人が確かめる。
  - 対象: `core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend` の 6 crate。`scripts/check-crypto-primitives.sh` の本番メンバーの分類と同じ。
  - うち本体は `core`・`secret`・`db-tests`・`client` の 4 crate（`LIB-1`・`LIB-14`）。`plugin-oidc` は同梱の Plugin、`backend` は暫定の置き場（`D-2026-11-20-1`）。
  - 参考として別に数える: 試験専用・組込み先寄りのメンバー（`rp-stub`・`console-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`・`minimal-host`・`adapter-pg`）。
- 出力中の絶対パスは `<repo>` に置き換えた。

### 2. 基準

- 実行時の base: `origin/main` の `6de52936`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`。この実行環境では submodule を取得しておらず、spec 本文は読んでいない。ID は公開の規約・記録での使われ方に拠る）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 測り方

| コマンド | 終了コード | 出力の要点 |
|---|---|---|
| `cargo metadata --format-version 1 --locked`（`dependencies[]` の `name`・`kind`・`optional`・`source`・`req`・`features`・`uses_default_features` を jq で集計） | 0 | 次節の表の元データ |
| `cargo tree --locked -p fandhe-auth-<名前> -e normal,build --depth 1 --target all`（本番 6 crate） | 0 | 次節の normal の列 |
| `cargo tree --locked -p fandhe-auth-<名前> -e dev --depth 1 --target all`（本番 6 crate） | 0 | 次節の dev の列 |
| `cargo tree --locked -p fandhe-auth-<名前> -e normal,build --target all --prefix none`（推移を含む。本番 6 crate） | 0 | 推移の木に現れる暗号の名前は `subtle` だけ（`psl`・`psl-types` は暗号に関わらない） |
| `cargo tree --locked -p fandhe-auth-core -e features,normal --depth 1 --target all` | 0 | `psl`・`subtle`・`fandhe-auth-secret` の `default`。feature の広がりは無い |
| `cargo tree --locked --workspace -e normal,build[,dev] --target all -i <名前>`（`subtle`・`ring`・`aws-lc-rs`・`jsonwebtoken`・`rand`・`rand_core`・`getrandom@0.2.17`・`getrandom@0.4.3`・`sha2`・`hmac`） | 0 | 次の逆引きの結果の表 |
| 同上（`argon2`・`webauthn-rs`・`openssl`・`rsa`） | 101 | `package ID specification ... did not match any packages`（lock に無い名前の期待した未解決。根拠は次行） |
| `grep -c '^name = "<名前>"' Cargo.lock` | 名前ごとに下の注 | 件数は結果 3 の表 |
| `grep -c '^name = ' Cargo.lock` | 0 | `208` |

`cargo tree -i` は一致が無いと非 0 で終わり、normal,build だけで一致が無いと `warning: nothing to print.` で終わるため、合否は終了コードだけで決めず出力で確かめる（`.claude/rules/dependency-policy.md`）。
`grep -c` は一致 0 件で終了コード 1 を返す（標準出力は `0`）。

### 4. 結果 1: 本番 6 crate の直接依存の全件

| crate | 本体か | kind | 依存名 | 版の要求 | feature | 暗号に関わるか | 区分 |
|---|---|---|---|---|---|---|---|
| `core` | 本体 | normal | `fandhe-auth-secret`（path） | `*` | 既定 | 関わる（自前の秘密値の型） | - |
| `core` | 本体 | normal | `subtle` | `^2.6.1` | 既定なし | 関わる | その他（定数時間の比較） |
| `core` | 本体 | normal | `psl` | `^2.1.278` | 既定なし | 関わらない | - |
| `core` | 本体 | dev | `ring` | `^0.17.14` | 既定なし | 関わる（試験専用） | 参考（試験専用。`crates/core/Cargo.toml` のコメントによる用途は、RFC 9449 の既知解を SHA-256・ES256 で流す試験） |
| `secret` | 本体 | normal（optional） | `serde` | `^1.0.230` | `alloc`、既定なし | 関わらない | - |
| `secret` | 本体 | dev | `serde_json`・`fandhe-auth-secret`（`serde` feature） | `^1.0.157`・`*` | 既定 | 関わらない | - |
| `db-tests` | 本体 | normal | `fandhe-auth-core`・`fandhe-auth-secret`（path） | `*` | 既定 | 外部 crate の直接依存は 0 | - |
| `client` | 本体 | - | なし | - | - | 直接依存 0 | - |
| `plugin-oidc` | 同梱 Plugin | normal | `fandhe-auth-core`・`fandhe-auth-secret`（path） | `*` | 既定 | 外部 crate の直接依存は 0 | - |
| `plugin-oidc` | 同梱 Plugin | dev | `ring` | `^0.17.14` | 既定なし | 関わる（試験専用） | 参考（試験専用。`crates/plugin-oidc/Cargo.toml` のコメントによる用途は、ES256 の署名・検証の試験） |
| `backend` | 暫定の置き場 | - | なし | - | - | 直接依存 0 | - |

件数（`cargo metadata` の `dependencies[]`）: `core` 4（normal 3・dev 1）、`secret` 3（normal 1・dev 2）、`db-tests` 2、`client` 0、`plugin-oidc` 3（normal 2・dev 1）、`backend` 0。
`db-tests`・`client`・`backend` の dev に直接依存は無い（`cargo tree -e dev` の出力が根の 1 行のみ）。
`secret` の `serde` は optional で、既定の feature では木に現れない。

### 5. 結果 2: 区分ごとの一覧

| 区分 | 本番の直接依存（実測） | 状態 | 規約にある実装の方針 | 根拠 ID |
|---|---|---|---|---|
| 署名 | 0 件 | 直接の依存 0（未導入） | JWT の署名・検証は `aws-lc-rs` か `ring`（選定は人が決める） | `SIGN-1`・`DPOL-10`・`DPOL-11`・`DPOL-17` |
| 検証（署名の検証） | 0 件 | 同上 | 同上 | 同上 |
| 乱数 | 0 件 | 直接の依存 0（未導入） | 規約に crate の指定は無い | `HOST-2`・`HOST-22` |
| ハッシュ（パスワードハッシュを含む） | 0 件 | 直接の依存 0（未導入） | 規約に crate の指定は無い | `SECR-4`・`SECR-8`・`SECR-34` |
| WebAuthn の検証 | 0 件 | 直接の依存 0（未導入） | `webauthn-rs` 0.5.5（版の記録） | `PKEY-4` |
| その他（定数時間の比較） | 1 件: `core` の normal の `subtle` | 導入済み | - | `AMTH-17` |

（→ 2026-12-31 追記: この記録の「未導入」（上の表と後ろの表）は記録した時点のもので、書き換えない。`webauthn-rs` 0.5.5 は試験専用の `minimal-host` の dev 依存に入った。本番の依存には入っていない。詳細は、接頭辞 `task-191-` を付けた `webauthn-test-dep.md`）

### 6. 結果 3（参考）: 本番の外のメンバーと lock の逆依存

試験専用・組込み先寄りのメンバーの暗号に関わる直接依存:

| crate | kind | 依存名 |
|---|---|---|
| `adapter-pg` | normal | `ring`（`sqlx` 経由で `sha2`・`hmac`・`rand`・`getrandom` も木に入る） |
| `rp-stub` | normal | `ring` |
| `it-harness`・`load-harness` | dev | `ring` |
| `trial-deps` | dev | `jsonwebtoken`（`aws_lc_rs`・`use_pem`）・`aws-lc-rs`・`pem`（推移で `proptest` が `rand` 系を引く） |

`cargo tree -i` の逆引きの根（normal,build）:

| 名前 | 根に現れる本番の crate | 根に現れる本番以外の crate |
|---|---|---|
| `subtle` | `core`（とその利用側の `db-tests`・`plugin-oidc`） | `adapter-pg`（経由） |
| `ring` | なし | `adapter-pg`・`rp-stub`（`it-harness`・`load-harness` は経由） |
| `rand`・`rand_core`・`sha2`・`hmac`・`getrandom` | なし | `adapter-pg` の木（`sqlx` 経由） |
| `aws-lc-rs`・`jsonwebtoken` | 一致なし（`nothing to print`、終了コード 0） | dev を含めると `trial-deps` |

`ring` は dev を含めると本番の `core`・`plugin-oidc` も根になる（試験専用）。

lock にある名前の件数（`grep -c`）: `subtle` 1・`ring` 1・`aws-lc-rs` 1・`jsonwebtoken` 1・`pem` 1・`rand` 1・`rand_core` 1・`getrandom` 2・`sha2` 1・`hmac` 1・`psl` 1・`argon2` 0・`webauthn-rs` 0・`openssl` 0・`rsa` 0。総数 208。
`openssl`・`rsa` は lock に 0 件で、本番の依存の木にも無い（`DPOL-18`。判定は人が行う）。

### 7. `TASK-715` の 1/4 との差

- 区分が違う。`TASK-715` は署名・検証・乱数・WebAuthn・TOTP の 5 区分で、本記録は ハッシュ（パスワードハッシュを含む）と定数時間の比較を含み、TOTP を含まない。
- 基準が進んでいる。`core` に通常の依存として `subtle`（`AMTH-17`）と `psl` が入った。`TASK-715` の記録の時点では本体 4 crate の直接依存は 0 件だった。
- `core`・`plugin-oidc` に dev 依存の `ring` が入った（`TASK-715` の記録の時点では本体の dev は 0 件）。
- lock の総数は 69 から 208 になった。

### 8. 未決・人が決めること

- 「本番 crate」の範囲の読み（6 crate か、本体 4 crate か）。試験専用・組込み先寄りのメンバーを対象にするか。
- 署名の実装の選定（`DPOL-10`・`DPOL-11`）。
- WebAuthn の検証を置く crate。
- パスワードハッシュの crate（使う場面が本体にあるかを含む）。
- `core`・`plugin-oidc` の dev の `ring` を本番の依存の一覧に含めるか。

### 9. 判定

判定者: （空）／日付: （空）／結果: （空）

## 2/4 自前の暗号の走査の仕組み（#286）

### 1. 目的と範囲

- `DPOL-47` が走査を求める 5 区分（ハッシュ・署名・鍵導出・乱数生成・楕円曲線演算）で、暗号プリミティブの自前の実装を見つける走査と、その検出力を示す対照を整える。
- 走査器は新設せず、既存の `scripts/check-crypto-primitives.sh`（`make crypto-scan`。`TASK-715` 3/4・`LIB-21`・`DPOL-4` と同じ操作）を使う。規則（C1〜C5・N1・N2）と合否の範囲は変えていない。
- 合否の対象は本番 6 crate（1/4 と同じ範囲）。試験専用のメンバーは参考の警告で、合否に数えない（#6207 のとおり今のまま）。
- 変更は自己試験の対照 S27〜S36 の追加だけ（陽性 S27〜S33、陰性 S35・S36、既存 crate に任せた形の S34）。

### 2. 基準

- 実行時の base: `origin/main` の `5ac98fd4`。
- spec の pin は 1/4 と同じ。この実行環境では submodule を取得しておらず、spec 本文は読んでいない。
- ツールの版: GNU bash 5.3.9、ugrep 7.8.4（`grep`）。

### 3. 測り方

| コマンド | 終了コード | 出力の要点 |
|---|---|---|
| `scripts/check-crypto-primitives.sh`（対照の追加後） | 0 | `selftest ok`、C1〜C5 は各 0、`violations 0` |
| 陽性対照 S27 の定数を崩して実行（コミットしない） | 1 | `FAIL selftest S27: C1 not detected` |
| 本番 crate の下に未追跡の probe を置いて `make crypto-scan`（消した） | 1 | C1: 2・C4: 3・`violations 5` |
| 試験専用 crate の下に同じ probe を置いて `make crypto-scan`（消した） | 0 | C1〜C5 は各 0、試験専用の警告が 21 から 26 に増えた |

### 4. 結果

区分・規則・対照の対応:

| 区分 | 合否の規則 | 陽性の対照 |
|---|---|---|
| ハッシュ | C1（SHA-1/2・MD5 の初期値と定数）、C4 `Digest`、C5 | S1・S6・S11・S5・S27（MD5/SHA-1 の初期値）・S28（`Digest`） |
| 署名 | C4 `Signer`・`Verifier` | S16・S17 |
| 鍵導出 | C4 `PasswordHasher`・`Mac`、C1 の Salsa の定数 | S18・S29（`Mac`）・S30（Salsa の定数） |
| 乱数生成 | C4 `RngCore`・`CryptoRng`・`SeedableRng`、C1 の黄金比の定数 | S4・S15・S31（`SeedableRng`）・S32（黄金比の定数） |
| 楕円曲線演算 | C1 の P-256 の素数の断片、C2（asm） | S2・S13・S14 ほか（asm）・S33（P-256 の素数の断片） |

陰性: S34（`ring`・`subtle` を使う既存 crate に任せた形が 0 件）・S35（暗号の定数でない 16 進）・S36（`for` の後ろに暗号の trait の名前があるだけの形）。
今の main の走査（本番の合否）: C1〜C5 は各 0、N1（本番・参考）15、N2 0、試験専用の警告 21。走査したファイルは本番 461・試験専用 277。`violations 0`。

### 5. 限界

走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない。次は規則で拾えず、規則は足していない。

- 既存の HMAC の上に書いた PBKDF2・HKDF のループ。
- shift と XOR だけの乱数（xorshift 系）。
- 手書きの定数時間の比較。
- P-256 以外の曲線の定数（P-384・Curve25519 の素数など）が定数の表に無いこと。
- `u128` の乗算による体の演算。
- 名前を変えた実装・10 進の定数・マクロで生成したコード・複数行にまたがる `impl`・`*.rs` 以外の取り込み。

### 6. 未決・人が決めること

- 規則の集合が十分か（`TASK-715` から続く未決。規則を変える前に利用者に伺う）。
- 上の限界の区分を規則に足すか。
- 試験専用の crate を合否に含めるか（#6207 で今のまま）。

### 7. 判定

判定者: （空）／日付: （空）／結果: （空）

## 3/4 走査の CI への搭載（#287）

### 1. 目的と範囲

- 自前の暗号の実装が 0 件であることを CI で確かめられる状態を確かめ、記録する（`DPOL-4`・`DPOL-47`）。
- 走査の新設・CI の変更はしていない。`TASK-715` 4/4（#5170）で結線済みの経路を確かめるだけで、`ci.yml`・`scripts/`・`Makefile` は変えていない。
- 合否の対象は本番 6 crate（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`）。試験専用のメンバーは参考の警告で、合否に数えない（#6207 のとおり今のまま）。

### 2. 基準

- 実行時の base: `origin/main` の `497386ac`（2/4 の対照 S27〜S36 を含む）。
- spec の pin: この実行環境では submodule を取得しておらず、spec 本文は読んでいない。
- ツールの版: GNU bash 5.3.9、ugrep 7.8.4（`grep`）。

### 3. 結線の内容

結線の詳細は `task-715-crypto-deps.md` の 4/4 の節を参照し、ここでは繰り返さない。base で確かめた連鎖は次のとおり。

- `.github/workflows/ci.yml` の `on:` は `pull_request`（opened・synchronize・reopened）と `push`（main）で、paths の絞り込みは無い。
- `check` ジョブ（`name` は `make check (editorconfig-checker + shellcheck)`）に `if:` は無く、`make check` を呼ぶ。`ci-complete` の `needs` に `check` がある。
- `Makefile` の `check` は `scripts/check.sh` を呼び、その中の `crypto-scan (scripts/check-crypto-primitives.sh)` の段が引数なしで走査器を呼ぶ。`|| true`・条件分岐・環境変数・引数による外す道は無い。
- 走査器は実行のたびに自己試験を先に流す。終了コードは 0 が合格、1 が違反か自己試験の失敗、2 が検査不能。

### 4. 測り方

| コマンド | 終了コード | 出力の要点 |
|---|---|---|
| `make check` | 0 | `selftest ok`、C1〜C5 は各 0、`scanned: production files 461, test-only files 277; violations 0` |
| `make crypto-scan` | 0 | 同上（`violations 0`） |
| 本番 crate の下に未追跡の probe（C1 の定数 1 つ）を置いて `make check`（消した。コミットしない） | 2（make の失敗） | C1: 1、`production files 462 ... violations 1` |
| probe を消して `git status --porcelain` | 空 | 作業ツリーは元に戻った |
| probe を消した後の `make check` | 0 | `production files 461 ... violations 0` |
| CI の実行（run 50450404045。`pull_request`、head `c3cc2ecc`。#7096 の PR で 2/4 の対照を含む）の `check` ジョブのログ | success | `crypto-scan (scripts/check-crypto-primitives.sh)` の段、`selftest ok`、C1〜C5 は各 0、`production files 461, test-only files 277; violations 0` |

故意に赤くする PR は作っていない。入口の陽性はローカルの `make check`（CI が呼ぶのと同じ入口）で確かめた。

### 5. 結果

- 合否の範囲の検出は C1〜C5 が各 0 件、`violations 0`。走査したファイルは本番 461・試験専用 277。
- 参考の警告は N1（本番）15、N2 0、試験専用 21。評価はしていない。
- 走査は CI の `check` ジョブで実行され、上の実行で成功した。

### 6. 限界

- 走査は発見的で、人のレビュー（`TASK-83`）の代わりにならず（`CG-2`）、`DPOL-47` を確定にしない（`ACPT-7`）。規則の限界は 2/4 の 5 のとおり。
- 合否は本番 6 crate だけ。
- CI は PR の head のスクリプトを走らせるため、PR 自身が走査を書き換えうる。差分は PR 前の監査とレビューで見る（`task-715-crypto-deps.md` の 4/4 の扱いのとおり）。
- 定期の実行（`scheduled.yml`）に `make check` は無い（事実のみ。この記録では足さない）。

### 7. 未決・人が決めること

新しい未決は無い。2/4 の 6 から持ち越す項（規則の集合が十分か・試験専用の crate を合否に含めるか〔#6207〕）はそのまま。

### 8. 判定

判定者: （空）／日付: （空）／結果: （空）

## 4/4 PoC の結果との比較（#288）

### 1. 目的と範囲

- `TASK-660` は、PoC のワークスペースでの確かめ（自前の暗号 0 件。`DPOL-4`）の結果を比較の基準にし、本番の側（`DPOL-47`）の結果と並べて記録する。
- 本番の側は 1/4〜3/4 と同じ 6 crate（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`）。試験専用のメンバーは合否に数えない（#6207 のとおり今のまま）。
- この実行環境では spec（`docs/spec`）に届かなかったため、PoC の側は測っていない。PoC の側の値は ID（`DPOL-4`）で引くだけにし、記憶や他の記録から値を埋めていない。

### 2. 基準

- 実行時の base: `origin/main` の `2db604a7`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`）。この worktree では `docs/spec` は空で、隔離の規則により worktree の外の git（spec の git）も読めなかった。spec 本文・`03-poc` は読んでいない。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)。

### 3. 測り方

| コマンド | 終了コード | 出力の要点 |
|---|---|---|
| `cargo metadata --format-version 1 --locked`（本番 6 crate の `dependencies[]` を jq で集計） | 0 | `core` 4・`secret` 3・`db-tests` 2・`plugin-oidc` 3・`client` 0・`backend` 0。名前・kind とも 1/4 の表と同じ |
| `make crypto-scan` | 0 | `selftest ok`、C1〜C5 は各 0、N1（本番）15・N2 0・試験専用の警告 21、`scanned: production files 461, test-only files 277; violations 0` |
| `grep -c '^name = "<名前>"' Cargo.lock` | 名前ごと | 下の結果 2 の表。`aes-gcm`・`totp-rs`・`p256`・`ed25519-dalek`・`webauthn-rs`・`argon2`・`openssl`・`rsa` は 0 件（`grep -c` は 0 件で終了コード 1） |
| `grep -c '^name = ' Cargo.lock` | 0 | `208`（1/4 と同じ） |

PoC の側（`03-poc` の `Cargo.toml` の集計、今の C1〜C5 の規則の `03-poc` への適用、自作と書かれた部品の確認）は、spec に届かないため実行していない。

### 4. 結果 1: 自前の暗号の件数

| 側 | 値 | 根拠 |
|---|---|---|
| PoC | 未検証（この環境では測っていない）。値は `DPOL-4` の記録を ID で引く | `DPOL-4`（確定の範囲は PoC のワークスペースに限る） |
| 本番 6 crate | C1〜C5 各 0、`violations 0` | 上の `make crypto-scan` |

両者を同じ測り方で比べたものではない。本番の側は `scripts/check-crypto-primitives.sh` の規則（C1〜C5）の結果で、PoC の側の測り方はこの環境では確かめられていない。

### 5. 結果 2: 任せた crate の本番の側（1/4・手順 A の再測定）

| 区分 | 本番の直接依存 | 状態 |
|---|---|---|
| 署名・検証 | 0 件 | 測れない（未導入）。0 件と同じ意味に扱わない |
| 乱数 | 0 件 | 測れない（未導入） |
| ハッシュ（パスワードハッシュを含む） | 0 件 | 測れない（未導入） |
| WebAuthn の検証 | 0 件 | 測れない（未導入） |
| その他（定数時間の比較） | 1 件: `core` の normal の `subtle` | 導入済み |

`core`・`plugin-oidc` の dev に `ring`（試験専用）。lock の件数: `subtle` 1・`ring` 1・`aws-lc-rs` 1・`jsonwebtoken` 1・`sha2` 1・`rand` 1・`hmac` 1・`getrandom` 2。`aes-gcm`・`totp-rs`・`p256`・`ed25519-dalek`・`webauthn-rs`・`argon2`・`openssl`・`rsa` は 0 件。
PoC の側で任せた crate の区分ごとの一覧は、未検証のため並べていない。

### 6. 限界

- 走査は発見的で、人のレビュー（`TASK-83`）の代わりにならず（`CG-2`）、`DPOL-47` を確定にしない（`ACPT-7`）。規則の限界は 2/4 の 5 のとおり。
- 本番は署名・WebAuthn・ハッシュ・乱数が未導入で、0 件は導入前の 0 件である。
- この比較は PoC の側が未検証で、比較としては本番の側の再測定にとどまる。PoC の側の値と測り方は spec に届く環境で測る必要がある。
- 本番の側は 1/4〜3/4 から変化が無い（直接依存・lock の総数 208・走査の件数とも同じ）。

### 7. 未決・人が決めること

- PoC の側の測定（`03-poc` の依存の集計と、基準の範囲を全 `03-poc` か `DPOL-4` の根拠の PoC-5 のどちらに取るか）を、spec に届く環境で行うか。
- PoC で自作と書かれた部品がある場合の扱い（暗号プリミティブの自作かプロトコル層かの判定は人が行う）。
- `DPOL-4` の 0 件の測り方の記録が spec にあるかの確認と、無い場合に足すか（spec の変更は利用者の指示を待つ）。
- 親 #284 の成果物がそろったかの判定。

### 8. 判定

判定者: （空）／日付: （空）／結果: （空）
