# TASK-715 暗号の基本処理の検査の記録

2026-12-05 追記: `host-stub`（`fandhe-auth-host-stub`）は `rp-stub`（`fandhe-auth-rp-stub`）へ名前替えした（利用者の回答）。以下の記録中の名前は、この追記の文を含め、2026-12-09 に中立の名前（`host-stub` など）へ置き換えた。記録中の出力・パスの名前は記録した時点の実在の名前ではない。結果・判定・数値は変えていない。

`TASK-715`（親 Issue #5166）の記録の置き場。根拠は `LIB-21`（`DPOL-4`・`DPOL-47` を緩めない）。
1/4（Issue #5167）・2/4（Issue #5168）の節を埋め、3/4〜4/4 は見出しだけ置く。

この文書は実行したコマンドと出力の事実だけを書く。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない（確認の材料集めは 2/4 の範囲で、判定は人が行う）。判定の欄は空けてある。spec の本文は転記せず ID で引く。
（→ 2026-12-12 追記: 利用者の判定を 4 つの判定の節と 2/4 の表に書いた。検証の記録は 2/4 の 6e。上の文は記録した時点のもので、書き換えない）

## 1/4 本体の直接の依存から暗号に関わる部品を洗い出す（#5167）

### 1. 目的と範囲

- 署名・検証・乱数・WebAuthn・TOTP の 5 区分について、本体の直接の依存と用途の一覧を作る（根拠 `LIB-21`）。
- 「本体」の範囲は書き手の読みで、人が確かめる。
  - 対象: `core`・`secret`・`db-tests`・`client`（`LIB-1`・`LIB-14`。段階は〔提案〕）。
  - 参考として別に数える: `plugin-oidc`（同梱の Plugin。`PLG-26`）、`backend`（暫定の置き場。`D-2026-11-20-1`）、
    試験専用の `host-stub`・`console-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`。
- 出力中の絶対パスは `<repo>` に置き換えた。

### 2. 基準

- 実行時の base: `origin/main` の `c040dbe`。
- spec の pin: `9055ba79d71afdcaefc8c4ee0ae98324a3f4ba3b`（`docs/spec`）。
- ツールの版: cargo 1.99.1 (5f94df478 2026-08-27)、rustc 1.99.1 (58cf8f9c3 2026-10-13)。

### 3. 測り方

1. `cargo metadata --format-version 1 --locked` の `packages[]` から、workspace メンバーごとに `dependencies[]` の `name`・`kind`・`source`（path か registry か）を集めた。
2. `cargo tree --locked -p fandhe-auth-<名前> -e normal,build --depth 1 --target all`（本体の 4 crate）。dev は `-e dev` で別に見た。
3. `cargo tree --locked --workspace -e normal,build,dev --target all -i <名前>`（lock にある暗号に関わる名前の逆依存。`getrandom` は版が 2 つあり `@0.2.17`・`@0.4.3` で指定した）。

実行した各コマンドの終了コードと出力の抜粋（空の結果と実行失敗を区別するため、終了コードを併記する。パスは `<repo>` に置換）:

| コマンド | 終了コード | 出力の抜粋 |
|---|---|---|
| `cargo metadata --format-version 1 --locked` | 0 | `core`・`secret`・`db-tests`・`client` の `dependencies[]` の件数はいずれも 0 |
| `cargo tree --locked -p fandhe-auth-<名前> -e normal,build --depth 1 --target all`（4 crate それぞれ） | 0 | `fandhe-auth-<名前> v0.0.0 (<repo>/crates/<名前>)` の 1 行のみ |
| `cargo tree --locked -p fandhe-auth-<名前> -e dev --depth 1 --target all`（4 crate それぞれ） | 0 | 同上の 1 行のみ |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i ring` | 0 | `ring v0.17.14` ← `fandhe-auth-host-stub` ← `fandhe-auth-it-harness` ← `fandhe-auth-load-harness`（`load-harness` が `it-harness` に dev 依存する）。`load-harness` は `host-stub` にも dev で直接依存（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i untrusted` | 0 | `untrusted v0.9.0` ← `ring v0.17.14` ← `fandhe-auth-host-stub` ← `it-harness`・`load-harness`（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i rand` | 0 | `rand v0.10.4` ← `proptest v1.12.0` ← `fandhe-auth-trial-deps`（dev）（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i rand_core` | 0 | `rand_core v0.10.1` ← `chacha20`・`getrandom v0.4.3`・`rand`・`rand_xorshift`（`getrandom v0.4.3` の依存元は `rand` で、`rand` ← `proptest`。`chacha20`・`rand_xorshift` は `proptest` が直接引く）← `proptest v1.12.0` ← `trial-deps`（dev）（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i rand_xorshift` | 0 | `rand_xorshift v0.5.0` ← `proptest v1.12.0` ← `trial-deps`（dev）（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i chacha20` | 0 | `chacha20 v0.10.2` ← `proptest v1.12.0` ← `trial-deps`（dev）（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i getrandom@0.2.17` | 0 | `getrandom v0.2.17` ← `ring v0.17.14` ← `host-stub` ← `it-harness`・`load-harness`（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i getrandom@0.4.3` | 0 | `getrandom v0.4.3` ← `rand v0.10.4` ← `proptest v1.12.0` ← `trial-deps`（dev）（`←` は依存先から依存元へ向かう逆引きの経路。根は 1 行目から最後の行） |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i openssl`（lock に無い名前） | 101 | ``error: package ID specification `openssl` did not match any packages``（期待した未解決エラー。lock に一致が無いことの根拠は次行の grep の標準出力と終了コードに置く） |
| `grep -c '^name = "<名前>"' Cargo.lock`（`openssl`・`rsa`・`webauthn-rs`・`aws-lc-rs`・`jsonwebtoken` を 1 名ずつ） | 1（5 名とも） | 標準出力は `0`（一致 0 件。grep は一致 0 件で終了コード 1 を返す） |
| `grep -c '^name = ' Cargo.lock` | 0 | `69` |

`cargo tree -i` は一致が無いと非 0 で終わるため、合否は終了コードだけで決めず出力で確かめる（`.claude/rules/dependency-policy.md`）。

### 4. 結果 1: 本体の直接の依存

| crate | normal | build | dev | 暗号に関わる直接の依存 |
|---|---|---|---|---|
| `fandhe-auth-core` | 0 | 0 | 0 | 0 件 |
| `fandhe-auth-secret` | 0 | 0 | 0 | 0 件 |
| `fandhe-auth-db-tests` | 0 | 0 | 0 | 0 件 |
| `fandhe-auth-client` | 0 | 0 | 0 | 0 件 |

`cargo metadata` の `dependencies[]` は 4 crate とも空。`cargo tree` も 4 crate とも本体の 1 行のみ（normal・build・dev）。

参考（本体に含めない crate の直接の依存。`cargo metadata` の出力）:

| crate | 外部（registry）の直接の依存 |
|---|---|
| `fandhe-auth-plugin-oidc`・`fandhe-auth-backend` | なし |
| `fandhe-auth-console-stub`・`fandhe-auth-e2e-harness` | `serde_json` |
| `fandhe-auth-host-stub` | `base64`・`ring`・`serde_json` |
| `fandhe-auth-it-harness`・`fandhe-auth-load-harness` | なし（path と dev の path のみ） |
| `fandhe-auth-trial-deps` | `metrics`・`tracing`（dev: `proptest`・`syn`・`tracing-subscriber`） |

### 5. 結果 2: 5 区分の一覧

「実測」は結果 1 の値（全区分 0 件）。「決まっている・候補」は公開の規約に書かれた範囲で、導入の決定ではない。
検証済みかの確認の欄は 2/4（#5168）で記入する。

| 区分 | 本体での用途 | 実測 | 決まっている・候補の実装 | 状態 | 根拠 ID | 検証済みかの確認 |
|---|---|---|---|---|---|---|
| 署名 | 自社発行の ID トークン・アクセストークン・Logout Token の署名 | 0 件 | `aws-lc-rs` または `ring`。`jsonwebtoken` を使うなら `aws_lc_rs` の feature だけ。どれにするかは未定 | 未導入 | `SIGN-1`・`SIGN-2`・`SIGN-8`・`DPOL-10`・`DPOL-11`・`DPOL-17`・`D-2026-10-16-4` | （空） |
| 検証 | JWT の検証（`client` の自前の薄い検証部。`rsa` を入れない） | 0 件 | 署名の検証そのものは署名と同じ既存の crate に任せる | 未導入 | `DPOL-18`・`DPOL-21`・`SIGN-6`・`SIGN-9`・`SIGN-10`・`SIGN-17` | （空） |
| 乱数 | state・nonce・PKCE・認可コード・TOTP の秘密などの生成 | 0 件 | 本体は乱数の crate を直接持たず、組込み先の口（仮称 `Rng`）で受ける | 直接の依存 0 が設計どおり | `HOST-2`・`HOST-22`・`AMTH-2` | （空） |
| WebAuthn | passkey の登録・認証の検証 | 0 件 | `webauthn-rs`（0.5.5 は PoC で既定 options を実測した版で、本番の導入候補として選定した版ではない。版は `dependency-policy.md`・`PKEY-4` に従い別に決める）。`openssl` を引く根は `webauthn-rs` 系に限る。置く crate は未定 | 未導入 | `PKEY-4`・`DPOL-10`・`DPOL-11` | （空） |
| TOTP | RFC 6238 の検証（定数時間の比較） | 0 件 | 検証済みの既存実装を使い自作しない。本番の crate は未定（`TASK-762`。評価は `PoC-18`） | 未導入 | `AMTH-2`・`AMTH-3`・`DPOL-47` | （空） |

（→ 2026-12-12 追記: 上の表の「検証済みかの確認」の列の答えは、2/4 の 5 の表と 8 の判定に書いた。表は記録した時点のもので、書き換えない）

（→ 2026-12-31 追記: `webauthn-rs` 0.5.5 は試験専用の `minimal-host` の dev 依存に入り、`Cargo.lock` に収録された。本体の 4 crate には未導入のままで、本番の導入の決定ではない。この記録の「未導入」「lock に無い」は記録した時点のもので、書き換えない。詳細は、接頭辞 `task-191-` を付けた `webauthn-test-dep.md`）

補足（`LIB-21` が挙げる他の基本処理）:

- ハッシュ・HMAC の保存の形の根拠は `SECR-4`・`SECR-8`・`SECR-34`。直接の依存は 0 件。
- XML 署名は SAML の Plugin（段階 2。`Q-2026-10-30-3`）側で、本体の外。

### 6. 結果 3: lock にあり本体の外にある暗号に関わる crate

`Cargo.lock`（69 crate）に `ring`・`untrusted`・`rand`・`rand_core`・`rand_xorshift`・`chacha20`・`getrandom`（0.2.17・0.4.3）がある。
`openssl`・`rsa`・`webauthn-rs`・`aws-lc-rs`・`jsonwebtoken` は lock に無い（上の `grep -c '^name = "<名前>"' Cargo.lock` が 5 名とも `0` で終了コード 1）。
`cargo tree -i`（normal,build,dev）の逆依存の根は次のとおりで、段階 1 の本体の 4 crate は根にも経路にも現れない。

| 名前 | 根 |
|---|---|
| `ring`（依存先に `untrusted`・`getrandom 0.2.17` を持つ） | 1/4 の記録時点（基準 `c040dbe`）: `ring` の直接の依存元は `host-stub`（normal）で、そこから各ハーネスへ経路が続く（`host-stub` ← `it-harness` ← `load-harness`、`host-stub` ← `load-harness`）。`untrusted`・`getrandom 0.2.17` は `ring` の依存先で、同じ経路で依存元へ至る。2/4 の基準（`2d38a7e`）以降は `it-harness` が `ring` に dev で直接依存する辺も加わった（2/4 の結果 1 を参照） |
| `rand`・`rand_core`・`chacha20`・`rand_xorshift`・`getrandom 0.4.3` | `trial-deps` の dev 依存 `proptest` |

試験専用の crate の暗号の扱いを検査の対象にするかは本タスクの範囲外で、人が決める。

### 7. 未決・人が決めること

- 「本体」の範囲の読み（結果 1・2 の対象）。
- 署名の実装（`aws-lc-rs` か `ring` か、`jsonwebtoken` の採否）。
- WebAuthn を置く crate。
- TOTP の crate（`TASK-762`）。
- 試験専用の crate を検査の対象に含めるか。

### 8. 判定

判定者: 利用者。日付: 2026-12-12。この節を名指しした問いに、利用者が「満たす」を選んだもので、記入は Claude が代わりに行った（#5166）。

- 記録の時点の受入基準を満たす。本体の暗号に関わる外部の依存は 0 件で、`c32e611` でも 0 件である（2/4 の 6e）。

## 2/4 各部品が検証済みの既存実装かの確認（#5168）

### 1. 目的と範囲

- 受入基準は 3 点: (a) 一覧の各部品に出所の記録がある、(b) 出所や検証の記録を確かめられない部品が一覧になっている、(c) 「検証済みか」の判定は人が行う段として分けてある（`ACPT-7`）。根拠は `LIB-21`・`DPOL-4`・`DPOL-47`。
- 本節は 1/4 の結果 2・3 の「検証済みかの確認」欄に対応する節。1/4 の節は記録した時点の事実として書き換えず、その欄も空のまま残す。
- 「検証済み」の基準は spec に数で測れる形では定まっていない（`DPOL-47` は「保守されている既存 crate」と書く）。新しい crate を足すときの観点は K11（`D-2026-11-20-14` の (4)(d)）、版の選び方は `D-2026-11-21-2`。本節は基準を決めず、観点に沿った事実を集めるだけにとどめる。基準そのものは未定（人が決める）。
- 本体の 4 crate の直接の依存は 0 件（1/4）。確かめる対象は「lock にあり本体の外から引かれる暗号の crate（参考）」と「5 区分の候補（未導入）」の 2 種類になる。
- 出力中の絶対パスは `<repo>` に置き換え、registry cache のパスは書かない。

### 2. 基準

- 実行時の base: `origin/main` の `2d38a7e`。
- spec の pin: `2f25a1f54ceefe8c2a10b2b9834364b3828bfa0d`（`docs/spec`。この時点の `origin/main` が指す値）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)、cargo-audit 0.22.2、cargo-deny 0.19.8（1/4 の記録時は cargo・rustc 1.99.1）。
- advisory DB: 取得後の commit `f291af9b1cc0d21dfcea1709d6b037963cef262b`（commit 日時 2026-11-20T13:47:55+01:00）。取得は 2026-11-21、1555 件を読み込んだ。

### 3. 測り方

1. 1/4 の測り方を再実行し、lock が動いていないことを確かめた（`cargo metadata --format-version 1 --locked`、`cargo tree --locked --workspace -e normal,build,dev --target all -i <名前>`、`grep -c '^name = "<名前>"' Cargo.lock`）。1/4 と同じだった項目: 4 crate の `dependencies[]` は 0 件、lock は 69 crate、`openssl`・`rsa`・`webauthn-rs`・`aws-lc-rs`・`jsonwebtoken` は 0 件。1/4 と異なる項目: `ring`・`untrusted`・`getrandom 0.2.17` の逆依存は、`it-harness` から `ring` への直接の dev 依存が加わった分だけ経路が増えた（結果 1 と「基準間の `Cargo.lock` の差分」を参照）。それ以外の根は 1/4 の結果 3 と同じ。
2. `cargo metadata --format-version 1 --locked --offline` の `packages[]` から `source`・`license`・`repository`・`rust_version` を取った。
3. `Cargo.lock` の `checksum` と、cargo の registry cache にある `<名前>-<版>.crate` の `sha256sum` を比べた。
4. `cargo search <名前> --limit 1` で crates.io の最新の版を得た（読み取りのみ。安定版かの区別は検索結果からは付けていない）。
5. `cargo audit --file Cargo.lock`（advisory DB を取得して実行。`DPOL-33`・`DPOL-34`）。取得後の DB の commit（基準節の `f291af9b…`）を固定したまま、`cargo audit --no-fetch --file Cargo.lock` を再実行して同じ DB に対する結果を記録した（`DPOL-33`）。
6. `cargo deny` は流していない（`deny.toml` が未作成のため。`TASK-668`）。

| コマンド | 終了コード | 出力の抜粋 |
|---|---|---|
| `cargo metadata --format-version 1 --locked --offline` | 0 | 対象 8 件の `source` はすべて crates.io の registry |
| `sha256sum <名前>-<版>.crate`（8 件） | 0 | 8 件とも lock の `checksum` と一致 |
| `cargo search <名前> --limit 1`（重複を除いた 10 名） | 0 | 結果 1・2 の「最新」欄のとおり。10 名は `ring`・`untrusted`・`getrandom`・`rand`・`rand_core`・`rand_xorshift`・`chacha20`（結果 1 の 7 名）と `aws-lc-rs`・`jsonwebtoken`・`webauthn-rs`（結果 2 のみの 3 名）。結果 1 は `getrandom` が 0.2.17・0.4.3 の 2 行になるため 8 行で、検索は 1 名 1 回（`getrandom` は 1 回）。`ring` は結果 2 にも載るが同じ検索結果を使う |
| `cargo audit --no-fetch --file Cargo.lock`（DB は commit `f291af9b1cc0d21dfcea1709d6b037963cef262b` に固定） | 0 | `Loaded 1555 security advisories`、`Scanning Cargo.lock for vulnerabilities (69 crate dependencies)`。警告・脆弱性の出力なし（該当 0 件） |
| 実行後の作業ツリーの状態確認（`status --porcelain`） | 0 | 出力なし（実行後に作業ツリーがクリーンだった。実行前の状態は記録しておらず、調査の前後で `Cargo.lock` が同じだったとは主張しない） |

### 4. 結果 1: lock にある暗号の crate の出所（事実のみ）

すべて `source` は crates.io の registry（`DPOL-25`）。`checksum` は lock と cache の `.crate` の sha256 が一致した。`cargo audit` の該当は 8 件とも 0 件。
逆依存の根は、`ring`・`untrusted`・`getrandom 0.2.17` が 2 経路、他は 1/4 の結果 3 と同じ（`trial-deps` の dev 依存 `proptest`）。
`ring` の 2 経路は、(i) `ring` ← `host-stub` ← `it-harness`・`load-harness`（`host-stub` は `ring` に normal で依存）と、(ii) `ring` ← `it-harness`（dev。`crates/it-harness/Cargo.toml` の `[dev-dependencies]` に `ring = "0.17.14"`）← `load-harness`（dev）。
`untrusted`・`getrandom 0.2.17` は `ring` の依存先のため、同じ 2 経路で及ぶ。1/4 の記録（基準 `c040dbe`）の `it-harness` の外部の直接の依存「なし」は、その時点の事実として残す。(ii) は基準 `2d38a7e` 以降の変更で、下の「基準間の `Cargo.lock` の差分」に記録した。

基準間の `Cargo.lock` の差分（実行: `git diff c040dbe 2d38a7e -- Cargo.lock`、終了コード 0。変更は `Cargo.lock` の 3 行の追加だけ）: `fandhe-auth-it-harness` の `dependencies` に `base64`・`ring`・`serde_json` が加わった。`[[package]]` の追加・削除はなく、`name = ` 行は 69 のまま（`base64`・`ring`・`serde_json` は `host-stub` 経由で既に lock にある）。
これは基準コミット間の差分であり、2/4 の調査コマンドの実行前後に確認した範囲（作業ツリーの状態確認、測り方 5 の表の最終行）とは別である。後者は実行後に作業ツリーがクリーンだったことだけを示し、実行前後の比較ではない（調査コマンドが `Cargo.lock` を書き換えなかったことの証拠にはならない。未検証）。

| crate・版 | license | repository | `rust-version` | 最新（`cargo search`） | spec にある記録の ID | 検証済みかの判定 |
|---|---|---|---|---|---|---|
| `ring` 0.17.14 | Apache-2.0 AND ISC | `briansmith/ring` | 1.66.0 | 0.17.14（同版） | `DPOL-4`・`DPOL-46`・`PoC-10` | 検証済み（範囲と例外は 6e・8） |
| `untrusted` 0.9.0 | ISC | `briansmith/untrusted` | 宣言なし | 0.9.0（同版） | `ring` の依存先。個別の記録は確かめていない | 例外として受け入れる（6e・8） |
| `getrandom` 0.2.17 | MIT OR Apache-2.0 | `rust-random/getrandom` | 宣言なし | 0.4.3（0.2 系の最新かは未確認） | `ring` の依存先。個別の記録は確かめていない | 検証済み（範囲と例外は 6e・8） |
| `getrandom` 0.4.3 | MIT OR Apache-2.0 | `rust-random/getrandom` | 1.85 | 0.4.3（同版） | 個別の記録は確かめていない | 検証済み（範囲と例外は 6e・8） |
| `rand` 0.10.4 | MIT OR Apache-2.0 | `rust-random/rand` | 1.85 | 0.10.4（同版） | `DPOL-4` | 検証済み（範囲と例外は 6e・8） |
| `rand_core` 0.10.1 | MIT OR Apache-2.0 | `rust-random/rand_core` | 1.85 | 0.10.1（同版） | 個別の記録は確かめていない | 検証済み（範囲と例外は 6e・8） |
| `rand_xorshift` 0.5.0 | MIT OR Apache-2.0 | `rust-random/rngs` | 1.85 | 0.5.0（同版） | 個別の記録は確かめていない | 対象外（暗号用途でない。6e・8） |
| `chacha20` 0.10.2 | MIT OR Apache-2.0 | `RustCrypto/stream-ciphers` | 1.85 | 0.10.2（同版） | 個別の記録は確かめていない | 検証済み（範囲と例外は 6e・8） |

- 「`rust-version` が MSRV 以下か」（K11 の観点）は、MSRV の値を本節では再掲しない（`Cargo.toml` の値と `D-2026-11-20-14` を見て人が比べる）。
- `ring` を `host-stub`（試験専用の stub）が引くことと `DPOL-4` の PoC の一覧との関係は、人が確かめる。

### 5. 結果 2: 5 区分の候補（未導入）の出所

「本体への導入」と「workspace の `Cargo.lock` への収録」は別である。候補はどれも本体の 4 crate には未導入で、`ring` だけが試験専用の `host-stub` 経由と `it-harness` の dev 依存（直接）で lock に収録されている。他の候補は lock に無く、lock での出所・checksum・advisory は測れない。

| 区分 | 候補 | spec にある記録の ID | lock での出所 | 最新（`cargo search`） | 検証済みかの判定 |
|---|---|---|---|---|---|
| 署名 | `aws-lc-rs`・`ring`・`jsonwebtoken`（`aws_lc_rs` の feature のみ） | `DPOL-4`・`DPOL-10`・`DPOL-11`・`DPOL-17`・`PoC-5` | `aws-lc-rs`・`jsonwebtoken` は lock に無く測れない。`ring` 0.17.14 は本体には未導入だが workspace の `Cargo.lock` に `host-stub` 経由と `it-harness` の dev 依存（直接）で収録済みで、出所・checksum・advisory は結果 1 を参照する | `aws-lc-rs` 1.19.0、`jsonwebtoken` 12.0.0 | 保留（本体に採る版を決めるときに検証する。試験専用の分は 6e・8） |
| 検証 | 署名と同じ既存の crate | `DPOL-18`・`DPOL-21` | 署名と同じ。`ring` は結果 1 を参照し、他は lock に無く測れない | 同上 | 同上 |
| 乱数 | 本体は持たず組込み先が実装（`Rng`） | `HOST-2`・`HOST-22` | 本体の依存は 0 件 | 該当なし | 判定する部品が無い（本体の依存 0 件） |
| WebAuthn | `webauthn-rs` | `PKEY-4`・`DPOL-10` | 測れない | 0.6.2（PoC で実測した 0.5.5 とは別の版。選定は別に行う） | 保留（同上） |
| TOTP | 本番の crate は未定 | `AMTH-3`・`PoC-18`・`TASK-762` | 測れない | 該当なし | 保留（同上） |

### 6. 結果 3: 出所や検証の記録を確かめられない部品（受入基準 (b)）

- `aws-lc-rs`・`jsonwebtoken`・`webauthn-rs`: 版ごとの配布元と上流リポジトリは調査済みで 6a に記録した。未確認なのは、採用版とその版を含む `Cargo.lock` に対する source・checksum・advisory の照合である（lock に無く測れない。`ring` は本体に未導入だが lock に収録済みで結果 1 に記録がある）。
  あわせて、3 候補それぞれの外部の監査・形式検証・認証・保守状況（メンテナの活動、既知の advisory の有無、yanked の有無）は未調査である。確認した資料は 6a の crates.io の配布ページ・上流リポジトリの URL の記録だけで、監査報告・RustSec の記録・リリース履歴は読んでいない（`DPOL-47` の判定材料としては不足。人が判定する前に〔資料〕として URL と確認日を添えて別に記録する）。
- 署名の実装の選び（`aws-lc-rs` か `ring` か）: 未定。
- TOTP の本番の crate: 未定（`TASK-762`）。
- 乱数の実装（`Rng`）: 組込み先が実装し、本体からは見えない（`HOST-2`）。
- 結果 1 の 8 crate と、未導入の 3 候補（`aws-lc-rs`・`jsonwebtoken`・`webauthn-rs`）それぞれの、外部の監査・形式検証・認証・保守状況の記録: 本節では調べていない（11 crate すべて未調査）。確認するなら〔資料〕として URL と確認日を添えて別に記録する。
- `untrusted`・`getrandom`・`rand_core`・`rand_xorshift`・`chacha20` の spec 上の個別の記録: 確かめた範囲では見つからない（他の crate の依存先として現れるだけ）。
- `getrandom` 0.2 系の最新の版: `cargo search` は最新の 1 件（0.4.3）しか返さず確かめていない。
- `cargo deny` の結果（ライセンス・bans・sources）: 未実行（`deny.toml` 未作成。`TASK-668`）。
- 最新安定版の照合（K11）と、3 候補の採用版・lock の checksum: 未確認（6a・6c）。
- 「検証済み」の基準そのもの: 未定。

### 6a. 未導入の 3 候補の公開元（版ごと。事実のみ）

`cargo info <名前>`（終了コード 0。crates.io の index を読む）が返した版と公開元。これは検索で返った版の記録で、採用版ではない。
採用版と `Cargo.lock` の `checksum` は未確定（lock に無いため測れない。導入時に別に決める。`D-2026-11-21-2`）。
`.crate` の取得物の sha256 と lock の突き合わせも、導入前のため未実施。

| crate | 検索で返った版 | crates.io の配布ページ | 上流リポジトリ | license | `rust-version` |
|---|---|---|---|---|---|
| `aws-lc-rs` | 1.19.0 | `https://crates.io/crates/aws-lc-rs/1.19.0` | `https://github.com/aws/aws-lc-rs` | ISC AND (Apache-2.0 OR ISC) | 1.71.0 |
| `jsonwebtoken` | 12.0.0 | `https://crates.io/crates/jsonwebtoken/12.0.0` | `https://github.com/Keats/jsonwebtoken` | MIT | 1.88.0 |
| `webauthn-rs` | 0.6.2 | `https://crates.io/crates/webauthn-rs/0.6.2` | `https://github.com/kanidm/webauthn-rs` | MPL-2.0 | 1.89 |

### 6b. 2/4 の記録時点の再計測（HEAD `98ab1c3`、`origin/main` `ce28b5a`）

レビュー指摘への対応として、本節の記録後に同じコマンドを再実行した（cargo 1.100.0）。終了コードを併記し、一致 0 件とコマンド失敗を区別する。

| コマンド | 終了コード | 出力の抜粋 |
|---|---|---|
| `cargo metadata --format-version 1 --locked` | 0 | `core`・`secret`・`db-tests`・`client` の `dependencies[]` はいずれも 0 件 |
| `cargo tree --locked -p fandhe-auth-<名前> -e normal,build --depth 1 --target all`（4 crate） | 0（4 件とも） | 4 件とも出力 1 行 |
| `cargo tree --locked --workspace -e normal,build,dev --target all -i <名前>`（`ring`・`untrusted`・`rand`・`getrandom@0.2.17`・`getrandom@0.4.3`） | 0（5 件とも） | 1 行目はそれぞれ `ring v0.17.14`・`untrusted v0.9.0`・`rand v0.10.4`・`getrandom v0.2.17`・`getrandom v0.4.3` |
| 同上 `-i openssl` | 101 | ``error: package ID specification `openssl` did not match any packages``（期待した未解決エラー。`openssl` は package ID として解決されない。lock に一致が無いことの根拠は次行の grep の標準出力と終了コードに置く） |
| `grep -c '^name = "<名前>"' Cargo.lock`（`openssl`・`rsa`・`webauthn-rs`・`aws-lc-rs`・`jsonwebtoken`） | 1（5 名とも） | 標準出力 `0`（一致 0 件。grep は一致 0 件で 1 を返す。2 以上のコマンド失敗ではない） |
| `grep -c '^name = ' Cargo.lock` | 0 | `69` |
| `cargo info aws-lc-rs`・`cargo info jsonwebtoken`・`cargo info webauthn-rs` | 0 | 6a の表のとおり |

この表で確認できたのは、4 crate の `dependencies[]` が 0 件であること、表に載せた 5 件（`ring`・`untrusted`・`rand`・`getrandom@0.2.17`・`getrandom@0.4.3`）の逆依存の 1 行目、5 名の `name` 一致 0 件、`name` 行数 69 の範囲である。`rand_core`・`rand_xorshift`・`chacha20` はこの再計測の表に無く、ここでは確認していない（測り方 1 の再実行の範囲に限る）。
`Cargo.lock` 全体の同一性、および結果 1 の source・checksum・advisory の再確認は、本表では示していない（比較したコミットと比較コマンドの出力を記録していない。未検証）。

### 6c. 最新安定版の確認状況（K11）

- 結果 1・2 の「最新」「同版」は、`cargo search <名前> --limit 1` が返した版との一致を示す記録である。安定版（プレリリースでない版）かの区別は付けておらず、K11 が求める最新安定版の照合は未実施。
- 未確認事項: 各 crate の最新安定版、yanked の有無、`getrandom` 0.2 系の最新の版。導入時に crates.io の公式の一覧で確かめる（人が行う）。

### 6d. 外部の監査・advisory・保守状況の資料（2026-12-12 追記。〔資料〕）

6 の「11 crate すべて未調査」を受けた、後からの資料である。上の 2/4 の文・表・判定の欄は記録した時点の事実として変えていない（「未調査」の文もそのまま残す）。
本節は事実と「見つからなかった」だけを書き、各部品が十分か不足かの評価・推奨は書かない（判定は人。`ACPT-7`）。第三者の文は要約で書く。確認日は 2026-12-12。

- 対象 11 件は 6 の数え方に従う: `ring` 0.17.14、`untrusted` 0.9.0、`getrandom` 0.2.17 と 0.4.3（別の 2 件）、`rand` 0.10.4、`rand_core` 0.10.1、`rand_xorshift` 0.5.0、`chacha20` 0.10.2、未導入の候補 `aws-lc-rs`・`jsonwebtoken`・`webauthn-rs`。
- 基準: この追記を書いた作業ツリーは `origin/main` の `077057b`。crates.io の API の値は 2026-12-12 に取得した。
- 2/4 の記録時（`2d38a7e`）から `Cargo.lock` が動いている（`077057b` の lock は 106 crate。`aws-lc-rs` 1.19.0・`jsonwebtoken` 12.0.0・`aws-lc-sys` 0.47.0・`untrusted` 0.7.1 と 0.9.0 の 2 版が lock にある。`cargo tree --locked --workspace -e normal,build,dev --target all -i aws-lc-rs` の結果は `fandhe-auth-trial-deps` の dev 依存のみ）。2/4 の「lock に無い」「69 crate」は記録した時点の事実で、ここでは書き換えない。

#### `cargo audit` の新規の実行（`077057b` の `Cargo.lock`）

| コマンド | 終了コード | 出力の抜粋 |
|---|---|---|
| `cargo audit --file Cargo.lock`（advisory-db を取得して実行。cargo-audit 0.22.2） | 0 | `Loaded 1641 security advisories`、`Scanning Cargo.lock for vulnerabilities (106 crate dependencies)`。警告・脆弱性の出力なし |
| `cargo audit --no-fetch --file Cargo.lock` | 0 | 同じ DB・同じ件数・出力なし |

- advisory-db の commit: `9af89d8dc6de67777f9d58b78106c8add835ea2b`（commit 日時 2026-12-11T09:57:40+01:00。GitHub の `RustSec/advisory-db` の `main` の先頭と一致）。
- `cargo deny` は流していない（`deny.toml` 未作成。`TASK-668`）。

#### crate ごとの資料

「RustSec」欄は rustsec.org の `packages/<crate>.html` の有無（HTTP 状態）と、advisory-db の `crates/<crate>/` の中身（TOML の `patched`・`unaffected` の表記）を併記した。「該当するか」は advisory の版の範囲の表記と今の版の文字列上の関係だけを書き、影響の有無の評価は含まない。

| crate・版 | RustSec の advisory | yanked・最新・公開日（crates.io API） | 外部の監査・形式検証・認証の公開記録 | 保守状況（上流） |
|---|---|---|---|---|
| `ring` 0.17.14 | ページあり（200）。3 件: `RUSTSEC-2025-0007`（2025-02-20。unmaintained。2025-02-22 に withdrawn。本文に「rustls チームが security 保守」「back to normal」の更新あり）、`RUSTSEC-2025-0009`（2025-03-06。DoS。`CVE-2025-4432`。`patched = [">= 0.17.12"]`）、`RUSTSEC-2025-0010`（2025-03-05。unmaintained。対象は 0.17 より前の版で `unaffected = [">= 0.17"]`）。GitHub 全体の advisory DB（`ring` の repo の公開分は下の表のとおり 0 件で、別の登録）には `GHSA-4p46-pwfr-66x6`（`< 0.17.12`、patched 0.17.12。撤回なし）と `GHSA-c86p-w88r-qvqr`（重複の advisory。`< 0.17.13`、patched 0.17.13。2025-12-29 に withdrawn）。0.17.14 は 0009 の patched の範囲・0010 の unaffected の範囲の表記に入り、0007 は withdrawn | 0.17.14 は yanked でない。公開 2025-03-11。最新の安定版も 0.17.14。ring の他の版は yanked が 133 版中 65 版（0.17.1・0.16.8 など）あるが 0.17.14 は含まない | 公開記録は見つからなかった（探した所: 上流の `README.md`・`SECURITY.md`・`RELEASES.md`）。README は C・アセンブリの大半が BoringSSL 由来と述べ、BoringSSL の README を引いて第三者に依存を勧めない旨を述べ、ring 自身を「experiment」と述べる | 上流の最終 commit 2026-11-07（`main`）。archived でない。`SECURITY.md` あり（GitHub の security advisory 経由の報告窓口。最新版のみ対応と記載）。`RELEASES.md` の先頭は `0.17.15 (TBD)` で、確認した範囲の最新の公開版は 0.17.14（2025-03-11）。保守者の discussion #2450（2025-03-06）は 0.16.20 以前を unmaintained と述べ、0.17 以降の保守の約束は書いていない（ページ要約による） |
| `untrusted` 0.9.0 | ページあり（200）。1 件: `RUSTSEC-2018-0001`（2018-06-21。整数の underflow による panic。`patched = [">= 0.6.2"]`）。0.9.0 は patched の範囲の表記に入る | 0.9.0 は yanked でない。公開 2021-07-13。最新の安定版も 0.9.0。yanked は 15 版中 10 版（0.8.0 など。0.9.0 は含まない） | 公開記録は見つからなかった（探した所: 上流の `README.md`） | 上流の最終 commit 2021-07-13。archived でない（GitHub 上の最終 push 2023-09-04）。`SECURITY.md` なし・GitHub の security policy 無効。README は「full disclosure」の方針を述べ、非公開の報告をしないよう求める |
| `getrandom` 0.2.17 | ページなし（404）。advisory-db に `crates/getrandom/` なし（0 件） | 0.2.17 は yanked でない。公開 2026-01-11。0.2 系の最新は 0.2.17（0.2 系は 0.2.14〜0.2.17 が最新の 4 つで、公開日の最新も 0.2.17）。yanked は 49 版中 0.1.9・0.1.10 の 2 版 | 公開記録は見つからなかった（探した所: 上流の `README.md`・`SECURITY.md`） | 下の `getrandom` 0.4.3 と同じ上流。`SECURITY.md` の「Supported Versions」は最新のリリースだけ |
| `getrandom` 0.4.3 | 同上（0 件） | 0.4.3 は yanked でない。公開 2026-06-17。最新の安定版は 0.4.4（公開 2026-12-07）。2/4 の「最新 0.4.3」は 2026-11 時点の記録 | 同上 | 上流の最終 commit 2026-12-07（`master`）。archived でない。`SECURITY.md` あり（GitHub の security advisory 経由。最新リリースだけ対応。ボランティアの reasonable-effort 保守で、90 日の猶予を求めると記載） |
| `rand` 0.10.4 | ページあり（200）。1 件: `RUSTSEC-2026-0097`（2026-04-09。informational: unsound。`rand::rng()` とカスタム logger の組み合わせ。`patched = [">= 0.10.1", …]`）。0.10.4 は patched の範囲の表記に入る | 0.10.4 は yanked でない。公開 2026-11-15。最新の安定版は 0.10.5（公開 2026-12-09）。yanked は 96 版中 0.7.1・0.4.4 の 2 版 | 公開記録は見つからなかった（探した所: 上流の `README.md`・`SECURITY.md`）。`SECURITY.md` は「community project で法的に拘束する安全の保証はできない」と述べ、README は暗号の部品が主目的ではない旨と、利用者が自分の要件に合うか判断する旨を述べる | 上流の最終 commit 2026-12-09（`master`）。archived でない。`SECURITY.md` あり（GitHub の security advisory 経由。ボランティアの reasonable-effort 保守で、90 日の猶予を求めると記載） |
| `rand_core` 0.10.1 | ページあり（200）。2 件: `RUSTSEC-2019-0035`（2019-04-19。informational: unsound。`patched = ["^ 0.3.1", ">= 0.4.2"]`）、`RUSTSEC-2021-0023`（2021-02-12。`crypto-failure`。`patched = [">= 0.6.2"]`、`unaffected = ["< 0.6.0"]`）。0.10.1 は `RUSTSEC-2021-0023` の patched の範囲の表記に入る。`RUSTSEC-2019-0035` の表記（`^ 0.3.1`・`>= 0.4.2`）にも 0.10.1 は入る | 0.10.1 は yanked でない。公開 2026-04-13。0.10 系の最新は 0.10.1。crates.io の「最新」表示は 0.1.1（旧系統の版が 2026-09-02 にまとめて公開されたため。0.4.3・0.3.2・0.2.3・0.1.1 の公開を API で確認。理由は確かめていない）。yanked は 42 版中 4 版（0.6.1 など。0.10.1 は含まない） | 公開記録は見つからなかった（探した所: 上流の `README.md`） | 上流（`rust-random/rand_core`）の最終 commit 2026-07-02。archived でない。上の `rand` の `SECURITY.md` の「Supported Versions」は `rand_core` を名指しで含む。`SECURITY.md` なし・GitHub の security policy 無効（同じ organization の `rand`・`getrandom` には `SECURITY.md` がある） |
| `rand_xorshift` 0.5.0 | ページなし（404）。advisory-db に `crates/rand_xorshift/` なし（0 件） | 0.5.0 は yanked でない。公開 2026-02-02。最新の安定版も 0.5.0。yanked は 8 版中 0.1.2 の 1 版 | 公開記録は見つからなかった（探した所: 上流 `rust-random/rngs` の `README.md`） | 上流（`rust-random/rngs`）の最終 commit 2026-11-18。archived でない。`SECURITY.md` なし・GitHub の security policy 無効 |
| `chacha20` 0.10.2 | ページあり（200）。1 件: `RUSTSEC-2019-0029`（2019-10-22。`crypto-failure`。counter の overflow。`patched = [">= 0.2.3"]`）。0.10.2 は patched の範囲の表記に入る | 0.10.2 は yanked でない。公開 2026-08-27。最新の安定版も 0.10.2。同系統の 0.10.0・0.10.1 は yanked。yanked は 45 版中 8 版 | 上流の `chacha20/README.md` が「NCC Group による security audit を 1 回受け、重大な指摘はなかった」と述べる（MobileCoin の資金提供。報告書の題名は AES-GCM と ChaCha20Poly1305 の実装のレビュー、日付 2020-02-12 とファイル名にある）。報告書の PDF は開けなかった（web.archive.org の取得が拒否された）ため、対象の版・範囲・指摘の中身は未確認。`stream-ciphers` の README は、この repo の crate で `chacha20` だけが正式な暗号・安全のレビュー／監査を受けていると述べる。審査の対象の版が 0.10.2 かは README に書かれていない | 上流（`RustCrypto/stream-ciphers`）の最終 commit 2026-12-11。archived でない。`rust-random/rand` の `SECURITY.md` の「Supported Versions」は、`rand` の最新リリースと、その依存の `rand_core`・`chacha20` に対して、新しい patch 版の形で安全の修正を出す方針と書く（名指しの原文。ほかに、直近 12 か月に最新だった過去の major・minor も対象）。これとは別に、上流の `RustCrypto/stream-ciphers` 自身にも `SECURITY.md` がある（GitHub の security advisory 経由。最新リリースだけ対応。ボランティアの reasonable-effort 保守で、90 日の猶予を求めると記載） |
| `aws-lc-rs`（未導入候補。6a の検索で返った版は 1.19.0） | 同名のページなし（404）・advisory-db に `crates/aws-lc-rs/` なし（0 件）。関連する別 crate は別ページにある: `aws-lc-sys` が 5 件（`RUSTSEC-2026-0044`〜`0048`。2026-03-02・03-19。X.509 の Name Constraints、AES-CCM のタイミング、PKCS7_verify 2 件、CRL の範囲検査）、`aws-lc-fips-sys` が 2 件（`RUSTSEC-2026-0042`・`0043`。2026-03）。5 件の `patched` は `>= 0.38.0` または `>= 0.39.0`。`077057b` の lock の `aws-lc-sys` は 0.47.0。上流の repo が公開した GitHub の security advisory は 6 件（2026-03-02 に 3 件、2026-03-19 に 2 件、2026-11-23 に 1 件）で、うち 2026-11-23 の `GHSA-xv35-xp83-5wrf`（`CVE-2026-134056`。padded block cipher の復号での範囲外書き込み）は、表記が `aws-lc-rs` が `>= 1.8.0, < 1.17.4`・`= 1.18.0`、`aws-lc-sys` が `< 0.45.0`、`aws-lc-fips-sys` が `< 0.13.17`・`>= 0.14.0, < 0.14.2`。この 1 件の GHSA と CVE は、advisory-db の中の検索（ID と CVE 番号）で一致が 0 件だった。1.19.0 は `aws-lc-rs` の範囲の表記に入らない。`077057b` の lock の `aws-lc-sys` 0.47.0 は、`GHSA-xv35-xp83-5wrf` の `< 0.45.0` の表記に入らず、`RUSTSEC-2026-0044`〜`RUSTSEC-2026-0048` の `patched`（`>= 0.38.0` または `>= 0.39.0`）の表記に入る。`GHSA-xv35-xp83-5wrf` は GitHub 全体の advisory 検索（`ecosystem=rust&affects=aws-lc-rs`・`affects=aws-lc-sys`・`ghsa_id` 指定）に出なかった（`affects=aws-lc-sys` に出たのは上の 2026-03 の 5 件で、`affects=aws-lc-rs` は 0 件） | 1.20.0 が最新の安定版（公開 2026-12-12）。1.19.0 は公開 2026-10-28 で yanked でない。yanked は 60 版中 1.17.2・1.12.3・1.6.3 の 3 版 | 下の「FIPS・形式検証の記録」。独立の第三者による監査報告は見つからなかった（探した所: 上流の README 類、`aws/aws-lc` の README・`FIPS.md`、ウェブ検索 1 回。見つからないことは存在しないことの証明ではない） | 上流の最終 commit 2026-12-11（`main`）。archived でない。リポジトリ直下に `SECURITY.md` なし（GitHub の security policy は有効）。README は AWS Security の vulnerability reporting page への報告を求める |
| `jsonwebtoken`（未導入候補。6a の検索で返った版は 12.0.0） | 同名のページなし（404）・advisory-db に `crates/jsonwebtoken/` なし（0 件）。上流の repo が公開した GitHub の security advisory は 3 件: `GHSA-h395-gr6q-cpjc`（`CVE-2026-25537`。2026-02-03。medium。`< 10.3.0`）、`GHSA-4gj5-m54m-9gq6`（2026-11-13。medium。`<= 11.0.0`）、`GHSA-698m-q5wh-jf73`（2026-11-13。high。HS256/384/512 の検証が空の HMAC キーを受理。`<= 11.1.0`。patched の欄は空）。`GHSA-h395-gr6q-cpjc` の patched は 10.3.0。GitHub 全体の advisory 検索（`ecosystem=rust&affects=jsonwebtoken`）に出たのは `GHSA-h395-…` の 1 件だけで、後の 2 件は出なかった。`GHSA-4gj5-m54m-9gq6` の patched の版は API 上で空（`null`）で、範囲は `<= 11.0.0` のみ。12.0.0 は 3 件の範囲の表記に入らない。patched の欄が空の 2 件について、上流の `CHANGELOG.md` の 12.0.0（2026-11-13）の項には「`EncodingKey` and `DecodingKey` reject empty HMAC keys」と「Fix remaining type confusion with sub, iss, aud」があり、11.1.0 の項に同じ趣旨の記載は無い（advisory の ID は書かれていない。advisory との対応は書き手の読みで、コードでは確かめていない）。advisory-db の中の ID 検索は 2 件とも一致 0 件 | 12.0.0 は yanked でない。公開 2026-11-13。最新の安定版も 12.0.0。yanked は 60 版中 0 版 | 公開記録は見つからなかった（探した所: 上流の `README.md`） | 上流の最終 commit 2026-12-05（`master`）。archived でない。`SECURITY.md` なし・GitHub の security policy 無効 |
| `webauthn-rs`（未導入候補。6a の検索で返った版は 0.6.2） | 同名のページなし（404）・advisory-db に `crates/webauthn-rs/` なし（0 件）。関連する `webauthn-rs-core` のページもなし（404）。上流の repo の GitHub の security advisory は 1 件: `GHSA-22w3-693w-x895`（2026-04-30。low。`webauthn-rs-core`・`webauthn-authenticator-rs` の origin 検証の不一致。サブドメインを許す設定のとき。`<= 0.5.4` と `0.6.0-dev`、patched は `>= 0.5.5`・`>= 0.6.1-dev`。表記の対象 package に `webauthn-rs` 自体は挙がっておらず、`webauthn-rs` 0.6.2 の版の文字列は `<= 0.5.4`・`0.6.0-dev` のどちらにも入らず `>= 0.6.1-dev` に入る。crates.io の sparse index（`https://index.crates.io/we/ba/webauthn-rs`）では、`webauthn-rs` 0.6.2 の `webauthn-rs-core` への依存は `=0.6.2`（normal・optional でない）で、`webauthn-rs-core` 0.6.2 は `>= 0.6.1-dev` の表記に入る） | 0.6.2 は yanked でない。公開 2026-10-31。最新の安定版は 0.6.3（公開 2026-12-10）。yanked は 47 版中 0 版 | 上流の `README.md`（master）が「SUSE product security による security audit を通過した」と述べる。対象の版・日付・範囲・報告書の URL は README に書かれておらず、報告書は見つからなかった。README は 0.6.0 から中核の暗号処理が OpenSSL から RustCrypto になったとも述べる（audit の対象の版との関係は README に書かれていない）。docs.rs の 0.4.5・0.5.0 の README にも同じ audit の文がある | 上流の最終 commit 2026-12-10（`master`）。archived でない。`SECURITY.md` あり（60 日の猶予。最新のリリースと `HEAD` が対象と記載。ボランティア主体のプロジェクトと述べる）。GitHub の releases の最新の tag は `v0.5.2`（2025-07-30）で、crates.io の 0.6 系とは別の並び |

#### FIPS・形式検証の記録（`aws-lc-rs` の下流。上流 `aws/aws-lc` の記載）

- 範囲の区別: 下の記録は AWS-LC（C のライブラリ）の FIPS モジュールと一部アルゴリズムの形式検証に関するもので、`aws-lc-rs`（Rust のラッパー）の crate 全体の監査ではない。`aws-lc-rs` で FIPS のモジュールを使うのは `fips` feature を有効にしたときで、既定は `aws-lc-sys`（`aws-lc-rs/README.md` の記載。`non-fips` の feature もある）。
- `aws-lc-rs` の README は、`fips` feature が束縛する AWS-LC-FIPS 4.x が「認定ラボでの FIPS 検証試験を完了し NIST に認証を申請した」ものと述べ、モジュールと `aws-lc-rs` の版の対応表（2.0.x は 1.12.0 未満、3.0.x は 1.18.0 未満、4.x は最新）を載せる。
- `aws/aws-lc` の `crypto/fipsmodule/FIPS.md` は、FIPS 140-3 の Level 1 の証明書を列挙する（v1.0: #4631、dynamic の NetOS: #5146、v2.0: #5429 と #4816、v3.1: #5298 と #5314、v4.0: #5595 と #5596）。NIST のページで開いて確かめたもの: 証明書 #5596 は「AWS-LC 4 Cryptographic Module (static)」、FIPS 140-3、Level 1、Status Active、Validation Date 11/19/2026（Initial。ラボは atsec information security corporation）、Sunset Date 11/18/2031（ページ要約による）。ほかの証明書の番号は `FIPS.md` の記載で、NIST のページでは開いていない。
- 同 `FIPS.md` は、5 系のモジュール（dynamic・static）が NIST に FIPS 140-3 の検証を申請済み（Modules In Process）とも述べる。
- `FIPS.md` は、各系統のブランチの後続の commit は検証済みのモジュールを変えないか検証後に見つかった安全の問題の修正だけを変え、その版は上の証明書の対象に入ると述べる。
- 形式検証: `aws/aws-lc` の README は、AWS-LC の一部が `awslabs/aws-lc-verification` で形式検証され、検証は CI で毎回の変更に対して走ると述べる。README の表（確認日に開き直した）は、SHA-2（384・512）・HMAC（SHA-384）・AES-KW(P)（256）・AES-GCM（256）を SandyBridge+（AES-NI・CLMUL・AVX の x86-64）の行に、SHA-2 の 384 だけを neoverse-n1・neoverse-v1（aarch64）の行に置く。aarch64 の行に載るのは SHA-2 の 384 だけで、HMAC・AES-KW(P)・AES-GCM・SHA-2 の 512 は SandyBridge+ の行だけに載る。あわせて `s2n-bignum` のアセンブリが HOL Light で形式検証されていると述べ、別の表に載せる範囲は次のとおり。RSA は乗算の関数（`montgomery_s2n_bignum_mul_mont`）1 つで aarch64 だけ。ほかの P-256・P-384・P-521・X25519・Ed25519 は、その表の CPU のとおり（aarch64 と x86_64 の両方）。先の表では ECDSA・ECDH・HKDF・楕円曲線の鍵の行は README の中でコメントアウトされている。

#### 上流の repo ごとの GitHub の公開 advisory の件数（`repos/<owner>/<repo>/security-advisories`。2026-12-12）

| repo | 件数 | ID |
|---|---|---|
| `briansmith/ring`・`briansmith/untrusted`・`rust-random/getrandom`・`rust-random/rand_core`・`rust-random/rngs`・`RustCrypto/stream-ciphers` | 各 0 | なし |
| `rust-random/rand` | 1 | `GHSA-mmc9-pwm7-qj5w`（`rand_core` の `< 0.4.2`。2020-08-01） |
| `aws/aws-lc-rs` | 6 | 上の `aws-lc-rs` の行のとおり |
| `aws/aws-lc`（参考。C のライブラリ） | 6 | `GHSA-h63c-583w-4qfw`・`GHSA-3jrg-j22w-mpmc`・`GHSA-q87m-xr7j-vrww`・`GHSA-jchq-39cv-q4wj`・`GHSA-frmv-5gcm-jwxh`・`GHSA-cfwj-9wp5-wqvp`（中身は読んでいない） |
| `Keats/jsonwebtoken` | 3 | 上の行のとおり |
| `kanidm/webauthn-rs` | 1 | `GHSA-22w3-693w-x895` |

#### 参照した URL（確認日 2026-12-12）

- crates.io API: `https://crates.io/api/v1/crates/<crate>`・`https://crates.io/api/v1/crates/<crate>/versions`（`ring`・`untrusted`・`getrandom`・`rand`・`rand_core`・`rand_xorshift`・`chacha20`・`aws-lc-rs`・`jsonwebtoken`・`webauthn-rs`）
- RustSec: `https://rustsec.org/packages/<crate>.html`（`ring`・`untrusted`・`rand`・`rand_core`・`chacha20`・`aws-lc-sys`・`aws-lc-fips-sys` は 200。`getrandom`・`rand_xorshift`・`aws-lc-rs`・`jsonwebtoken`・`webauthn-rs`・`webauthn-rs-core` は 404）、advisory-db: `https://github.com/RustSec/advisory-db`（commit `9af89d8dc6de67777f9d58b78106c8add835ea2b`）
- GitHub の advisory: `https://github.com/aws/aws-lc-rs/security/advisories`、`https://github.com/Keats/jsonwebtoken/security/advisories`、`https://github.com/kanidm/webauthn-rs/security/advisories`、`https://github.com/rust-random/rand/security/advisories`（いずれも REST の `repos/<owner>/<repo>/security-advisories` の公開分）、`https://github.com/advisories`（REST の `advisories?ecosystem=rust&affects=<crate>`）
- 上流の repo の公開 advisory（11 repo）: `https://github.com/briansmith/ring/security/advisories`、`https://github.com/briansmith/untrusted/security/advisories`、`https://github.com/rust-random/getrandom/security/advisories`、`https://github.com/rust-random/rand/security/advisories`、`https://github.com/rust-random/rand_core/security/advisories`、`https://github.com/rust-random/rngs/security/advisories`、`https://github.com/RustCrypto/stream-ciphers/security/advisories`、`https://github.com/aws/aws-lc-rs/security/advisories`、`https://github.com/aws/aws-lc/security/advisories`、`https://github.com/Keats/jsonwebtoken/security/advisories`、`https://github.com/kanidm/webauthn-rs/security/advisories`
- crates.io の sparse index: `https://index.crates.io/we/ba/webauthn-rs`
- 上流: `https://github.com/briansmith/ring`（`README.md`・`SECURITY.md`・`RELEASES.md`・`https://github.com/briansmith/ring/discussions/2450`）、`https://github.com/briansmith/untrusted`、`https://github.com/rust-random/getrandom`、`https://github.com/rust-random/rand`、`https://github.com/rust-random/rand_core`、`https://github.com/rust-random/rngs`、`https://github.com/RustCrypto/stream-ciphers`、`https://github.com/aws/aws-lc-rs`、`https://github.com/aws/aws-lc`（`README.md`・`crypto/fipsmodule/FIPS.md`）、`https://github.com/Keats/jsonwebtoken`（`CHANGELOG.md`）、`https://github.com/kanidm/webauthn-rs`
- NIST: `https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596`
- 取得できなかったもの: NCC Group の報告書（`web.archive.org` 上の PDF。取得が拒否された）

#### 確かめられなかった点・限界

- 「公開記録は見つからなかった」は、書いた所を探した結果である。存在しないことの証明ではない。探したのは上流の README・`SECURITY.md`・`RELEASES.md`・RustSec・GitHub の advisory・crates.io・ウェブ検索（`webauthn-rs` と `aws-lc-rs` で各 1 回）に限る。`ring`・`jsonwebtoken`・`rand`・`getrandom`・`untrusted`・`rand_core`・`rand_xorshift` については、第三者の監査をウェブ検索では探していない。
- NCC Group の報告書（`chacha20`）と SUSE の監査（`webauthn-rs`）は、上流の自己申告の文だけを確かめた。報告書の中身・対象の版・日付（SUSE の分）は未確認。
- NIST のページと `ring` の discussion は、ページ取得ツールの要約を介した（原文の全文は読んでいない）。ほかの上流のファイルは GitHub の API が返した原文を読んだ（`grep` で絞った箇所を含む）。README・`SECURITY.md` は 2026-12-12 の `master`／`main` の版で、記録の対象の版の時点の文とは限らない。
- 「advisory の版の範囲に入る・入らない」は TOML の `patched`・`unaffected` の表記と版の文字列の比較だけで、実際に影響を受けるかの評価ではない。GitHub の advisory の `vulnerable_version_range` も同様。`jsonwebtoken` の `GHSA-698m-q5wh-jf73` と `GHSA-4gj5-m54m-9gq6` は patched の欄が空で、どの版で直ったかは advisory だけでは分からない。範囲の表記に入らないことを、直っていることの証明と読まない（後者の範囲は `<= 11.0.0` で、11.1.0 は表記に入らないが、`CHANGELOG.md` の該当の記載は 12.0.0 にある）。
- GitHub の repo の advisory と RustSec の advisory は別の登録で、同じ事象でも片方にしか無い場合がある（上の表の `aws-lc-rs`・`jsonwebtoken` の 2026-11 の分は、advisory-db に一致が 0 件だった）。GitHub 全体の advisory 検索に出なかった `jsonwebtoken` の 2 件は、検索の仕様による見落としの可能性を排除していない。
- crates.io の API の `yanked`・公開日は取得時点の値。yanked は後で変わりうる。crates.io の 0.2 系の最新は公開日と版番号の両方で 0.2.17 と読んだ。
- 上流の最終 commit・archived の状態は GitHub の API の取得時点の値。保守者が自ら述べる保守の状態は、上の表に書いた文（`ring` の discussion・RustSec の `RUSTSEC-2025-0007` の更新・各 `SECURITY.md`）に限る。
- `untrusted` 0.7.1（lock にある別版）は表の対象外（11 件の数え方に入っていない）。
- 候補 3 件のうち `aws-lc-rs`（1.20.0）と `webauthn-rs`（0.6.3）は、最新の安定版が 6a の検索で返った版より新しい。`jsonwebtoken` は同じ 12.0.0 である。採用版は未確定のため、どの版の資料かは表のとおり版ごとに分けて読む。
- この節は 6・6c の「未確認」の一部（yanked・最新安定版・`getrandom` 0.2 系の最新・外部の資料）に対する後の資料で、「検証済み」の基準そのもの・各部品の判定は未定のまま（7 を参照。判定の欄は空）。

### 6e. 今の `Cargo.lock` での検証（2026-12-12 追記）

2/4 の表と 6d は、記録した後に lock へ入った crate を載せていない。判定の前に、今の lock を対象に検証した記録である。上の文は記録した時点の事実として変えていない。

- 対象の commit: `c32e611`（`Cargo.lock` は 106 crate。2/4 の時点は 69）。検証は AI（`security-auditor`）が流し、下の 13 件の事実は別に crates.io と GitHub の API で取り直した。AI の検証は安全の確定ではない（CG-2）。
- 基準（決めたのは利用者で、2026-12-12 の答え。原文は 8 の「利用者の答えの原文」）。`DPOL-47` の「保守されている既存 crate」を次の 3 つに分けた。外部の監査・形式検証の記録は合否に入れない。
    - A 出所: crates.io の registry から来ていて、lock の checksum と取得した `.crate` の sha256 が一致する
    - B 安全: 今の版に掛かる未対応の advisory が 0 件（RustSec と上流の公開分）で、yanked でない
    - C 保守: 上流が archived でなく、保守が続いている証拠がある

| コマンド | 終了コード | 結果 |
|---|---|---|
| `make crypto-scan`・`make check` | 0・0 | C1〜C5 は各 0。本番 55・試験専用 137 ファイル、違反 0 |
| `make lib-deps`・`make no-vendored` | 0・0 | 0 件 |
| `make audit-cfg` → `cargo-audit audit`（ルートと `crates/trial-deps/fuzz` の lock） | 0 → 0・0 | advisory 1641 件、脆弱性・警告 0 件 |
| `make audit-cfg-nofetch` | 2 | 取得なしの実行の前に流す確認。手元の advisory-db に追跡されていないファイルが 1 件（`hugepage-rs` の advisory の下書き。この crate は lock に無い）あり止まった |
| `cargo-audit audit --no-fetch --db <新しく取った advisory-db>`（両方の lock） | 0・0 | 同じ commit `9af89d8` で 0 件。B のうち RustSec の分は 2 つ上の行（既定の手順の `make audit-cfg` と取得ありの監査）、上流の公開分は下の表と 6d による。この行は追加の照合である |
| `cargo tree --locked -p <crate> -e normal,build,dev --target all --all-features`（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`） | 0 | 外部の crate は 5 つとも 0 件 |
| lock の checksum と手元の `.crate` の sha256 の照合 | — | ルート 93 件・fuzz 10 件が全て一致 |

対象の 23 件は、全て A と B を満たした。どれも試験専用の crate（`rp-stub`・`it-harness`・`load-harness`・`trial-deps`）が引くもので、本体の crate が引くものは 0 件である。C の結果と、2/4・6d に無かった 13 件の事実は次のとおり。

| crate・版 | 引く根 | yanked・公開日・最新の安定版 | advisory（今の版は、どの範囲の表記にも入らない） | 上流と保守（2026-12-12 の時点） | C |
|---|---|---|---|---|---|
| `ring` 0.17.14・`getrandom` 0.2.17・0.4.3・`rand` 0.10.4・`rand_core` 0.10.1・`chacha20` 0.10.2・`aws-lc-rs` 1.19.0・`jsonwebtoken` 12.0.0（8 件） | 2/4 と末尾の追記。`getrandom` 0.4.3 の根には、記録の後に `jsonwebtoken` と `ring` の build の経路も加わった | 6d のとおり | 6d のとおり | 6d のとおり | 満たす |
| `untrusted` 0.9.0 | `ring` 経由 | 6d のとおり | 6d のとおり | 下の 0.7.1 と同じ | 満たさない |
| `untrusted` 0.7.1 | `trial-deps`（dev。`aws-lc-rs` 経由） | yanked でない。2020-04-28。0.9.0 | `RUSTSEC-2018-0001`（`>= 0.6.2` で修正済み） | `briansmith/untrusted`。最終 commit 2021-07-13。`SECURITY.md` なし。panic の報告 #74（2026-11-23）は返答が無い | 満たさない |
| `aws-lc-sys` 0.47.0 | `trial-deps`（dev。`aws-lc-rs` 経由） | yanked でない。2026-10-28。0.48.0 | 6d の `aws-lc-rs` の行のとおり | `aws/aws-lc-rs`。最終 commit 2026-12-11 | 満たす |
| `pem` 4.0.0 | `trial-deps`（dev） | yanked でない。2026-07-28。同版 | 0 件 | `jcreekmore/pem-rs`。最終 commit 2026-07-28。`SECURITY.md` なし | 満たす |
| `signature` 3.0.0 | `trial-deps`（dev。`jsonwebtoken` 経由） | yanked でない。2026-05-02。同版 | 0 件 | `RustCrypto/traits`。最終 commit 2026-11-13。`SECURITY.md` あり | 満たす |
| `simple_asn1` 0.6.4 | 同上 | yanked でない。2026-02-12。同版 | `RUSTSEC-2021-0125`（`>= 0.6.1` で修正済み） | `acw/simple_asn1`。最終 commit 2026-02-12。`SECURITY.md` なし | 満たす |
| `zeroize` 1.9.2 | `trial-deps`（dev。`aws-lc-rs`・`jsonwebtoken` 経由） | yanked でない。2026-11-17。同版 | 0 件（上流の repo の公開分 6 件は、どれも別の crate のもの） | `RustCrypto/utils`。最終 commit 2026-12-11。`SECURITY.md` あり | 満たす |
| `zeroize_derive` 1.5.0 | 同上（`zeroize` 経由） | yanked でない。2026-06-12。同版 | `RUSTSEC-2021-0115`（`>= 1.1.1` で修正済み） | 同上 | 満たす |
| `base64` 0.22.1 | `rp-stub`・`it-harness`・`load-harness` | yanked でない。2024-04-30。0.23.1 | `RUSTSEC-2017-0004`（`>= 0.5.2` で修正済み） | `marshallpierce/rust-base64`。最終 commit 2026-11-19。`SECURITY.md` なし。符号化で、暗号ではない | 満たす |
| `base64` 0.23.1 | `trial-deps`（dev。`jsonwebtoken`・`pem` 経由） | yanked でない。2026-08-04。同版 | 同上 | 同上 | 満たす |
| `num-bigint` 0.4.8 | `trial-deps`（dev。`simple_asn1` 経由） | yanked でない。2026-07-05。0.5.1 | `GHSA-v935-pqmr-g8v9`（0.4.3 で修正済み） | `rust-num/num-bigint`。最終 commit 2026-08-21。`SECURITY.md` なし | 満たす |
| `cpufeatures` 0.3.1 | `trial-deps`（dev。`chacha20` 経由） | yanked でない。2026-08-26。0.3.2 | 0 件（`zeroize` と同じ） | `RustCrypto/utils`。`zeroize` と同じ | 満たす |
| `rand_xorshift` 0.5.0 | 2/4 のとおり | 6d のとおり | 6d のとおり | 6d のとおり。暗号用途でない乱数 | 対象外 |
| `rapidhash` 4.5.1 | `trial-deps`（`metrics` 経由） | yanked でない。2026-07-03。同版 | 0 件 | `hoxxep/rapidhash`。最終 commit 2026-07-03。暗号用途でないハッシュ | 対象外 |
| `core_detect` 1.0.0 | `trial-deps`（dev。`proptest` 経由） | yanked でない。2021-05-09。同版 | 0 件 | `thomcc/core_detect`。最終 commit 2021-05-09。CPU の機能の判別 | 対象外 |

- C を「満たす」とした中の注意: `ring` は 2025-03-11 の 0.17.14 からリリースが無い（上流の更新は続いている）。`getrandom` 0.2.17 は古い系列で、上流の `SECURITY.md` が対象とするのは最新版だけである。`simple_asn1` の保守の証拠は、2026-02-12 のリリースと commit だけである。
- `untrusted` の #74 の関数（`read_partial`）は、`ring` 0.17.14 と `aws-lc-rs` 1.19.0 のソースで使用が 0 件だった。
- `jsonwebtoken` の patched の欄が空の advisory 2 件（6d）は、12.0.0 のソースで、空の HMAC キーの拒否と `sub`・`iss`・`aud` の型違いの拒否を読んだ。実行しての確認はしていない。
- `aws-lc-rs` 1.20.0（2026-12-12 公開）は安全に関わる修正を含む（advisory は出ていない）。lock は 1.19.0 で、使うのは試験だけである。
- 本番メンバーの試験以外のコードを目視し、暗号の基本処理の自作は 0 件だった。試験のコードは一部だけを目視し、残りは `grep` で見た。
- `webauthn-rs`・`openssl`・`rsa`・`sha2` は lock に無い。
- 確かめていないこと: `cargo deny`（`deny.toml` が無い。`TASK-668`）、crates.io の中身と上流の git のソースの一致、ビルド用の crate（`cc`・`cmake` など）の C、外部の監査の報告書の中身。
- 参照した URL（確認日 2026-12-12）: `https://crates.io/api/v1/crates/<crate>`、`https://github.com/<上の表の上流>`（`SECURITY.md`・`/security/advisories`・`/commits`）、`https://github.com/briansmith/untrusted/issues/74`、`https://github.com/RustSec/advisory-db/tree/main/crates`、`https://github.com/advisories`（`ecosystem=rust&affects=<crate>`）

### 7. 人が決めること

- 「検証済み」の基準（K11 の観点で足りるか、監査の記録を要るとするか）と、各部品の判定。
- 試験専用の crate の依存（`ring`・`rand` 系など）を検査の対象に含めるか。
- advisory に該当が出た場合の扱い（`DPOL-35`。今回は該当 0 件）。
- （→ 2026-12-12 追記: 基準と各部品の判定、試験専用の crate の依存の扱いは、8 の判定に書いた。上の文は記録した時点のもので、書き換えない）
- 署名・WebAuthn・TOTP の crate の選定（`TASK-762` 等）。

### 8. 判定

判定者: 利用者。日付: 2026-12-12。main が検証の結果と判定の案を示し、利用者が「ok」と答えたもので、記入は Claude が代わりに行った（#5166。原文は下）。

判定の範囲は `c32e611` の `Cargo.lock` にある版を、試験専用の crate で使うことまで。基準は 6e の A〜C で、外部の監査の記録は必須にしない。

| 対象 | 判定 |
|---|---|
| `ring` 0.17.14、`getrandom` 0.2.17・0.4.3、`rand` 0.10.4、`rand_core` 0.10.1、`chacha20` 0.10.2、`aws-lc-rs` 1.19.0、`aws-lc-sys` 0.47.0、`jsonwebtoken` 12.0.0、`pem` 4.0.0、`signature` 3.0.0、`simple_asn1` 0.6.4、`zeroize` 1.9.2、`zeroize_derive` 1.5.0、`base64` 0.22.1・0.23.1、`num-bigint` 0.4.8、`cpufeatures` 0.3.1（18 件） | 検証済み |
| `untrusted` 0.9.0・0.7.1 | 例外として受け入れる。C を満たさないが、`ring` と `aws-lc-rs` が内部で使うため単独では外せず、未対応の不具合の関数はどちらも使っていない。`ring` か `aws-lc-rs` の版を上げるときと、2027-06-12 の早い方で見直す（期限は、同じ日の名指しの問いへの利用者の選択。追跡先は #6553） |
| `rand_xorshift` 0.5.0、`rapidhash` 4.5.1、`core_detect` 1.0.0 | 対象外（暗号用途でない） |
| これから本体に入れる署名・WebAuthn・TOTP の部品 | 保留。採用する版を決めるときに検証する |

利用者の答えの原文（2026-12-12。Claude Code での利用者との対話。書き写したのは Claude）:

- 利用者の依頼: 「claude で検証できないですか？問題なかったら検証済みに変更したいです」
- main が示した基準: 「「検証済み」の基準は、次の 3 つとします。外部の監査記録は、必須にしません。」「出所が確かである」「未対応の脆弱性がない」「保守が続いている」
- main が示した判定の案（表の行）:
    - 「暗号に関わる 18 件（`ring`・`aws-lc-rs`・`jsonwebtoken` など）」→「検証済み（今の版を、試験専用で使う範囲）」
    - 「`untrusted` の 2 版」→「例外として受け入れる。理由は上のとおりで、`ring` か `aws-lc-rs` の版を上げるときに見直す」
    - 「暗号用途でない 3 件（`rand_xorshift`・`rapidhash`・`core_detect`）」→「対象外」
    - 「これから本体に入れる署名・WebAuthn・TOTP の部品」→「保留。採用する版を決めるときに検証する」
    - 「自作の有無と走査の仕組み（3/4・4/4）」→「基準を満たす」
- main の問い: 「この判定で記録してよいですか？」。利用者の答え: 「ok」
- その後の名指しの問いへの選択: 1/4 の節の判定は「満たす」、PR が走査を書き換えうる点は「今のまま、レビューで見る」、`untrusted` の見直しの期限は「2027-06-12（半年後）」（どれも main が推奨と示した選択肢）

基準の A〜C の細かい書き方（checksum の照合、advisory の取り方など）は、上の 3 つを Claude が具体化したものである。

これは部品の記録の判定で、spec の `LIB-21`・`DPOL-47` を「確定」に変えるものではない（どちらも検討中のまま。`ACPT-7`）。版が変わったら、この判定をそのまま当てない。

## 3/4 自作の暗号処理の走査の仕組み（#5169）

### 1. 目的と範囲

- 受入基準は 3 点: (a) 自作の暗号処理を探す走査の仕組みがある、(b) 範囲（対象・規則・限界）が文書にある、(c) 今の main で検出 0 件で通る。根拠は `LIB-21`・`DPOL-4`・`DPOL-47`。
- 仕組み: `scripts/check-crypto-primitives.sh`（`make crypto-scan`。名前は暫定）。make check 相当への組み込みと CI への搭載は 4/4（#5170）の範囲で、本節では行わない。
- 対象: `git ls-files --cached --others --exclude-standard -- crates/` のファイル。`crates/` の外（外部取得物・`scripts/`）は対象外。
- 合否の範囲: 本番メンバー（core・secret・db-tests・client・plugin-oidc・backend）。参考の範囲: 試験専用メンバー（host-stub・console-stub・it-harness・e2e-harness・load-harness・trial-deps と配下の fuzz）。
- 出力中の絶対パスは出さない設計で、記録にも書かない。

### 2. 基準

- base: `origin/main` の `1181a68`。
- 実行環境: GNU bash 5.3.9、ugrep 7.8.4（`grep`）。

### 3. 規則と限界

| 規則 | 扱い | 内容 |
|---|---|---|
| C1 | 合否 | 既知の暗号定数（SHA-1/2・MD5 の IV と K[0]、ChaCha/Salsa の sigma、黄金比、Poly1305 の clamp、Keccak の RC、P-256 の素数の断片、AES の S-box の先頭）。`_` を除き大小文字を区別しない |
| C2 | 合否 | インラインアセンブリ・アーキテクチャ固有の命令 |
| C3 | 合否 | Rust 以外のネイティブのソース（拡張子 `.c .h .cc .cpp .cxx .hh .hpp .hxx .inc .cu .m .mm .s .S .asm`。一覧に無い拡張子は当たらない） |
| C4 | 合否 | 暗号 trait の自前の実装 |
| C5 | 合否 | 同じファイルでの rotate と wrapping 演算の併存 |
| N1 | 参考 | 定義の名前に暗号の基本処理の語が入ること |
| N2 | 参考 | 本番メンバーの `build.rs` |

- 限界: 発見的な規則である。名前を変えた実装・10 進や別表現の定数・マクロで生成したコードは見落としうる。XML 署名は SAML の Plugin（段階 2）の側でまだ crate が無い。人のレビュー（TASK-83）の代わりにならない（CG-2）。 バイナリと判定されたファイルの grep 出力（行番号なし）は検出が落ちうる。ファイル名の `|`・`&` は出力の整形に混ざりうる。C3 は拡張子の一覧にある範囲だけを見る。
- fail-closed: メンバーが分類表に無い・表の重複・対象 0 件・制御文字を含むパス・grep の失敗は検査不能（2）。実行のたびに自己試験（陽性 S1〜S8・陰性 S9・S10）を先に流す。検査を外す引数・環境変数・例外の許可リストは無い。
- （→ 2026-12-12 追記: 検証で、手書きの定数時間の比較と、シフトと XOR による乱数も、この走査では見つからないことを確かめた。規則は変えていない）

### 4. 実行したコマンド

- `scripts/check-crypto-primitives.sh`: 終了コード 0。`selftest ok`。C1〜C5 は各 0。N1・N2（本番）は各 0。
- `make crypto-scan`: 終了コード 0。
- `scripts/check-crypto-primitives.sh foo`: usage を出して終了コード 2。
- 陽性の実地確認: 未追跡の一時ファイル `crates/core/src/zz_probe.rs` に C1 の定数を書いて実行 → C1 が 1 件、終了コード 1。確認後に削除した。

### 5. 結果

- 合否の範囲の検出: 0 件（走査したファイル: 本番 19・試験専用 127）。
- 参考の警告: 試験専用メンバーで 1 件（N1: `crates/host-stub/tests/assertion.rs:277`。関数名に `p256` の語が入る）。

### 6. 人が決めること

- 試験専用の crate を合否に含めるか、N1・N2 を合否に上げるか。
- 例外を許す仕組みの要否（本段では作っていない）。
- 規則の集合が十分か。
- （→ 2026-12-12 追記: 上の 2 つは #6207 の答え〔合否の対象と例外の仕組みは変えない〕のとおり。「規則の集合が十分か」には答えが無く、未決のまま残る。人のレビュー〔`TASK-83`〕か、走査の規則を変えるときの早い方で利用者に伺う〔Claude の案で、決定ではない〕）

### 7. 判定

判定者: 利用者。日付: 2026-12-12。main が検証の結果と判定の案を示し、利用者が「ok」と答えたもので、記入は Claude が代わりに行った（#5166。原文は 2/4 の 8）。

- 受入基準を満たす。走査の限界（3）は変わらず、人のレビュー（`TASK-83`）の代わりにならない。

## 4/4 検査に載せて記録する（#5170）

### 1. 目的と範囲

- 受入基準は 3 点: (a) `make check` に当たる検査の中で走査が必ず走る、(b) 結線後の実行結果を記録する、(c) `DPOL-4`・`DPOL-47` を緩めない（走査を外す道・例外の仕組みを足さない）。根拠は `LIB-21`・`DPOL-4`・`DPOL-47`。
- 結線先: `scripts/check.sh` の末尾から `scripts/check-crypto-primitives.sh` を呼ぶ。CI では必須の `check` ジョブが `make check` を呼ぶため、`ci.yml` とジョブ名は変えていない。
- 結線の後に走査を 2 回直した。`d53c99a` で ASM・C4RE・N1RE の語境界を `\b` から POSIX ERE の文字クラス（`BL`・`BR`）に書き換えた（`\b` を解さない grep の実装がありうるため。macOS の BSD grep での実行は未検証）。`be60de1` で C2 の grouped import（`use core::{…, arch}`）の検出を直した。分類（C1〜C5・N1・N2）と本番・試験専用の区分は変えていない。S19・S20 は main の `2a52326`（#6193）で入ったもので、base の取り込みでこの PR に来た（この PR で足したものではない）。この PR で自己試験に足したのは、陰性対照 S24〜S26（C2 の語境界）だけ。

### 2. 基準

- base: `origin/main` との merge-base `1e87b310aa7e6aa522385ba9c0087688236a0144`（`git merge-base HEAD origin/main` で確かめた）。実行の対象は head の `be60de1` に S24〜S26 の追加（未コミット）を載せた作業ツリー。
- 実行環境: GNU bash 5.3.9、ugrep 7.8.4（`grep`）。ローカルは linux。

### 3. 結線の内容

- `check.sh` は `set -e` の下で走査を引数なしで呼ぶ。`|| true`・条件分岐・環境変数による切り替えは無い。
- 走査の 1（違反）・2（検査不能）は `check.sh` の非 0 として伝わる。
- 走査を外す引数・環境変数・許可リストは足していない。

### 4. 実行したコマンド

- `make check`: 終了コード 0。ログは editorconfig-checker、shellcheck、crypto-scan の順。`selftest ok`、C1〜C5 は各 0、N1・N2（本番）は各 0、`scanned: production files 20, test-only files 131; violations 0`。
- 陽性の実地確認: 未追跡の一時ファイル `crates/core/src/zz_probe.rs` に C1 の定数を書いて `make check` → C1 が 1 件（`production files 21; violations 1`）、make の終了コード 2。`scripts/check.sh` の直接実行は終了コード 1。確認後に削除し、作業ツリーに残っていないことを `git status` で確かめた。
- `make test-hooks`: 終了コード 0。`# passed: 790, failed: 0`。
- 陰性対照 S24（`my_asm!`）・S25（`core::archive`）・S26（`use core::{march, mem};`）の変異試験: ASM の最初の `BL` を外すと S24、`core|std::arch` の `BR` を外すと S25、grouped import の `[^[:alnum:]_]` を外すと S26 が `C2 false positive` で落ちた。確認後に元へ戻し、差分が無いことを確かめた。
- `make help` は終了コード 0。説明の一致は 4/4 の初回に目で確かめた（今回は `check`・`crypto-scan` の説明を変えていない）。

### 5. 結果

- 合否の範囲の検出: 0 件（走査したファイル: 本番 20・試験専用 131）。
- 参考の警告: 試験専用メンバーで 4 件（N1: `crates/host-stub/tests/assertion.rs:277`、`crates/trial-deps/tests/dpol14_rsa_pkcs8.rs` の 20・59・77 行）。評価はしない。
- CI（head `be60de1`、run 46125015043・ubuntu）の `check` ジョブ: 成功。ログに `selftest ok`、C1〜C5 は各 0、`production files 20, test-only files 131; violations 0`、警告は上と同じ 4 件。同 run の `hook script tests`（ubuntu・macos・macOS bash 3.2）・`lint`・`build + test` も成功。run 46122215318 は取り消し。
- 上の CI は S24〜S26 を足す前の head の結果。足した後の CI は未実行（push 後に確認）。macOS の BSD grep での走査の直接の実行は未検証（追跡先: #6207。`hook script tests` の macos ジョブは `make test-hooks` で、`make check` ではない）。

### 6. 人が決めること

各項目の追跡先: #6207

- 載せ先（`check` か `lint` か）の最終の判定。
- ジョブ名 `make check (editorconfig-checker + shellcheck)` に走査を出すか（必須チェックの登録名の変更を伴う。設定は変えていない）。
- 試験専用の crate を合否に含めるか、N1・N2 を合否に上げるか、例外を許す仕組みの要否（3/4 から持ち越し）。
- CI は PR の head のスクリプトを走らせるため、PR 自身が走査や `check.sh` を書き換えうる。信頼済みの検出器の方式が要るか（追跡先: #6207）。

### 6a. macOS での make check（2026-12-12 追記）

4/4 の 5 の「macOS の BSD grep での走査の直接の実行は未検証」に対する、後からの記録である。上の 4/4 の文は記録した時点の事実として変えていない。

- 基準 commit: `077057b`。環境: macOS（arm64）。
- ツール: editorconfig-checker v3.6.1、shellcheck 0.11.0、grep は BSD grep 2.6.0-FreeBSD。
- `make check`: bash 5.3.20 と `/bin/bash` 3.2.57 のどちらでも終了コード 0。crypto-scan は C1〜C5 が各 0 件、本番 55・試験専用 137 ファイル、`violations 0`。
- `make secret-scan`: 同じく両方で終了コード 0（2435 ファイル、0 件）。
- `make test-hooks` はここでは流していない。

### 7. 判定

判定者: 利用者。日付: 2026-12-12。main が検証の結果と判定の案を示し、利用者が「ok」と答えたもので、記入は Claude が代わりに行った（#5166。原文は 2/4 の 8）。

- 受入基準を満たす。6 の項目のうち、載せ先・ジョブ名・合否の対象・例外の仕組みは、#6207 の答えのとおり変えない。
- PR 自身が走査や `check.sh` を書き換えうる点は、仕組みを足さず、それらを変える PR の差分を PR 前の監査とレビューで見る（同じ日の別の問いへの利用者の選択）。

## 追記（2026-11-27）: trial-deps の dev への導入

上の記録の「`aws-lc-rs`・`jsonwebtoken` は lock に無い」（48・95・181・189・223 行付近）は、記録した時点の事実で書き換えない。
その後 #6164 で `crates/trial-deps` の dev 依存として `jsonwebtoken` 12.0.0・`aws-lc-rs` 1.19.0・`pem` が `Cargo.lock` に入った（`DPOL-14` の試験用）。
これは試験専用（dev）として受け入れたもので、本体の crate の選定ではない（利用者の決定。署名の実装の選びと `jsonwebtoken` の採否は上の記録のとおり未定）。
`rsa` は引き続き lock に入らない（`cargo tree --locked -i rsa` が 0 件）。

## 追記（2026-12-24）: `getrandom` 0.4.4 の判定

2/4 の 8 の判定は 0.2.17・0.4.3 が対象。0.4.4 は利用者が 2026-12-24 に試験専用の範囲で「検証済み」と判定した。材料と判定の記録は [task-682-update-01.md](task-682-update-01.md)。
