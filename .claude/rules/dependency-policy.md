---
paths:
  - "Cargo.toml"
  - "**/Cargo.toml"
  - "Cargo.lock"
  - "deny.toml"
  - ".cargo/**"
description: >
  本体の依存 crate の追加・更新・feature 選択の規約。PoC で確かめた版と版の記録（相手側の部品の版の固定と照合は組込み先）、
  暗号の自前実装の禁止と JWT の backend（DPOL-4・17・47）、rsa・openssl・native-tls の bans（DPOL-10・11・13・18・21・46）、cargo-deny と
  cargo-audit の 5 検査とライセンスの許可リスト（DPOL-20〜25・33〜35）、試験用の feature を作らないこと、依存を足すときの
  確認手順（cargo deny / cargo audit / cargo tree -i。rsa・native-tls・openssl・web-sys・HTTP クライアントの具象 crate の逆引き）を定める。プロファイルと target/ の掃除は rust-build-profile。
---

# 依存の方針（Cargo）

正本は `docs/spec/04-behavior/dependency-policy.md`（DPOL）。多くの DPOL は本番の crate が無く検査が未実施のため「検討中」だが、
守る規則として扱う。ここに無い判断（依存・例外の追加）は原文を確かめ、決まっていなければ利用者に伺う。
`[profile]`・`target/` の掃除・CI キャッシュへの影響は `./rust-build-profile.md` に従い、ここでは繰り返さない。crate の構成と依存の向きは `./coding-rust.md`、本体と組込み先の境界は `./library-boundary.md`。
組込み先の本番のバイナリの依存監査・advisory の運用は組込み先が持ち、本体の禁止の依存を下限として含める（DPOL-11・DPOL-18・DPOL-34 の改訂）。

## 版

- 下の版は PoC・受け取りで確かめた版。spec は本番の版を要件にしていない。
  - `webauthn-rs` 0.5.5: 既定の options を実測した版（PKEY-4）。既定の options に頼る前提を変える更新は原文と突き合わせる。
    state の期限は検査しないので、core 側で `now < expires_at` を判定する（PKEY-11）。
  - `fandhe-backend` 0.6.0: 2026-10-27 公開の版を受け取った記録（`D-2026-10-28-2`）。固定する版は部品の差し替えのときに決める（同）。
  - `sqlx` 0.9.0 と `AssertSqlSafe`（AUDB-43。移管済み）は組込み先の `-db-pg` の担当。本体は `sqlx` に依存しない（DPOL-37。`./db-layer.md`）。
- 相手側（`fandhe-backend`・`fandhe-frontend`）の部品の版の固定と、固定した版での流し直しは組込み先の担当（DPOL-9・CSRF-13。移管済み。`A-2026-10-16-5`）。
  本体に残るのは `Cargo.lock` のコミットと、`webauthn-rs` 0.5.5 の版の記録（PKEY-4。固定の根拠は DPOL-4・DPOL-10）。
- 外向き通信は、本体が組込み先に要求する契約（信頼する CA は設定で渡されたものだけ・OS の信頼ストアを使わない・リダイレクトを追わない・打ち切り時間を持つ）を持つ
  （DPOL-46・HOST-7）。契約は `OutboundHttp` で受け、実装は組込み先が持つ。本体の依存に HTTP クライアントの具象 crate（`reqwest` 等）を持たない
  （利用者の決定 `D-2026-11-20-4`。根拠は HOST-7 の期待欄。HOST-9 は依存に現れてよいのを組込み先の実装側に限る。HOST-7・HOST-9 はいずれも検討中・〔提案〕。`D-2026-11-20-4` 自体は利用者の決定）。
  実クライアント（`reqwest` の `rustls-tls-manual-roots` 等）の選定と本番の依存解決での検査は組込み先（DPOL-46 の行内分割）。

## 暗号

- 暗号・署名・乱数・パスワードハッシュ・WebAuthn の検証は保守されている既存 crate に任せ、自前の実装 0 件（DPOL-4・DPOL-47）。
- 自前の実装 0 件は `scripts/check-crypto-primitives.sh`（`make crypto-scan`）で発見的に走査する（LIB-21・TASK-715 3/4）。`make check`（CI の check ジョブ）からも呼ぶ（4/4）。合否は本番メンバーだけで、試験専用 crate は参考の警告にとどめ、含めるかは人が決める。規則は人のレビューの代わりにならない。
- JWT の署名・検証は `aws-lc-rs` か `ring`（DPOL-10・DPOL-11）。
- `jsonwebtoken` は `aws_lc_rs` feature だけ。`rust_crypto` は `rsa` を引くので有効にしない（DPOL-17）。
- `jsonwebtoken`・`openidconnect` の版を上げる PR では、Ed25519 を読めるかの確認を起こす（追う TASK は `TASK-822`。担当・工数は `D-2026-12-08-8` の (3)、MS-10 は `D-2026-12-09-2` の (3)(T-06)、番号は同 (3)(追加-a)〔利用者の個別の選択〕。(3)(T-06) は利用者の一括の答え「全て推奨で」（個々の問いへの答えではない。範囲は選ばれた選択肢の題と説明文まで。同 (4)(a)。記録者の読み））。確認の記録は auth の spec の `03-poc` に置き、自動の依存更新の PR ではマージ前のレビューで Claude が材料を作り、合否と記録は人が行う（ACPT-7）。ES256・RS256 だけの今の要求（`SIGN-8`・`OCL-15`）は、人が記録するまで効く。どの行の要求値も変わらず、規則 1 の確認の記録に当たらない（同 (4)(d)）。材料は `docs/records/task-822-ed25519-check.md`。
- `jsonwebtoken` で署名する場合（採否は TASK-347 で人が決める）、RS256 の PKCS#8 の署名鍵は `EncodingKey::from_rsa_pem` で渡し、`from_rsa_der` を使わない（DPOL-14。DER は PKCS#1 を期待し署名に失敗する）。試験は `crates/trial-deps/tests/dpol14_*.rs`。

## bans

| 対象 | 規則 | 根拠 |
| --- | --- | --- |
| `rsa`（RUSTSEC-2023-0071） | 本番の依存（RP 向けの `fandhe-auth-client` を含む）に 0 件 | DPOL-18・DPOL-21（未評価。逆引きだけでは満たさない） |
| `openssl` | 直接の宣言 0 件。逆依存の根は `webauthn-rs` 系だけ。`vendored` 不可。配備物は配備先の OpenSSL に動的にリンクする（版の記録 DPOL-12 は移管済みで、実行は組込み先）。静的リンクを強いる `OPENSSL_STATIC` 系と `PKG_CONFIG_ALL_STATIC` 系（`<TARGET>_` 接頭辞付きを含む。上流が実際に読むのは、openssl-sys 0.9.117 が `OPENSSL_STATIC` と大文字・`_` 化した `<TARGET>_OPENSSL_STATIC`、pkg-config 0.3.34 が接頭辞なしの `OPENSSL_STATIC` と `PKG_CONFIG_ALL_STATIC`。`<TARGET>_PKG_CONFIG_ALL_STATIC`・ハイフン入りの名前・接尾辞の `OPENSSL_STATIC_<target>`・`PKG_CONFIG_ALL_STATIC_<target>` は上流が読まないが、安全側に多めに数える。上流の版を上げたら読む名前の形を確かめ直す。環境と `[env]` の両方）を repo の `.cargo/config*` と検査の環境に置かない（`D-2026-10-17-34` の (1)）。本体の検査は本番の木の `openssl-sys` の件数を報告するだけで、版の記録と最終バイナリのリンクの確認は組込み先 | DPOL-10・DPOL-11・DPOL-13（`vendored` は `scripts/check-openssl-vendored.sh`〔`make lint`・`make no-vendored`〕で機械的に検査する。合否の対象は試験専用メンバーを除いた本番メンバーの normal・build 依存で、既定 feature と `PROD_FEATURES` で明示した feature だけ。全 feature を有効にする走査は警告だけの参考。静的リンクを強いる設定の検査は R4、TASK-667 (2/4)） |
| `native-tls` | 使わない。外向き通信の TLS は OS の信頼ストアに頼らない（DPOL-46。実クライアントの選定は組込み先） | DPOL-46 |
| `web-sys` | サーバー側のビルドに 0 件。引いてよいのは `fandhe-auth-webauthn-wasm`（段階 2）だけ。サーバーのビルドの確認は組込み先のビルドにも課される | DPOL-40・`D-2026-10-17-35` の (2) |

- RP 向け crate の JWT 検証部は自前の薄い検証部で、`rsa` を入れない（DPOL-21）。`fandhe-backend` の `REQ-16` は 0.5.0 で提供済みで、
  版を固定し、再試験の後に差し替える（DPOL-21・`A-2026-10-16-5`）。版の固定と再試験（ACPT-16・ACPT-23 等）の実施は組込み先が行う（DPOL-9。移管済み）。
  本体側は `Cargo.lock` と版の記録を持つ。
  - 2026-12-12 の追記: RP 向け crate について `openidconnect` を使う前提で書かれた残りの箇所（`OCL-52`・`TASK-320`・`TASK-322`）も、この検証部に揃った（`D-2026-12-12-14` の (3)(d)。揃えた行は同 (4)(g) の記録者の読み）。`fandhe-auth-client` の依存に足さない。PoC や適合の試験の相手としての記述と `TASK-822` の確認は変わらない。

## cargo-deny と cargo-audit

- `deny.toml` はまだ無い。本番の厳格版は TASK-668 で作る。TASK-2 は `[licenses.private] ignore = false` の設定の下書きまでで、
  `fandhe-backend` の `deny.toml` との照合は組込み先の担当（DPOL-44・TASK-683。移管済み）で、本体は TASK-668（厳格版）と TASK-2 の残りだけを持つ。
  作るまで下の基準を手元の確認に使う。MPL-2.0 を `fandhe-backend` の許可リストに足さない条件は緩めない（DPOL-45。移管済み）。
  2026-12-19 の追記（#322。上の文は記録した時点のもので、書き換えない）: `deny.toml` は TASK-668 (1/6) で置いた。範囲は `[graph]` の `all-features = true` と `[bans]` の `rsa` の deny だけで、`[advisories]`・`[licenses]`・`[sources]` は未（例外は無い。DPOL-20）。
- advisories・bans・licenses・sources の 4 検査と `cargo-audit` の 5 つが全て成功しない変更はマージしない（DPOL-34）。
  CI の枠は `ci.yml` の `deps-audit`（道具の導入と 5 つの検査の実行。TASK-680 2/6 で結線）。契約は `./github-actions.md` の「依存の検査の拡張点」（移した先を指す）。
- 依存の変更のたびと、変更が無い期間も 1 日 1 回流す。1 日 1 回は初期値で、本番の開始から 3 か月の後に見直す。新しい advisory が
  見つかったら運用の監視の警報の経路（DPOL-34 の改訂では組込み先が持つ）で運用担当（人）へ知らせる（DPOL-35）。
- advisory DB は実行の前に 1 回だけ取得し、全ての実行に `--disable-fetch`（cargo deny）・`--no-fetch`（cargo audit）を付ける。
  `Cargo.lock` は書き換えない（DPOL-33）。使った DB の commit と取得日は、今は記録していない（下の記録の項）。
- licenses の許可リスト: MIT・Apache-2.0・Apache-2.0 WITH LLVM-exception・Unicode-3.0・BSD-3-Clause・ISC・BSD-2-Clause・
  MPL-2.0・BSL-1.0・CDLA-Permissive-2.0・Zlib・NCSA。NCSA は `libfuzzer-sys`（`(MIT OR Apache-2.0) AND NCSA`）のために足した（許可リスト全体に足す選択〔main の読み〕。確定の範囲（QP-2 の 18 ワークスペース）は広げない。crate 限りの例外（`[[licenses.exceptions]]`）にするかは、`deny.toml`（TASK-668）を作るときに決める未定。DPOL-22 の 2026-11-20 追記・`D-2026-11-20-9`。足した後の厳格版の通過は本番の依存解決では未確認）。LGPL-2.1-or-later は `r-efi` に限った例外で、単独の LGPL は通さない（DPOL-22・DPOL-24）。
  （→ 2026-12-22: NCSA は許可リストに足さず、`libfuzzer-sys@=0.4.13` に限った例外にする〔利用者の決定。`docs/records/task-680-deps-audit-ci.md`〕。上の文は記録した時点のもので、書き換えない）
- 自身の crate は `license = "MIT OR Apache-2.0"` を宣言する（DPOL-26・`D-2026-10-23-8`）。
- sources は crates.io だけ。git 依存・他の registry 0 件（DPOL-25）。
- 例外（`ignore`・`skip`・許可の追加）には理由・期限・対象 crate の範囲を同じ場所に書く（DPOL-20）。
  例外を足すか、advisory をどう扱うかは人が決める。AI は案と根拠を示すところまで（DPOL-35）。

## feature

- 試験用の経路・ログインを省く分岐・検証を外す feature を `[features]` に作らない（DPOL-28・DPOL-30〜32）。
  DPOL-29（試験用のログインを feature で足す次点の案。Could・検討中）は採っていない。
- 試験用の仕組みで、本番のビルドに現れない例外は次の 2 つだけ。
  - 契約テストの変異スイッチ。既定で無効（`default` に入れない）の feature か別 crate に閉じ、環境変数だけで有効にならない（DPOL-31）。
  - メモリの代替アダプター。試験用 feature の後ろか、試験専用の別 crate（本番の crate・Plugin から依存されない）に置き、本番の `cargo tree -e features` に現れない（LIB-6 の読み。2026-12-01 の利用者の決定）。
    （→ 2026-12-12: 「LIB-6 の読み。2026-12-01 の利用者の決定」は、spec に `D-2026-12-12-1` の (3)(a) として記録された〔利用者の一括の答え「1. ok」の範囲は示した表の推奨の欄と補足の文まで。(4)(a)〕。`dev-dependencies` を含むかは同 (5)(a) で未決で、決まるまでは含む側で読む（記録者の読み。伺う時期は同 (5)(a)）。上の文は記録した時点のもので、書き換えない）
  運用・検査用の `Ops` は組込み先の担当（DPOL-38 の改訂）で、本体は作らない。
- `jsonwebtoken`（DPOL-17）は、決まった feature 以外が有効になっていないかを `cargo tree -e features` で確かめる。
- HTTP クライアントの具象 crate（`reqwest` 等）は本体の依存に現れないことを `cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i reqwest` で確かめる（合格: 一致なし。HOST-7・HOST-9）。下の確認手順の bash ブロックにも入れてある。
  限界: 機械の検査は `reqwest` の 1 名前だけを見る。他の具象 crate（`hyper` の client・`ureq` 等）はレビューで見る。
  検査する名前の一覧と `deny.toml` の bans への追加は未定（TASK-668 で決める。利用者が決めるまで名前を bans に足さない）。
  （→ 2026-12-12: 上の限界の「1 名前だけ」は `deny.toml` の bans と上の逆引きの話で、そのまま残る。本体の 4 crate（`core`・`secret`・`db-tests`・`client`）の本番の依存（`cargo tree -e features,normal,build --target all`）には、`scripts/check-lib-deps.sh` が `reqwest`・`ureq`・`isahc`・`surf`（区分 `http-client`）と `web-sys`（区分 `browser`）を完全一致で禁止する表の 5 行を足し、`make lint` の末尾から呼ぶ（#5164）。
  利用者の 2026-12-12 の一括の答え（範囲は示した表の推奨の欄と補足の文まで。`D-2026-12-12-1` の (4)(a)。#6204・#6209・#6213）による。表の採用と 5 名の追加の出どころは `D-2026-12-12-1` の (3)(c)で、区分まで含むと読むのは記録者の読み（同 (4)(d)。新しい 2 区分は `D-2026-12-12-3` の (4)(f)）。`HOST-7`・`DPOL-1` を `TASK-714` の対象に足すのは `D-2026-12-12-3`。区分の名前は 2026-12-12 の答えで今の名前のまま（`D-2026-12-12-4`）。完全一致にすることは Claude の案。`wasm-bindgen`・`js-sys`・AWS の SDK の下回りは今は足さない（`D-2026-12-12-3` の (3)(b)。「誤検出のおそれ」などの理由は main の材料で、利用者の答えの範囲ではない）。#6204・#6209 の残りの候補も今は足さない（`D-2026-12-12-4` の (3)。`fandhe-` で始まる名前は `family` の行で今も当たる）。見直すのは `TASK-668` の一覧を作るとき、または当たる crate を足すとき（`D-2026-12-12-4` の (4)(c) の記録者の読み。早い方）。`deny.toml` の bans の一覧は `TASK-668` のまま、この 5 行は bans の代わりにならない。行の集合は〔提案〕のまま。上の文は記録した時点のもので、書き換えない）

## 依存を足す・更新するときの確認手順

この手順は暫定で、cargo-audit の DB の取得が監査を兼ねており DPOL-33 の取得と監査の分離を満たさない。正式な手順と記録の様式は TASK-679（DPOL-33）、`deny.toml` は TASK-668 で決める。
（→ 2026-12-19: `deny.toml` は TASK-668 (1/6) で `[graph]`・`[bans]` の `rsa` だけ置いた。上の文は書き換えない）
この手順の合格を DPOL-34 の合格とは扱わない。
cargo-deny・cargo-audit の結果は、どの設定が読まれたかを確かめる手順が決まるまで（TASK-668・TASK-679）、`deny.toml` の有無にかかわらず参考結果（規約の合否ではない）とする。DPOL-18・DPOL-20・DPOL-21・DPOL-22・DPOL-24・DPOL-25・DPOL-33・DPOL-34 は PR 本文に「未評価」と書く（`dependency-auditor` Agent の手順と同じ）。

ルートで次を実行し（`dependency-auditor` Agent も同じ手順で流す）、結果（参考結果。DPOL-18・DPOL-20・DPOL-21・DPOL-22・DPOL-24・DPOL-25・DPOL-33・DPOL-34 は未評価）と、例外を足したならその理由を PR 本文に書く。

```bash
# advisory DB の取得（実行の前に 1 回だけ。DPOL-33）。取得日・DB の版は記録しない（下の記録の項。TASK-679 で決める）。失敗の扱いは下の取得の失敗の項
cargo deny fetch
scripts/check-audit-config.sh fetch         # 取得を兼ねる先行実行の前の段（CARGO_HOME は未設定か空。非 0 なら流さない）
cargo-audit audit --file Cargo.lock         # cargo-audit の DB の取得を兼ねる（QP-2 の手順。alias で覆われないよう直接起動する）

# 取得なしで流す（DPOL-33・DPOL-34）
cargo deny --locked check --disable-fetch   # advisories・bans・licenses・sources
scripts/check-audit-config.sh no-fetch      # 設定が無いことと advisory-db の状態（非 0 なら cargo-audit を流さない。入口は cargo-audit audit を直接起動する）
cargo-audit audit --no-fetch --file Cargo.lock   # cargo-audit 0.22.2 には --locked が無いため、下の git diff で書き換えが無いことを確かめる
git diff --exit-code Cargo.lock      # 意図しない Cargo.lock の書き換えが無いこと（依存を足した変更では差分を目視で確かめる）

# PROD_FEATURES: 本番のビルドで有効にする feature を `<crate>/<feature>` のカンマ区切りで明示する（無ければ空）。--all-features は使わない
# SERVER_FEATURES: サーバー側の本番の feature だけを `<crate>/<feature>` のカンマ区切りで渡す（--workspace と併用する feature は必ずこの形。無ければ空）
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i rsa         # 検出なし（参考）は「did not match any packages」または終了コード 0 の「nothing to print」（一致なし。下の注記）。DPOL-18・DPOL-21 は厳格版の bans も要るため、逆引きだけでは満たさない
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i native-tls  # 参考: 同上
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i openssl     # 参考: 一致なし、または逆依存の根が webauthn-rs 系だけ
cargo tree --locked --workspace --exclude fandhe-auth-webauthn-wasm -e normal,build --target all --features "$SERVER_FEATURES" -i web-sys      # 参考: 一致なし（DPOL-40。`fandhe-auth-server` は組込み先の担当で、ここでは確かめない）
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i reqwest     # 参考: 一致なし（HOST-7・HOST-9。名前は reqwest だけ。上の「feature」の限界を参照）
```

- advisory DB の記録（DPOL-33）: DPOL-33 は Should で、使った DB の commit と取得日の両方の記録を求めるが、今は記録していない。取得日も DB の版も「未記録（TASK-679 で決める）」と書く。取得の開始ログ（`Fetching advisory database from` 等）・終了コード・DB の HEAD・取得元との照合（`ls-remote` 等）は、どれも取得や DB の版の根拠にしない。記録の手順は TASK-679 で決める。
- advisory DB の取得の失敗（DPOL-33）: `cargo deny fetch` は、非 0 で終わったとき、または出力に DB の取得の誤りがあるときに取得の失敗とする（終了コード 0 でも失敗し得るため、出力も読む）。取得の失敗を PR 本文に書き、cargo deny の advisories の結果を「実行失敗」とする（手元に残った DB で得た「検出なし」を参考結果に入れない）。`cargo-audit audit --file Cargo.lock` は取得と監査を兼ね、advisory の検出でも非 0 で終わるため、終了コードだけで取得の失敗と読まない。出力に DB の取得の誤りがあるとき、または取得の誤りか検出かを出力から読み分けられないときに取得の失敗とし、取得の失敗を PR 本文に書き、cargo-audit の結果を「実行失敗」とする。非 0 の終了は、cargo-deny では取得の失敗の記録に使い、cargo-audit では出力と合わせて読む。どちらの道具でも、終了コード 0 や失敗の表示が無いことは取得の成功や DB の版の根拠にしない（上の記録の項。`dependency-auditor` Agent の Step 2 と同じ扱い）。
- cargo-deny・cargo-audit の結果は、どの設定が読まれたかを確かめる手順が決まるまで（TASK-668・TASK-679）、すべて参考結果とする。DPOL-18・DPOL-20・DPOL-21・DPOL-22・DPOL-24・DPOL-25・DPOL-33・DPOL-34 の判定は未評価とする。cargo-deny が読まれ得る設定ファイルの名前は未確認の例として、`deny.toml`・`.deny.toml`・`.cargo/deny.toml` がある（確かめ方は決めていない。親ディレクトリの設定を探すかも未確認。TASK-668）。
  cargo-audit が読む設定は 0.22.2 の実測で確かめ、`scripts/check-audit-config.sh fetch|no-fetch`（`make audit-cfg`・`make audit-cfg-nofetch`）で「承認済みは無し」と DB の置き場を検査する（暫定。DPOL-34・TASK-679）。実測: `<cwd>/.cargo/audit.toml` が読まれ、無いときに限り `$CARGO_HOME/audit.toml`（未設定・空なら `$HOME/.cargo/audit.toml`。相対パスの `CARGO_HOME` は cwd 基準）が読まれる。`<cwd>/audit.toml`・親ディレクトリ・`-f` の lockfile のディレクトリの `.cargo/audit.toml` は読まれない。設定の指定・無効化の CLI オプションは無い。壊れたシンボリックリンクは「無い」扱い、ディレクトリは誤りになる。版を上げたら測り直す。advisory DB の置き場は `$CARGO_HOME/advisory-db` で、どちらの段も `CARGO_HOME` が既定（未設定か空）であること、取得なしの前の段は DB が git の作業ツリー・advisory あり・変更なしであることを確かめる。HOME の差し替えと偽の git リポジトリ（作業ツリー・advisory 1 件以上・変更なしを満たす偽の DB）は防げない。DB の git の設定・index の細工（skip-worktree・assume-unchanged・sparse-checkout 等）も偽の git リポジトリと同じ種類で防げない（git status は `core.fsmonitor` を空にし、未追跡・無視されたファイルも出し、`--no-optional-locks` で流す）。限界として TASK-679 で追う（DPOL-33・DPOL-34）。
  `.cargo/config.toml` の `[alias]` は `cargo audit` を覆い隠せるため、`cargo-audit audit` を直接起動する。
- `cargo tree -i` は一致が無いとき `error: package ID specification ... did not match any packages` を出し、終了コードは
  0 にならない（cargo 1.100.0 で 101 を確認）。対象が `Cargo.lock` にあっても指定した依存の種類・feature のグラフに無いときは、終了コード 0 で `nothing to print` を出す。`--workspace` を付けないと、ルートが virtual manifest でない場合にルートの package の木しか見ない。他の誤りでも非 0 になるので、終了コードだけで合否を決めず、出力の文言を確かめる。
  「一致なし」と読むのは、stderr を取得でき、指定した `-i` の対象（例: `rsa`）についての `did not match any packages` の診断だけのとき、
  または終了コード 0 で `nothing to print` の他に木の出力が無いときで、後者を実行失敗と書かない。
  stderr を取得できない・別の誤り（lockfile・manifest・fetch・未知の feature 等）・別の対象への診断は「実行失敗」で不合格とし、「依存なし」と読まない。
  `absent`（一致なし）と、`--exclude` 等で絞り込んだ結果の 0 件（`filtered`）は区別して書く。集計行でも混ぜず、禁止依存が見つからなかったことだけを示すなら絞り込みの有無を併記する。
  `openssl` が見つかったときは、手動で確認した結果（逆依存の根と、DPOL-10・DPOL-11 への適合の判定）を PR 本文に記録する。
- `-e normal` だけでは build-dependencies が抜けるので `-e normal,build` で見る。dev-dependencies は除く。試験だけで使う依存の
  監査は `-e dev` を足して別に見る。
- `--all-features` は DPOL-31 の変異スイッチなど試験用の feature も有効にし、本番のビルドの木と変わるので使わない。
  feature を明示しないと既定の feature だけを見る。
- 本番のビルドで有効にする非既定 feature を足す変更では、同じ変更で `PROD_FEATURES` も更新する。更新しないと、その feature が引く経路（例: `openssl-sys/vendored`）が合否の検査（`make no-vendored`・DPOL-13）から外れる。
  `scripts/check-openssl-vendored.sh` は環境変数 `PROD_FEATURES` を同じ形式で受け、合否の走査に含める。
- `web-sys` の確認は、`fandhe-auth-webauthn-wasm` を `--exclude` で除いた workspace 全体に `--target all` を付けて行う（crate ごとの `-p` は使わない）。`--exclude` の crate が workspace に無い間（段階 2 の前）は `--exclude` を外して流す。組込み先の本番のバイナリでの確認は組込み先が持つ。
- TASK-4 の選定基準は K1〜K12（`D-2026-11-20-7`）。K7: 試験の道具は dev 依存か別の workspace に置き、本番の依存の木に入れない。K11（推移依存の少なさ・保守）は、数の閾値を置かず、次の 4 つで見る（利用者の決定。`D-2026-11-20-14` の (4)(d)）:
  最新の安定版・既知の advisory 0 件・feature は必要最小・依存の `rust-version` が MSRV 以下（MSRV は `D-2026-11-20-12`）。新しい crate を足すときも同じ 4 つで確かめる。
- 選定の結果（`D-2026-11-20-6`〜`10`・`14`）。版は spec の記録時点のもので、版の固定の手順は spec に記録が無く未定:
  - 版と feature の選び方（`D-2026-11-20-14` の (4)(a)(b)(c)）: 版は、可能な限り安全な最新の安定版（pre-release を除く）。最新の安定版が依存の `rust-version` で MSRV（`D-2026-11-20-12`）を超える、または既知の advisory があるときは、条件を満たす旧版を勝手に選ばず、その crate を上げずに利用者へ確かめる（この場合の扱いは `D-2026-11-20-14` に定めが無く未定。決める人は利用者）。feature は `default-features = false` から要るものだけを足す。
    口は `tracing` が `std` だけ・`metrics` が既定。試験の道具は `tracing-subscriber` が `fmt` だけ・`proptest` が `std` だけ（`fork`・`timeout` を外す）・`syn` が `full`・`parsing` だけ・`libfuzzer-sys` が既定
    試験の道具の feature は試し実装（`crates/trial-deps`）で選んだ組で、`log` の記録は `fmt` だけでは捕獲に届かない。`TASK-518` で `log` を捕まえるために要る feature（例: `tracing-subscriber` の `tracing-log`。または試験専用の別の捕獲の経路）は、(4)(a) の「要るものだけを足す」として足してよい。足すときは K11 の 4 つで確かめる。`tracing-log` を採る場合、feature を足すだけでは `log` から `tracing` への転送は始まらない（試し実装の捕獲は `with_default` の局所の subscriber）。試験の中で転送を初期化し、`log` を経由した陽性対照が捕獲先に届くことを確かめる（SECR-23・AAUD-30・AAUD-31。経路ごとの陽性対照は `./coding-rust.md` の TASK-518 の箇条）
  - ログの出す口 `tracing`・計測の出す口 `metrics`（本体の依存）。`tracing-subscriber` は dev-dependencies だけ（`D-2026-11-20-8`）
  - property test は `proptest`、fuzz は `cargo-fuzz`（`libfuzzer-sys` を使う）。いずれも本番の依存の木に入れない（K7）。
    fuzz の nightly は日付で固定せず最新を追う。実行の記録に nightly の版を残すかは **未定**（`D-2026-11-20-9`）
  - `SECR-21` の構文木の走査は `syn` を使う自前の検査（`D-2026-11-20-10`）。置き場は spec に記録が無く **未定**。
    マクロ呼び出しの中の型を見落とすかは `TASK-514` の試し実装で確かめる（main の読み）
  - 最小の試し実装（TASK-4 の成果物）は実装 repo に入った（`crates/trial-deps`。`D-2026-11-20-14` の (1)）。引き継ぎ先の TASK は spec の `TASK-4` の追記で引く
  上の対象以外の依存は選定の記録に無いので、足す前に利用者へ確かめる。メール送信と外向き HTTP クライアントは選定の対象から外れた。本体は口と契約テストだけを持ち、具象は組込み先が選ぶ（`D-2026-11-20-4`・`HOST-7`・`AMTH-14`・`AAUD-40`・`DPOL-46`）ので、本体の依存に足さない。

2026-12-14 の追記（利用者の常設の承認。会話での回答「推奨で / 入れた方がいい時は追加したいです」。spec の `D-2026-12-14-1`（Fandhe-AI/fandhe-auth-spec #171。2026-12-14 の利用者の回答の記録）の (3)(c)(d)(e) に記録された。上の文は記録した時点のもので、書き換えない）:
入れた方がよいと推奨できる依存の追加のうち、次の両方を満たすものは、足す前に伺わずに進めてよい。PR 本文に対象・理由・範囲を記録する。

- 対象: 既に workspace にある版で、本番のビルドに入らないもの（試験専用 crate の依存・本体 crate の dev-dependencies）。
- 範囲の読み: 回答の字句は広いが、承認として扱うのは上の対象の依存だけに限る（広げる解釈は取らない）。追跡先は spec の `D-2026-12-14-1` の (3)(c)・(4)(c) である。
- 対象外（今までどおり利用者に伺う）: 本体の crate の本番依存の新規、既存 crate への新しい feature の追加（feature の統一で本番の木・禁止の構成へ波及し得る）、`rsa` など禁止・注意の依存、workspace に無い新しい crate、判断が割れるもの。
- 理由: 試験・dev だけの依存は本番の木に入らず、規定の確認手順で確かめられるため、都度の問いを省いて進める。
- 期限: この常設の承認は 2027-06-14 で失効し、続けるには利用者の更新が要る（`D-2026-12-14-1` の (3)(d)(e)。利用者の決定。2026-12-14 の回答「6か月で見直す」）。更新が無いまま過ぎたら、依存の追加は毎回伺う。Claude は延ばさない（同 (4)(b)。記録者の読み）。
- 見直しの契機（期限とは別）: 依存の方針（本ファイルの対象・禁止の表）を改めるとき、または本番の木に入る追加が要るときは、改めて利用者に伺う。
- 上の確認手順（逆依存の確認を含む）は省かない。承認は足すかどうかの扱いだけで、手順の結果の読み方は変えない。
- 人が確認したという記録ではなく、利用者の決定の記録である。

2026-12-17 の追記（上の文は記録した時点のもので、書き換えない。正は spec の `D-2026-12-17-1` で、ここはその索引）: 利用者が 2026-12-17 に、`subtle` 2.6.1 を `fandhe-auth-core` の本番依存に足すことを承認した（TASK-766・#5660。理由は DPOL-47・AMTH-17 の定数時間比較の自作の禁止。`default-features = false` で、feature は使わない）。承認するのは `subtle` を `fandhe-auth-core` の本番依存に足すことだけで、版は 2.6.1 以上 3 未満に限る。ほかの crate への `subtle` の追加、`subtle` への feature の追加、ほかの本番依存の追加は今までどおり毎回伺う。上の確認手順（`cargo deny`・`cargo audit`・逆依存の確認を含む）は省かない。

- 期限: 日付の期限は置かない（利用者が 2026-12-17 に決めた。spec の `D-2026-12-17-1` の (3)(b)）。期限の代わりに下の見直しの契機で見直す。
- 見直しの契機: `subtle` の major 版の更新、`subtle` の advisory の公開、暗号 crate の選定（DPOL-10・DPOL-11）の決定のいずれか（利用者の決定）。
- 承認の所在: spec の `D-2026-12-17-1`（2026-12-17 の利用者の回答の記録）の (3)(a)(b)。食い違うときは spec を正とする。
- 利用者の決定の記録で、人が確認した記録でも安全の確定でもない（CG-2・TASK-83）。

## 関連 rule

- プロファイル・target/: `./rust-build-profile.md`
- crate 構成・試験用の分岐: `./coding-rust.md`
- 秘密値の型の crate の依存制約: `./secret-values.md`
