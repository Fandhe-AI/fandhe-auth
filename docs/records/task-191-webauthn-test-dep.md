# TASK-191 の準備: 試験用の `webauthn-rs` 0.5.5 を入れた記録（#8328）

2026-12-31 に Claude が書いた記録。人が安全を確認した記録ではなく、合否の判定でもない。ファイル名は仮。
本番での採用、passkey の任意の別 crate の名前、`LIB-15` の判定は決めていない。

## 1. 決定と Claude の案

利用者の決定（番号 309 の分は 4 節。以下は 2026-12-31 15:10 UTC の答え「推奨で」。番号 269。`D-2026-12-31-4` の (3)(a)）:

- `webauthn-rs` を公開しない試験用の crate に 0.5.5 固定で入れる。依存が 34 増えることと OpenSSL が入ることを含む
- ブラウザ試験の接続先を `minimal-host` とし、試験用の crate どうしの依存を 1 つ足してよい
- `ci.yml` の変更が要るなら改めて伺う

Claude の案（決定ではない）:

| 点 | 案 | 理由 |
|---|---|---|
| 置き先 | `crates/minimal-host`（示した文は「公開しない試験用の crate」まで） | ブラウザ試験の接続先と同じ crate |
| `webauthn-rs` の依存の種類 | dev だけ | 今使うのは試験 1 つ。通常にすると `it-harness` などの試験用 crate にも OpenSSL のリンクが広がる。#1766 で start・verify を置くときに通常へ移すかを決める |
| feature | `default-features = false`（既定の `attestation` を切る） | 登録の既定の options と `none` の attestation には使わない |
| `e2e-harness` → `minimal-host` | dev の辺。`check-crate-deps.sh` の `dev_only_deps` の行に足すだけ | 試験からしか使わない。使う試験はまだ無い |
| 試験の見方 | 応答を JSON にして読む。`serde_json`（lock 済み）を dev に足す | `PKEY-4` の「応答の options を読む」に合わせる。`serde_json` は常設の承認（`D-2026-12-14-1` の (3)(c)）の範囲と読む |

`webauthn-rs` は workspace に無かった crate なので、常設の承認の対象外。`[workspace.dependencies]` には置いていない。

## 2. 足された依存（34）

`Cargo.lock` の package は 223 件から 257 件。削除は 0 件で、既存の package の出所と checksum は変わっていない。
同名の別版が入った crate は、ほかの package の依存欄の書き方が版つきに変わる（差分の削除行はこれ）。

| crate | 版 | ライセンス |
|---|---|---|
| `asn1-rs` | 0.6.2 | MIT OR Apache-2.0 |
| `asn1-rs-derive` | 0.5.1 | MIT OR Apache-2.0 |
| `base64` | 0.21.7 | MIT OR Apache-2.0 |
| `base64urlsafedata` | 0.5.5 | MPL-2.0 |
| `crunchy` | 0.2.4 | MIT |
| `der-parser` | 9.0.0 | MIT/Apache-2.0 |
| `foreign-types` | 0.3.2 | MIT/Apache-2.0 |
| `foreign-types-shared` | 0.1.1 | MIT/Apache-2.0 |
| `getrandom` | 0.3.4 | MIT OR Apache-2.0 |
| `half` | 2.7.1 | MIT OR Apache-2.0 |
| `oid-registry` | 0.7.1 | MIT OR Apache-2.0 |
| `openssl` | 0.10.83 | Apache-2.0 |
| `openssl-macros` | 0.1.2 | MIT OR Apache-2.0 |
| `openssl-sys` | 0.9.119 | MIT |
| `pastey` | 0.1.1 | MIT OR Apache-2.0 |
| `ppv-lite86` | 0.2.21 | MIT OR Apache-2.0 |
| `r-efi` | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| `rand` | 0.9.5 | MIT OR Apache-2.0 |
| `rand_chacha` | 0.9.0 | MIT OR Apache-2.0 |
| `rand_core` | 0.9.5 | MIT OR Apache-2.0 |
| `serde_cbor_2` | 0.13.0 | MIT OR Apache-2.0 |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 |
| `uuid` | 1.30.1 | Apache-2.0 OR MIT |
| `vcpkg` | 0.2.15 | MIT/Apache-2.0 |
| `wasip2` | 1.0.4+wasi-0.2.12 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `webauthn-attestation-ca` | 0.5.5 | MPL-2.0 |
| `webauthn-rs` | 0.5.5 | MPL-2.0 |
| `webauthn-rs-core` | 0.5.5 | MPL-2.0 |
| `webauthn-rs-proto` | 0.5.5 | MPL-2.0 |
| `wit-bindgen` | 0.57.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `x509-parser` | 0.16.0 | MIT OR Apache-2.0 |
| `zerocopy` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |

### OpenSSL の入り方

`openssl` 0.10.83 と `openssl-sys` 0.9.119 が入る。引くのは `webauthn-rs-core` と `webauthn-attestation-ca`
（`openssl-sys` は `openssl` も）で、`check-openssl-roots.sh` の許可表の親の中にある。直接の宣言は足していない。
`vendored` は無効で、ビルドする計算機の OpenSSL（3.0 以上）に動的にリンクする。`openssl` の版の根の許可表は変えていない。

### MPL-2.0 の 5 crate

`webauthn-rs`・`webauthn-rs-core`・`webauthn-rs-proto`・`webauthn-attestation-ca`・`base64urlsafedata`。
MPL-2.0 は `deny.toml` の許可に以前からある（`DPOL-22`）。今回の追加は本番の依存ではなく、本番の許可リストの問い
（`Q-2026-10-30-20`・`DPOL-45`）には答えていない。
MPL-2.0 であることは、伺いで示した文に無かった（`D-2026-12-31-4` の (4)(a)）。

## 3. 試験

`crates/minimal-host/tests/webauthn_default_options.rs`。0.5.5 の `start_passkey_registration` の応答で、
`userVerification`（`required`）・`residentKey`（`discouraged`）・`requireResidentKey`（`false`）・`attestation`（`none`）・
`pubKeyCredParams`（−7 と −257 の順）を見る。これはライブラリの既定の実測で、登録の既定の要求（`PKEY-45`）ではない。
1 件成功。期待値を 5 通りに 1 つずつ壊すと、どれも失敗した（終了コード 101）。

## 4. ライセンス例外の検査を `r-efi` 5.3.0 まで広げた

`r-efi` 5.3.0（`webauthn-rs-core` → `rand` 0.9 → `getrandom` 0.3 → `r-efi`。UEFI 向けの依存）が入り、
直す前の `check-license-exceptions.sh` は `L1 r-efi 5.3.0`・`K1 r-efi 5.3.0` で終了コード 1 になった。
`make lint`（CI の lint ジョブ）が落ちる形である。`cargo deny` は MIT で通る。
検査の対象は `D-2026-12-24-2` の (3)(j) で 7.2.0 だけだった。

利用者の決定（2026-12-31 16:12:15 UTC の答え「推奨で」。番号 309。`D-2026-12-31-5`。#8328 のコメントに記録。範囲は示した文まで）。
仕様への記録は済んでいる:

- 検査で `r-efi` の 5.3.0 だけを追加で認める（緩める向き）
- 取得元・ライセンスの式・checksum の検査は 5.3.0 にも掛ける
- `deny.toml` の例外は 7.2.0 だけのまま。ほかの版は今までどおり止める
- 代償として示したのは、認める版が 2 つになり、どちらの版が上がるたびにも見直しが要ること

答えの前に同じ問いを示し直した文（2026-12-31 15:55 UTC）にある範囲。答えの範囲に入ると読む
（`D-2026-12-31-5` の (3)(a)・(4)(a)）:

- 届いてよいのは試験用の `minimal-host` だけで、本体の crate に入ったら検査で落とす

Claude の具体化（決定ではない）:

- L1・K1 は 7.2.0 か 5.3.0 の完全一致。L2・L3・K2・K3 は 5.3.0 にも掛かる
- N1: `cargo metadata` の依存を辿り、5.3.0 に届く workspace のメンバーが `fandhe-auth-minimal-host` 以外なら違反
  （本体の名前を列挙せず、後で足すメンバーも落とす形）。`webauthn-rs` を通常の依存へ移すと `it-harness` などが届くので、
  そのときは範囲の外として改めて伺う
- N1 は、名前が `webauthn-`・`openssl` で始まる package に届くメンバーも、同じ出力の名前（`N1 r-efi 5.3.0 <メンバー>`）で違反にする
  （厳しくする向き。監査の指摘を受けた Claude の案）。`r-efi` を経ずに本体へ入る形と、依存の更新で `r-efi` 5.3.0 が木から消えた形を落とすため。
  本番の crate に `webauthn-rs` を入れるときは、この一覧の見直しが要る
- D1〜D9 は変えない。7.2.0 が無く 5.3.0 だけのときは合格（例外が使われないだけ）
- 見直しの期限は 2027-06-12（伺いで示していない Claude の案。厳しくする向き。最後に利用者が確認する）。この期限の切れを落とす検査は無い
  （`make deny-expiry` が見るのは `deny.toml` の例外だけ）

自己試験は S105〜S130 を足した。直す前の版に S105〜S115 を当てると、S105〜S107・S111〜S114 が落ち、
拒否の見張り（S108〜S110・S115）は前後とも通る。S116〜S124（N1）は直す前の版に関数が無い。

S125〜S130 は監査（AI による一次監査。安全の確定ではない）の指摘を受けて足した。足す前の版（S1〜S124）と足した後の版の
写しを同じ形に壊して自己試験を流した結果（写しは作業ツリーの外）:

| 壊した形 | 足す前 | 足した後 |
|---|---|---|
| 壊さない | 通る | 通る |
| 許可するメンバーに `client` を足す | 通り抜ける | S125 で落ちる |
| メンバー名を部分一致にする | 通り抜ける | S126 で落ちる |
| 辺の種別の `any` を `all` にする | 通り抜ける | S125 で落ちる |
| 最初のメンバーだけを見る | 通り抜ける | S125 で落ちる |
| 辺の先の node が無くても通す | 通り抜ける | S127 で落ちる |
| K1 で `5.3.0+x` を通す（実際の流れでは L1 が止める） | 通り抜ける | S128 で落ちる |

`core` が `webauthn-rs-proto` だけ、または `openssl` だけに届く形は、足す前の `judge_reach` では違反が出ず、後は出る。
`webauthn-`・`openssl` の目印を外すと S129 で落ちる。実データ（ルートと fuzz の workspace）では違反 0 件で、
許可の一覧を空にすると `fandhe-auth-minimal-host` だけが出る。

## 5. 確かめた結果（手元。参考の結果）

`cargo deny check` と `cargo audit` は参考の結果で、合否の判定ではない。
ライセンスの検査を直した後（監査の指摘の反映後）に流し直したのは、`cargo fmt`、`make lint` が呼ぶ検査スクリプトの全部
（`cargo clippy` を除く）、`make check`、`test-hooks` の part 26・12・33。ほかの行は、Rust のソースと `Cargo.lock` が
同じ状態で前に流した結果。

| コマンド | 終了コードと結果 |
|---|---|
| `cargo test -p fandhe-auth-minimal-host --test webauthn_default_options` | 0。1 件成功 |
| `cargo fmt --all --check` | 0 |
| `cargo clippy -p fandhe-auth-minimal-host -p fandhe-auth-e2e-harness --all-targets -- -D warnings` | 0 |
| `scripts/check-crate-deps.sh` | 0。`e2e-harness` の辺を通常の依存に移すと 1（`forbidden dependency`）、戻すと 0 |
| `check-openssl-vendored.sh`・`check-openssl-roots.sh`・`check-openssl-direct.sh`・`check-jwt-backend.sh`・`check-jwt-features.sh`・`check-rsa-absent.sh` | 0 |
| `check-lib-deps.sh`・`check-core-deps.sh`・`check-secret-deps.sh`・`check-db-deps.sh`・`check-sign-deps.sh`・`check-plugin-sdk.sh`・`check-deny-settings.sh`・`check-deny-expiry.sh` | 0 |
| `scripts/check-license-exceptions.sh`（監査の指摘を反映した版） | 0。自己試験 S1〜S130 と E1 の 72 件（直す前の版は実データで 1） |
| `cargo deny check` | 0。`advisories ok, bans ok, licenses ok, sources ok`。警告 7 件（版の重なり 4・未使用の許可と例外 3） |
| `cargo audit` | 0。257 件を走査 |
| `make check` | 0 |
| `scripts/hooks/test-hooks-7.sh`・`-12`・`-26`・`-33` | 0。294・257・107・391 件成功、失敗 0 |

今の `main`（`9aa03d0a2`）を取り込んだ `733d3cc25` で、次を全部流し直した（2027-01-01）:

- `cargo test --locked`（workspace 全体）: 合格 8510・不合格 0・除外 459
- `make check`・`make lint`（`cargo clippy --all-targets` を含む）・`make secret-scan`・`make secret-expose`: 終了コード 0
- `cargo deny check`: 0（4 検査とも ok。警告 7 件）。`cargo audit`: 0（257 件を走査）
- macOS（実機。`bash` 3.2 と 5.3）: `check-crate-deps.sh`・`check-license-exceptions.sh`（5.3）と、`test-hooks` の part 7・12・26・33（3.2）が終了コード 0。
  `check-license-exceptions.sh` を `bash` 3.2 で流すと自己試験の S34 が落ちる。直す前の `main` の版でも同じで、この変更が原因ではない

公開の口を持つ crate と `backend` の木は、次を 6 crate（`core`・`secret`・`client`・`db-tests`・`plugin-oidc`・`backend`）で流し、
`webauthn`・`openssl` で始まる行はどれも 0 件だった。
`cargo tree --locked -p fandhe-auth-<名前> --all-features --target all -e normal,build,dev --prefix none`

OpenSSL の検査スクリプトは normal・build だけを見て試験専用 crate を外すので、dev の辺は手で確かめた。
`cargo tree --locked --workspace --target all -e normal,build,dev -i openssl`（`openssl-sys`・`webauthn-rs` も同じ）で、
`webauthn-rs` を使うメンバーは `minimal-host` だけ、`openssl` の親は上の節のとおり。`vendored` の feature の行、
`Cargo.lock` の `openssl-src` と `rsa` はどれも 0 件。

## 6. CI の計算機（定義と過去のログを読んだだけ）

- OpenSSL のヘッダーが要るのは、`minimal-host` の dev 依存をビルドするジョブ: `lint`（`cargo clippy --all-targets`）と
  `build-test`（`make test-ci-1`）。`build-test-2` は名指しの試験に `minimal-host` が入るかによる（確かめていない）
- `.github/workflows/` に `libssl-dev`・`pkg-config` を入れる step は無い
- 2026-12-31 の `main` の `build-test` のログでは実行環境は `ubuntu-26.04`（image `20261214.36.1`）。その image の
  ソフトウェア一覧に `libssl-dev` 3.5.5 と `pkg-config` 2.5.1 がある。`ubuntu-latest` の中身は今後変わりうる
- 実際に CI でビルドできるかは未実行（push 後に確認）

## 7. 確かめていないこと

- `make test-hooks` の全 part（流したのは part 7・12・26・33）
- CI、macOS での `minimal-host` のビルド（OpenSSL 3 を別に入れる必要があると見込む）
- ビルド時間とキャッシュの大きさの増え方
- ブラウザ・実機での登録（仮想 authenticator を含む）
- `openssl` の advisory の追従の手間、OpenSSL 本体（C）の脆弱性（`cargo deny`・`cargo audit` では見えない）
- `webauthn-rs-core` の過去の GitHub advisory `GHSA-22w3-693w-x895`（RustSec の DB に無い。0.5.5 は修正版）は
  調査の時点の確認で、継続して見る手段は決めていない

## 8. 残り

- `.claude/rules/coding-rust.md` の crate の表は直していない（30,000 バイトの予算の残りが足りないため）。`e2e-harness` の行に
  `minimal-host` への dev の辺が無く、`minimal-host` の行は「残りは無い」のままである。足すなら
  「追記〔2026-12-31。#8328〕: 試験〔dev〕だけ `e2e-harness` から `minimal-host` への辺を足した。`D-2026-12-31-4` の (3)(a)。緩める向き」
