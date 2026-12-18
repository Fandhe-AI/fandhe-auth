# TASK-347 署名 crate の版を決める前の読み直しの材料の記録

`TASK-347`（親 Issue #436。追記分 #6346）の記録の置き場。根拠は `D-2026-11-20-17` の (8)、`D-2026-11-21-3` の (3)(d)(f)(g)、`D-2026-11-21-13` の (4)。
`SIGN-52`・`ACPT-43` の前提・操作・期待・ステータスは変えない。

この文書は、実行したコマンドと出力・読んだソースの事実だけを書く。判定・版の決定・値は人が行う（`ACPT-7`、`D-2026-11-21-13` の (4)(e)）。
「検証済み」「問題ない」とは書かず、判定の欄は空けてある。spec の本文は転記せず、ID と項で引く。
署名の実行は 0 件（鍵を作らず、署名もしていない）。ビルドスクリプト・試験・バイナリも実行していない（読むだけ）。
結果の `SIGN-52` への反映と評価の見直しは `TASK-374` が受け、この記録では行わない（`D-2026-11-21-13` の (4)(b)）。

8/8（#444）の試験の一式の実行の記録は `task-347-signing-tests.md`（主題と予算〔context-budget〕で分けた）。

## 1. 基準

- 実行時の base: `origin/main` の `7951e4a`。
- spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`（`docs/spec`。`git ls-tree origin/main docs/spec` の値）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。
- 実施日: 2026-12-13（crates.io の index を引いた時刻は 16:04 UTC）。
- 出力中の一時ディレクトリは `<tmp>` と書く。取得した配布物は一時ディレクトリに展開し、読むだけにした（展開物は非信頼として扱い、実行しない）。

## 2. 読んだ版

候補の版の表で、版の推奨ではない。「人が別の版を選べば、その版で読み直しが要る」（`D-2026-11-20-17` の (8) の末尾）。
配布物は `https://static.crates.io/crates/<名前>/<名前>-<版>.crate` から取り、sha256 を `https://index.crates.io/` の `cksum` と照合した（9 件とも一致。不一致 0 件）。

| crate | 版 | 出どころ | sha256 の照合 |
|---|---|---|---|
| `aws-lc-rs` | 1.18.2 | `D-2026-11-20-17` の (8) が名指す PoC-5 の版 | 一致 |
| `aws-lc-rs` | 1.19.0 | この repo の `Cargo.lock` の版（`trial-deps` の dev 依存） | 一致（`Cargo.lock` の checksum とも一致） |
| `aws-lc-rs` | 1.20.0 | 実施時点の crates.io の最新の安定版（yanked でないもの） | 一致 |
| `aws-lc-sys` | 0.46.0 | PoC-5 の版（同梱の AWS-LC は 5.11.0） | 一致 |
| `aws-lc-sys` | 0.47.0 | `Cargo.lock` の版（同梱の AWS-LC は 5.12.0） | 一致（`Cargo.lock` の checksum とも一致） |
| `aws-lc-sys` | 0.48.0 | 実施時点の最新（同梱の AWS-LC は 5.16.0） | 一致 |
| `aws-lc-fips-sys` | 0.14.4 | `D-2026-11-20-17` の (3) が読んだ版（同梱の AWS-LC の版の文字列は 4.2.0） | 一致 |
| `aws-lc-fips-sys` | 0.14.5 | 実施時点の最新（同 4.3.0） | 一致 |
| `jsonwebtoken` | 12.0.0 | `Cargo.lock` の版・実施時点の最新（`trial-deps` の dev 依存） | 一致（`Cargo.lock` の checksum とも一致） |

`aws-lc-rs` 1.19.0 は `aws-lc-sys` の `0.47.0` と `aws-lc-fips-sys` の `0.14.2` を依存に書く（`Cargo.toml` の `version`）。`jsonwebtoken` 12.0.0 は `aws-lc-rs` を `1.15.0`（optional）で受ける。

## 3. `D-2026-11-20-17` の (8) の未確認の点の読み直し

各節の「箇所」はソースのファイルと関数名。行番号は読んだ版のもの。

### 3.1 PoC-5 の版・読んだ版以外の版

実行したコマンドは `diff`（終了コード 0 は差なし、1 は差あり）。

| 比較 | 対象 | 終了コード・行数 |
|---|---|---|
| `aws-lc-sys` 0.46.0 と 0.47.0 | `crypto/fipsmodule/ecdsa/ecdsa.c` 全体 | 0（差 0 行） |
| `aws-lc-sys` 0.47.0 と 0.48.0 | 同上 | 0（差 0 行） |
| `aws-lc-sys` 0.47.0 と `aws-lc-fips-sys` 0.14.4 | 同上 | 1（57 行。冒頭の著作権表示の書式と、`ecdsa_sign_impl` 内の `OPENSSL_cleanse(&tmp, sizeof(tmp))` の 1 行の有無） |
| `aws-lc-fips-sys` 0.14.4 と 0.14.5 | 同上 | 0（差 0 行） |
| 上の 4 つの版（0.47.0・0.48.0・fips 0.14.4・fips 0.14.5） | `ECDSA_do_sign` の関数の本体（65 行を抜き出して比較） | すべて 0（差 0 行） |
| `aws-lc-sys` 0.46.0 と 0.47.0 | `crypto/fipsmodule/rand/` の `rand.c` | 1（60 行。下記） |
| `aws-lc-sys` 0.47.0 と 0.48.0 | 同ディレクトリ | `rand.c` は差 0 行。差があるのは `entropy/internal.h`・`entropy/tree_drbg_jitter_entropy.c`・`rand_test.cc` |
| `aws-lc-sys` 0.47.0 と `aws-lc-fips-sys` 0.14.4 | 同ディレクトリ | 1（`rand.c` は 278 行。14 ファイルに差がある） |
| `aws-lc-fips-sys` 0.14.4 と 0.14.5 | 同ディレクトリ | 0（差なし） |

- 0.46.0 と 0.47.0 の `rand.c` の差: UBE（uniqueness-breaking event。fork と VM の再開）の検出が使えないときの扱いと、スレッドごとの状態の初期化で UBE の世代番号を採るタイミングの変更（初期化の開始前に採る）。k の導き方（3.2）の経路そのものには差が無い。
- 0.47.0 と 0.48.0 の差: `tree_drbg_jitter_entropy.c` の終了時のゼロ化の扱い（Windows の記述）が中心。読んだ範囲で k の導き方に関わる差は見つからなかった。
- `aws-lc-rs` の `EcdsaKeyPair::sign`（`src/ec/key_pair.rs`）: 1.18.2・1.19.0・1.20.0 のいずれも引数は `_rng: &dyn SecureRandom` で、本体は `self.evp_pkey.sign(message, Some(self.algorithm.digest), ...)` を呼ぶ。`_rng` は使われない。`sign` 関数の本体（15 行を抜き出して `diff`）は 3 版で同じ（終了コード 0）。`key_pair.rs` 全体の差は 1.18.2 と 1.19.0 で 2 行、1.19.0 と 1.20.0 で 78 行（読んだ範囲では doc と `sign_digest` の部分）。
- 読めなかった範囲: 上記の表以外の版（`aws-lc-rs` 1.18.2 より前、`aws-lc-sys` 0.46.0 より前、各版の間の中間版）。C のソースは上の表のファイルだけを比べた。

### 3.2 `EVP_PKEY_sign` の本体の全体（経路）

`aws-lc-rs` 1.19.0・`aws-lc-sys` 0.47.0 で、`sign` の呼び出しから DRBG までを順に追った。

| # | 関数 | 箇所 | 事実 |
|---|---|---|---|
| 1 | `EcdsaKeyPair::sign` | `aws-lc-rs` `src/ec/key_pair.rs:224` | `_rng` を使わず `evp_pkey.sign` を呼ぶ |
| 2 | `EvpPkey::sign` | `aws-lc-rs` `src/evp_pkey.rs:308`〜 | `EVP_DigestSignInit` の後に `EVP_DigestSign` を呼ぶ（346 行・362 行） |
| 3 | `EVP_DigestSign` | `crypto/fipsmodule/evp/digestsign.c:221` | EC は `uses_prehash`（`pmeth->sign != NULL`。`digestsign.c:24-36`）に当たり、`EVP_DigestSignUpdate` の後に `EVP_DigestSignFinal` を呼ぶ。`sign_message` は EC では `NULL`（`p_ec.c:268`） |
| 4 | `EVP_DigestSignFinal` | 同 `:146`（167〜168 行） | `EVP_DigestFinal_ex` でダイジェストを作り、`EVP_PKEY_sign` を呼ぶ |
| 5 | `EVP_PKEY_sign` | `crypto/fipsmodule/evp/evp_ctx.c:198` | `ctx->pmeth->sign` を呼ぶ |
| 6 | `pkey_ec_sign` | `crypto/fipsmodule/evp/p_ec.c:64` | `ECDSA_sign` を呼ぶ |
| 7 | `ECDSA_sign` | `crypto/fipsmodule/ecdsa/ecdsa.c:329` | `eckey_method` が無ければ `ECDSA_do_sign` を呼び、結果を DER にする |
| 8 | `ECDSA_do_sign` | 同 `:260` | 下記 |
| 9 | `ec_random_nonzero_scalar` | `crypto/fipsmodule/ec/scalar.c:41` | `bn_rand_range_words(out, 1, order, width, additional_data)` を呼ぶ |
| 10 | `bn_rand_range_words` | `crypto/fipsmodule/bn/random.c:145` | `RAND_bytes_with_user_prediction_resistance` を呼び（178 行）、最上位ワードをマスクし、範囲外なら取り直す（100 回で上限。`BN_R_TOO_MANY_ITERATIONS`）。FIPS 4.2.0 の同ファイルも同じ関数を呼ぶ（`random.c:282`） |
| 11 | `RAND_bytes_with_user_prediction_resistance` | `crypto/fipsmodule/rand/rand.c:609` | スレッドごとの状態で `rand_bytes_core` に至る（3 章 4 節以降） |

`ECDSA_do_sign`（ecdsa.c の 260〜317 行）の事実:

- `eckey->eckey_method->sign_sig` があればそれを呼ぶ。無ければ組み込みの経路。
- 秘密鍵のワードとダイジェストから SHA-512 を作り（`additional_data`。コメントは「乱数源の失敗への強化の措置」）、`ec_random_nonzero_scalar` に渡す。
- k が使えなかったときは、最大 32 回（`kMaxIterations`）取り直す。超えると `ECDSA_R_TOO_MANY_ITERATIONS` で `NULL` を返す。
- `ECDSA_do_sign` の本体は、`aws-lc-sys` 0.47.0・0.48.0 と `aws-lc-fips-sys` 0.14.4・0.14.5 で同じ（3.1）。

`D-2026-11-20-17` の (4)(b) は「使われるのは先頭 32 バイト」と書く。読んだ版では、`bn_rand_range_words` が `words * sizeof(BN_ULONG)` バイト（P-256 は 4 ワード = 32 バイト）を `RAND_bytes_with_user_prediction_resistance` から取る。

### 3.3 FIPS 版のエントロピー源の構成の選択

`aws-lc-fips-sys` 0.14.4（AWS-LC 4.2.0）と `aws-lc-sys` 0.47.0（AWS-LC 5.12.0）の違い。

- エントロピー源の選択（`crypto/fipsmodule/rand/entropy/entropy_sources.c` の `get_entropy_source_methods`）:
  - `aws-lc-sys` 0.47.0: 既定は Tree DRBG + Jitter Entropy（`tree_jitter_entropy_source_methods`）。`DISABLE_CPU_JITTER_ENTROPY` を定義して作った場合、または VM の世代番号の機構（sysgenid）がある環境（`CRYPTO_get_vm_ube_supported`）では、Jitter を使わない構成（`opt_out_cpu_jitter_entropy_source_methods`。シードは OS、追加の入力は CPU の乱数命令か OS）に変わる。
  - `aws-lc-fips-sys` 0.14.4: 既定は同じく Tree DRBG + Jitter。snapsafe が使える環境（`CRYPTO_get_snapsafe_supported`）では snapsafe の代替の構成（`snapsafe_fallback_entropy_source_methods`。シードは OS、追加の入力は CPU の乱数命令か OS）。`DISABLE_CPU_JITTER_ENTROPY` を読む記述は `entropy_sources.c` に 0 件。
- 構築時の選択: `aws-lc-fips-sys` 0.14.4 の `aws-lc/CMakeLists.txt:323`〜 は、`DISABLE_CPU_JITTER_ENTROPY` が有効で `FIPS` のとき `Cannot opt-out of CPU Jitter for the FIPS build` で `FATAL_ERROR` にする。
- `aws-lc-fips-sys` の `builder/main.rs` にも `NO_JITTER_ENTROPY` を読む記述があり（860 行）、`should_build_jitter_entropy` の分岐は `aws-lc-sys` と同じ形（`builder/cmake_builder.rs:197` で `DISABLE_CPU_JITTER_ENTROPY` を CMake に渡す）。FIPS のとき上の CMake の `FATAL_ERROR` に当たる。この組み合わせでビルドを実行しては確かめていない（ビルドスクリプトを実行しない方針）。
- `aws-lc-fips-sys` 0.14.5（AWS-LC 4.3.0）の `rand/` ディレクトリは 0.14.4 と差が無い（3.1）。
- 読めなかった範囲: FIPS の認証（validation）の範囲の文書（Security Policy など）。
- 乱数の呼び出し側の差: `aws-lc-fips-sys` 0.14.4 の `rand.c:396` は `aws-lc-sys` と同じく、利用者側の追加入力（ユーザーの予測耐性の入力）を乱数源の予測耐性の入力に XOR して混ぜる。

### 3.4 `jsonwebtoken` の `aws_lc_rs` backend の経路

`jsonwebtoken` 12.0.0:

- feature: `aws_lc_rs = ["dep:aws-lc-rs"]`、`rust_crypto = [ed25519-dalek, hmac, p256, p384, rsa, sha2]`（`Cargo.toml` の `[features]`。後者は `rsa` を引く）。`default = ["use_pem"]`。
- ES256 の署名（`src/crypto/aws_lc/ecdsa.rs:34-35`）: `let rng = SystemRandom::new(); self.0.sign(&rng, msg)`。`self.0` は `EcdsaKeyPair`（`from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ...)`。同 83 行）。
- 渡した `rng` は `aws-lc-rs` の `sign` が `_rng` として無視する（3.1）。したがって、`jsonwebtoken` を経由しても k の乱数源は `aws-lc-rs` 側の内部の DRBG で、呼び出し側から差し替える口は見つからなかった。
- RSA の署名（`src/crypto/aws_lc/rsa.rs:23-24`）は `SystemRandom` を渡す形で、本記録の対象外。
- `rust_crypto` backend の ES256 は `self.0.sign_recoverable(msg)`（`src/crypto/rust_crypto/ecdsa.rs:36`）で、`p256` の署名鍵を使う。この実装の k の作り方は読んでいない。
- この repo の `trial-deps` は `jsonwebtoken` に `features = ["aws_lc_rs", "use_pem"]`、`default-features = false` を指定している（`crates/trial-deps/Cargo.toml:32`）。採用の決定ではない。

### 3.5 FIPS 186-5・SP 800-90A の k の作り方の記述

NIST の配布 PDF（`https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf`・`https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf`）を取り、PDF の内容ストリームから文字を抜き出して読んだ（PDF の閲覧の道具が無かったため、自作の抽出。節番号は抽出テキストの目次と見出しによる）。sha256 は FIPS 186-5 が `fbb9c7c2ba44...19140c5`、SP 800-90A Rev.1 が `d58e3dac4aaa...27355e2`。

- FIPS 186-5 §6.3: 署名ごとに新しい秘密の乱数 k（0 < k < n）を生成する。k は乱数（§6.3.1）か決定的な方法（§6.3.2）で生成してよい。
- §6.3.1: 乱数による生成の方法は Appendix A.3.1（Extra Random Bits を使う）と A.3.2（拒否サンプリング）にある。
- §6.3.2: 決定的 ECDSA は k を署名するメッセージと秘密鍵の関数にする変種で、十分な乱数が無い装置に向く。Appendix A.3.3 に方法がある。
- 序文付近の記述: 決定的 ECDSA は IETF RFC 6979 に記され、承認された変種として挙がる。
- SP 800-90A Rev.1 §8.6.7（Nonce）: DRBG を nonce なしで何度も instantiate すると侵害の可能性が上がる、DSA の per-message secret の侵害は署名鍵を明らかにしうる、という説明がある。
- §8.8（Prediction Resistance and Backtracking Resistance）: 予測耐性は、DRBG の内部状態が漏れても将来の出力の安全に影響しないこと、と定義する。バックトラッキング耐性は、状態が漏れても過去の出力に影響しないこと。
- CTR_DRBG の `reseed_interval` の値（§10.2.1 の Table 3）は抽出テキストから読み取れなかった（未確認）。AWS-LC の実装側の値は 4.2 に記した。
- 読んだのは上の節の記述だけで、FIPS 140-3 の文書と認証の範囲の記述は読んでいない（未確認）。

### 3.6 advisory の再照合

RustSec の advisory-db（`https://github.com/rustsec/advisory-db`、commit `9af89d8`、2026-12-11）の `crates/<名前>/` を `ls` で見た。

| crate | advisory | 備考 |
|---|---|---|
| `aws-lc-rs` | 0 件（ディレクトリなし。`ls` の終了コード 2） | |
| `aws-lc-sys` | 5 件: RUSTSEC-2026-0044〜0048 | patched は `>= 0.38.0`（0045〜0047）・`>= 0.39.0`（0044・0048）。0.46.0・0.47.0・0.48.0 はいずれも patched の範囲 |
| `aws-lc-fips-sys` | 2 件: RUSTSEC-2026-0042・0043 | patched は `>= 0.13.13`・`>= 0.13.12`。0.14.4・0.14.5 は patched の範囲 |
| `jsonwebtoken` | 0 件（ディレクトリなし） | |
| `ring`（参考） | 3 件: RUSTSEC-2025-0007（unmaintained）・0009（`>= 0.17.12`）・0010（0.17 より前） | 0.17.14 は 0009 の patched の範囲 |

題（`# ` の行）: 0044 は X.509 の Name Constraints の回避、0045 は AES-CCM の tag 検証のタイミング、0046 は `PKCS7_verify` の証明書の連鎖の検証の回避、0047 は `PKCS7_verify` の署名の検証の回避、0048 は CRL Distribution Point の範囲の確認。0042 は 0048 と、0043 は 0045 と同じ題。
ECDSA の署名・nonce に触れる語（`ecdsa`・`nonce`）を `aws-lc-sys`・`aws-lc-fips-sys` の advisory に `grep` した結果は 0 件（終了コード 1）。GitHub Security Advisories と AWS の security bulletin は今回は開いていない（未確認）。`cargo audit` の設定は変えていない（実行もしていない）。

## 4. DRBG の状態が漏れた・固定された場合の評価の材料

ソースの事実だけを並べる。安全・危険の判定は書かない。式の読みは〔資料の読み〕。読んだ版は `aws-lc-sys` 0.47.0 と、比較で FIPS 0.14.4。

### 4.1 k の導き方

- k は `bn_rand_range_words` が `RAND_bytes_with_user_prediction_resistance` で得た乱数のビット列（`words` ワード）を、上限の位まででマスクし、`[1, n)` に入るまで取り直したもの（3.2 の 10）。
- 乱数の呼び出しの追加入力: `additional_data = SHA-512(秘密鍵のワード ‖ ダイジェスト)`（32 バイトを使う）。`rand_bytes_core` で、乱数源の予測耐性の入力（あれば）と XOR して `pred_resistance` とし、最初の `CTR_DRBG_generate` の追加入力に渡す（`rand.c:486-496`、`ctrdrbg.c:171-174` の `ctr_drbg_update`）。
- 〔資料の読み〕k は「CTR-DRBG の状態」と「`SHA-512(秘密鍵 ‖ ダイジェスト)`」の関数で、メッセージごとに別の追加入力になる。RFC 6979 のような、秘密鍵とメッセージだけの関数ではない。

### 4.2 reseed・状態・UBE

- スレッドごとの CTR-DRBG の状態（`rand_thread_local_state`）を持つ。生成の呼び出しが `kCtrDrbgReseedInterval = 4096`（`rand/internal.h:20`）を超えるときに reseed する（`rand.c:520-521`）。`CTR_DRBG_generate` は `reseed_counter > 2^48`（`ctrdrbg.c:17,167`）で失敗する。
- reseed ではシードを `rand_get_ctr_drbg_seed_entropy` で得る（エントロピー源の `get_seed`）。0.47.0 の Tree DRBG は、スレッドごとのシード DRBG → プロセス全体のシード DRBG → Jitter Entropy の 3 段（`tree_drbg_jitter_entropy.c` の冒頭の図。global は `TREE_JITTER_GLOBAL_DRBG_MAX_GENERATE = 2^24` 回で reseed）。
- 状態の使い回しの検出（UBE の世代番号）: `rand_check_ctr_drbg_uniqueness`（`rand.c:304`）が `CRYPTO_get_ube_generation_number` を引き、前回と違えば次の生成の前に reseed を強制する。検出が使えないときは、新しく作った状態以外を reseed する（0.47.0。0.46.0 では新しい状態かを別に判定していた。3.1）。
  - fork の検出（`crypto/ube/fork_ube_detect.c`）: `MADV_WIPEONFORK`（Linux）・`MAP_INHERIT_ZERO`（BSD 系）のページを使う。使えない環境では 0 を返す記述がある。
  - VM の再開の検出（`crypto/ube/vm_ube_detect.c`）: Linux の sysgenid の機構（`CRYPTO_get_sysgenid_path`）を `mmap` して世代番号を読む。機構が無い環境では世代番号 0 で成功を返す。
  - FIPS 4.2.0 は snapsafe の検出（`ube/snapsafe_detect.h`）を使う構成がある（3.3）。
- 乱数が取れない・DRBG の生成や状態の検査が失敗したとき: `abort()`（`rand.c:343,370,378,394,428,442,553,565,593` ほか）。

### 4.3 場面ごとの表（判定の欄は空）

| 場面 | k がソースの式で何の関数になるか〔資料の読み〕 | ソースで確かめた事実 | 判定 |
|---|---|---|---|
| (a) 状態が漏れたが、秘密鍵は漏れていない | 状態が分かれば、次の `CTR_DRBG_generate` の追加入力（`SHA-512(秘密鍵 ‖ ダイジェスト)` の 32 バイトを予測耐性の入力と XOR したもの）以外は決まる。追加入力は秘密鍵を知らなければ決まらない | 追加入力は generate の最初の呼び出しに使われる（`ctr_drbg_update`）。乱数源の予測耐性の入力が使える構成（CPU の乱数命令があるとき）は、さらに XOR で混ざる（`tree_jitter_entropy` の `get_prediction_resistance`）。使えない構成では 0 の入力。reseed は 4096 回ごと・UBE の検出時 | 〔空欄。#6347 で人が書く〕 |
| (b) 状態が固定（同じ状態の複製・スナップショットの再開）、同じメッセージ | 同じ状態から同じ入力なら k は同じになる（決定的な DRBG のため） | UBE の検出が働けば reseed を強制する（4.2）。検出が使えない環境では、新しい状態以外を reseed する（0.47.0）。0.46.0 の差は 3.1 | 〔空欄〕 |
| (b') 同じ、違うメッセージ | 追加入力が違うので、k は違う入力の DRBG の出力になる。状態が同じなら、メッセージ以外の入力は同じ | 同上 | 〔空欄〕 |
| (c) エントロピー源が弱い | シード・reseed の入力が弱いと、状態が弱い。追加入力に鍵とダイジェストが混ざるので、状態が弱くても k が鍵に依存しないことにはならない | 乱数が取れない場合は `abort()`。弱いエントロピーの検出（ヘルステスト）は Jitter Entropy の側にある（`jent_read_entropy` の失敗時に collector を作り直す記述。`tree_drbg_jitter_entropy.c:118-128`）。構成の選択は 3.3 と 5 章 | 〔空欄〕 |

## 5. `AWS_LC_SYS_NO_JITTER_ENTROPY` を固定する場合・しない場合

### 5.1 ビルドスクリプトの読み方（`aws-lc-sys` 0.47.0）

- 変数名: `optional_env_crate_target` が、crate 名を大文字にしてハイフンを `_` にした接頭辞（`AWS_LC_SYS_`）を付けた名前を引く（`builder/main.rs:205-211`）。target ごとの名前（`..._<target>`）を先に、無ければ接頭辞付きの名前を読む。`aws-lc-fips-sys` は同じ関数で `AWS_LC_FIPS_SYS_` の接頭辞になる（名前の導出であり、実行して確かめていない）。
- 値の解釈（`parse_to_bool`）: 小文字にして `0`・`n`・`off`・`f` で始まれば false、数字・`y`・`on`・`t` で始まれば true。それ以外は `None`（設定なしと同じ）。
- `should_build_jitter_entropy`（`builder/main.rs:1057`〜）: 変数が設定されていれば、値に従う（true なら Jitter を作らない）。未設定なら、wasm の target は作らない、FIPS ビルドは作る、Apple 以外は作る、Apple は `CoreServices/CoreServices.h` を調べて決める。
- 作らない場合: `DISABLE_CPU_JITTER_ENTROPY` を定義する（`builder/cc_builder.rs:327`、`builder/cmake_builder.rs:198`）。CMake 側の説明（`aws-lc/CMakeLists.txt:38`）: 「FIPS ビルドでは使えず、二つの独立したエントロピー源を使わない場合がある」。
- 実行時の効果: 作らないと、`has_explicitly_opted_out_of_cpu_jitter` が 1 になり、`opt_out_cpu_jitter_entropy_source_methods`（シードは OS、追加の入力は CPU の乱数命令か OS、予測耐性の入力は `NULL`）が選ばれる（`entropy_sources.c:130-132`）。変数を設定していなくても、VM の世代番号の機構（sysgenid）がある環境では同じ構成になる（`is_vm_ube_environment`）。

### 5.2 固定する／しない（事実の並べ方。値・推奨は置かない）

| 項目 | 固定する（`AWS_LC_SYS_NO_JITTER_ENTROPY` を true にする） | 固定しない（未設定。または false） |
|---|---|---|
| エントロピー源の構成（0.47.0） | OS のシード + CPU の乱数命令（なければ OS）の追加入力。予測耐性の入力なし | Tree DRBG + Jitter Entropy（VM の機構がある環境では上の構成） |
| ビルドの再現性 | 変数がビルドの環境に依存する。`cargo:rerun-if-env-changed` が出る（`builder/main.rs:219`） | target・ヘッダの有無で自動に決まる（Apple 以外は Jitter を作る） |
| 対応する target | wasm・Apple の CoreServices が無い環境でもビルドできる（作らない側に倒れる） | wasm は自動で作らない。Apple の CoreServices が無い環境は自動で作らない |
| ビルドの時間・依存 | Jitter の C のソースをコンパイルしない | Jitter Entropy の C のソースを含む（`third_party/jitterentropy/`） |
| FIPS 版（`aws-lc-fips-sys`）での扱い | `DISABLE_CPU_JITTER_ENTROPY` を CMake に渡し、`FIPS` のとき `FATAL_ERROR`（3.3）。実行して確かめていない | Tree DRBG + Jitter（snapsafe が使えるときは snapsafe の代替） |
| 判定 | 〔空欄。#6347 で人が書く〕 | 〔空欄〕 |

### 5.3 この repo の現状

- `Makefile`・`.github/`・`scripts/`・`crates/` に `NO_JITTER`・`AWS_LC_SYS`・`AWS_LC_FIPS` を `grep -rniE` した結果は 0 件（終了コード 1）。`.cargo/` ディレクトリは無い（`ls` の終了コード 2）。
- 実行は組込み先のビルドである（`D-2026-11-20-17` の (8)）。この repo のビルドの設定には該当が無い。

## 6. 順序と残り

- 署名の crate と版の選び、DRBG の評価の判定、`AWS_LC_SYS_NO_JITTER_ENTROPY` を固定するかの要否の決定は、この記録の後に `TASK-347`（#6347。担当は人間）で人が行う（`D-2026-11-21-13` の (4)(a)(e)）。署名の部品の実装（#438・#439）はその決定の後に着手する。
- 結果の記録と `SIGN-52` への反映、評価の見直しは `TASK-374`（`D-2026-11-21-13` の (4)(b)）。
- 未確認（上の各節に記した範囲）: 版の間の C のソース全体の差、FIPS の認証の範囲の文書、FIPS 140-3 の文書、SP 800-90A の `reseed_interval` の表、GitHub Security Advisories と AWS の security bulletin、`jsonwebtoken` の `rust_crypto` backend の k の作り方、実際のビルドと署名の実行。
