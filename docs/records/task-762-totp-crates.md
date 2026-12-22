# TASK-762 TOTP の計算に使う crate の調査の記録

`TASK-762`（親 Issue #5611）の調査の要点。根拠は `AMTH-3`・`DPOL-47`・`DPOL-49`・`DPOL-22`。
置き場（別 crate・feature・通常の依存）の材料は `docs/records/task-762-crate-split.md` にある。

この文書は調べた事実を書く。採否・承認・行の合否・「確定」への変更は人が行う（`ACPT-7`）。「安全」「検証済み」とは書かない。
crates.io の owner・repo の持ち主の個人名は書かない（人数だけ）。

## 1. 決定（利用者。2026-12-22。#5611・#6325 のコメント。spec は `D-2026-12-22-10` の (3)(d)(f)(k)(o)(r)）

- TOTP の計算には `totp-rs` 6.0.0（MIT）を、別の人の承認を条件に使う。
- `totp-rs` と、それが使う `constant_time_eq` 0.4 系を、#6325 の承認の表に足す（`docs/records/task-811-dep-recheck.md` の 7 章の追記）。
- 一緒に入る部品 13 個も、別の表にして同じ依頼文に足す（一覧は 4 章）。
- 承認と置き場が決まるまで、依存に足さず、`TASK-762` の `hold:boundary` も外さない。

ここから下は調査の結果と Claude の案で、決定ではない（決定を引く所には、決定の ID か出どころを付ける）。

## 2. 値の出どころ

| 印 | 意味 |
| --- | --- |
| 取直 | 2026-12-22 に、この記録のために取り直した値（crates.io の API、GitHub の API、`totp-rs` 6.0.0 の配布物のソース、`cargo tree`） |
| 調査 | 同じ日の先の調査（repo の基準は `e9d19faa`）の値。この記録では流し直していない |

先の調査は、crates.io の API、配布物のソース、RustSec の advisory-db、RFC 4226・6238 の本文、手元の `cargo tree`・`cargo build`・`cargo deny`・`cargo test`（Rust 1.100.0）で行った。

## 3. 主な候補（取直）

| 項目 | `totp-rs` | `totp_rfc6238` | `totp-lite` | `hmac` と `sha1` で書く | `aws-lc-rs` で書く |
| --- | --- | --- | --- | --- | --- |
| 最新の版（公開日） | 6.0.0（2026-08-06） | 0.7.0（2026-04-03） | 2.0.1（2023-10-30） | `hmac` 0.13.0（2026-03-29）。`sha1` は下の注 | 1.20.0（2026-12-12） |
| ライセンス | MIT | MIT OR Apache-2.0 | MIT | どちらも MIT OR Apache-2.0 | ISC AND (Apache-2.0 OR ISC) |
| crates.io の owner | user 1・team 0 | user 1・team 0 | user 1・team 0 | `hmac` は user 1・team 1、`sha1` は user 2・team 1 | user 3・team 1 |
| 直近 12 か月に公開した版の数 | 3 | 1 | 0 | どちらも 4（rc を含む） | 16 |
| download の累計（直近 90 日） | 1,509 万（462 万） | 1.9 万（363） | 258 万（79 万） | 9.1 億（3.2 億）と 8.4 億（3.0 億） | 3.9 億（1.6 億） |
| 宣言した MSRV・edition | 1.88・2024 | なし・2024 | なし・2018 | `hmac` は 1.85・2024 | 1.71.0・2021 |

- `sha1` は、公開日が最も新しい版が 0.10.7（2026-07-10。旧系統の修正）で、`totp-rs` が要求する 0.11 系の最新は 0.11.0。先の調査は 0.11.0 を最新と書いた。

使い方の違い（調査。`totp-rs` の時刻・段・比較・RustSec は、この記録でも確かめた）:

| 項目 | `totp-rs` | `totp_rfc6238` | `totp-lite` | `hmac` と `sha1`・`aws-lc-rs` |
| --- | --- | --- | --- | --- |
| 時刻を引数で渡せる | 渡せる。`std` を外すと OS の時刻を読む関数がビルドに入らない | 渡せる（クロージャ） | 渡せる | 自分で書く |
| 一致した段が分かる（`AMTH-4` で要る） | `check` が段の番号を返す | コードの列を自分で比べる | 段ごとに自分で比べる | 自分で書く |
| 定数時間の比較 | あり（`constant_time_eq`） | 自分で書く | 自分で書く | 自分で書く |
| 秘密の消去 | feature `zeroize`（HMAC の内部状態には及ばない） | 既定で有効（返る文字列は消えない） | なし | `hmac` は feature、`aws-lc-rs` は破棄のとき |
| `no_std` | 可 | 不可 | 宣言なし | `hmac`・`sha1` は可、`aws-lc-rs` は不可 |
| RustSec | 1.1.0 未満に 1 件（RUSTSEC-2022-0018。定数時間でない比較）。6.0.0 は対象外 | なし | なし | `hmac`・`sha1`・`aws-lc-rs` はなし。`aws-lc-sys` は 0.39.0 未満に複数 |

`hmac`・`sha1`・`aws-lc-rs` で書く形は、段の計算・切り出し・窓・比較を自分で持つ。
`AMTH-3` は既存の実装を使い自作しないことを前提に置く。この形がそれに反するかは判定していない（決める人は利用者）。

ほかの候補（調査）:

| crate | 状況 |
| --- | --- |
| `rust-otp`・`otpauth` | `ring` が必須で、比較は `==`。`otpauth` は直近 12 か月の活動なし |
| `otp-std` | 比較は `==`。段を返さない。旧系統の `hmac` を使う |
| `slauth` | WebAuthn・U2F を含む総合型。比較の実装は未読 |
| `libreauth` | CECILL で、`deny.toml` の許可リストに無い |
| `google-authenticator` | 中身は未確認 |
| `thotp`・`oath`・`xotp`・`ootp` | 最新の版が 2017〜2022 年 |
| `boringauth`・`libotp` | GPL |
| `totp-kit` | 公開した直後で、使用の実績がほぼ無い |

## 4. `totp-rs` 6.0.0 が連れてくる依存（取直）

repo の外の使い捨ての crate に、`default-features = false, features = ["zeroize"]` で入れ、作業ツリー（`e054c656`）の `Cargo.lock` を写して `cargo tree -e normal --target all` で数えた。

- 自分を含めて外部の crate は 21 個（同じ名前の別の版は無い）。今の `fandhe-auth-core` の本番の木の外部の crate は 3 個（`psl`・`psl-types`・`subtle`）。
- `Cargo.lock` に新しく増えるのは `totp-rs`・`constant_time_eq` 0.4.2・`sha1` 0.11.0 の 3 個。残りの 18 個は別の crate の依存として既にあるが、core の本番の木には無い。
- `alloc` を足すと `base32` 0.5.1 が加わる（22 個、`Cargo.lock` に新しく増えるのは 4 個）。`base32` は user 1・team 0 で、今の最新は 1.0.0（2026-12-20）。
- 既定の feature は `std` と `migration` で、`zeroize` は入らない。

`DPOL-49` の保守者の目安（2 人以上）を、`docs/records/task-811-dep-recheck.md` の 4 章と同じ数え方で照らすと次のとおり。21 個のうち `proc-macro2`・`quote`・`unicode-ident` は同記録の 7 章に既にあり、
`syn` は同記録が 3.0.10、ここで入るのは 2.0.119 で版が違う。残りの 17 個は、同記録の元の表に無い。

| 照合 | 17 個の内訳 |
| --- | --- |
| 満たす（user 2 以上） | `sha1`・`sha2` |
| 確かめられない（user 1・team 1） | `block-buffer`・`cmov`・`cpufeatures`・`crypto-common`・`ctutils`・`digest`・`hmac`・`hybrid-array`・`zeroize`・`zeroize_derive` |
| 満たさない（user 1・team 0） | `totp-rs`・`constant_time_eq`・`cfg-if`・`libc`・`typenum` |

利用者は、`totp-rs` と一緒に入る 13 個も、承認の依頼文に足すと決めた（2026-12-22。#6325 のコメント。spec は `D-2026-12-22-10` の (3)(r)）。先に決めた 17 件（同 (3)(o)）とは別の表にし、合わせて 30 件になる。

### 依頼に足す 13 個

上の表の「確かめられない」10 個と「満たさない」5 個を合わせた 15 個から、17 件の側に入っている `totp-rs` と `constant_time_eq` を引いた 13 個である。版は `e054c656` の `Cargo.lock` による。

| crate | 版 | 保守者（user・team） | 照合 |
| --- | --- | --- | --- |
| `block-buffer` | 0.12.2 | 1・1 | 確かめられない |
| `cmov` | 0.5.4 | 1・1 | 確かめられない |
| `cpufeatures` | 0.3.1 | 1・1 | 確かめられない |
| `crypto-common` | 0.2.2 | 1・1 | 確かめられない |
| `ctutils` | 0.4.9 | 1・1 | 確かめられない |
| `digest` | 0.11.3 | 1・1 | 確かめられない |
| `hmac` | 0.13.0 | 1・1 | 確かめられない |
| `hybrid-array` | 0.4.16 | 1・1 | 確かめられない |
| `zeroize` | 1.9.2 | 1・1 | 確かめられない |
| `zeroize_derive` | 1.5.0 | 1・1 | 確かめられない |
| `cfg-if` | 1.0.5 | 1・0 | 満たさない |
| `libc` | 0.2.191 | 1・0 | 満たさない |
| `typenum` | 1.20.1 | 1・0 | 満たさない |

- `sha1` 0.11.0・`sha2` 0.11.3 は目安を満たすので、13 個に入らない。`syn` 2.0.119 は `TASK-811` の記録と版が違うが、名前は同記録にあるので、13 個に数えていない。
- `alloc` を足すと入る `base32` 0.5.1（user 1・team 0）も、13 個に入っていない。足すなら依頼の対象が増える。

検査（調査。流し直していない）: core に足した写しで `cargo deny`（0.19.8）の advisories・bans・licenses・sources と `scripts/check-lib-deps.sh` は ok。`cargo audit` は流していない。

## 5. `DPOL-49` の 4 つの見方（取直）

| 見方 | `totp-rs` 6.0.0 | `constant_time_eq` 0.4.2 |
| --- | --- | --- |
| (i) リリース | 2026-08-06（6.0.0） | 最新の版は 0.6.2（2026-11-25） |
| (i) 最新の commit | 2026-10-30 | 2026-11-24 |
| (ii) owner | user 1・team 0 | user 1・team 0 |
| (iii) Scorecard | deps.dev 4.4（2026-08-24）、OpenSSF の API 3.8（2026-12-14） | 取得できない（repo が GitHub の外にある） |
| (iv) repo の `Cargo.toml` の名前 | 一致 | 一致 |
| (iv) fork・所属 | fork でない・個人 | fork でない・個人 |
| (iv) 作成日・download の累計 | 2020-04-13・15,087,474 | 2015-05-22・459,242,891 |
| (iv) 似た名前でより多いもの | 該当なし（検索の上位 10 件） | 該当なし（同左。上位の crate は名前が似ていない） |

`constant_time_eq` の版について:

- `totp-rs` 6.0.0 の要求は `^0.4`。0.4.3（2026-04-18）は yank されているので、入るのは 0.4.2（2025-03-15）。0.5・0.6 系は入らない。
- 0.4.2 のライセンスは `CC0-1.0 OR MIT-0 OR Apache-2.0`。`deny.toml` の許可リストにあるのは、このうち Apache-2.0。
- 0.4.2 が宣言する MSRV は 1.85.0 で、この repo の 1.100 以下。

## 6. 使うときの注意（配布物のソースで確かめた事実）

- `Secret` の `Debug` は値を伏せるが、`Display` は 16 進で値を出し、`as_bytes` も公開されている。生成したコードの型 `Token` は、`Debug`・`Display` のどちらでもコードがそのまま出る。
- `check` は古い段から順に調べ、最初に一致した段を返して止まる。1 段ごとの比較は定数時間でも、窓の中の何段目で一致したかは時間に出うる（後半は Claude の読み）。
- 使用済みの段の拒否は `totp-rs` の範囲外で、呼び出し側が行うと同 crate の doc コメントにある（`AMTH-4`）。
- ずれの上限は `u16` で、crate は 0 か 1 に縛らない。`build` もずれの幅を検査しない。利用者の決定（`D-2026-12-22-10` の (3)(d)。既定も上限も前後 1 段）は、こちらの型で縛ることになる。
- `Builder` の `build` は、桁が 6〜8 の外・秘密が 16 バイト未満・段が 0・秘密の渡し忘れを誤りにする。`build_noncompliant` はどれも検査しない。秘密を渡し忘れると空の秘密で計算し、コードを予測できる。
- `check` に渡す時刻の単位は秒。core の `Clock` は UTC のミリ秒を返すので、換算が要る。
- 秘密は、上の `Display`・`as_bytes` のほか、`Secret` の `Deref`・`AsRef<[u8]>`、`Totp::secret()`、`to_base32`（`alloc` のとき）からも取り出せる。
- `Builder` の既定は SHA-1・6 桁・段 30 秒・ずれ 1 段。アルゴリズム・桁数・段の長さを設定で変えられるようにするかの決定は、読んだ範囲（#5611、spec の `AMTH-3`・`TASK-762`・`D-2026-12-22-10`）に見当たらない。段の長さは、同決定の (5)(g) が未決に挙げている。
- `alloc` を外すと、秘密の長さは 20 バイトだけになり、base32 の変換も使えない。
- 6.0.0 は公開 API を大きく変えた版である（同 crate の変更履歴）。
- crate 自身の試験は RFC 6238 付録 B のベクトルを含まない（`PoC-18` の記録による。この記録では確かめ直していない）。

Claude の案（決定ではない。#5611 のコメントにも案として書いた）: feature は `zeroize` だけにし、登録画面の表示で base32 が要るなら `alloc` を足す。
`Secret`・`Token` を外に出さない包みを作る（`AMTH-6`・`AMTH-22`）。包みは `build` だけを使い、その失敗を拒否にする（`build_noncompliant` は使わない）。付録 B の値はこの repo の試験として持つ。

動作の確かめ（調査）: 付録 B の SHA-1 の 6 件が、窓 0・1 の境界と合わせて一致した（`alloc` の有無の両方）。`PoC-18` は付録 B の 18 件と RFC 4226 付録 D の 10 件で不一致 0 件と記録している。

## 7. 確かめていないこと

- どの候補も、外部の監査や認証の記録は調べていない。`totp-rs` のほかは、先の調査でも API を読んだだけで動かしていない。
- 実際の保守の人数（owner の数で代えた）と、配布物（`.crate`）と repo の中身の一致。
- `aws-lc-rs`・`totp_rfc6238`・`base32` の Scorecard。
- `cargo deny` と `scripts/check-lib-deps.sh` の、今の origin/main での結果。依存を足す変更で流す。
- 依存を足した後の、実際の機能の試験と計測。

## 8. 取得元

crates.io の API（`/api/v1/crates/<名前>`・`/owners`・`/dependencies`・検索）、GitHub と `constant_time_eq` の repo の置き場の API、deps.dev と OpenSSF Scorecard の API、`rustsec/advisory-db`。取得日は 2026-12-22（UTC）。
