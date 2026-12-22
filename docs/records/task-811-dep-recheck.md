# TASK-811 既に採った依存の再確認（4 つの見方）

`TASK-811`（Issue #6325）の記録。根拠は `DPOL-49`（関連は `DPOL-22`・`DPOL-25`・`DPOL-33`・`DPOL-34`、`D-2026-12-03-9`・`D-2026-12-03-16`）。

この文書は取得した値と閾値の照合だけを書く。承認・例外の判定・「確定」への変更は人が行う（`ACPT-7`）。「安全」「検証済み」とは書かない。spec の本文は転記せず ID で引く。

## 1. 範囲と基準

- 着手の前の確認: `DPOL-49` の行（閾値を含む）が spec の `04-behavior/dependency-policy.md` にあることを読んで確かめた。
- 取得日: 2026-12-22。活動とリリースの境界は 2025-12-22（この日以降を「満たす」とする）。
- repo の基準: `c2a69b3a`。`docs/spec` の submodule の指す commit は `503b0ee`。spec の文は別の写しで読み、その commit は確かめていない。
- 道具: cargo 1.100.0、rustc 1.100.0。
- 対象の区分（範囲の読みは書き手の読みで、人が確かめる）。表 A が `TASK-811` の字面の範囲、表 B は「採用済みの依存」として足した現在の本番の木。
  - 本番 6 crate は `core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`（`docs/records/task-660-crypto-deps.md` と同じ分け方）。
  - dev だけの直接依存（`tracing-subscriber`・`proptest`・`syn`・`libfuzzer-sys`・`cargo-fuzz`）の推移依存は、本番に入らないので対象にしていない。
  - `D-2026-11-20-8`〜`10` の外で足した dev 依存（`ring`・`serde_json` など）と試験専用・組込み先寄りのメンバーの依存は対象にしていない。

### 依存の取り方

| コマンド（`<名前>` は本番 6 crate と `trial-deps`） | 終了コード | 使い方 |
|---|---|---|
| `cargo tree --locked -p fandhe-auth-<名前> -e normal --target all` | 0 | 表 A2・B の一覧。`secret` は `--all-features` でも流した |
| `cargo tree --locked -p fandhe-auth-<名前> -e normal` | 0 | host の target で build される木（B1 と B2 の区別）。`secret` は `--all-features` でも流した |
| `cargo tree --locked -p fandhe-auth-<名前> -e build --target all` | 0 | 根の 1 行だけで、直接・推移の build 依存は 0 |
| `cargo metadata --format-version 1 --locked` | 0 | 辺の `target`・`optional`（`serde_core` → `serde_derive` は `cfg(any())`、`portable-atomic` は 32 bit だけ） |

`libfuzzer-sys` の版は `crates/trial-deps/fuzz/Cargo.lock` から取った。A2 は `trial-deps` の feature の組（`D-2026-11-20-14`）での木で、組を変えると変わる。

## 2. 対象の一覧

### 表 A1: `D-2026-11-20-8`〜`10` の直接の依存・道具

| 依存 | 採った版 | 入り方 |
|---|---|---|
| `tracing` | 0.1.44 | 本番向けの出す口。本番 crate からの依存は今は無く `trial-deps`・`it-harness`（試験専用）と `sqlx` 経由 |
| `metrics` | 0.24.6 | 本番向けの出す口。今は `trial-deps` だけ |
| `tracing-subscriber` | 0.3.23 | dev だけ（`trial-deps`・`it-harness`） |
| `proptest` | 1.12.0 | dev だけ（`core`・`trial-deps`） |
| `libfuzzer-sys` | 0.4.13 | 別 workspace `crates/trial-deps/fuzz`（試験専用） |
| `syn` | 3.0.10 | 直接は `trial-deps` の dev。B2 の経路でも `--target all` の木に現れる |
| `cargo-fuzz` | 0.13.2 | 開発の道具（`Cargo.toml` に載らない。版は `docs/records/task-732-fuzz.md`） |

### 表 A2: A1 のうち `tracing`・`metrics` の normal の推移依存

| 依存 | 採った版 | 入り方 |
|---|---|---|
| `tracing-core` | 0.1.36 | `tracing` |
| `pin-project-lite` | 0.2.19 | `tracing` |
| `once_cell` | 1.21.4 | `tracing-core`（`std` feature） |
| `portable-atomic` | 1.15.0 | `metrics`（`target_pointer_width = "32"` だけ） |
| `rapidhash` | 4.5.1 | `metrics` |
| `rustversion` | 1.0.23 | `rapidhash`（proc-macro。build 時） |

### 表 B1: 本番 6 crate の normal の木で build される外部 crate

| 依存 | 採った版 | 入り方 |
|---|---|---|
| `psl` | 2.1.278 | `core` の normal |
| `psl-types` | 2.0.11 | `psl` |
| `subtle` | 2.6.1 | `core` の normal |
| `serde` | 1.0.230 | `secret` の optional（`serde` feature） |
| `serde_core` | 1.0.230 | `serde` |

### 表 B2: `--target all` の木にだけ現れる crate（通常の build の木に出ない）

| 依存 | 採った版 | 入り方 |
|---|---|---|
| `serde_derive` | 1.0.230 | `serde_core`（target が `cfg(any())`） |
| `proc-macro2` | 1.0.107 | `serde_derive` |
| `quote` | 1.0.47 | `serde_derive` |
| `unicode-ident` | 1.0.27 | `proc-macro2`・`syn` |

件数: 22（A1 7、A2 6、B1 5、B2 4。`syn` は A1 に数え、B2 に重ねない）。

## 3. 活動とリリース（見方 i）

- リリース: yank されていない版のうち、公開が最も新しいもの（crates.io の `versions[].created_at`）。
- 活動: 既定ブランチの最新 commit の日付（GitHub の `commits` API）。複数の crate を持つ repo は repo 単位の値。

| 依存 | 区分 | 採った版の公開日 | 最新の版（公開日） | リリースの照合 | 最新 commit | 活動の照合 |
|---|---|---|---|---|---|---|
| `tracing` | A1 | 2025-12-18 | 0.1.45（2026-12-14） | 満たす | 2026-12-22 | 満たす |
| `metrics` | A1 | 2026-05-13 | 0.25.1（2026-12-01） | 満たす | 2026-12-01 | 満たす |
| `tracing-subscriber` | A1 | 2026-03-13 | 0.3.24（2026-12-14） | 満たす | 2026-12-22 | 満たす |
| `proptest` | A1 | 2026-10-10 | 1.12.0（2026-10-10） | 満たす | 2026-10-10 | 満たす |
| `libfuzzer-sys` | A1 | 2026-06-04 | 0.4.13（2026-06-04） | 満たす | 2026-06-04 | 満たす |
| `syn` | A1 | 2026-11-09 | 3.0.10（2026-11-09） | 満たす | 2026-12-22 | 満たす |
| `cargo-fuzz` | A1 | 2026-06-09 | 0.13.2（2026-06-09） | 満たす | 2026-12-16 | 満たす |
| `tracing-core` | A2 | 2025-12-18 | 0.1.37（2026-12-11） | 満たす | 2026-12-22 | 満たす |
| `pin-project-lite` | A2 | 2026-12-02 | 0.2.19（2026-12-02） | 満たす | 2026-12-19 | 満たす |
| `once_cell` | A2 | 2026-03-12 | 1.21.4（2026-03-12） | 満たす | 2026-03-12 | 満たす |
| `portable-atomic` | A2 | 2026-08-09 | 1.15.0（2026-08-09） | 満たす | 2026-12-19 | 満たす |
| `rapidhash` | A2 | 2026-07-03 | 4.5.1（2026-07-03） | 満たす | 2026-07-03 | 満たす |
| `rustversion` | A2 | 2026-07-07 | 1.0.23（2026-07-07） | 満たす | 2026-08-03 | 満たす |
| `psl` | B1 | 2026-12-13 | 2.1.282（2026-12-20） | 満たす | 2026-12-20 | 満たす |
| `psl-types` | B1 | 2022-08-10 | 2.0.11（2022-08-10） | 満たさない | 2022-08-10 | 満たさない |
| `subtle` | B1 | 2024-06-24 | 2.6.1（2024-06-24） | 満たさない | 2024-06-19 | 満たさない |
| `serde` | B1 | 2026-12-08 | 1.0.230（2026-12-08） | 満たす | 2026-12-08 | 満たす |
| `serde_core` | B1 | 2026-12-08 | 1.0.230（2026-12-08） | 満たす | 2026-12-08 | 満たす |
| `serde_derive` | B2 | 2026-12-08 | 1.0.230（2026-12-08） | 満たす | 2026-12-08 | 満たす |
| `proc-macro2` | B2 | 2026-07-19 | 1.0.107（2026-07-19） | 満たす | 2026-11-28 | 満たす |
| `quote` | B2 | 2026-07-19 | 1.0.47（2026-07-19） | 満たす | 2026-11-23 | 満たす |
| `unicode-ident` | B2 | 2026-10-12 | 1.0.27（2026-10-12） | 満たす | 2026-12-06 | 満たす |

## 4. 保守者の数（見方 ii）

crates.io の `owners` API の件数。個人名・team 名は書かない。owner の数は保守者の数の代わりの指標で、実際の保守の人数ではない。team の人数はこの API では分からない。
照合: user が 2 以上は「満たす」、user が 1 で team がある行は「確かめられない」、user が 1 で team が無い行は「満たさない」。

| 依存 | user の owner | team の owner | 照合（2 人以上） |
|---|---|---|---|
| `tracing` | 2 | 1 | 満たす |
| `metrics` | 2 | 0 | 満たす |
| `tracing-subscriber` | 2 | 1 | 満たす |
| `proptest` | 2 | 1 | 満たす |
| `libfuzzer-sys` | 5 | 0 | 満たす |
| `syn` | 1 | 0 | 満たさない |
| `cargo-fuzz` | 4 | 1 | 満たす |
| `tracing-core` | 1 | 1 | 確かめられない |
| `pin-project-lite` | 1 | 0 | 満たさない |
| `once_cell` | 2 | 0 | 満たす |
| `portable-atomic` | 1 | 0 | 満たさない |
| `rapidhash` | 1 | 0 | 満たさない |
| `rustversion` | 1 | 0 | 満たさない |
| `psl` | 1 | 0 | 満たさない |
| `psl-types` | 1 | 0 | 満たさない |
| `subtle` | 1 | 1 | 確かめられない |
| `serde` | 1 | 1 | 確かめられない |
| `serde_core` | 1 | 1 | 確かめられない |
| `serde_derive` | 1 | 1 | 確かめられない |
| `proc-macro2` | 1 | 0 | 満たさない |
| `quote` | 1 | 0 | 満たさない |
| `unicode-ident` | 1 | 0 | 満たさない |

## 5. Scorecard（見方 iii）

合格点は置かない（`DPOL-49`）。値は記録だけで照合しない。括弧内は取得元が返した測定日。`DPOL-49` の文言は deps.dev の Scorecard、今回の指示の取得元は OpenSSF Scorecard の API なので、両方を書く。値は crate ではなく repo の値。個人アカウントの repo は、アカウント名が個人名に当たりうるのでパスを書かない（crates.io の各 crate の `repository` の欄で辿る）。

| 依存 | 対象の repo | deps.dev | api.securityscorecards.dev |
|---|---|---|---|
| `tracing` | `tokio-rs/tracing` | 5.3（2026-08-24） | 6.1（2026-12-14） |
| `metrics` | `metrics-rs/metrics` | 3.2（2026-08-24） | 4.6（2026-11-23） |
| `tracing-subscriber` | `tokio-rs/tracing` | 5.3（2026-08-24） | 6.1（2026-12-14） |
| `proptest` | `proptest-rs/proptest` | 取得できない（HTTP 200・値なし） | 取得できない（HTTP 404・値なし） |
| `libfuzzer-sys` | `rust-fuzz/libfuzzer` | 5（2026-08-24） | 4.5（2026-11-30） |
| `syn` | 個人アカウントの repo（パスは書かない） | 5.7（2026-08-24） | 5.8（2026-12-14） |
| `cargo-fuzz` | `rust-fuzz/cargo-fuzz` | 4.2（2026-08-24） | 取得できない（HTTP 404・値なし） |
| `tracing-core` | `tokio-rs/tracing` | 5.3（2026-08-24） | 6.1（2026-12-14） |
| `pin-project-lite` | 個人アカウントの repo（パスは書かない） | 6.4（2026-08-24） | 7.3（2026-11-23） |
| `once_cell` | 個人アカウントの repo（パスは書かない） | 4（2026-08-24） | 4（2026-11-30） |
| `portable-atomic` | 個人アカウントの repo（パスは書かない） | 6.6（2026-08-24） | 7.3（2026-11-23） |
| `rapidhash` | 個人アカウントの repo（パスは書かない） | 取得できない（HTTP 200・値なし） | 取得できない（HTTP 404・値なし） |
| `rustversion` | 個人アカウントの repo（パスは書かない） | 4.6（2026-08-24） | 4（2026-12-14） |
| `psl` | `addr-rs/psl` | 4.5（2026-08-24） | 4.5（2026-11-30） |
| `psl-types` | `addr-rs/psl-types` | 2.8（2026-08-24） | 2.8（2026-11-30） |
| `subtle` | `dalek-cryptography/subtle` | 4.1（2026-08-24） | 4.1（2026-12-14） |
| `serde` | `serde-rs/serde` | 5.6（2026-08-24） | 5.2（2026-11-23） |
| `serde_core` | `serde-rs/serde` | 5.6（2026-08-24） | 5.2（2026-11-23） |
| `serde_derive` | `serde-rs/serde` | 5.6（2026-08-24） | 5.2（2026-11-23） |
| `proc-macro2` | 個人アカウントの repo（パスは書かない） | 5.4（2026-08-24） | 5.1（2026-12-14） |
| `quote` | 個人アカウントの repo（パスは書かない） | 5（2026-08-24） | 4.3（2026-12-14） |
| `unicode-ident` | 個人アカウントの repo（パスは書かない） | 4.1（2026-08-24） | 5（2026-12-07） |

## 6. 名前の取り違えの確認（見方 iv）

Concise Guide の項目を列にした。取り違えでないと結論するものではない。

- 名前の一致: crates.io の `repository` が指す repo の `Cargo.toml` に同じ `name` があるか。
- web サイト: `homepage` が GitHub 以外の行だけ、その 1 ページに repo への link があるか。`-` は対象外（欄が空か GitHub）。
- fork・所属: GitHub の repo の `fork` と owner の種別。
- 似た名前: crates.io の検索（`q=<対象の名前>&sort=downloads` の上位 10 件）のうち、名前が対象を含む・対象に含まれる・編集距離 2 以内で、download 数が対象より多いもの。機械的な絞り込みで、網羅ではない（例: `serde_core` の検索の上位 10 件に `serde` は出ない）。

| 依存 | 名前の一致 | web サイト | fork | 所属 | crate の作成日 | 総 download 数 | 似た名前でより多いもの |
|---|---|---|---|---|---|---|---|
| `tracing` | 一致 | link あり | fork でない | 組織 | 2017-11-27 | 1,232,072,734 | `tracing-core` |
| `metrics` | 一致 | - | fork でない | 組織 | 2015-09-03 | 147,428,284 | 該当なし |
| `tracing-subscriber` | 一致 | link あり | fork でない | 組織 | 2019-06-27 | 869,782,432 | `tracing` |
| `proptest` | 一致 | link を確かめられない（HTTP 200） | fork でない | 組織 | 2017-06-18 | 299,151,274 | 該当なし |
| `libfuzzer-sys` | 一致 | - | fork でない | 組織 | 2019-09-10 | 93,551,948 | 該当なし |
| `syn` | 一致 | - | fork でない | 個人 | 2016-09-07 | 3,635,509,390 | 該当なし |
| `cargo-fuzz` | 一致 | - | fork でない | 組織 | 2017-02-21 | 8,138,469 | 該当なし |
| `tracing-core` | 一致 | link あり | fork でない | 組織 | 2019-06-20 | 1,242,650,309 | 該当なし |
| `pin-project-lite` | 一致 | - | fork でない | 個人 | 2019-10-22 | 1,478,280,277 | 該当なし |
| `once_cell` | 一致 | - | fork でない | 個人 | 2018-08-02 | 1,780,921,207 | 該当なし |
| `portable-atomic` | 一致 | - | fork でない | 個人 | 2022-02-24 | 711,555,694 | 該当なし |
| `rapidhash` | 一致 | - | fork でない | 個人 | 2024-09-17 | 84,940,729 | 該当なし |
| `rustversion` | 一致 | - | fork でない | 個人 | 2019-07-08 | 1,151,797,393 | 該当なし |
| `psl` | 一致 | - | fork でない | 組織 | 2017-01-06 | 46,493,109 | `psl-types` |
| `psl-types` | 一致 | - | fork でない | 組織 | 2021-03-12 | 99,599,494 | 該当なし |
| `subtle` | 一致 | link あり | fork でない | 組織 | 2017-05-31 | 1,038,866,101 | 該当なし |
| `serde` | 一致 | link あり | fork でない | 組織 | 2014-12-05 | 1,988,410,896 | 該当なし |
| `serde_core` | 一致 | link あり | fork でない | 組織 | 2025-09-13 | 1,120,198,852 | 該当なし |
| `serde_derive` | 一致 | link あり | fork でない | 組織 | 2016-08-29 | 1,896,043,196 | `serde` |
| `proc-macro2` | 一致 | - | fork でない | 個人 | 2017-07-06 | 2,259,613,738 | 該当なし |
| `quote` | 一致 | - | fork でない | 個人 | 2016-09-03 | 2,272,969,105 | 該当なし |
| `unicode-ident` | 一致 | - | fork でない | 個人 | 2021-10-02 | 2,010,893,520 | 該当なし |

## 7. 閾値を満たさない・確かめられないもの

承認の欄は人が記入する。承認する人は、依存を選んだ側（実装の指示者）と別の人（`DPOL-49`。利用者が指名）。AI・自動処理は記入しない。

| 依存 | 区分 | 見方 | 事実 | 照合 | 理由（人が記入） | 承認者・日付（人が記入） |
|---|---|---|---|---|---|---|
| `syn` | A1 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `tracing-core` | A2 | (ii) 保守者 | user 1・team 1 | 確かめられない |  |  |
| `pin-project-lite` | A2 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `portable-atomic` | A2 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `rapidhash` | A2 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `rustversion` | A2 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `psl` | B1 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `psl-types` | B1 | (i) リリース | 最新の版の公開は 2022-08-10 | 満たさない |  |  |
| `psl-types` | B1 | (i) 活動 | 最新 commit は 2022-08-10 | 満たさない |  |  |
| `psl-types` | B1 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `subtle` | B1 | (i) リリース | 最新の版の公開は 2024-06-24 | 満たさない |  |  |
| `subtle` | B1 | (i) 活動 | 最新 commit は 2024-06-19 | 満たさない |  |  |
| `subtle` | B1 | (ii) 保守者 | user 1・team 1 | 確かめられない |  |  |
| `serde` | B1 | (ii) 保守者 | user 1・team 1 | 確かめられない |  |  |
| `serde_core` | B1 | (ii) 保守者 | user 1・team 1 | 確かめられない |  |  |
| `serde_derive` | B2 | (ii) 保守者 | user 1・team 1 | 確かめられない |  |  |
| `proc-macro2` | B2 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `quote` | B2 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `unicode-ident` | B2 | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |

見方 (iii) は閾値が無いので上の表に入れない。値が取れなかった行と、見方 (iv) で人の目に掛ける行は次のとおり。

- (iii) `proptest`: deps.dev・Scorecard API で値が取得できない。
- (iii) `cargo-fuzz`: Scorecard API で値が取得できない。
- (iii) `rapidhash`: deps.dev・Scorecard API で値が取得できない。
- (iv) `tracing`: 似た名前でより download の多いもの `tracing-core`（同じ repo の crate）。
- (iv) `tracing-subscriber`: 似た名前でより download の多いもの `tracing`（同じ repo の crate）。
- (iv) `proptest`: `homepage` の 1 ページに repo への link を確かめられない（HTTP 200）。
- (iv) `psl`: 似た名前でより download の多いもの `psl-types`（同じ組織の別の repo の crate）。
- (iv) `serde_derive`: 似た名前でより download の多いもの `serde`（同じ repo の crate）。

### 2026-12-22 の追記: まだ採っていない候補の 2 件（`TASK-762`）

利用者の決定（2026-12-22。#6325 のコメント。spec は `D-2026-12-22-10` の (3)(f)）により、承認する人に見てもらう表に次の 2 件を足す。
どちらも `TASK-762`（TOTP）で使う予定の候補で、まだ `Cargo.toml` に入っていない。上の表・2 章の件数（22）には数えない。
承認の欄は人が記入し、答え方は上の表と同じ（使い続けてよい／条件つきでよい／使わない）。答えが出るまで、承認済みとは扱わない。

| 依存 | 区分 | 見方 | 事実 | 照合 | 理由（人が記入） | 承認者・日付（人が記入） |
|---|---|---|---|---|---|---|
| `totp-rs` 6.0.0 | 候補（未採用） | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |
| `constant_time_eq` 0.4 系（2026-12-22 の解決では 0.4.2） | 候補（未採用） | (ii) 保守者 | user 1・team 0 | 満たさない |  |  |

- 使い道: `totp-rs` は TOTP のコードの検証、`constant_time_eq` は `totp-rs` がコードの比較に使う。ライセンスは、前者が MIT、後者が `CC0-1.0 OR MIT-0 OR Apache-2.0`。
- (i) は 2 件とも満たす。最新の版の公開は 2026-08-06 と 2026-11-25、最新の commit は 2026-10-30 と 2026-11-24。ただし `constant_time_eq` で入る 0.4.2 の公開は 2025-03-15 で、0.4.3 は yank されている。
- (iii) `constant_time_eq` は、repo が GitHub の外にあり、値を取得できない。
- `constant_time_eq` の決定は「0.4 系」で、0.4.2 は 2026-12-22 に依存を解決した結果である。承認を 0.4.2 だけに限るか、0.4 系の新しい版にも及ぼすかは決まっていない。承認する人が、理由の欄に範囲を書く（Claude の案）。
- `totp-rs` と一緒に入る部品のうち、保守者の目安を満たさないか確かめられない 13 個も、利用者の決定で依頼文に足す（`D-2026-12-22-10` の (3)(r)）。別の表にするので、上の表には足していない。一覧は `docs/records/task-762-totp-crates.md` の 4 章にある。
- 4 つの見方の値・推移依存の一覧・取得元は `docs/records/task-762-totp-crates.md` の 4・5・8 章にある。

## 8. 取得元

- crates.io API: `/api/v1/crates/<名前>`・`/owners`・検索（1 秒に 1 回以下）
- GitHub API（`gh api`）: repo の情報・最新 commit・`Cargo.toml`
- deps.dev API: `/v3/projects/github.com%2F<owner>%2F<repo>`
- OpenSSF Scorecard API: `https://api.securityscorecards.dev/projects/github.com/<owner>/<repo>`
- `homepage` の欄の web ページ

## 9. 確かめていないこと

- 範囲の読み（表 A と表 B の分け方）と、B2 を「本番に入る」に数えるかは人が確かめる。
- 実際の保守の人数（commit した人の数・team の人数）は測っていない。読んだ範囲の spec（`D-2026-12-03-9`・`D-2026-12-03-16`・`DPOL-49`）に保守者の数え方の定めは見当たらず、owner の数で代えた。数え方を変えると 4 章と 7 章の照合は変わりうる。
- (iv) は上の機械的な確認だけで、repo と公開物（`.crate`）の中身の一致・相互 link の逆向き・組織の実在は確かめていない。
- 版ごとの差（採った版より新しい版があるもの）は、更新の要否を判断していない。
- advisory・feature・MSRV（K11 の既存の 4 つの見方）とライセンス・取得元の監査（`DPOL-22`・`DPOL-25`・`DPOL-33`・`DPOL-34`）は、この記録では流し直していない。
- `DPOL-49` は「検討中」のままで、この記録は確定にしない。
