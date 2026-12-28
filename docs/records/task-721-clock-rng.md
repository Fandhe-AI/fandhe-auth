# TASK-721 時刻・乱数のポートの記録

`TASK-721`（親 Issue #5248）の記録の置き場。対象のビヘイビアは `HOST-1`・`HOST-2`（検討中）。
4/4（Issue #5252）の節として、使い方と全体の確かめを記す。

この文書は設計の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`HOST-1`・`HOST-2` のステータスは検討中のまま変えない。型・試験があることや試験の合格を、これらの行を満たしたことと読まない（CG-2）。
spec の本文・Issue 本文は写さず、ID で引く。

- 基準: `docs/spec` の pin は `9d9f12c`、実装の base は `90c735c`。
- 名前（`Clock`・`Rng`・`RngError`・`ports`・`FixedClock`・`FixedRng`）は提案で、人の確認待ち（`D-2026-11-21-8` の D11）。

## 1. 段ごとの対応

| 段 | Issue | PR | 置き場（`crates/core/src/`） | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/4 trait | #5249 | #6284 | `ports.rs` | 同ファイルの `tests` と doctest |
| 2/4 代替アダプター | #5250 | #6606 | `ports/fixed.rs` | 同ファイルの `tests` |
| 3/4 契約テストと変異 | #5251 | #6632 | `ports/contract_tests.rs`（試験のみ） | 同ファイル |

親の成果物は、契約（`ports.rs`）・代替アダプター（`ports/fixed.rs`）・契約テスト（`ports/contract_tests.rs`）である。
揃っているかの判定は人が行う。

## 2. 使い方

### 2.1 今の公開の範囲

- `Rng`・`RngError` は `pub`（`fandhe_auth_core::ports`）。
- `Clock` は `pub(crate)` のまま。`now()` が失敗を返せない形で、`D-2026-11-21-8` の D8 の期限切れの種別と食い違うため、人の判断待ち（#5234）。
- `FixedClock`・`FixedRng`・契約テストは `#[cfg(test)]` の crate 内だけで、通常のビルドにも公開 API にも入らない。試験用の feature は作らない（`DPOL-28`）。

「組込み先が今すぐ使える手順」ではなく、公開されたときの役割分担と、今の試験の流し方を書く。

### 2.2 役割分担

- 呼ぶ側は本体、実装する側は組込み先（`HOST-1`・`HOST-2`）。本体は OS の時刻・乱数を直接読まない（`DPOL-1`・`DPOL-3`）。
- `Clock::now()` は UTC ミリ秒で、秒に丸めない（`AUDB-36`）。同じプロセス内で値が減らないこと（非減少）は実装する側が保証する。
- `Rng::fill` は長さ分を埋め、失敗は panic でなく `Err(RngError)` で返す。種別は `Unavailable`・`Timeout`（`HOST-24`）で、`#[non_exhaustive]`（`HOST-5`）。
- 暗号論的な供給元を使う義務は組込み先にある。生成した値は呼び出し側が秘密値の型で持つ（`HOST-4`）。
- 同期の trait で `Send + Sync`（`HOST-21`・`HOST-25`）。必須のメソッドだけを持つ（`HOST-23`）。
- `FixedRng` は予測できる値を返す試験専用の実装で、暗号論的な乱数ではない。本番で使わない。

### 2.3 呼び出し側の決まり

- `Rng` が `Err` を返したら `buf` を使わず、処理を始めずに失敗を返す。部分的な値や 0 埋めの値で始めない（`HOST-2`）。`ports.rs` の doctest に例がある。
- 期限は `now < expires_at` のときだけ有効（`AUDB-16`）。境界の確かめは `check_expiry_boundary`（招待の判定 `invite_valid_at` が例）。
- 時刻が戻っても、消費済みを未消費に戻さない。消費の結果はストレージが持つ（`host1_consumed_invite_stays_rejected_when_time_goes_back`）。

### 2.4 契約テストの中身

- `check_clock_sequential`: 1,000 回の連続読みで値が減らない。
- `check_clock_concurrent`: 64 並列 x 100 回で、後から始めた読みの値が小さくない。
- `check_rng_fill`: 全ての位置が変わる。長さ 16 以上は呼び出しの間で重複せず、長さ 32 以上は 1 回の中の 16 バイトの塊が重複しない。
- `check_rng_concurrent`・`check_rng_timeout`・`check_expiry_boundary`。
- 変異（巻き戻る時計・スレッドごとの時計・定数埋め・未充填・周期 2・塊の反復・スレッドごとの同じ種・常に `Unavailable`・`Timeout` を隠す・境界の `<=`）は、期待する違反の種別まで照合する。
- 回数は PoC のパラメータで、要件の値ではない。乱数の検査は明らかな欠陥だけを見つけ、暗号論的な強さは示さない。
- 違反は種別だけを持ち、値を持たない（`SECR-23`）。

### 2.5 試験の流し方

```
cargo test -p fandhe-auth-core --lib --locked ports::
cargo test -p fandhe-auth-core --doc --locked ports
```

どちらも `make test` に入っている。

### 2.6 変えるときの手順

- `RngError` に種別を足すときは、`Display` の固定文字列（英語。`D-2026-11-20-13`）と試験を合わせる。
- 実装を足したら契約テストを通す。
- 落ちた試験を通すために期待を緩めない（`AUDB-6`）。緩める変更は人に伺う。

## 3. 結果

### 結果 1: 全体の確かめ（新規に実行）

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib --locked ports::` | 0 | 24 passed・0 failed（変異の試験 9 件を含む） |
| `cargo test -p fandhe-auth-core --doc --locked ports` | 0 | 2 passed・0 failed（`compile_fail` を含む） |
| `make test` | 0 | 全 `test result` 行の合計で 1625 passed・0 failed |
| `make build` | 0 | — |
| `make lint` | 0 | — |
| `make check` | 0 | 文書を足した後に実行 |
| `make secret-scan` | 0 | 文書を add した後に実行 |

`cargo 1.100.0`・`rustc 1.100.0`。実行日 2026-12-14。

### 結果 2: 変異による契約テストの検知力

契約テストの変異（名前に `_mutant` を含む 9 件）は、結果 1 の `--lib` の実行に含まれて合格している。
`ports.rs` の本番側は trait と `Display` だけで判定の処理が無いため、worktree の外での本番コードの変異は行っていない。
変異は代表例で、網羅ではない。検知は試験の十分性の判定ではない。

## 4. 受け入れ条件との対応

| 条件 | 根拠 |
| --- | --- |
| 使い方の文書がある | 2 章 |
| `cargo test` が通る | 結果 1 |
| 記録に秘密値を出さない | 終了コードと件数だけを記した。`make secret-scan` が 0 件 |

## 5. 限界・残り

- `Clock` の公開の形と失敗の種別（D8）は人の判断待ち（#5234）。
- 組込み先が `dev-dependencies` で流せる提供形は `TASK-718`。
- 名前と置き場の確定は D11 で、人が行う。
- `HOST-2` の期待は固定値の `Rng` を試験用の feature の後ろに置くと書く。実装は `DPOL-28` により feature を作らず `#[cfg(test)]` にしている。差の当否は人が判定する。
- 本体のソースで OS の時刻・乱数を直接読む呼び出しが 0 件であることの走査は、この記録では確かめていない。受け持つ TASK は未定。
- `ports.rs` の module doc の「使い方の文書: #5252」の指し先をこの文書へ直すかは別の issue にする。
- 〔仮想〕の確認で、確定の根拠にしない（`ACPT-7`）。

## 6. 判定（人が記入。AI は埋めない）

- 使い方の文書の扱い: 未記入
- 結果の扱い: 未記入
- 残りの扱い: 未記入

2026-12-27 追記（#5234。上の記述は記録した時点のもの）: `Clock` は失敗を返さない今の形で公開した（`D-2026-12-24-9`）。期限切れ・遅延の注入の対象から外した（`D-2026-12-24-10`）。組込み先が流す形は `fandhe-auth-db-tests` の `clock`・`rng`（`t718-port-suite.md`）。
