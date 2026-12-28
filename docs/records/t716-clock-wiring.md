# TASK-716 時計のずれを最小の組込み先に結んだ記録（#7887）

[task-716-harness-wiring.md](task-716-harness-wiring.md) の結線の 2 つ目。根拠は `D-2026-12-25-3` の (3)(h)・`HOST-1`・`AUDB-16`・`AVLB-31`。
結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7`・`AVLB-31` を確定にしない（`ACPT-7`・`CG-2`）。型名・置き場・形は仮置き（Claude の案で、人の確認待ち）。

## 結び方

- `minimal-host`: `HostPorts` は core の `Clock` の実装を受ける。`SourceClock` は読み取り口の閉包を `Clock` にする。
- `it-harness`: `HostClock` が `SkewedClock` を `SourceClock` にする。core への辺と core の型の再公開は足さない。
- 比較不能: 時刻を `i64` の UTC ミリ秒で表せない読み取りは `SourceClock` が panic にし、`HostClock::judge` が
  読み取り失敗の回数で見分けて `ClockSkewError::OutOfRange` を返す。丸めた値・番兵の値は使わない。
- 本体の crate・`Cargo.toml`・`Cargo.lock`・許可表・CI は変えていない（`LIB-1`）。

## 流した結果（作業ツリー上。2026-12-28）

- `tests/host_clock.rs`（`it-harness`）6 件を含め、`make test` は 7786 件合格・失敗 0・ignored 407。
- `make crate-deps`・`lib-deps`・`lint`・`build`・`check`・`secret-scan`・`secret-expose` は終了コード 0。
- 検出力の確かめ（コミットしていない変異。確かめた後に戻した）:
  - 渡す時計を `FixedClock` に戻すと、`tests/host_clock.rs` の 6 件中 4 件が失敗した。
  - 表せない時刻で `i64::MAX` を返すと、比較不能の 2 件が失敗した。

## 限界

- 確かめた判定は、メモリの保存先の認証セッションの認証（無操作の期限）だけ。DB 版・子プロセスの Host、`CLM-20`・`OCL-26` の判定は見ていない。
- 比較不能の後の Host の状態は確かめていない。使い続けない前提。
- `judge` の失敗の回数は `HostClock` ごとに共有する。別スレッドの失敗が重なると比較不能の側に倒れる。
- ずらした時計は `HOST-1` の非減少を破りうるので、契約テストの合格例にしていない。
- [fault-injection.md](../harness/fault-injection.md) の Host への結線の `TODO(TASK-716)` は残る（予算超過で、分割のときに直す）。
- `e2e-harness` の `TODO(#7773)` は残る（#7880）。
- `make it-db`（Docker）は流していない。
- セキュリティの点検は実装した agent の自己点検（OWASP Top 10 の観点）だけで、`security-auditor` は流していない。

## 人の判定（未記入）

| 項目 | 判定 | 判定した人・日付 |
| --- | --- | --- |
| `SourceClock`・`HostClock` の名前と形 | | |
| 比較不能を `ClockSkewError::OutOfRange` で表すこと | | |
