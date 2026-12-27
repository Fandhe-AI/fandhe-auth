# TASK-815 5/8 口の実装と許可を作る箇所の走査の記録（#6480）

[attempt-gate-scan-task-815.md](attempt-gate-scan-task-815.md) の「5/8」の節を、記録の予算のために原文のまま移した（2026-12-27）。
本文の「4/8」と「上の追記」は移動元の記録を指す。

対象は `HOST-26`（Must・検討中）。走査は判定ではなく、ステータスは変えない（`ACPT-7`・`CG-2`）。
規則 ID（G5・G6）・名前・「非公開の型への実装も 0 件に含める」は Claude の案で、人の確認待ち。変更は試験と記録だけで、公開 API と依存は変えていない。
口の形は「検証の関数が `AttemptGate` を引数で受け、自分で 1 回呼ぶ」で、持ち回る値は無いので、この段の 0 件は口について数える。

### 3 つの 0 件と確かめる仕組み

| 本番（試験専用でない `crates/*/src`）で 0 件にするもの | 仕組み |
| --- | --- |
| 許可を返す公開の `AttemptGate` の実装 | G5（実装を、指す型の可視性によらず 0 件にする）・G6（許可を作る箇所）・`types.rs` の否定の試験 |
| `AttemptGate` の既定の実装 | G5（trait は `attempt_gate.rs` に 1 つ、メソッドは本体の無い `admit` だけ）・`attempt_gate.rs` の `compile_fail` |
| 口を通らずに検証へ進む公開の経路（下の「範囲の外」と「判定待ち」の分を除く） | 4/8 の G1〜G3 と G5・G6 の組み合わせ（新しい表は作らない） |

- G5 は総称の実装・`&T` や `Box<T>` への委譲・feature や `cfg(any(test, ..))` で切る実装・マクロの定義や呼び出しの中（繰り返しを含む）の実装も、字句の `AttemptGate for`（間に `<..>`・`::<..>` を挟む形を含む）が現れれば同じに数える。
- G6 は `AttemptDecision` を名指すファイルの `Allow` のうち、定義の列挙子と `match` の腕のパターン `AttemptDecision::Allow =>` のほかを違反にする（`Self::Allow`・`<AttemptDecision>::Allow`・再輸出も落ちる）。
  腕と数えるのは、パスの直前が `{`・`,`・`}` で、直接の囲みが `{`、どの囲みもマクロの呼び出し・定義でない形だけ。or パターンの後ろ（`X | AttemptDecision::Allow =>`）やマクロの中の `match` は、正しい形でも違反の側に倒す。
  列挙子は `Allow`・`Deny` の 2 つ、derive は `Debug`・`Clone`・`Copy`・`PartialEq`・`Eq` に固定し、`AttemptDecision` と `attempt_gate` の glob の `use` は置かない（glob は名前の出所を字句で追えないため）。
- 口を通らない経路の読み: 本番に口の実装と許可を作る箇所が無ければ、口を受け取らない公開の関数は、口を求める検証の関数に渡す口を作れない。通った後の 2 型を作る箇所が各 1 つであることは `tests/invitation_registration_paths.rs` が見る。
- 孤児規則により、`core` の外の crate が `AttemptGate` を実装できるのは自分の型だけである。本番の crate の実装は、マクロが作るものを除き、走査する字句に現れる。
- `types.rs` は、試験用の口を陽性対照に、`()`・`bool`・`AttemptDecision`・`AttemptKind`・`&'static`／`Box`／`Arc`／`Option` で包んだ口・関数ポインタが口を実装しないことと、`AttemptDecision` に `Default`・`From<bool>`・`From<()>`・`FromStr`・`Deserialize` が無いことを型で見る。有限の一覧で、0 件の証明ではない。

### 範囲の外

- 組込み先の実装が実際に計数しているか。回数・上限・待ち時間が効くことは組込み先が確かめる。
- 組込み先が常に許可する実装を渡すことは、型でも走査でも防げない。口があることを、前段の制限があることと読まない（`D-2026-12-03-20` の (4)(c)(i)）。

### 判定待ち（動かしていない）

判定待ちの関数 35（4/8 の 34 と、上の追記の 1）・公開の型 2・値 1（`AttemptDecision::Allow`）は、利用者の答えが無いままである。この段の「口を通らない公開の経路が 0 件」は、これらを除いた数である。
除いた数のまま入れるという 2026-12-26 の決定は #6479 についてのもので、この段に当てはまるとは読まない。追跡先は #6475 と #7982。
`AttemptDecision::Allow` は外の crate から誰でも作れる公開の値のままで、G6 が見るのは本番の `src` の中だけ。

### 限界

- `AttemptDecision` の字句が無いファイルで、型の名前を受け取って `Allow` を組み立てるマクロの定義は見えない。
- マクロが組み立てる `impl`、口の名前を引数で受けるマクロ、trait の本体の中のマクロの呼び出しが足すメソッドは見えない。
- 試験専用の crate の `src` は走査の外で、`publish = false` の固定に頼る。
- `match` の `Deny` の腕が検証へ進む形と、許可の使い回しは見ない（#6481）。後から足す方式の crate の網羅は #6482、CI の確かめは #6483。
- 口を `dyn` で受けるための変換用の実装を本体に足すと G5 が落ちる。そのときは人が見て固定の一覧を足す。
- 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

### 検証の結果（2026-12-26。`origin/main` の `54ad5407` に載せた作業ツリー）

- コミットした自己試験は、合成の違反が G5 16 形・G6 21 形、実物の変異が 6 件。
- 次の 17・4 は足す前の走査に流した当時の記録の数で、内訳はここに残しておらず、上の今の数とは一致しない。
- 足す前の走査に合成の違反 17 形と実物の変異 4 つを流した。20 件は違反が 0 件だった。`fake` の `#[cfg(test)]` を外す変異だけは、G2（欄の `AttemptDecision`）で落ちた。
- 対照: 型の否定の 1 行を試験用の口に差し替えると compile が落ちる（E0283）。`core/src/lib.rs` に許可を返す公開の実装を足すと G5・G6 で落ちる。どちらも元に戻した。
- 走査の件数は、`056faf66` を merge した後でファイル 358・公開の関数 1307・表に要らない `new` 15・表 179 行・`match` の腕の `Allow` 1。下限の値は変えていない。
- merge の後に `attempt_gate_scan`（27 passed）・`make lint`・`cargo test --workspace --no-fail-fast --locked`（7157 passed・0 failed・339 ignored）を流し直し、終了コード 0。下の項目の実行は merge の前である。
- `cargo test -p fandhe-auth-core --test attempt_gate_scan --locked`: 終了コード 0（27 passed）。`invitation_registration_paths`・`free_text_judgement_scan`・`--doc` も終了コード 0。
- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0。
- `make test`: 1 回目は `minimal-host` の `contract_suite_tests::recovery_code` が 1 件落ちた（終了コード 2。この変更が触らない crate）。
  その試験の単独の再実行と `cargo test --workspace --no-fail-fast --locked`（7122 passed・0 failed・338 ignored）は終了コード 0。原因は調べていない。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。
- PR 前のレビューの指摘（G5 がマクロの中の実装の一部を見落とす）の直しの後: 足した形の最初の 1 つ（繰り返しの中の `impl`）が直す前の実装で検出できないことを確かめた。`attempt_gate_scan`（27 passed）・`cargo fmt --check`・`make lint`・`make check` は終了コード 0。`make test` は 590 秒の制限内に終わらず、完了を確かめていない（未検証）。
- レビューの指摘（`impl AttemptGate::<> for S {}` を G5 が、値を作る式の `AttemptDecision::Allow =>` を G6 が見落とす）の直し: 足した形の最初の 1 つ（`impl AttemptGate::<> for S {}` とマクロの呼び出し `pick!(AttemptDecision::Allow => ())`）が直す前の実装で検出できないことを確かめた。直しの後は `attempt_gate_scan`（27 passed）・`make lint`・`make check`・`make test`（7157 passed・0 failed・339 ignored）が終了コード 0。`security-auditor` の監査は未実施のまま。

追記（#7982・`D-2026-12-27-1` の (3)(f)）: G3 の固定は `verify_invitation`、例外は読み出し 1 件。G4 は公開の禁止だけ。`decide_invite_start` は削除、`find_invitation` は判定待ち。
