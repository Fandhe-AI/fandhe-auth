# `pid-exits` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の索引先。名前・規則 ID・境界は〔提案〕で、人が決める。

検査のみ。内部の本人 ID と保存した `sub`・`sid` が、公開 API の戻り値・ログ・イベント・エラーから出ないことを、型の名前で発見的に走査する（TASK-791 1/4・2/4・`CLM-42`。関連 `CLM-5`・`AAUD-42`）。`D-2026-12-09-2` の (3)(P-10) により、本体と全ての任意の別 crate に掛かる横断の走査とする。git と python3 3.11 以上が要り、cargo は使わない。字句の部品は `scripts/check-core-calls.sh` から借りる。毎回先に自己試験を流す。`make check` には未結線（#5339）。結果の記録は `docs/records/task-791-pid-exits.md`。

## 範囲

- 合否: 本番メンバー（`PROD_DIRS`）の `src/`。`lib.rs` から `mod` をたどり、`cfg(test)` の項目とファイルは除く。
- 参考（X3）: 試験専用メンバー（`TEST_ONLY_DIRS`）の全 `*.rs`。
- どちらの表にも無い（または両方にある）member は検査不能。表は `check-crypto-primitives.sh` と同じ値にする。
- 境界（保存の契約の口）: `crates/core/src/db_contract.rs` と `db_contract/`、`crates/db-tests/src/contract.rs` と `contract/`。組込み先のストレージと不透明な型をやり取りする口。境界の例外は P1・P2・S1 だけに当たり、P3・L1・D1・V1・E1 は内外を問わない（ログ・イベント・エラーは不透明な型の受け渡しではない、という Claude の読み）。

## 型の集合

- P: `PrincipalId` と、本番の範囲で欄・別名の先・総称引数の既定値（`struct`・`enum`・`union`・`trait`・`type`）がそれを含む型（増えなくなるまで足す）。既定値を使わない指定（`W<u8>`）も P に数える（厳しい側）。
- M: `PairwiseSub`・`PairwiseSid`・`ObtainedSub`・`ObtainedSid` と、同じ閉包。
- 閉包は裸の名前で作る。P・M の名前の一覧を毎回出力する。

## 規則

| ID | 内容 | 合否 |
| --- | --- | --- |
| P0 | 番兵（`PrincipalId`・M の起点 4 型・`PairwiseIdStore`・`AuthEvent`・`AuthEventSink`）が決めたファイルの本番の範囲に無い | 2 |
| P1 | 境界の外の公開の口（`pub fn`・公開 trait の fn・trait 実装の fn）の戻り値が P を含む。`Self` は impl の型に読み替える | 1 |
| P2 | 境界の外の公開の型の `pub` の欄・公開の enum の中身・公開の `type`・関連型・`const`／`static` の型が P を含む | 1 |
| P3 | 境界の内外を問わず `PrincipalId` が不透明でなくなる形: 可視性を付けた欄（`pub` のほか `pub(crate)`・`pub(super)`・`pub(in …)` も当たる）、`Clone`・`PartialEq`・`Eq`・`Hash` 以外の derive、`derive`・`doc`・`must_use` 以外の属性、`Debug` 以外の trait の実装、`From`／`TryFrom<PrincipalId>` の実装、`new`・`as_bytes` 以外の固有の公開関数、固有の impl の `pub` の `const`・`static` | 1 |
| S1 | 境界の外で P1・P2 の形が M を含む | 1 |
| L1 | 本番のログ系マクロ（`print`・`eprint` 系・`dbg`・`trace`・`debug`・`info`・`warn`・`error`・`event`・`log`・`span`・`*_span` と、`use` で付けた `tracing`／`log` の別名）の引数か書式の取り込みが、P・M の型の名前、本人 ID か値を持つ束縛（型の付いた引数〔型の `Self` は impl の型に読み替える〕・P か M の `impl` の `self`・そこから `let` で作った名前）、値を返すメソッドの呼び出しを含む | 1 |
| D1 | `PairwiseSub`・`PairwiseSid` の型に、可視性を付けた欄・`Clone`／`PartialEq`／`Eq`／`Hash` 以外の derive・`derive`／`doc`／`must_use` 以外の属性・`Debug` 以外の trait の実装がある。または、`ObtainedSub`・`ObtainedSid` に `Debug` 以外の trait の実装がある。または、`PrincipalId` と M の起点の 4 型の `Debug` の実装の `fn` の本体に `self` が現れる | 1 |
| V1 | `AuthEvent` の列挙子の欄の型が P・M を含む。または、`AuthEventSink` と名前が `Sink`・`NoticePort` で終わる trait（非公開も）の `fn` の引数の型が P・M を含む | 1 |
| E1 | エラーの型が P・M を含む。エラーの型は `Result<_, E>` の E の位置と `impl Error for T` の T で決め、名前の末尾では決めない | 1 |
| X1 | 境界の中で `PrincipalId` を直接返す公開の口・欄・列挙子の件数（ファイルごと） | 参考 |
| X2 | 境界の外の公開 trait の fn が P を引数に受ける件数（不透明な型を渡すことは合否にしない） | 参考 |
| X3 | 試験専用メンバーの P1・P2・S1 の件数と、読めなかったファイルの件数 | 参考 |
| X4 | 本番のログ系マクロの総数。0 なら L1 は対象が無いまま通っている | 参考 |
| X5 | メッセージを作るマクロ（`panic`・`assert` 系・`unreachable`・`todo`・`unimplemented`・`format`）と `Err(…)` の引数に、本人 ID か値の型の引数名・値を返すメソッドの呼び出しが直接現れる件数（`let` はたどらない） | 参考 |

値を返すメソッドは、`self` を受け、戻り値の識別子（パスの区切りと `mut` は除く）が `PrincipalId`（別名を含む）・M の起点の型と `Option` だけの `fn` で、毎回計算する。

公開の判定は、`pub(crate)`・`pub(super)`・`pub(in …)` と非公開を除く。非公開の `mod` の中の `pub` は公開として数える（厳しい側）。P3 の欄だけは上の表のとおり可視性を限った欄も数える。

## 終了コード

0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（直接実行のとき）。検査不能があれば、違反も表示したうえで 2 にする。検査不能は、読めない・UTF-8 でない・シンボリックリンク・制御文字のパス・字句や項目の形を解けない・`mod` をたどれない・`#[path]`・`include!`・未分類の member・番兵の欠け・python3 3.11 未満。走査中の想定外の例外も 2 で、出すのは例外の型の名前だけ（例外の文・traceback は出さない）。このときは違反の行を表示できない。自己試験の中の例外は 1（自己試験の失敗）のまま。出力は規則 ID・相対パス:行・識別子・件数だけ。引数は受けず、除外や例外の一覧は作らない（`DPOL-30`〜`DPOL-32`）。

入口（git の一覧から終了コードまで）の回帰テストは `scripts/hooks/test-hooks-39.sh`（`make test-hooks`）。

## `audit-ids`（`AAUD-42`）・`TASK-707` の走査との関係

- `check-audit-ids.sh` の R1a・R1b も `PrincipalId` を含む型の公開の戻り値・欄を見る。重なりは承知のうえで分ける。根拠の行と起点の型が違い（向こうは監査の型も起点にする）、こちらは `mod` をたどって本番の範囲だけを見て、関連型・`const`・`static`・`PrincipalId` の trait の実装も見る。
- `crates/core/tests/pairwise_id_exit_scan.rs`（`TASK-707` 6/8）は保存した `sub`・`sid` を直接返す口を固定の表で見る。値を包む型を返す形は見ないと書いており、そこを S1 が補う。

## 限界

- 型の名前による走査で、`as_bytes()` の結果を `Vec<u8>`・`String` にして返す形、クロージャの引数・`&mut` の引数・`dyn Trait` の先で渡す形、`-> impl Trait` の具体の型や関連型の射影を通して返す形、`where` 句や総称引数の境界だけに現れる型は見えない。
- マクロの呼び出し・定義が作る項目と、組込み先の実装は見えない。
- L1: `match` の腕・クロージャの引数・`for` の束縛、後からの代入、型の手がかりが無い値（`let v = load();` とその欄）、値を文字列にして別の `fn` へ渡してから出す形、自作のマクロで包んだログ、`writeln!(stdout(), …)`・`stderr().write_all(…)` のような直接の書き込みは見えない。
- L1: 属性マクロが引数を記録する形（`#[tracing::instrument]`・`#[tracing::instrument(fields(p = ?p))]`）は見えない。`tracing` の feature は `std` だけで `#[instrument]` は使わない決定（`D-2026-11-20-14` の (4)(b)）だが、この走査はそれを確かめない。trait の既定の実装の中の `Self` は型に読み替えない。
- D1: 手書きの実装と `Debug` の本体を見るのは `PrincipalId` と M の起点の 4 型だけで、保存値を包むほかの型の書式・直列化の実装は見えない。`ObtainedSub`・`ObtainedSid` の欄・属性・derive の形は見ない。
- V1・E1: `String` の欄に値を写したイベント・エラー、名前が `Sink`・`NoticePort` で終わらない送出の口、`Option<E>` のように `Result` でない形で返すエラー、`Result` の別名に E を総称引数で渡す形（`R<u8, Bad>`）は見えない。`Result<_, Self::Error>` は E1 で関連型の先を追わない（境界の外の trait の実装の関連型は P2 が当たる）。
- 総称引数の既定値は、型の名前を P・M に足すだけで見る。欄の型が総称引数だけの公開の型は、その型を返す口・持つ公開の欄が無ければ当たらない。公開の trait の既定値のある総称引数を戻り値にする形（`trait T<U = PrincipalId> { fn f(&self) -> U; }`）と、既定値を通した別名への `impl`（P3）は見えない。
- 境界の中で、固有の impl の外（モジュールの直下など）に置いた公開の `fn`・`const` が欄から中身を取り出して返す形（`pub fn raw(p: &PrincipalId) -> &[u8]`・`pub const RAW: fn(&PrincipalId) -> &[u8]`）は見えない。P3 が見るのは固有の impl の中だけ。
- P3 が trait の実装を見るのは `PrincipalId` 自身だけで、それを包む型への `Display`・`Serialize`、`#[serde(serialize_with = …)]` の欄、`Deref<Target = [u8]>` は見えない。
- 関数の本体の中の項目は、`impl … for …` の形（P3）以外は見ない。`const` の初期化式の中の固有の関数も見ない。
- 型の別名をたどる `PrincipalId` の P3 は、`crate`・`super`・`db_contract` などを通る直接の別名だけを見る。
- P3 の `Debug` の除外は trait のパスの末尾の名前で決まり、`Debug` という名の別の trait の実装は通る（`use` で持ち込めるので、パスを絞っても閉じない）。
- 公開 trait の既定の実装つきメソッドが `-> Self` を返し、P の型に空の `impl` を置く形は、P1 で見えない。
- 0 件は「この範囲で当たらなかった」ことだけを示す。`CLM-42`・`AAUD-42` を満たした・確定したことにはならず（ACPT-7）、人のレビュー（`TASK-83`）の代わりにならない。
