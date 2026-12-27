# TASK-815 後から足す検証の関数に掛かる走査（7/8・#6482）

対象は `HOST-26`（検討中）。変更は試験と記録だけで、本番の関数・公開 API・依存・CI は変えていない。
規則 ID（G7・G8）・区分・表の形は Claude の案で、人の確認待ち。結果は〔仮想〕の静的な走査で、ステータスは変えない（`ACPT-7`）。
走査の本体と G1〜G6 は [attempt-gate-scan-task-815.md](attempt-gate-scan-task-815.md)。

## 塞いだ穴

| 穴 | 仕組み（`crates/core/tests/attempt_gate_scan/later.rs`） |
| --- | --- |
| 新しい crate をディスクから拾う経路の試験が無かった | 合成の crate を `CARGO_TARGET_TMPDIR` の下に作り、実物と同じ読み方で読んで判定する。口を取らない検証の関数は G1、口を取る形は G3（固定の一覧に無い）、口の実装は G5。`src` の無いディレクトリは `Err` |
| `crates/<名前>` 以外のメンバーは走査の外 | ルートの `members` が全て `crates/<1 段の名前>` で、走査する本番の crate と試験専用の一覧の和と一致することを固定する |
| 種の型に無い秘密の型を、動詞でない名前の関数で受けると通る | G7 |
| 外部の trait の実装のメソッドは、公開の関数に数えない | G8 |
| 本体の総称の trait の宣言は型引数のままで G1 の候補にならず、実装の側で秘密の型が入る | G8 |

## 規則

- G7: `SecretString`（別名を含む）を欄か型引数に持つ公開の型（非公開・`pub(..)` の型を挟む形を含む）は、種の型か固定の表にある。公開の型に届いたら、そこから先へは広げない。
  - `pub(..)`・非公開の型の名前は、定義した crate（非公開は module）の中だけで当てる。別の crate の同じ綴り（列挙子名など）には当てない。
  - マクロの変数の型名（`$name`）は表の行にしない。`pending_authz.rs` の `opaque_secret!` の呼び出しが `PendingAuthzNonce`・`PendingAuthzState` の 2 つであることを固定し、ほかの場所は違反。
  - 表にだけ残る行も違反。
- G8: 本番に宣言の無い trait の実装のメソッドが、秘密の型を引数・囲みの型引数・trait の型引数・`self` で受けるか、検証の動詞で始まれば違反。
  除くのは `Debug::fmt` と `Drop::drop` の 2 つだけ。
  本番に宣言のある trait の実装は、秘密の型を引数・囲みの型引数・trait の型引数で受け、宣言の側が G1 の候補でも口を取る形でもなければ違反
  （非公開の trait は除く。同じ綴りの trait とメソッドの宣言は全てが満たすこと）。`self` の受け手と動詞の名前は、実装の側では見ない。

## 測った件数（`origin/main` の `c479fad46` の上）

- 走査したファイル 360・公開の関数 1325・表に要らない `new` 15・G1 の表 179 行（判定待ち 35）。G1 の表と判定待ちの件数は変えていない。
- G7: 固定の表 19 行と、マクロの定義 1 件。
- G8: 除外を外すと 41 件が当たり、`Debug::fmt` が 40 件、`Drop::drop` が 1 件。除外を掛けると 0 件。

## G7 の固定の表の理由

区分は「提示された値を受ける型でない」という読み（Claude の読みで、決定ではない）。

| 型 | 理由 |
| --- | --- |
| `RenewedTokens`・`StoredRefresh`・`NewRecoveryCode`・`IssuedTokenSet`・`NewRefresh` | 発行した値か、受け取って保存する値 |
| `SessionValueHash`・`WebauthnStatePayload` | 保存する本体と保存用のハッシュ |
| `OutboundRequest`・`OutboundResponse`・`ConnectionSecrets` | 自分の側の秘密と通信の入れ物 |
| `SessionId` | 内部の識別子。値との関係は未決（`TASK-213`） |
| `SessionHandle` | 認証に使わない識別子 |
| `StateToken`・`BeginOutcome` | 本体が作って渡す値 |
| `FlowState` | 保存する進行中の状態（比較用の形と封じた値） |
| `SessionRefresher` | 束ねの結果に更新後の値を持つ入口。`run` は G1 の表の判定待ち |
| `RegistrationValue`・`LoadedRegistrations` | 組込み先が読み込む登録の項目の値と、その束 |
| `PrincipalScopeFixture` | 契約テストの準備の束 |

このうち `SessionRefresher`・`RegistrationValue`・`LoadedRegistrations`・`FlowState`・`BeginOutcome`・`PrincipalScopeFixture` の 6 件は、
4/8 の記録の「足さない公開の型と理由」に無く、今回定義を読んで足した読み。
`PluginError` は、別の crate の `pub(crate)` の型と列挙子 `Nonce` の綴りが同じことだけで当たったので、名前を crate の中に絞って外した（表の行にしていない）。

## 検証の関数・方式の crate を足すときの手順

1. 人が `LIB-15` の判定を記録し、crate を `scripts/check-crypto-primitives.sh` の分類と `main.rs` の `PRODUCTION` に足す。置き場は `crates/<名前>` にする。
2. 提示された値の型は `main.rs` の `SEEDS` に足す。提示を受ける型でなければ、G7 の表に理由を書く。
3. 検証の関数は口（`AttemptGate`）を引数で受け、`GATED` に 1 行足す。
4. 呼び出しの試験（拒否なら進まない・1 回呼ぶ・種類と本人が合う）を足す（2026-12-24 の利用者の決定。#6475 のコメント。
    [task-815-attempt-gate.md](task-815-attempt-gate.md) の「利用者の決定」は spec への記録はまだと書く。この 3 点の決定 ID と項は未確認）。
    期待を型と試験の両方で確かめることは `D-2026-12-22-10` の (3)(g)。

## 限界

- `&str`・`[u8; N]` などの生の値を、動詞でない名前の関数で受ける形は候補に入らない。
- 表にある公開の型を包むだけの新しい公開の型（`pub struct X(StateToken)` の形）は、広がりが公開の型で止まるので G7 にも G1 にも出ない。
- G7 は `SecretString` だけを起点にする（`fandhe-auth-secret` が公開する型は今はこれだけ）。秘密を `String`・`Vec<u8>` で持つ型は見ない。
- マクロが組み立てる名前、`derive` が作る比較などの実装は見えない。
- trait は名前で見るので、本体の trait と同じ名前の外部の trait は本体の側と読む。`Debug`・`Drop` と同じ名前の別の trait の `fmt`・`drop` も除く。
- 本体の trait を秘密の型に実装して `self` で受ける形（宣言が秘密の型を名指さず、動詞でもない）は、G1 にも G8 にも出ない。
- G8 は戻り値だけに秘密の型が現れる形（外部の trait で秘密の型を作る形）を見ない。
- `members` に書かれていない path 依存の crate（cargo が自動でメンバーにする形）と、別の workspace に置いた crate は見ない。
- `scripts/check-crypto-primitives.sh` の照合は `crates/<1 段の名前>` のメンバーだけを見る。ほかの形は上の試験が落とす。
- `single_use_contract.rs`（6/8）は `core` の試験の中だけの部品で、別の crate からは使えない。
- 追跡先は #6475、CI の確かめは #6483。走査の合格は、前段の制限があることや `HOST-26` を満たしたことを示さない（`D-2026-12-03-20` の (4)(c)(i)）。人のレビュー（`TASK-83`）の代わりにもならない（`CG-2`）。

## 検証の結果

`origin/main` の `c479fad46` を基点にした作業ツリーで実行した。

- 変更の前の走査に穴の合成例（種の型に無い秘密の型を動詞でない関数で受ける形、外部の trait の実装 3 例）を足すと、違反は 0 件だった。
- レビューの指摘の後、本体の総称の trait に秘密の型を入れる合成例を足すと、直す前の違反は 0 件だった。直した後は G8 が出て、実物のソースの違反は 0 件。
- `cargo test -p fandhe-auth-core --test attempt_gate_scan --locked`: 終了コード 0（33 passed・0 failed）。
- `cargo test -p fandhe-auth-core --test free_text_judgement_scan --locked`: 7 passed・0 failed。
- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0。
- `make test`: 終了コード 0（7241 passed・0 failed・346 ignored）。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。
