# TASK-776 承認画面の観察の仕様・使い方・確認結果の記録

## 位置づけ

- 対象: `TASK-776` の 8/10（#5847）と 10/10（#5849）。行は `UISF-12`・`UISF-13`・`UISF-14`・`UISF-24`・`UISF-37`・`UISF-38`（関連: `ADLG-7`・`DGRT-2`）。
- base: `19ea322`（8/10 の節）。10/10 で足した節の base は「検証の記録」に別に書く。spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`。
- この文書は、組込み先が承認画面を観察するときの条件を、本体の行・型・試験に対応付ける。観察の手順は [phishing.md](../human-evaluation/phishing.md)、記録の欄は [record-form.md](../human-evaluation/record-form.md) を正とし、ここには写さない。
- 観察の結果でも、「確定」への変更でも、規則 1 の確認の記録でもない。使い方と全体の確認結果は下の「使い方（組込み先向け）」「行と試験の対応」「検証の記録」に足した（#5849）。観察の実施は組込み先、観察と判定は人（`D-2026-10-17-51` の (1)、`ACPT-7`）。
- 新しい型は足していない。型・module の名前は仮称。
- 各文の根拠の種類: `D-2026-12-12-1`・`D-2026-12-12-5` の (3) は利用者の一括の答えで、項ごとの確認ではない。「読み」は記録者または書き手の読み、「案」は書き手の案で、決定ではない。

## 観察の前に画面が満たす条件

試験名は `crates/core/tests/approval_screen_scan.rs`（走査）の実名。

| 行 | 本体の型と試験 | 組込み先の画面で確かめること | 残り |
|---|---|---|---|
| `UISF-24` | `SummaryItem::ALL`、`uisf_37_summary_has_exactly_five_items` | 5 項目が全部出ている | ユーザーコードの表示は未決（下の「人が決めること」） |
| `UISF-12`・`ADLG-7` | `Provenance`、`uisf_12_unverified_constructors_are_test_only`・`uisf_12_no_conversions_on_sourced_types` | 申告の欄と観測の欄が別で、申告の側に検証されていないことの明記がある | ラベルの文言は本体が持たない（組込み先） |
| `UISF-13`・`DGRT-2` | `uisf_37_no_url_with_user_code`・`uisf_37_summary_files_have_no_code_or_link_identifiers` | ユーザーコードを URL で渡す案内が無い | URL を開いたときの画面の挙動は本体で確かめていない |
| `UISF-14` | `uisf_14_summary_holds_no_judgement`・`hapr_3_confirmation_has_no_automatic_approver_or_free_text`。`judge_confirmation` は crate の外に出していない | 画面は判定の結果を受けるだけ（正本は `DVUI-12`・`DVUI-13`・`DVUI-15`・`HAPR-3`） | 承認の遷移の呼び出し箇所はまだ無い |
| `UISF-37` | 観察そのもの。次の節 | 観察の実施 | 本体の試験は観察の代わりにならない |
| `UISF-38` | 規則としてだけ置く。項目は持たない | 下の節 | 実装の対象外 |

## `UISF-37` の観察の条件

- 版は 2 つ: 手掛かりを足した版と足さない版。差は手掛かりの有無だけにする。
- 足さない版は検証環境だけで使う。本番で手掛かりや検証を外す設定・feature・環境変数を作らず、本体にもその口を足さない（`DPOL-30`〜`DPOL-32`・`CSRF-7`）。足さない版を `UISF-24` を満たす画面と読まない。
- 中心の場面は、本人の要求とよく似た要求（`D-2026-12-12-1` の (3)(b)）。補助の場面（送信元が違う）は基準と照らさず別に集計する（`D-2026-12-12-5` の (3)(b)）。
- 基準の項目は `D-2026-12-12-5` の (3)(a) で引き、値は書かない。観察の直前の見直し（同 (3)(e)）の前に始めない（同 (4)(c)。記録者の読み）。
- 承認・拒否の操作、観察、判定は人が行い、AI・自動処理に代えない（`DVUI-10`・`D-2026-10-17-51` の (1)）。自動の試験の結果を受容性の結果にしない。
- ユーザーコードを URL に載せる案内は、観察用の版でも入れない（`UISF-13`）。攻撃者の役は検証環境の中の人に限る。

## 組込み先が渡すもの

本体は値を持たず、既定値・例の値も置かない。値が決まっていなければ観察を始めない。

| 項目 | 渡す側 | 本体での扱い |
|---|---|---|
| 基準の 3 項目の値 | 組込み先の行 | 持たない。写さない |
| 1 人の数え方（複数回提示したとき） | 組込み先の行（`D-2026-12-12-5` の (5)(b)。未決） | 持たない |
| 画面の文言・ラベル | 組込み先 | 持たない（`UISF-12` のラベルを含む） |
| 2 つの版の commit | 組込み先 | 持たない |
| 検証環境の本人・クライアント・送信元の用意 | 組込み先 | 持たない。実値は記録に書かない |

## `UISF-38` の扱い

- 行の要求は有効のまま、実装の対象から外れている（`D-2026-12-03-20` の (3)(f)(i)。トークン交換は本体の範囲外）。今の観察に、交換専用の scope の場面を足さない。
- 再開するときに観察へ足す条件（行の ID で引く）: 交換専用の scope を含む要求は、単独でも同時でも別の表示が出る。含まない要求では出ない。5 項目は変わらない。組込み先のクライアントの値を表示に写さない。承認は本人の画面操作だけ。
- 再開までこの行を下回る口を作らない（同 (4)(c)(viii)）。今実装するかは #5839 で人が決める。

## 限界

- 本体の試験は〔仮想〕で、描画された画面は見ていない。`UISF-24` の確定の範囲を広げず、ほかの行は検討中のまま。満たしたとは書かない（`ACPT-7`）。
- 走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない。
- 受け先の記録までは今の行が有効（規則 1）。

## 人が決めること

- ユーザーコードを要約に載せるか、照合の案内をどちらが持つか（#5839）。
- 観察専用の型が要るか（#5839）。
- 基準の見直しの中身、1 人の数え方、規則 1 の確認（`D-2026-12-12-5` の (5)(a)(b)(c)）。
- クライアント名の出所は登録の表示名に決まっている（下の「使い方」）。型の公開の口への反映と確かめは残る（#6235）。

## 使い方（組込み先向け）

### 今できること・まだできないこと

- できる: 受け取った要約（`ApprovalSummary`）を読んで描画する側の組み立て。例は `crates/core/src/approval_summary.rs` の module doc の「組込み先の使い方」（通る doctest）。
- できない: 要約の組み立て。作る口は crate の中の試験だけで、待ち先は #3871・#2148・#6235・#1286・#1289。
- できない: 確認の判定（`judge_confirmation`）の呼び出し。module は非公開で型・関数は `pub(crate)`。公開と置き場は #5839 で人が決める。
- 以下の型・module の名前は仮称で、人の確認待ち。

### 要約の手順

1. `SummaryItem::ALL` を回し、5 項目を全部出す（`UISF-24`）。
2. `value(item)` と `provenance()` で欄を分ける。`AgentDeclared` は別の欄に置き、検証されていないことを明記する（`UISF-12`・`ADLG-7`）。
3. HTML へは `*_html`・`to_safe_html*` の口だけで出す（`UISF-2`・`LGUI-14`）。
4. ユーザーコードを URL に載せる案内を出さず、クエリからも受け取らない（`UISF-13`・`DGRT-2`）。
5. 送信元は観測した接続元だけから作り、転送ヘッダから取らない（`DGRT-4`）。

### 確認の手順（判定が公開された後の形）

- 入力は操作・方法と 5 つの `bool`: 確認の明示・有効なセッション・このセッションの照会・最近の認証・保留中。
- 組込み先は事実をサーバー側で調べて渡す。判別できないものは偽にする。
- 拒否の操作だけは、最近の認証が要らない。
- 再認証の後は、照会からやり直す（`DVUI-13`）。
- 画面は結果を受けるだけにする（`UISF-14`）。
- 正本は `DVUI-12`・`DVUI-13`・`DVUI-15`・`HAPR-3` で、ここに条件を足さない。窓の値は書かない。

### `#[non_exhaustive]` で倒す側〔提案〕

| 型 | 未知の値のとき |
|---|---|
| `Provenance` | 検証されていない側に倒す |
| `SummaryItem`・`SummaryValue` | 検証されていない側に倒す。値を出せなければ承認の操作を出さない |

### 読み違えの注意

- `ConditionsMet` は承認の証拠ではない。遷移の側で、保留中と照会者を原子的にもう一度確かめる（`DGRT-10`）。
- 2 つ以上欠けたときの理由の順に依存しない。
- 申告した環境を判定・scope・期限に使わない（`ADLG-7`）。
- エスケープしても書式文字は消えない。拒否は `DGRT-33` の検査が持つ（#3871）。
- `name()`・`client_name()`・`as_unescaped_text()` は生の値を返す。ログに出すかは呼び出し側の責任になる。
- 表示の出し分けを守りにしない。サーバー側で拒否する。
- クライアントの名前は登録の表示名から取ることが決まっている（`D-2026-11-30-4` の (3)(a)、識別子は `D-2026-12-11-1` の (3)(問5)）。型の公開の口への反映と確かめは #6235 に残る。

## 行と試験の対応

8/10 の表にある走査（`approval_screen_scan.rs`）は上の表を参照する。その後に入った分を足す。

| 行 | 本体で確かめたこと（試験名） | 組込み先で確かめること | 残り |
|---|---|---|---|
| `UISF-14` | `approval_confirmation/tests/contract_tests.rs` の `uisf_14_contract_holds_for_core`・`uisf_14_contract_holds_for_reference_impls`・`uisf_14_mutants_skipping_one_condition_are_caught`・`uisf_14_other_violations_are_detected` | 画面は結果を受けるだけ | 判定は公開されておらず、呼び出し箇所が無い（#5839） |
| `DVUI-12`・`DVUI-13` の再利用・他の本人 | `reuse_tests.rs` の `own_viewed_request_passes_once`・`settled_request_is_never_usable_again`・`approval_does_not_carry_over_to_another_request`・`view_by_another_session_is_not_usable`・`last_viewer_wins_and_owner_is_the_approver`・`approval_by_another_person_is_not_usable` | 遷移側での原子的な再確認 | 〔仮想〕で、実際の遷移は見ていない |
| `UISF-2`・`UISF-12`・`UISF-24` | `approval_summary.rs` の単体試験（`client_name_and_id_are_escaped`・`each_scope_is_escaped_in_order`・`items_are_five_and_distinct`・`only_declared_environment_is_agent_declared`・`declared_value_only_under_agent_declared`）と module doc の doctest | 5 項目の描画、申告の欄の分離とラベル | 書式文字の拒否は `DGRT-33`（#3871） |
| `UISF-37` | 試験は観察の代わりにならない | 観察の実施（人） | 観察は未実施 |
| `UISF-38` | 試験なし。実装の対象外 | なし | 再開は #5839 で人が決める |

## 検証の記録

- 10/10 の base: `09da09b`。rustc 1.100.0・cargo 1.100.0。パスは `<repo>` に置き換えた。
- 出力はこの変更の作業ツリーで新しく流した結果。

| コマンド | 終了コード | passed／failed |
|---|---|---|
| `cargo test -p fandhe-auth-core --locked --lib approval_` | 0 | 39／0 |
| `cargo test -p fandhe-auth-core --locked --test approval_screen_scan` | 0 | 13／0 |
| `cargo test -p fandhe-auth-core --locked --doc approval_summary` | 0 | 5／0 と 22／0（出力は 2 行） |
| `make test`（`cargo test --workspace --locked`） | 0 | 合計 1397／0（`test result` の行を足した値） |
| `make lint` | 0 | 指摘 0 |

- `make check` は終了コード 0、`make secret-scan` は 0 件（終了コード 0）。
- `make html-scan` は合否に使わない。
- どの結果も、行を満たしたことにも「確定」にもならない（`ACPT-7`）。

## 判定

（人が記入する。）
