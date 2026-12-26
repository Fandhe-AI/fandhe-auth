# TASK-231（残り）: 一覧の行の個別失効の識別子（#7952。2026-12-26）

根拠は `SESS-29`・`SESS-37`・`D-2026-12-26-1` の (3)(n)。分け方と下の「伺う点」は Claude の案で、決定ではない。`SESS-29`・`SESS-37` の充足・確定には数えない（ACPT-7）。

## 1. 分け方

| 区分 | 中身 | 状態 |
| --- | --- | --- |
| A | 専用の型と形の検査、契約と一覧の行の欄、crate 内の入口までの一続きの試験、記録 | この段で入れた |
| B | 参照実装・メモリ実装が一覧で識別子を返す、公開の契約ケース「一覧で得た識別子で失効できる」 | 未了。保存の形への答えの後 |

参照実装（列 `handle_sha256`）とメモリ実装は識別子を鍵なし SHA-256 だけで持つため、元の値を一覧に返せない。一覧の行は `None` になる。
平文の列の追加や、ハッシュ値を識別子に使う形には切り替えていない。受け入れ条件「一覧の各行が識別子を持ち、その識別子で失効できる」は B まで未達。

## 2. 利用者へ伺う点

| 点 | 案 | 向き・理由 |
| --- | --- | --- |
| 保存の形 | 識別子をそのまま保存し、一意制約を付ける | **緩める向き**。鍵なしハッシュのままでは一覧に出せない。DB を読めても、失効には本人の有効な通常のセッションが要る。別案は可逆の暗号化（鍵の管理が増える） |
| URL | 載せない。POST の本文で送る | 今より緩めない |
| 長さ | 今の生成の形（16 バイト＝正準な base64url 22 文字）だけを受ける | 厳しい側。値は暫定のまま |

## 3. 型

- `SessionHandle` は秘密値の型を使わない。`Debug` は固定の文字列で、`Display`・`Serialize` は無い。値は `as_str` で読むため、取り出しの走査（`make secret-expose`）には載らない。
- `scripts/secret-expose-list.txt` から `SessionHandle::new` の 1 行を消した。データ行の変更なので、利用者本人の承認が要る（`task-515-expose-paths.md` の 4/4）。
- `free_text_judgement_scan`（`HAPR-9`）の型の表に `SessionHandle` を分類 `ID` で 1 行足した（文字列を直接持つ型になったため。分類は Claude の案）。

## 4. 復旧のセッションの行

個別には失効できない形のままにした。`RecoveryStart` は識別子を持たず、付けるには復旧の契約の変更が要る。復旧のセッションは他の全セッションの失効で切れる。
一覧の行は `None` で、`SESS-37` の「各項目が識別子を持つ」との差が残る。

## 5. 試験の対応

| 見ること | 試験 |
| --- | --- |
| 生成の形だけを受ける | `handle_accepts_only_the_generated_shape` |
| 一覧の行の識別子で指した 1 件だけが失効する。操作中の行だけ Cookie の消去の指示 | `a_handle_from_the_list_revokes_only_that_row`・`the_current_row_of_the_list_clears_the_cookie` |
| 他の本人の識別子は拒否し何も変えない（陰性対照つき） | `a_handle_from_another_principals_list_is_refused`。一様の拒否は `SESS-29/refusals-are-uniform`・`another_principals_handle_*` |
| 識別子の無い行は `None` のまま | `a_recovery_row_is_listed_without_a_handle`・`row_carries_only_the_listed_items` |
| `Debug` と誤りに出ない | `listed_and_submitted_handles_are_hidden_in_debug`・`row_keeps_the_listed_handle_without_showing_it`・`summary_handle_is_optional_and_hidden_in_debug`・`own_session_revocation_debug_hides_the_handle` |
| 模型のページでは本文の欄だけに出て、ヘッダに出ない〔モック〕 | `list_page_carries_the_handle_only_in_the_body` |

`Model` の一覧は試験専用の模擬で、参照実装・メモリ実装の一覧が識別子を返すことは確かめていない（返さない）。

## 6. 版の扱い（`task-717-version-bump.md`）

版を上げる前に `cargo semver-checks --release-type minor`（基準 `bd902f54`。head は同じコミットに作業ツリーの変更を足した状態）を流した。

- `fandhe-auth-core`: 2 件。`PrincipalSessionSummary` の `Copy` の削除、`SessionHandle::secret` の削除。どちらも意図した項目。
- `db-tests`・`client`・`secret`・`plugin-oidc`: 破壊的な項目 0 件。
- 道具が出さない破壊的変更: `SessionHandle::new` の引数の型と受ける形。`CHANGELOG.md` に書いた。
- `make api-diff`: 未検証（`cargo-public-api` が PATH に無く終了コード 2）。

版は 0.0.3 から 0.0.4 へ上げた。

`main` を取り込んだ後に流し直した（`task-717-version-bump.md` の手順 5）。head `5792adfc07b062b90e5515b45716fcfddba52024`（取り込みのコミット）・base `7f40a917bbbf94342ee69aee9792deaf2ed03b8d` で、`cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` を使った。これより後のこの段のコミットは、この記録だけを変える。

- `fandhe-auth-core`: 終了コード 100。上と同じ 2 件で、どちらも `CHANGELOG.md` の記述に対応する。
- `fandhe-auth-secret`・`fandhe-auth-db-tests`・`fandhe-auth-client`・`fandhe-auth-plugin-oidc`: 終了コード 0（破壊的な項目 0 件）。
- base の版は 0.0.3 のままで、この段の版は 0.0.4 のまま。

## 7. 変異の確認（戻した）

- 長さと復号後のバイト数の検査を両方外すと、`db_contract_session_record` の 2 件が落ちた。文字数の事前の確認だけを外した場合は落ちない（復号後のバイト数の確認が同じ入力を拒む）。
- `decide` で識別子を写さないと、`session_` の試験のうち 7 件が落ちた。

## 8. 流したコマンドと結果（base `bd902f54`。版を上げた後）

- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0（`secret-scan` は 0 件）。
- `make test`: 終了コード 0（合格 6798、失敗 0、ignored 316）。
- 参照実装（Docker）: `session_own_revoke_pg`・`session_contract_pg`・`session_pg` を `--ignored` で流し、終了コード 0（合格 18、失敗 0）。
- 組込み先の実装では流していない。

`main` を取り込んだ後（head `5792adfc`・base `7f40a917`）に流し直した。`make lint`・`make check`・`make secret-scan`（0 件）は終了コード 0、`make test` は終了コード 0（合格 6877、失敗 0、ignored 330）。参照実装（Docker）は `session_own_revoke_pg`・`session_contract_pg`・`session_pg`・`ledger_backed_ops_pg`・`revocation_notice_pg`・`revocation_notice_contract_pg` を `--ignored` で流し、終了コード 0（合格 32、失敗 0）。`make api-diff` は、取り込みの後には流していない。

## 9. 取り出しの一覧の変更（PR 本文に写す。`task-515-expose-paths.md` の 4/4）

| 欄 | 内容 |
| --- | --- |
| 基準と対象のコミット | 基準 `bd902f54`。対象はこの変更のコミット |
| 変わる行 | `crates/core/src/db_contract/session_handle.rs`・`impl SessionHandle / fn new`・`expose`・1 → 0 |
| 区分 | 削除 |
| 用途 | 空の識別子の拒否（廃止） |
| 取り出しが要る理由 | なし（識別子は秘密値の型で持たない） |
| 取り出した値の行き先 | 該当なし。`as_str` で読む値は一覧に載らないため、ログ・誤りに出ないことは 5 章の試験と人のレビューで見る |
| `make secret-expose` の結果 | 終了コード 0（`make check` の内） |

承認の欄は人だけが書く。未承認。

## 10. 5/8 の記録の「残り」のうち、この段で対応しない項目

[`task-231-session-list.md`](task-231-session-list.md) の 5/8 の「残り」は追跡先を #7952 としていた。一覧の識別子と復旧のセッションの行は 1・4 章で扱った。次の 4 件はこの段では対応せず、追跡先を `TASK-231`（親の #1493。未了）に移す。移し方は Claude の案で、決定ではない。
Issue の起票には利用者の承認が要るため起票せず、#1493 への投稿もしていない。#1493 を閉じる前に、この 4 件の行き先を確かめる。

| 項目 | 残る範囲 | この段で対応しない理由 |
| --- | --- | --- |
| 契約テストは通知・記録・系列の件数を見ない | 公開の表は戻り値と認証の結果だけを見る。件数はメモリ実装と参照実装の試験だけが見る | 公開の契約の表を広げる変更で、一覧の識別子の範囲の外 |
| 確認と失効を分けた実装の検知（`AUDB-2`） | 6/8 で表に `SESS-29/mutual-revocation-ends-only-one` が入った。同じタスクの中で順に進める形なので、複数接続・複数プロセスの並行（`AUDB-15`）の代わりではなく、実 DB では分けた実装を必ず検知するとは言えない。値の入れ替えとの競合は見ない | 並行の試験の足場を足す変更で、範囲の外 |
| 参照実装の個別失効に、途中の失敗を注入する試験が無い | 変わらず無い | 失敗の注入の試験を足す変更で、範囲の外 |
| 参照実装で、本人の複数行を変える操作と並行すると DB がデッドロックを検出しうる | 変わらず未検証。複数行の側のロックの順は指定していない | ロックの順の変更は他の失効の経路に及び、範囲の外 |
