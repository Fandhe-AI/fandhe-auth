# TASK-231（残り）: 一覧の行の個別失効の識別子（#7952。2026-12-26）

根拠は `SESS-29`・`SESS-37`・`D-2026-12-26-1` の (3)(n)。分け方と下の「伺う点」は Claude の案で、決定ではない。`SESS-29`・`SESS-37` の充足・確定には数えない（ACPT-7）。

## 1. 分け方

| 区分 | 中身 | 状態 |
| --- | --- | --- |
| A | 専用の型と形の検査、契約と一覧の行の欄、crate 内の入口までの一続きの試験、返った識別子を確かめる公開の契約ケース（5 章）、記録 | この段で入れた |
| B | 参照実装・メモリ実装が一覧で識別子を返す、識別子が返ることを求める公開の契約ケース「一覧で得た識別子で失効できる」 | 未了。この PR には入れず、次の PR で行う（2 章の 2026-12-26 の答え） |

参照実装（列 `handle_sha256`）とメモリ実装は識別子を鍵なし SHA-256 だけで持つため、元の値を一覧に返せない。一覧の行は `None` になる。
平文の列の追加や、ハッシュ値を識別子に使う形には切り替えていない。受け入れ条件「一覧の各行が識別子を持ち、その識別子で失効できる」は B まで未達。

## 2. 利用者へ伺う点

| 点 | 案 | 向き・理由 |
| --- | --- | --- |
| 保存の形 | 識別子をそのまま保存し、一意制約を付ける | **緩める向き**。鍵なしハッシュのままでは一覧に出せない。DB を読めても、失効には本人の有効な通常のセッションが要る。別案は可逆の暗号化（鍵の管理が増える） |
| URL | 載せない。POST の本文で送る | 今より緩めない |
| 長さ | 今の生成の形（16 バイト＝正準な base64url 22 文字）だけを受ける | 厳しい側。下の答えで決まった |

### 2026-12-26 の利用者の答え

2026-12-26 18:00 UTC の、複数の伺いへの一括の答え「推奨で」（個々の問いへの答えではない）。spec の `D-2026-12-26-4` の (3)(d)。

- 保存の形: 識別子はハッシュにせず、そのまま保存する。緩める向きで、代償は DB を読まれると識別子も見えること。失効には本人の有効なセッションが別に要る。
- URL: 載せず、POST の本文で送る。
- 長さ: 今の生成の形（16 バイト＝正準な base64url の 22 文字）だけを受ける。

一意制約を付けることは、利用者に示した文に無かったので、Claude の案のままで決定ではない。
区分 B（参照実装・メモリ実装が一覧で識別子を返すこと）はこの PR に入れず、次の PR で行う。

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
| 公開の契約: 一覧が返す識別子は、その行に保存した値か `None` で、保存していない行に値を付けない。返した識別子はその行だけを失効させる | `SESS-37/listed-handle-is-the-stored-one`（`session::session_list_cases` の 5 件目） |
| 上のケースの対照（偽の実装） | 陽性: `returning_the_stored_handle_passes_all_cases`。陰性: `wrong_listed_handles_are_detected`（別の行の値・保存していない行に作った値・個別失効が別の行を切る・個別失効に未対応）。理由の文言に値が出ないことは `failure_reasons_carry_no_values` |
| `Debug` と誤りに出ない | `listed_and_submitted_handles_are_hidden_in_debug`・`row_keeps_the_listed_handle_without_showing_it`・`summary_handle_is_optional_and_hidden_in_debug`・`own_session_revocation_debug_hides_the_handle` |
| 模型のページでは本文の欄だけに出て、ヘッダに出ない〔モック〕 | `list_page_carries_the_handle_only_in_the_body` |

`Model` の一覧は試験専用の模擬で、参照実装・メモリ実装の一覧が識別子を返すことは確かめていない（返さない）。

公開の契約ケースは `None` を許す（同梱の実装がまだハッシュだけを持つため。そのまま保存する形への変更は区分 B）。返さない実装は、行の対応が合っていれば通り、識別子で失効できることは確かめない。
識別子を返す実装が個別失効（`revoke_own_session_with_notice`）に未対応なら、このケースは不合格になる（Claude の案。`list_principal_sessions` の doc にも案として書いた）。
既存の 4 ケースのうち、偽の実装の対照で「本人で絞らない」「有効な行を落とす」「成否不明」の 3 つは 5 件目でも不合格になるので、期待の位置に 4 を足した。
参照実装の試験（`session_list_cases_pass_on_reference_impl`）と `contract_domains` の一覧の表の件数の期待は 4 から 5 にした。Docker の試験の結果は 8 章。
形に合わない保存値を `StoreError::Unknown` にすることは契約の doc の案で、試験は無い（公開の型は形に合わない値を作れないため、契約テストからは置けない）。
一覧で識別子を返す参照実装を入れる区分 B（#7952）で、形に合わない保存値を表に直接置く試験を足す（追跡先は #7952）。

## 6. 版の扱い（`task-717-version-bump.md`）

版を上げる前に `cargo semver-checks --release-type minor`（基準 `bd902f54`。head は同じコミットに作業ツリーの変更を足した状態）を流した。

- `fandhe-auth-core`: 2 件。`PrincipalSessionSummary` の `Copy` の削除、`SessionHandle::secret` の削除。どちらも意図した項目。
- `db-tests`・`client`・`secret`・`plugin-oidc`: 破壊的な項目 0 件。
- 道具が出さない破壊的変更: `SessionHandle::new` の引数の型と受ける形。`CHANGELOG.md` に書いた。
- `make api-diff`: 未検証（`cargo-public-api` が PATH に無く終了コード 2）。

版は 0.0.3 から 0.0.4 へ上げた。

`main` を取り込んだ後に流し直した（`task-717-version-bump.md` の手順 5）。head `5792adfc07b062b90e5515b45716fcfddba52024`（取り込みのコミット）・base `7f40a917bbbf94342ee69aee9792deaf2ed03b8d` で、`cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` を使った。この後に、監査の指摘への対応で契約テスト・doc・`CHANGELOG.md`・この記録を変えたので、下の結果はその変更を含まない。

- `fandhe-auth-core`: 終了コード 100。上と同じ 2 件で、どちらも `CHANGELOG.md` の記述に対応する。
- `fandhe-auth-secret`・`fandhe-auth-db-tests`・`fandhe-auth-client`・`fandhe-auth-plugin-oidc`: 終了コード 0（破壊的な項目 0 件）。
- base の版は 0.0.3 のままで、この段の版は 0.0.4 のまま。

最終の head での取り直し: head `082ff518899d10d88555d357ef861853d9db6905`・base `6e3fcf516f6c1bb2539ad5b2251a88d247bfa0b3`（`main`）で、`cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` と `make api-diff` を流した。この後のコミットは、この記録だけを変える（`crates/`・`Cargo.toml` は変えない）。

- `fandhe-auth-core`: 終了コード 100。`PrincipalSessionSummary` の `Copy` の削除（`derive_trait_impl_removed`）と `SessionHandle::secret` の削除（`inherent_method_missing`）の 2 件で、どちらも意図した項目。`CHANGELOG.md` に書いた。
- `fandhe-auth-secret`・`fandhe-auth-db-tests`・`fandhe-auth-client`・`fandhe-auth-plugin-oidc`: 終了コード 0（破壊的な項目 0 件）。
- `make api-diff`: 版を上げたので互換性の検査は 0 件で、公開の関数の署名の変化は `SessionHandle::new` の 1 件（`SecretString` → `impl Into<String>`。意図した項目）。署名の変化を人が確かめるよう求める終了コード 2（script は 3）。

その後に取り込んだ `main`（`43f90f29d37cf2daf97d2f7594b55d6913fb7403`）も、別の理由で 0.0.4 へ上げていた。この取り込みでは版を `main` と同じ 0.0.4 にし、上の `cargo semver-checks` と `make api-diff` の結果は、この取り込みを含まない。

さらに `main`（`e6a76995a0a733574851f66ee8bf39610e156eec`。版 0.0.5）を取り込み、版が同じ 0.0.5 の状態で `cargo semver-checks -p <crate> --baseline-rev e6a76995… --release-type minor` を流した（2026-12-26）。`fandhe-auth-core` は上と同じ 2 件、`fandhe-auth-secret`・`fandhe-auth-db-tests`・`fandhe-auth-client`・`fandhe-auth-plugin-oidc` は 0 件。その後に版を 0.0.6 へ上げた。上げた後の結果は、対象のコミットと合わせて PR 本文に書く。

## 7. 変異の確認（戻した）

- 長さと復号後のバイト数の検査を両方外すと、`db_contract_session_record` の 2 件が落ちた。文字数の事前の確認だけを外した場合は落ちない（復号後のバイト数の確認が同じ入力を拒む）。
- `decide` で識別子を写さないと、`session_` の試験のうち 7 件が落ちた。

## 8. 流したコマンドと結果（base `bd902f54`。版を上げた後）

- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0（`secret-scan` は 0 件）。
- `make test`: 終了コード 0（合格 6798、失敗 0、ignored 316）。
- 参照実装（Docker）: `session_own_revoke_pg`・`session_contract_pg`・`session_pg` を `--ignored` で流し、終了コード 0（合格 18、失敗 0）。
- 組込み先の実装では流していない。

`main` を取り込んだ後（head `5792adfc`・base `7f40a917`）に流し直した。`make lint`・`make check`・`make secret-scan`（0 件）は終了コード 0、`make test` は終了コード 0（合格 6877、失敗 0、ignored 330）。参照実装（Docker）は `session_own_revoke_pg`・`session_contract_pg`・`session_pg`・`ledger_backed_ops_pg`・`revocation_notice_pg`・`revocation_notice_contract_pg` を `--ignored` で流し、終了コード 0（合格 32、失敗 0）。`make api-diff` は、取り込みの後には流していない。

監査の指摘への対応の後の最終の head: `082ff518899d10d88555d357ef861853d9db6905`（`main` の `6e3fcf51` を取り込み済み）で、`make check` の中身 16 種・`make secret-scan`（0 件）・`make secret-expose`・`make lint` は終了コード 0。`cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host` は合格 5015・失敗 0・ignored 5。参照実装（Docker）の `session_contract_pg`・`session_own_revoke_pg`・`session_pg` は `--ignored` で合格 18・失敗 0。

この後に `main`（`43f90f29d37cf2daf97d2f7594b55d6913fb7403`）を取り込み、走査の表を直した。最新の結果は下。上の段落は、取り込みの前の head の結果。

取り込み後（2026-12-26。コミット前の作業ツリー）:

- 走査の表: 直す前の `attempt_gate_scan` は終了コード 101（合格 14・失敗 8）で、違反は `SessionHandle::new`・`SessionHandle::secret` の 2 行（`G1`。実物に無い行）だけ。2 行を消して 168 行にした後は、終了コード 0（合格 22・失敗 0）。
- `cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-adapter-pg`: 終了コード 0（合格 5390・失敗 0・ignored 281）。ignored の試験（参照実装の Docker の試験を含む）は、取り込みの後には流していない。
- `cargo clippy --workspace --all-targets --locked -- -D warnings`・`cargo fmt --check`: 終了コード 0。

その後に `main`（`e6a76995`）を取り込んで版を 0.0.6 へ上げた後の結果は、対象のコミットと合わせて PR 本文に書く。

2026-12-27 の追記（版を 0.0.6 から 0.0.8 へ上げ直した。#8069 が 0.0.6、#8063 が 0.0.7 で先に `main` に入ったため）。差分検査は `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor`（0.52.0）:

| base（`main`。0.0.7） | head | 結果 |
| --- | --- | --- |
| `eb7dbcde608ef23b28e48a89674b32214b26f955` | `24b5c2f8e1159602f26ad63cc55d8e200af7aa47`（版を上げる前。0.0.7） | core は `PrincipalSessionSummary` の `Copy` の削除（`derive_trait_impl_removed`）と `SessionHandle::secret` の削除（`inherent_method_missing`）の 2 件だけ。secret・db-tests・client・plugin-oidc は 0 件 |

2 件とも意図した変更で、`CHANGELOG.md` の「破壊的変更」「移行」に書いた。版を上げたコミットは `0839a9405f11f8858efbd2d351c3423c38f69729`（0.0.8）。上げた後の結果は PR 本文に書く（この記録は自分自身の head を書けない）。版を上げると CI の `api-diff` は走る検査が 0 件になり、その合格は互換を示さない。この低下を受け入れるかは人が判断する（`docs/records/task-717-version-bump.md`）。

監査（AI）は、`main`（`43f90f29`）の取り込みの後の版で、この変更の分が高 0・中 1・低 1（中は走査の表の 2 行で、直した。低はこの記録）。以前からの中 4 件は #8031 で追い、悪化は無かった。

監査（AI）の最初の一次結果は、この変更の分が高 0・中 3・低 5。中 1 は人の承認待ち（9 章）。中 2 は最終の head で検査を取り直す。監査の合格は安全の確定に数えない（CG-2）。

## 9. 取り出しの一覧の変更（PR 本文に写す。`task-515-expose-paths.md` の 4/4）

| 欄 | 内容 |
| --- | --- |
| 基準と対象のコミット | 基準 `e6a76995a0a733574851f66ee8bf39610e156eec`（`main`。版 0.0.5）。対象のコミットは PR 本文の表に書く（この記録のコミット自身の値は書けないため） |
| 変わる行 | `crates/core/src/db_contract/session_handle.rs`・`impl SessionHandle / fn new`・`expose`・1 → 0 |
| 区分 | 削除 |
| 用途 | 空の識別子の拒否（廃止） |
| 取り出しが要る理由 | なし（識別子は秘密値の型で持たない） |
| 取り出した値の行き先 | 該当なし。`as_str` で読む値は一覧に載らないため、ログ・誤りに出ないことは 5 章の試験と人のレビューで見る |
| `make secret-expose` の結果 | 終了コード 0。呼び出しの総数（本番の範囲）は 180（`main` は 181） |

承認の欄は人だけが書く。未承認。

追記（2026-12-27。上の「未承認」は記録した時点の文）: 利用者本人の承認コメントは PR #8068 の `issuecomment-8110082254` にある。この行は Claude が書いた所在の案内で、承認ではない。

## 10. 5/8 の記録の「残り」のうち、この段で対応しない項目

[`task-231-session-list.md`](task-231-session-list.md) の 5/8 の「残り」は追跡先を #7952 としていた。一覧の識別子と復旧のセッションの行は 1・4 章で扱った。次の 4 件はこの段では対応せず、追跡先は起票済みの #8031 にする（`TASK-231`）。
この移し方は Claude の案で、決定ではない。

| 項目 | 残る範囲 | この段で対応しない理由 |
| --- | --- | --- |
| 契約テストは通知・記録・系列の件数を見ない | 公開の表は戻り値と認証の結果だけを見る。件数はメモリ実装と参照実装の試験だけが見る | 公開の契約の表を広げる変更で、一覧の識別子の範囲の外 |
| 確認と失効を分けた実装の検知（`AUDB-2`） | 6/8 で表に `SESS-29/mutual-revocation-ends-only-one` が入った。同じタスクの中で順に進める形なので、複数接続・複数プロセスの並行（`AUDB-15`）の代わりではなく、実 DB では分けた実装を必ず検知するとは言えない。値の入れ替えとの競合は見ない | 並行の試験の足場を足す変更で、範囲の外 |
| 参照実装の個別失効に、途中の失敗を注入する試験が無い | 変わらず無い | 失敗の注入の試験を足す変更で、範囲の外 |
| 参照実装で、本人の複数行を変える操作と並行すると DB がデッドロックを検出しうる | 変わらず未検証。複数行の側のロックの順は指定していない | ロックの順の変更は他の失効の経路に及び、範囲の外 |

## 追記: 試行の制限の走査の表から消した 2 行（`TASK-815`）

#7952 で `SessionHandle` が秘密値の型でなくなり（`D-2026-12-26-1` の (3)(n)）、`secret()` が消えた。`SessionHandle::new`（値を型に入れるだけ）・`SessionHandle::secret`（読み出し）の 2 行を表から消し、189 行から 187 行になった。`new` は公開の関数として残るが、引数が秘密値の型でなくなったので走査の候補に当たらない。行を表に戻すと `host26_public_verifiers_take_the_attempt_gate` が落ちることを確かめ、元に戻した（2026-12-27）。判定待ち 35 行と走査の処理・除外・種の型は変えていない。
`attempt-gate-scan-task-815.md` の「種の型」の節の `SessionHandle` の理由のうち、「秘密値の型で包む」と「秘密値に含めるかは未決」は今は当たらない。認証に使わず、対象を指すだけで権限の証明にならない点は変わらず、種の型に足さない扱いは変えていない（Claude の読み）。

## 追記（2026-12-27）: 区分 B（参照実装・メモリ実装が一覧で識別子を返す。#7952）

1 章の表の B「未了」、3〜5 章の「参照実装・メモリ実装は返さない」「公開の契約ケースは `None` を許す」は、記録した時点の文で、書き換えない。`SESS-29`・`SESS-37` の充足・確定には数えない（ACPT-7）。

### 中身

| 対象 | 変更 |
| --- | --- |
| 参照実装（試験専用） | 列 `handle_sha256` を `session_handle`（`text`・`COLLATE "C"`・NULL 可）に替えた。CHECK は正準な末尾まで見る（`^[A-Za-z0-9_-]{21}[AQgw]$`）。保存・個別失効・操作中の判定・一覧を直した |
| 一覧の形に合わない保存値 | `None` や別の値に倒さず `StoreError::Unknown`（契約の doc の案。`StoreError` の扱いは人の確認待ちのまま） |
| メモリ実装 | `SessionHandle` をそのまま持ち、一覧で返す。ハッシュの補助 `sha256_handle` を消した |
| 公開の契約ケース | `SESS-37/listed-handle-is-the-stored-one` は、識別子を付けて保存した行の `None` を不合格にする。一覧で得た 2 件を順に失効させ、その都度、指した行だけが切れることを見る（件数は 5 のまま） |
| 版 | 上げていない。公開の型・関数の署名は変えていない。`CHANGELOG.md` に破壊的変更として書いた |

保存の形は利用者の答え（2 章。`D-2026-12-26-4` の (3)(d)）。一意制約は、今の意味を保って平文の列に付け替えた Claude の案で、決定ではない。

### 試験の対応

| 見ること | 試験 |
| --- | --- |
| 返さない実装（全部・一部）が落ちる | `wrong_listed_handles_are_detected`（`OmitsHandles`・`OmitsOneHandle`）。正しい偽の実装が通ることは `correct_store_passes_all_cases`。5 章の表の `returning_the_stored_handle_passes_all_cases` は、正しい偽の実装が識別子を返すようにしたので消した |
| 参照実装がそのまま保存し、重複を拒む | `the_handle_is_stored_as_is_and_unique`（Docker） |
| CHECK が形に合わない値を拒み、CHECK を外して置いた値は一覧が `Unknown` | `a_stored_handle_of_another_shape_fails_the_list`（Docker。8 通りの形と、正準な末尾の 4 文字） |

### 流した結果（base `8c97f7570` に作業ツリーの変更を足した状態）

- `cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-adapter-pg`: 終了コード 0（合格 5686・失敗 0・ignored 301）。
- 参照実装（Docker。`--ignored --test-threads=2`）の `session_contract_pg`・`session_own_revoke_pg`・`session_pg`・`revocation_notice_pg`・`revocation_notice_contract_pg`・`ledger_backed_ops_pg`: 終了コード 0（合格 35・失敗 0）。
- 同じ 4 crate の `cargo clippy --all-targets --locked -- -D warnings`・`cargo fmt --check`: 終了コード 0。
- わざと壊して落ちることを見た（戻した）: メモリ実装の一覧が `None`、契約ケースの `None` の拒否を外す、参照実装の一覧が `None`、形に合わない値を `None` に倒す、CHECK の末尾の限定を外す。

### 限界

- 表の定義は初期化の SQL だけで、`handle_sha256` の列を持つ既存の表は直さない（試験専用。移行は組込み先）。
- 形に合わない値が 1 件でもあると、その本人の一覧の全体が返らない。
- 公開の契約ケースは、保存の形（平文か可逆の暗号か）を見ない。復旧のセッションの行は作らない。組込み先の実装では流していない。

## 追記（2026-12-27）: 一次監査（AI）の指摘と直し（区分 B の `f782d5e13` に対して）

AI による一次監査で中 2・低 3。監査の合格は安全の確定に数えない（CG-2）。

| 指摘 | 直し |
| --- | --- |
| 中 1: 識別子のケースが見る軸が足りない | 同じケース（件数は 5 のまま。trait の境界も同じ）で、操作中の行の識別子、値の入れ替えの後、回転で作った行、値の形（`-`・`_`・大小の英字・数字、末尾 `A`・`Q`・`g`・`w`。実行時に作る）を見る。軸は `list.rs` の module の doc。この表は入れ替えと回転の未対応を不合格にする |
| 中 2: 制約の違反の `DETAIL` で DB のログに識別子が載りうる | `insert_session`・`list_principal_sessions` の doc と `CHANGELOG.md` の移行に、DB のログにも出さない要求を足した。`constraint_violations_do_not_log_the_handle`（Docker）は、試験の DB に `ALTER DATABASE … SET log_error_verbosity = 'terse'` を掛け、重複と形の違反の後のコンテナのログに値が無いことを見る。harness は変えていない |
| 低 | `CHANGELOG.md` の「空にする」を「値なし（NULL）にする」に直した。`insert_session` の doc を、そのまま保存する、に合わせた。参照実装の入れ替えの後の識別子は、広げたケースを流して確かめた |

出典: PostgreSQL の公式文書の `log_error_verbosity`（https://www.postgresql.org/docs/17/runtime-config-logging.html 。`TERSE` は `DETAIL`・`HINT`・`QUERY`・`CONTEXT` を出さない）。

対照の偽の実装は `OmitsCurrentHandle`・`RenewDropsHandle`・`RenewReplacesHandle`・`RotatedRowOmitsHandle`・`NarrowAlphabet`・`NarrowTail` を足し、`wrong_listed_handles_are_detected` が段と理由まで見る。`ListsRevoked` は回転の旧い行が出るので、5 件目でも落ちる（期待の位置に 4 を足した）。
わざと壊して確かめた形（戻した）: ログの試験の設定を `default` にすると値がログに出て落ちる。参照実装の入れ替えで識別子を消すと一覧の表が 1 件落ちる。

限界: 同梱の compose の既定は変えていない（`terse` は試験の DB だけ）。公開の契約テストは DB のログを見ない。文のログや拡張が記録する引数は `log_error_verbosity` では止まらない。

## 追記（2026-12-27）: 2 回目の一次監査（AI）の指摘と直し（`51b857b41` に対して）

前回の指摘は解消で、新しく中 1・低 1。監査の合格は安全の確定に数えない（CG-2）。

| 指摘 | 直し |
| --- | --- |
| 中 1: 識別子の無い行を失効の段の前に回転で消すため、(a) 個別失効が識別子の無い行を巻き込まないこと、(b) 識別子の無い行を操作中にして失効できること、の確かめが消えた | 回転に使わない識別子の無い行を足し、各失効の後の生存と、最後の一覧の `None` を見る。最初の 1 件の失効はこの行を操作中にして、`Other` と対象だけが切れることを見る。対照は `OwnRevokesUnnamedRows`・`OwnRevokeNeedsNamedActing`。件数と trait の境界は同じ |
| 低 1: 直した後の試験の件数がこの記録に無い | 下に書いた |

`git diff 8c97f7570 -- crates/db-tests` の削除行を見て、消えた確かめはこの 2 つだけと読んだ（Claude の読み）。

この直しの後に流した結果（base `51b857b41` に作業ツリーの変更を足した状態）:

- `cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-adapter-pg`: 終了コード 0（合格 5686・失敗 0・ignored 302）。
- Docker（`--ignored --test-threads=2`）の `session_contract_pg`・`session_own_revoke_pg`・`session_pg`: 終了コード 0（合格 22・失敗 0）。
- 同じ 4 crate の `cargo clippy --all-targets -- -D warnings`・`cargo fmt --check`・`make check`・`make secret-scan`（0 件）・`make secret-expose`: 終了コード 0。
- 流していないもの: ほかの Docker の試験、`make lint`・`make test`（workspace 全体）・`make api-diff`・`cargo semver-checks`。
- 監査の 3 回目（head `1b0253329`）は高 0・中 0・低 1。低は、失敗の理由の漏れの検査が 22 文字以上の並びだけを見るので、途中で切れた識別子は見逃しうること（値を実行ごとに作る形にしたため）。`listed_handles` とその補助関数の理由は固定の文言と件数だけ。AI による一次監査で、安全の確定ではない（`CG-2`）。

PR #8110 の AI レビューの指摘と直しは [`t231-handle-store.md`](t231-handle-store.md)。

10 章の試験の不足の続き（#8031）は [`t231-own-revoke-tests.md`](t231-own-revoke-tests.md)。
