# TASK-231: 認証セッションの一覧の記録

後続の段はここに節を足す。名前・id は仮称で人の確認待ち。ここの合格は組込み先の合格にも `SESS-36`・`SESS-37` の確定にも数えない（ACPT-7）。

## 1/8: 取得処理の範囲の契約テスト

### 既存と追加の区別

- 既存（この段で作り直していない）: 契約の操作 `SessionStore::list_principal_sessions`、行の型 `PrincipalSessionSummary`、crate 内の入口 `session_list_display`、PostgreSQL 参照実装とメモリ実装の取得処理。
- 追加: 公開の契約ケース表 `contract::session::session_list_cases`、偽の実装の陰性対照（`session_list_fake.rs`）、参照実装とメモリ実装への結線。
- 範囲の絞り込みは `SESS-37`、失効の前後の件数は `SESS-36` として ID を使い分けた（この読みは Claude の読み）。

### ケースと行の対応

| ケース id | 行 | 見るもの |
| --- | --- | --- |
| `SESS-37/only-own-valid-sessions` | `SESS-37` | 他の本人・失効済み・期限ちょうどの行が出ない。未知の本人は空 |
| `SESS-37/current-mark-only-on-own-valid-session` | `SESS-37` | 操作中の印は本人の有効な行にだけ付く |
| `SESS-36/revoking-others-leaves-one` | `SESS-36` | 他のセッションの失効で 2 件が操作中の 1 件になり、別の本人は変わらない |

### 実行した結果

- `make lint`・`make build`・`make test`・`make check`: いずれも終了コード 0。
- `cargo test -p fandhe-auth-db-tests --locked --test session_list_fake --test contract_domains`: 合格（14 件と 48 件）。
- `cargo test -p fandhe-auth-minimal-host --locked`: 合格（メモリ実装で 3 ケース）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg -- --ignored session_list`: 合格（Docker。3 ケース）。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。`session_list_display` は crate 内のままで、本番の呼び出し元は無い。
- 表とケース id の名前、一覧の並び順。
- 無操作の期限（`SESS-19`）を条件に入れるか。
- 復旧セッションとスコープ未保存の行を保存先の一覧から除くか（今の契約は除かない。入口は操作中のセッションのスコープだけを確かめる）。

## 2/8: 不透明な識別子の生成

### 足したもの

- `crates/core/src/session_handle.rs`: crate 内の型 `SessionHandle` と `SessionHandle::generate`。引数は乱数の口 `Rng` だけ。
- 16 バイト（仮の値）の乱数をパディングなしの base64url（22 文字）にする。依存・公開 API は変わらない。
- 値は `SecretString` で持つ。取り出しは `secret().expose()` だけで、`Display`・`PartialEq` は実装しない。

### 既存の値を使わない理由

- `SessionId`: PostgreSQL 参照実装とメモリ実装では、提示された値の SHA-256 から導いている。
- 行の鍵（値のハッシュ）: Cookie の値から導ける。
- 系譜 ID: `sid` を導く元で、外へ返す口を作らない型。
- PostgreSQL 参照実装の行の番号: 連番で乱数ではない。

### 試験の対応

| 見ること | 試験（`session_handle/tests.rs`） |
| --- | --- |
| 乱数の出力から作る。16 バイトを 1 回要求する | `sess37_handle_is_the_encoded_rng_output`・`sess37_requests_16_bytes_once` |
| 乱数の失敗で値を作らない | `host2_rng_failure_makes_no_handle` |
| 発行ごとに異なる（1,000 件。定数の口は陰性対照） | `sess37_handles_differ_per_generation` |
| セッション値を変えても変わらず、自分の乱数だけに従う | `sess29_handle_does_not_follow_the_session_value` |
| 値・ハッシュと部分列の関係を持たない | `sess29_handle_shares_nothing_with_value_or_hash` |
| `Debug` が固定の文字列 | `debug_is_a_fixed_string` |

試験が示すのは、値の出所が乱数の口だけで、セッション値を入力にしていないことまで。乱数の質は示さない（供給の義務は組込み先。`HOST-2`）。

### 実行した結果

- `cargo test -p fandhe-auth-core --locked --lib session_handle`: 合格（7 件）。
- `make lint`・`make build`・`make test`・`make check`: いずれも終了コード 0。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。本番の呼び出し元は無い。
- 型と module の名前・置き場・公開（`LIB-15`）、長さと符号化。
- 識別子を秘密値に含めるか。分類は未決で、決まるまで安全側の型（`SecretString`）で扱う。型の一覧の行も暫定。
- 残り: 識別子を行と一緒に保存し、一覧に載せ、照会に使う作業は、担当の段と公開の形が未定（個別失効の段で要る）。

## 3/8: 一覧の各項目（時刻・操作中の印）

### 既存と追加の区別

- 既存（この段で作り直していない）: 欄 `created_at_ms`・`last_active_at_ms`・`is_current`（`PrincipalSessionSummary` と `SessionListRow`）、PostgreSQL 参照実装とメモリ実装の一覧と延長（`touch_session`）。本番のコード・署名・依存は変えていない。
- 追加: `session_list_cases` の 4 件目 `SESS-37/item-times-and-current-mark`（仮称）と、偽の実装の陰性対照。

### ケースの中身

本人 P の A・B と本人 Q の C を作り、各項目を（作成時刻, 最後の操作の時刻, 操作中の印）で比べる。

| 段 | 見るもの |
| --- | --- |
| `items before touch` | 最後の操作の時刻は作成時刻。印は B だけ |
| 延長 | A と C を別の時刻で `touch_session`。失敗は不合格 |
| `items after touch` | A の最後の操作の時刻だけが変わる。印は操作中の B で、最後に操作した A ではない |
| `items after touch, current touched` | 操作中を A にすると印が A に移る |
| `items of other` | C は自分の延長の値を持つ。C の時刻は A より小さくし、本人からの漏れで値が変わるようにした |

延長の時刻は作成の 1 分より後・1 時間より前に置いた試験の値で、要件の値ではない。

### 陰性対照（`session_list_fake.rs`）

- 4 件目だけが不合格: 最後の操作の時刻に作成時刻か照会の時刻を返す、作成時刻に最後の操作の時刻を返す、2 つの取り違え、延長が書かない・同じ本人の全行を更新する・他の本人の行も更新する・作成時刻も書く・成否不明。
- 2〜4 件目が不合格: 操作中の印を最後の操作が最も新しい行に付ける。

### 実行した結果

- `cargo test -p fandhe-auth-db-tests --locked --test session_list_fake --test contract_domains`: 合格（17 件と 48 件）。
- `cargo test -p fandhe-auth-minimal-host --locked sess_37`: 合格（メモリ実装で表の 4 件）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg -- --ignored session_list`: 合格（Docker。4 件）。
- `make lint`・`make build`・`make test`・`make check`: いずれも終了コード 0。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。
- ケース id の名前。
- 識別子（`SessionHandle`）を行と一緒に保存し、一覧に載せ、照会に使う作業は、担当の段と公開の形が未定。
- 無操作の期限（`SESS-19`）を延長の条件に入れる変更は、この段では行っていない。

## 4/8: 一覧のページに値が出ないこと

### 既存と追加の区別

- 既存: `session_list_display/revoke_others_tests.rs` の `results_never_contain_a_session_value`（判定の結果の `Debug` と取り出し口だけを見る。応答の形は見ない）。
- 追加: 試験専用のメモリ内のページ模型 `session_list_display/page_tests.rs`〔モック〕。Cookie の読み取り → 認証 → 一覧の判定 → 応答の組み立てを通し、ヘッダと本文を分けて走査する。本番のコード・公開 API・依存は変えていない。
- 根拠の行は `SESS-36`（関連 `UISF-21`・`SECR-23`）。「ソース」はサーバーが返した本文の生の文字列全体（タグ・コメントを含む）と読んだ（Claude の読み）。

### 走査した応答

| 応答 | 状態 |
| --- | --- |
| 本人 1 の操作中のセッション（他の失効の前・後） | 200・200 |
| 本人 1 の別のセッション（失効の前・後） | 200・303 |
| 本人 2 のセッション | 200 |
| Cookie なし・同名の Cookie が 2 件 | 303・303 |
| 一覧の照会の失敗・認証の照会の失敗 | 500・500 |

一覧の判定の `Invalid` による 303 は、この模型では認証が先に拒むので通っていない。

### 探す形と陰性対照

- 形: 生・base64・base64url・16 進の小文字と大文字・標準の文字集合への置き換え・復号したバイトの 16 進・保存用ハッシュの 16 進と base64url。
- 陰性対照: 本文の文字・HTML コメント・独自のヘッダ・`Set-Cookie`・`Location` のクエリ・本文の保存用ハッシュ。どれも出した側の部分だけで検出する。
- 変異の確認: 模型の本文に提示値を足す変更を一時的に入れると `list_page_never_contains_a_session_value` が失敗した。変更は戻した。

### 実行した結果

- `cargo test -p fandhe-auth-core --locked --lib session_list_display`: 合格（24 件）。
- `make lint`・`make build`・`make test`・`make check`・`make secret-scan`: いずれも終了コード 0。
- `make html-scan` は合否に使わない（この段の前の base で失敗している）。違反は base の 261 件から 262 件になった。増えた 1 件は `page_tests.rs` の `use crate::html_literal;`（H1。crate 内で macro を使うための行）。
- 模型の応答のヘッダは画面の応答に要る 4 種と `Location` だけで、`Content-Type` は置いていない。

### 未検証と残り

- 実際のページと HTTP の応答は組込み先。ブラウザのソースと DOM は組込み先と #2082。
- `Cache-Control`・`Vary`（`TASK-530`）。値の一部・圧縮・ここに無い符号化。
- 識別子（`SessionHandle`）はまだ一覧の行に無いので走査の対象に入っていない。欄を足す段でこの模型にも足す。
- 合格は `SESS-36` の充足・確定にも、組込み先の合格にも数えない（ACPT-7）。

## 5/8: 個別失効の処理

### 足したもの

- 契約: `db_contract::SessionHandle`・`OwnSessionRevocation`・`OwnSessionRevoked`、`SessionRecord` の任意の識別子、`RevocationStore::revoke_own_session_with_notice`（既定の実装は未対応の誤り）。
- 失効の条件: 対象は本人と識別子が一致する未失効の行。`current` は同じ本人の行で、未失効・期限内・通常のスコープであること。確認と失効は契約の 1 操作の中で行い、満たさなければ一様の拒否で行・通知・記録を変えない（`SESS-29`・`LIFE-29`・`AUDB-2`）。
- 値の入れ替えの後は、入れ替え前の `current` がどの行も指さず拒否になる（`SessionId` が値につながる参照実装の場合）。「操作中でない」と返して Cookie の消去の指示が落ちることは無い。
- crate 内の入口 `session_logout::revoke_own_session`。本人は認証結果からだけ取る。入口の通常のスコープの確認は早い拒否で、条件は保存先の操作が確かめる。`Refused` は対象が有効である証拠ではなく、`Unknown` の後は一覧で確かめる。
- ログインの完了の行に識別子を付ける（値の後に引く）。復旧セッションの行には付かず、個別失効の対象にならない。
- 操作中のセッションを指した失効は Cookie の消去の指示を返し、ほかの行では返さない（`LGUI-22` の本体の判定）。`LGUI-22` は検討中で、この追加を充足・確定に数えない（ACPT-7）。
- 試験専用のメモリ実装と、PostgreSQL の参照実装（試験専用）。識別子はどちらも SHA-256 で持つ。
- 参照実装の表は初期化の SQL だけを持つ。`auth_sessions` に列 `handle_sha256`（NULL 可・一意）を足した。列の無い既存の表には足さない（移行は持たない。本番の移行は組込み先）。
- 参照実装の個別失効は 1 トランザクションで、操作中の行と対象の行を `row_id` の順にロックしてから判定し、系列・通知・記録は `revoke_session_with_notice` と同じ経路を通る。
- 公開の契約テスト `session::own_session_revocation_cases`（6 件）と、本人を見ない・操作中を見ない・識別子を捨てる・重複を受ける・未対応の偽の実装の陰性対照。

### 実行した結果

`make api-diff` の base は `7fac6b87a5405ec7cf0df7c8b4751ab91a5ef086`。

- `make lint`・`make check`・`make secret-scan`: 終了コード 0。
- `make test`: 終了コード 0（合格 6443、失敗 0、ignored 307）。
- `cargo test -p fandhe-auth-adapter-pg --locked -- --ignored`（Docker）: 試験の実行ファイル 107 本で失敗 0。`ops_registry_pg` は debug ビルドでは長くかかるため `--release` で流した（2 件合格）。
- `make api-diff`: そのままでは終了コード 2（`fandhe-auth-db-tests` の `cargo public-api` が失敗する）。原因は、`scripts/check-api-diff.sh` が基準の木と HEAD で同じ target を使い、後から取り出した基準の木の `fandhe-auth-core` の成果物を HEAD が使うこと。`cargo-public-api` を包んで基準の木の側だけ別の target にすると終了コード 0（比較 4 crate、署名の変化 0 件、破壊的変更なし）。script はこの段では変えていない。

`origin/main` の `c1ea30669a71fa665367451957a0dcb646d3a1ae` を取り込んだ後の結果（上は取り込みの前のもの）:

- `make lint`・`make check`・`make secret-scan`: 終了コード 0。`make test`: 終了コード 0（合格 6479、失敗 0、ignored 311）。
- 参照実装の `session_own_revoke_pg`・`session_contract_pg`・`session_pg`・`principal_scope_pg`（Docker）: 終了コード 0（合格 30、失敗 0）。
- `make api-diff`: base は上の `c1ea3066…`。#7956 の直し（基準の木と今の側の target を分ける。この時点で未マージ）を入れた script の写しで流し、終了コード 0（比較 4 crate、署名の変化 0 件、破壊的変更の指摘 0 件）。版は上げていない。

`origin/main` の `fc366857` を取り込んだ後の結果:

- `make lint`・`make check`・`make secret-scan`: 終了コード 0。`make test`: 終了コード 0（合格 6519、失敗 0、ignored 316）。
- `make api-diff`（base `fc366857eaa4720aab8e410c3628b6cb0dc0601f`。#7961 で直った `main` の script）: 終了コード 0（比較 4 crate、署名の変化 0 件、破壊的変更の指摘 0 件）。版は上げていない。
- その後に `5a0ec571`（設定の型の走査の追加）も取り込み、`make lint`・`make check`・`make secret-scan` と、足された走査の試験は終了コード 0。`make test` の全体は流し直していない。
- 参照実装の試験（Docker）: `session_own_revoke_pg`・`session_contract_pg`・`session_pg`・`principal_scope_pg`・`session_two_instances_pg`・`credential_manage_pg`・`revocation_notice_contract_pg`・`session_renewal_record_pg` で合格 46、失敗 0。

個別失効は再認証の関門を通さない。`SESS-38` の 5 つの操作に入っておらず、`SESS-29` も再認証を求めないため（Claude の読み）。

### 暫定の扱い（決める人は利用者）

- 名前・置き場・公開（`LIB-15`）、識別子の長さと符号化。
- 識別子を秘密値に含めるか。暫定は `SecretString`。
- 一様の拒否の種別。暫定は `AlreadyConsumed`。
- `scripts/secret-expose-list.txt` に 1 行足した（`SessionHandle::new` の空の検査）。変更の内容は、`crates/core/src/db_contract/session_handle.rs` の `impl SessionHandle / fn new`・`expose` 1 件（対象のコミット `73215b0b`。用途は空の識別子の拒否だけで、値を外へ出さない）。この行の承認は、利用者本人が PR に書いたコメント（https://github.com/Fandhe-AI/fandhe-auth/pull/7959#issuecomment-8080771846）を正とし、範囲はこの 1 行と対象のコミットに限る。文面の下書きは Claude が作り、利用者が中身を確かめる案内を受けて、自分でコマンドを実行して投稿した（投稿は 2026-12-26 UTC。文面の承認日は下書きの日の 2026-12-25 のまま）。GitHub のアカウントは Claude の作業と同じなので、投稿者の名前だけでは見分けられない。Claude は承認の欄をこの記録に書き写していない。参照実装の識別子のハッシュは既存の `recovery_code::sha256` を使い、行は足していない。

### 残り

追跡先は #7952（TASK-231 の残り）。

- 一覧の行に識別子はまだ無い（`SESS-37`）。これが無いと本人は画面から対象の識別子を得られない。`PrincipalSessionSummary` に欄を足すと破壊的変更になる。
- 復旧セッションは一覧に出るが識別子が無く、個別には失効できない。他の全セッションの失効（`revoke_other_sessions`）では切れる。
- 契約テストは戻り値と認証の結果だけを見る。通知・記録・系列の件数は、メモリ実装と参照実装の試験だけが見る。
- 契約テストは順番に呼ぶだけで、確認と失効を別の操作に分けた実装を見つけられない（`AUDB-2`）。並行の場合は参照実装の試験だけが見る。
- 参照実装の個別失効に、途中の失敗を注入する試験は無い。
- 参照実装で、本人の複数行を変える操作（本人単位の失効・passkey の削除・復旧の完了）と並行すると、DB がデッドロックを検出しうる。複数行の側はロックの順を指定していないため。どちらの側が `Retryable` で戻るかは選べず、戻った側は何も変えない（未検証）。
- 組込み先の実装では流していない。
- 合格は `SESS-29` の充足・確定に数えない（ACPT-7）。

## 6/8: 他の本人の識別子と Cookie なしの送信の拒否の試験（#1499）

本番のコードの振る舞い・公開 API の署名・依存は変えていない。足したのは試験と記録だけ。

### 試験の対応

| 見ること | 試験 | 既存か追加か |
| --- | --- | --- |
| 他の本人の識別子の拒否（入口・契約の表・メモリ実装） | `another_principals_handle_is_refused`・`SESS-29/refusals-are-uniform`・`another_principals_handle_changes_nothing` | 既存 |
| 一覧の範囲（`SESS-37`） | `session_list_cases` の `SESS-37/only-own-valid-sessions` ほか | 既存 |
| 認証できない Cookie の送信は失効の契約に届かない（6 分類・2 対象・2 経路） | `a_submission_without_a_usable_cookie_is_unauthenticated` | 追加 |
| 他の本人の識別子の送信は未知と同じ拒否（`THRT-25`） | `another_principals_handle_in_a_submission_is_refused_like_an_unknown_one` | 追加 |
| 陽性対照・陰性対照 | `an_own_handle_in_a_submission_revokes_only_that_session`・`a_model_that_falls_back_to_another_authentication_is_detected` | 追加 |
| 互いを指す 2 件の同時の失効は 1 件だけ成立（`AUDB-2`） | 表の `SESS-29/mutual-revocation-ends-only-one`（表は 7 件） | 追加 |

- 送信の模型は〔モック〕で、本番の経路ではない。本番の順序は CSRF の Gate → 認証 → 入口。
- 5/8 の「契約テストは確認と失効を分けた実装を見つけられない」は、上のケースで一部変わった。偽の実装 `SplitsCheckAndRevoke` は順に呼ぶ 6 件を通り、このケースだけで落ちる。
- このケースは同じタスクの中で順に進める形で、複数接続・複数プロセスの並行（`AUDB-15`）の代わりではない。実 DB では分けた実装を必ず検知するとは言えない。値の入れ替えとの競合は見ない。
- 試行は 20 回（試験の値で、要件の値ではない）。負けた側の `Retryable` は、負けた側の対象が残り、勝った側の対象だけが失効していれば許す。`Unknown` と両方 `Retryable`（成立 0 件）は不合格。この扱いは暫定（Claude の案）で、`Rejected` を必須にするかを含め決める人は利用者。
- 偽の実装の `RetryableOnConflict` は 7 件を通り、`AppliesThenRetryable` はこのケースだけで落ちる。ほかの競合の表（`contract/session/race.rs` など）の扱いは変えていない。

### 残り

- 一覧の行に識別子を載せる作業は #7952。
- 本番の経路・Gate の登録・実際の HTTP の応答は組込み先。組込み先の実装では流していない。
- 合格は `SESS-29`・`SESS-37` の充足・確定に数えない（ACPT-7）。

### 流したコマンドと結果（base `447f12d4`）

- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0。`make test`: 終了コード 0（合格 6573、失敗 0、ignored 316）。
- `session_contract_pg`・`session_own_revoke_pg`（Docker。`--ignored`）: 合格 17、失敗 0。
- `make api-diff`: 未検証（`cargo-public-api` が PATH に無く終了コード 2）。
- 変異の確認: 送信の模型を常に代用する形に一時的に変えると、認証できない送信の試験が落ちた（戻した）。
- 指摘の修正（負けた側の `Retryable` を許す）の後に流し直した（base `6f1c9a14`）: `make lint`・`make build`・`make check`・`make secret-scan` は終了コード 0、`make test` は終了コード 0（合格 6589、失敗 0、ignored 316）。Docker の試験は流し直していない（未検証）。

## 7/8: 個別失効の経路名を設定で受ける形（#1500）

公開 API の署名・依存・既存の判定は変えていない。名前・置き場は Claude の案。

### 足したもの

- `crates/core/src/session_logout/own_revoke_route.rs`: crate 内の型 `OwnRevokeRoute` と誤り `InvalidOwnRevokeRoute`。組込み先の設定の文字列を検査して受け、`as_str`（経路の登録と form の `action`）と `matches`（`POST` と完全一致）を持つ。
- 既定値・経路の定数・未設定の状態は持たない。組込み先が値を渡さなければ型を作れない。
- 形の検査は、別 origin と読まれうる値（`//host`・`/\host` など）、`.`・`..`、`?`・`#`・`%`・`'`、`url_syntax::char_ok` が通さない文字を拒む。
- `AuthConfig` に欄を足さなかった理由: 公開の型で、入口がまだ crate 内のため、設定だけを先に公開しない。

### 送信先は未定

個別失効の送信先の経路名は `D-2026-10-17-54` の持ち越しで、`TASK-35`（#3664）で利用者が決める。試験の経路の文字列は代わりの名前で、候補でも決定でもない。

### 試験の対応

| 見ること | 試験 |
| --- | --- |
| 形の検査・完全一致の照合・誤りに値が出ない | `own_revoke_route/tests.rs` |
| 2 つの経路名のどちらでも指した 1 件だけが失効する | `sess29_each_configured_route_revokes_only_the_named_session` |
| 差し替えの後、前の経路は失効の契約に届かない（陰性対照つき） | `sess29_a_replaced_route_no_longer_reaches_the_revocation` |
| `GET`・別 origin・両ヘッダ無しは届かない。拒否は一様（`THRT-25`） | `submission_tests/route_tests.rs` の残り |

送信の模型は〔モック〕で、本番の経路・実際の HTTP・ブラウザでは確かめていない。

### 組込み先に残るもの・限界

- 値の読み込み、経路の登録、Gate の登録（除外のパスに入れない。`CSRF-5`・`CSRF-20`）、form の描画とエスケープ、HTTP の応答、ほかの経路との重なりの確認。
- 型も入口も crate 内なので、組込み先からはまだ使えない。公開は `LIB-15` の判定の後。

### 残り

- 8/8（#1501）: 個別失効の送信先は「未定・設定で受ける」と書く。
- 一覧の行に識別子を載せる作業は #7952。
- 形の検査の細目（`%`・`'`・非 ASCII を拒むこと）は暫定（決める人は利用者）。
- 合格は `SESS-29` の充足・確定に数えない（ACPT-7）。

### 流したコマンドと結果（base `17fc9e3f`）

- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0。`make test`: 終了コード 0（合格 6633、失敗 0、ignored 316）。
- `make api-diff`: 未検証（`cargo-public-api` が PATH に無く終了コード 2）。
- 変異の確認: `matches` を固定の経路との比較に一時的に変えると 5 件が落ちた（戻した）。

## 8/8: 経路の一覧（#1501）

- 一覧は [`task-231-routes.md`](task-231-routes.md)（30 KB の上限のため分けた）。`TASK-35`（#3664）の入力で、経路名は決めていない。
- 足したものは文書だけ。
- 残り: 一覧の行の識別子（#7952）、認証の確認の経路（`TASK-217`）、経路名の確定（`TASK-35`）、経路・Gate の登録と実際の HTTP の確認（組込み先）。

### 流したコマンドと結果（base `a6b4083c`）

- `make check`・`make secret-scan`（新しいファイルを index に載せた状態）: 終了コード 0（`secret-scan` は 0 件）。
- `make lint`・`make build`・`make test`: 未実行（Rust の変更なし）。ブラウザ・HTTP の確認は対象外。

## 追記: 一覧の行の識別子（#7952。2026-12-26）

本文は [`task-231-list-handle.md`](task-231-list-handle.md)（30 KB の上限のため分けた）。上の「残り」の #7952 の項目は、型・契約・一覧の行の欄まで入った。保存先が一覧で識別子を返す部分は残る（保存の形は 2026-12-26 の利用者の答えで、そのまま保存する形に決まった。`D-2026-12-26-4` の (3)(d)。変更は次の PR）。上の「残り」のほかの項目の扱いは同じ記録の 10 章。上の文は記録した時点のもので、書き換えない。

個別失効の件数・並行・途中の失敗の試験（#8031）は [`t231-own-revoke-tests.md`](t231-own-revoke-tests.md)。
