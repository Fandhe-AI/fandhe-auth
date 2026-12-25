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

- 契約: `db_contract::SessionHandle`・`OwnSessionRevocation`、`SessionRecord` の任意の識別子、`RevocationStore::revoke_own_session_with_notice`（既定の実装は未対応の誤り）。本人・識別子・未失効の確認と失効は契約の 1 操作の中で行う（`SESS-29`・`AUDB-2`）。
- crate 内の入口 `session_logout::revoke_own_session`。本人は認証結果からだけ取り、通常のスコープだけを通す（`LIFE-29`）。
- ログインの完了の行に識別子を付ける（値の後に引く）。復旧セッションの行には付かず、個別失効の対象にならない。
- 操作中のセッションを指した失効は Cookie の消去の指示を返し、ほかの行では返さない（`LGUI-22` の本体の判定）。操作中かどうかは契約の同じ操作が返す（`OwnSessionRevoked`）。`LGUI-22` は検討中で、この追加を充足・確定に数えない（ACPT-7）。
- 試験専用のメモリ実装。識別子は SHA-256 で持つ。試験は〔モック〕とメモリ実装だけ。

### 実行した結果

- `cargo test -p fandhe-auth-core --locked --lib revoke_own`: 合格（8 件）。
- `cargo test -p fandhe-auth-minimal-host --locked own_session`: 合格（メモリ実装で 6 件）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg -- --ignored`: 合格（Docker。12 件。個別失効のケースは無い）。
- `make lint`・`make build`・`make test`・`make check`・`make secret-scan`: いずれも終了コード 0。
- `cargo semver-checks check-release -p fandhe-auth-core --release-type minor`（基準は分岐元の `258b4fe9`）: 指摘 0 件。`make api-diff` は `cargo-public-api` が無く終了コード 2 で、未検証。

### 暫定の扱い（決める人は利用者）

- 名前・置き場・公開（`LIB-15`）、識別子の長さと符号化。
- 識別子を秘密値に含めるか。暫定は `SecretString`。
- 一様の拒否の種別。暫定は `AlreadyConsumed`。
- `scripts/secret-expose-list.txt` に 1 行足した（`SessionHandle::new` の空の検査）。一覧の変更の人の承認は得ていない。

### 残り

- 一覧の行に識別子はまだ無い（`SESS-37`）。これが無いと本人は画面から対象の識別子を得られない。`PrincipalSessionSummary` に欄を足すと破壊的変更になる。追跡は `TASK-231`（#1493）。
- PostgreSQL の参照実装の個別失効は未対応（既定の未対応の誤り）。識別子の列の形は、秘密値に含めるかが決まってから。
- PostgreSQL の参照実装の `insert_session` と `rotate_session_with_notice` は識別子を保存せず、識別子の重複も拒否しない（`insert_session` の契約を満たしていない）。この間に作った行は、後から個別失効できない。追跡は `TASK-231`（#1493）で、専用の Issue はまだ無い（起票は利用者の承認が要る）。コードには `TODO(TASK-231)` を置いた。
- 認証の後・失効の前に操作中の値が入れ替わると、結果が「操作中でない」になりうる（メモリ実装は値のハッシュで比べる）。
- 公開の契約テストと拒否・範囲の網羅は後の段。
- 合格は `SESS-29` の充足・確定に数えない（ACPT-7）。
