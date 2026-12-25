# TASK-232: 認証セッションの失効後の発行済みトークンの記録

後続の段はここに節を足す。名前・id は仮称で人の確認待ち。ここの合格は組込み先の合格にも `SESS-30` の確定の範囲の拡大にも数えない（ACPT-7）。

## 1/4: 各 20 件を用意して前後を比べる枠

### 追加したもの

- 契約ケース表 `contract::token::session_revoked_tokens::session_revoked_token_cases`（id `SESS-30/issue-and-compare`）。新しい trait と core の公開 API の変更は無い。
- 1 つのセッションから、認可コードの交換でアクセストークンの jti を 20 件、準備の口で refresh の系列を 20 本置く。経路が 2 つなのは、交換で発行した refresh がまだ回転できないため（#7906）。
- 前後で取る材料: アクセス側は保存件数・失効の印の無い件数・セッションの有効性、refresh 側は系列ごとに 1 回回転した結果の件数。
- 判定: 失効前は対象と対照の両方が全件使える。失効後は対象の 2 つの側がどちらも失効前と違い、対照は変わらない。
- 偽の実装の壊し方を足した（`session_renewal_tokens_fake.rs`）。

### 見ていないもの

- introspection の `active:false` の応答（実装が無い。#1504 の着手前に、契約の層で何を `active:false` と見なすかを人が決める）。
- 失効後の refresh の拒否が 20/20 であることと、拒否で行が変わらないこと（#1505）。
- 期限切れ（`SESS-21`）、HTTP の応答、refresh の再利用の検知。
- PostgreSQL 参照実装では、セッションの失効は発行物の失効の印に届かない（セッションの有効性の読みと、回転の拒否では違いが出る）。

### 実行した結果

- `cargo test -p fandhe-auth-db-tests --locked --test session_renewal_tokens_fake --test contract_domains`: 合格（3 件と 49 件）。
- `cargo test -p fandhe-auth-minimal-host --locked`: 合格（メモリ実装）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_renewal_tokens_pg -- --ignored`: 合格（Docker。2 件）。
- `make lint`・`make build`・`make test`・`make check`: いずれも終了コード 0。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。
- 表と case id の名前は仮称。

## 2/4: アクセストークン 1 件ごとに発行元のセッションを読み直す

**#1504 の受け入れ条件（20 件とも `active:false`）は満たしていない。** introspection の実装が無く、確かめたのはストレージ契約の読みまで。根拠は、要求ごとに認証セッションが失効していないことを確かめるという `SESS-30` の要求。

1/4 の節が #1504 の着手前に人が決めるとした「契約の層で何を `active:false` と見なすか」は決まらないまま、この段はその決定が無くても確かめられる範囲（ストレージ契約の読み）だけを実装した。

### 追加したもの

- 同じ表にケース `SESS-30/access-session-checked-each` を足した（表は 2 件）。core の公開 API と trait の変更は無い。
- 1 つのセッションから認可コードの交換で 20 件を発行し、コードごとに `session_authentication` を呼び直して有効・無効を数える。refresh は使わない。
- 判定: 失効前は対象と対照の両方が 20 件とも有効。失効後は対象が有効 0・無効 20、対照は 20 件とも有効で保存も 20 件のまま。読みの失敗は無効に数えない。
- 発行物の失効の印は合否に入れない。必須とするかが未決の定義そのもので、参照実装の間でも差があるため。
- 偽の実装の壊し方を 2 つ足した。印だけを変えて読みが有効のままの実装（1/4 のケースは合格、追加のケースは不合格）と、失効後の最初の読みだけ無効を返す実装（無効が 1 件と数えられて不合格）。

### この確認の限界

- 20 件は同じ 1 つのセッションに属する。示すのは、読み直すたびに無効であること。
- 読みに渡すセッションの ID は試験が発行のときに控えた値で、発行物の保存先から引いた値ではない。
- introspection がこの読みを呼ぶことは見ていない。`POST /introspect` の実装（`TASK-290`）で確かめる。

### 実行した結果

- `cargo test -p fandhe-auth-db-tests --locked --test session_renewal_tokens_fake --test contract_domains`: 合格（4 件と 49 件）。
- `cargo test -p fandhe-auth-minimal-host --locked`: 合格（メモリ実装）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_renewal_tokens_pg -- --ignored`: 合格（Docker。2 件）。
- `make db-contract`・`make lint`・`make build`・`make test`・`make check`: いずれも終了コード 0。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。
- case id は仮称。
- 契約の層で何を `active:false` と見なすか。材料は 3 案: core に照会の操作を足す、応答は `TASK-290` の側（#3634）で確かめる、発行物の失効の印も条件に入れる。
- #1504 を閉じる条件。#1505 はこの issue を前提に持つ。
- PostgreSQL 参照実装でセッションの失効が発行物の失効の印に届かない件は、直していない。
- ここの合格は `SESS-30` の確定にも組込み先の合格にも数えない（ACPT-7）。

## 3/4: 失効後の refresh の回転が 20 件とも拒否される

### 追加したもの

- 同じ表にケース `SESS-30/refresh-rejected-each` を足した（表は 3 件）。表の関数の境界に `RefreshReuseReadBack` が増えた。core の公開 API と trait の変更は無い。
- 2 つのセッションに refresh の系列を各 20 本置き、失効前に全件を 1 回回転する（陽性対照）。失効後に出すのは未消費の値。
- 判定: 失効後は対象の回転が成立 0・拒否 20。拒否に数えるのは未知の値の回転と同じ拒否だけで、別の拒否・再利用の検知・再試行可・成否不明はケースの失敗にする。対象の保存件数などは拒否の前後で同じ。対照は 20 件とも回転できる。
- 偽の実装の壊し方を 4 つ足した。失効後の最初の回転だけ拒否する、拒否するが旧い値を消費する、拒否するが新しい値を保存する、未知の値と別の拒否を返す。どれも 1/4・2/4 のケースは合格し、追加のケースは不合格になる。

### この確認の限界

- 系列は準備の口で置いたもので、認可コードの交換で発行した refresh ではない（#7906）。
- 確かめたのはストレージ契約の回転まで。HTTP の refresh grant が `rotate_refresh` を呼んで拒否を返すことは見ていない。
- 20 件は同じ 1 つのセッションに属する。セッションを変えた繰り返しは `AUDB-48/rotate-revoked-session` が 1 件ずつ見る。

### 実行した結果

- `cargo test -p fandhe-auth-db-tests --locked --test session_renewal_tokens_fake --test contract_domains --test refresh_session_validity`: 合格（5 件・49 件・4 件）。
- `cargo test -p fandhe-auth-minimal-host --locked`: 合格（メモリ実装）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_renewal_tokens_pg --test token_contract_pg -- --ignored`: 合格（Docker。2 件と 1 件）。
- `make db-contract`・`make lint`・`make build`・`make test`・`make check`: いずれも終了コード 0。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。
- case id は仮称。
- ここの合格は `SESS-30` の確定にも組込み先の合格にも数えない（ACPT-7）。
