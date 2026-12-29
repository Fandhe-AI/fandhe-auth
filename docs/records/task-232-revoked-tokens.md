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

## 4/4: 要求ごとにセッションの失効を確かめる経路

**introspection が要求ごとに失効を確かめることは未確認（応答を作る実装が見当たらない）。refresh で確かめたのはストレージ契約の層まで。** `SESS-30` の要求を満たしたとは数えない。コード・契約ケース・公開 API の変更は無い。調べた時点は `c1ea3066`。

### 経路

| 対象 | 確かめる点（契約の操作） | 参照実装での判定の場所 | 証拠の試験 | 呼び手 |
| --- | --- | --- | --- | --- |
| refresh | `TokenStore::rotate_refresh`（doc の「セッション」の項。`AUDB-48`） | PostgreSQL は `CONSUME` の条件（回転と同じトランザクション。`LOCK_OWNER_SESSION` の結果は判定に使わない）。メモリは `rotate` が呼ぶ `serves_tokens` | `SESS-30/refresh-rejected-each`・`AUDB-48/rotate-revoked-session` | HTTP の refresh grant にあたる呼び手は無い |
| introspection | 使える読みは `SessionStore::session_authentication` | PostgreSQL は `READ_AUTH`。メモリは `valid` | `SESS-30/access-session-checked-each`（読みまで） | introspection からの呼び出しは無い |

- `git grep -nE '\.rotate_refresh\(' -- 'crates/*/src/*'` は 8 件で、`db-tests` の契約ケースが 5 件、`minimal-host` の `*_tests.rs` が 3 件。`rotate_refresh\b` で引いても、`core` にあるのは trait の定義だけ（`'crates/*/src'` という指定はファイルに一致せず、0 件は根拠にならない）。
- `git grep -il introspect -- crates/` の一致は、クライアント登録の設定項目、状態の列挙、呼ぶ側の模擬（`console-stub`・`it-harness`・`rp-stub`）、試験とコメント。Provider 側の応答を作る処理は見当たらない。
- `session_authentication` の `core` の試験以外の呼び手は `reauth_gate.rs`・`session_list_display.rs`・`session_logout.rs`。
- `crates/core/src/db_contract/` に、アクセストークンの `jti` から発行元のセッションを引く操作は見当たらない（`AccessTokenJti` を引いて確かめた）。

### 要求ごとと読む理由

- 判定は呼び出しごとの操作の中にある。`PgTokenStore`・`PgSessionStore` が持つ欄は接続プールだけ、`MemoryStore` が持つのは状態と失敗の切り替えだけで、有効性の結果を残す欄は無い。
- 同じセッションが失効の前は成立し、失効の後は 20 件とも拒否・無効になる（2/4・3/4 の節）。
- 失効を見ない、最初の 1 回だけ見る、印だけ変えて読みは有効のまま、という壊した偽の実装は、`SESS-30/access-session-checked-each` か `SESS-30/refresh-rejected-each` で不合格になる（`session_renewal_tokens_fake.rs` の `REVOKED_EXPECTED`）。

### 期限内の確認の分担

期限内であることは `SESS-21` の対象で、`TASK-225`（#2951。refresh は #2954、時計を進めた試験は #2957）が持つ。上の表の判定は期限も比べ、`AUDB-48/rotate-expired-session` もあるが、`TASK-232` の結果には数えない。

### 後続への引き継ぎ

- introspection の応答は `TASK-290` の #3634。HTTP 経由の失効後の refresh の拒否は `TASK-286` の #3643。絶対期限での refresh の拒否は `TASK-287`。
- どの実装も、要求ごとに上の操作を呼び、前の要求の結果を使い回さないことを確かめる必要がある。読めないとき・成否不明のときは有効に倒さない（契約の doc は成否不明を `Unknown` とし、`AUDB-28` を引く）。
- `TASK-290`（#3628）は `TASK-232`（#1502）を前提に持つ。introspection の確認を #1502 の完了の条件にすると循環する。扱いは利用者が決める。

### 観測した差（直していない）

- メモリ実装の回転は、持ち主のセッションに通常のスコープも要求する（`serves_tokens`）。PostgreSQL の `CONSUME` にはスコープの条件が無い。契約の doc の「セッション」の項はスコープを書いていない。
- 通常でないスコープの持ち主の回転を見るケースは、`db-tests` の token の表に見当たらない。`adapter-pg` で系列に持ち主のセッションを付ける文は試験の準備の口だけで、実際の経路でこの差に届くかは確かめていない。

### 実行した結果

- `cargo test -p fandhe-auth-db-tests --locked --test session_renewal_tokens_fake --test contract_domains --test refresh_session_validity`: 合格（5 件・49 件・4 件）。
- `cargo test -p fandhe-auth-minimal-host --locked`: 合格（終了コード 0）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_renewal_tokens_pg --test token_contract_pg -- --ignored`: 合格（Docker。2 件と 1 件）。
- `make check`・`make secret-scan`: いずれも終了コード 0。
- Rust のソースを変えていないので、`make lint`・`make build`・`make test` は流していない。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。
- 2/4 の節の未決（契約の層で何を `active:false` と見なすか等）は残る。
- ここの記録は `SESS-30` の確定にも組込み先の合格にも数えない（ACPT-7）。

## 追記: 回転の持ち主のセッションに通常のスコープを求める（#7962）

上の「観測した差」は記録した時点の文で、書き換えない。

### そろえた向き

- 厳しい側にそろえた。契約の doc に条件を書き、PostgreSQL の参照実装の `CONSUME` に `s.scope = 'standard'` を足した。復旧スコープと未保存の持ち主は、未知の値と同じ拒否で行が変わらない。
- 回転にスコープを求めると直接書いた spec の行は見当たらない（`AUDB-48` は失効、`LIFE-29` は復旧セッション）。仮置き・人の確認待ち・Claude の案。
- 合成のセッション（`seed_refresh`）と、回転を期待する試験の準備には通常のスコープを付けた。失効・期限の条件は変えていない。

### 足したもの

- 契約ケース `session_scope_cases`（`LIFE-29/rotate-recovery-scope`・`LIFE-29/rotate-unsaved-scope`）と、偽の実装の陰性対照（スコープを見ない・未保存を通す・保存済みなら通す・拒否で行を変える・別の拒否・成否不明）。
- 流した先はメモリ実装と PostgreSQL の参照実装。`refresh_lineage_pg` にも拒否と行の不変を足した。

### この確認の限界

- 組込み先の実装では流していない。参照実装の合格は組込み先の合格に数えず、`AUDB-48`・`LIFE-29`・`SESS-30` を確定にしない（ACPT-7）。
- 2 件のケースは順次の呼び出しで、スコープの保存と回転の競合は見ない。

### 残る差（直していない）

- 認可コードの交換も同じ形の差がある。メモリ実装は通常のスコープを求めるが、PostgreSQL の `EXCHANGE` は失効と期限だけを見て、契約の doc はスコープを書いていない。扱いは利用者が決める。

### 実行した結果

- 直す前の `CONSUME` で、新しい表は PostgreSQL の参照実装で 2 件とも不合格（回転が拒否されない）。直した後は合格。
- `make lint`・`make build`・`make test`・`make check`・`make secret-scan`: いずれも終了コード 0。
- `adapter-pg` の `#[ignore]` の試験（Docker）: `make it-db` は負荷の高い実行環境で 1 回目がハーネスの起動の失敗で止まったので、試験ファイル単位に分けて全ファイルを流した。最後の結果はどのファイルも合格。
  - 分けた実行の中で、`outbox_lease_sigkill_pg` が 1 回失敗し、流し直しで合格した（今回の変更が触れない outbox の試験。原因は調べていない）。
- 独立のセキュリティ監査（`security-auditor`）は実施していない。実装した担当が差分を自分で確認しただけである。

2026-12-27 追記（#7906）: 交換で発行した refresh が回転できるようになり、交換の経路の refresh は準備の口ではなく交換そのもので置く形にケースを直した。期待は変えていない。上の文は記録した時点のもので、書き換えない。
