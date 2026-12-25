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
