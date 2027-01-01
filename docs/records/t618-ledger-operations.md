# TASK-618（#8234 の 3 段目）: 印と記録を添えた操作でも台帳の ID を照らす

根拠は `AUDB-68`・`AUDB-30`・`ORST-12`・`ORST-16`・`D-2026-12-31-1` の (3)(c)。AI の作業の記録で、安全の確定ではない（`CG-2`・`ACPT-7`）。
前の段は `t618-ledger-rest-end.md`。

## 動き

- 対象は、印の適用、記録を添えた passkey の削除、旧い passkey を消す復旧の完了。
- 台帳の ID が違う・登録されていない・読めないときは拒む。次の 2 回で照らす。
  - 台帳に追記する前。DB の登録した ID と台帳の先頭の ID を毎回読む。拒むと追記は 0 件。追記の戻りの ID も照らす。
  - DB に書くとき。同じトランザクションの中で、何も書く前に、全ての記録の ID を照らす。適用済みの番号でも照らす。
- 記録を添えない操作と、記録が 0 件の復旧は変えていない。
- 拒否の型: 印は `LedgerApplyError::DifferentLedger`・`UnregisteredLedger`、削除と復旧は `Rejection` の同じ名前の 2 種。どれも利用者への応答に種類を出さない（`THRT-25`）。

## 契約テスト

| 表 | 足した内容 | 件数 |
|---|---|---|
| `ledger_identity` | 違う台帳・未登録の 2 件で印の拒否を見る。番号が動かないことと、正しい ID で通る対照 | 5 |
| `ledger_backed`（系列の表） | 削除・復旧と、違う台帳・未登録の 4 件 | 29 から 33 |
| `tombstone_ledger` の `append-read-back` | 追記の戻りと記録の台帳の ID が、先頭の ID と同じ | 5 |

- 対象を理由にした拒否を見る 3 か所は、台帳の ID の 2 種を合格に数えないように厳しくした。
- 期待を足す前の表に、壊した形 14 通りがどれも合格することを確かめてから、期待を足した。足した後は狙いのケースで落ちる。
- 未登録の 2 件は、`factory` が ID を登録していない保存先を返すことが前提になる。使い回した保存先ではこの 2 件が始めの確かめで落ちる（合格にはしない）。
  このため、自分の試験のうち保存先を使い回す 2 つは、この 2 件だけが落ちることを期待に変えた。

## 人の確認待ちの名前（仮称）

- `LedgerReceipt` とその `new`・`ledger`・`seq`
- `Rejection::DifferentLedger`・`UnregisteredLedger`
- `LedgerRecord` の `from_entry`・`ledger`・`change`
- `LedgerApplyError` の `Display` の文

## 組込み先が実装で守る項目（契約テストでは見つけられない）

- DB から読んだ ID を記録に付けて渡すと必ず一致する。型でも試験でも防げない。記録の ID は、追記の戻りか台帳の読みの値にする。
- 照合が書き込みと別のトランザクション、ID を控える、設定から ID を取る形は、1 回の呼び出しの結果からは分からない。
- 同じ ID を持つ古い写しは、ID の照合では分からない（番号の比較の担当）。

## 限界と残り

- 追記の前の読みと追記の間に台帳か DB が入れ替わると、1 回の操作分の記録（復旧では旧い passkey の件数まで）が残りうる。DB の側の照合で拒むが、残った記録の扱いは決めていない（#7896・#7992）。
- 発行はまだ番号の比較の結果で止まらない（`TASK-549`・`TASK-565`）。#8234 を閉じることは、本番へつないでよいことを意味しない。
- 台帳を作り直したときの手順と、誤った台帳を登録しない確かめ方は決めていない。
- 台帳の ID が違う・未登録・読めない間は、passkey の削除と旧い passkey が残る人の復旧が完了しない。発行を止める実装（`TASK-549`・#1573）が入るまでは、その間もログインできるので、盗まれた passkey を消せないまま使われうる。止める仕組み（`TASK-549`）が入るまで入口をつながない（`D-2026-12-31-2` の (3)(b)）。
- 記録を添えずに直接呼ぶ削除・復旧は、台帳の ID を登録した DB では拒否すると決まった（`D-2026-12-31-2` の (3)(a)）。この PR には入っていない（次の PR。#8303）。復旧で旧い passkey が 0 件のときは「0 件」と示せば通し、未登録の DB では今のままで防げない。2 つの入口をつなぐ条件に、この拒否と `TASK-550` も含めるかは決めていない（同 (5)(c)）。台帳へ書くほかの経路にも照合を当てるかは決めていない（`D-2026-12-31-1` の (5)(c)）。
  - 2026-12-31 の追記（上の文は記録した時点のもので、書き換えない）: この拒否は #8303 で入れた（`t618-require-record.md`）。
- `AUDB-68` の「拒否した操作の記録は 0 件」に近づく向きの変更で、満たしたとは書かない。
- 走査 `free_text_judgement_scan`（`HAPR-9`）の型の分類表 `EXTERNAL` に、`LedgerApplicationStore`（データを運ばない port の trait）を 1 行足した（62 → 63）。追記の前の照合の関数が判定の語を名前に含み、総称の境界が解けないと検査不能になるため。`TombstoneLedger` などの同じ種類の行と同じ理由で、ほかの行と規則は変えていない。この 1 行の追加（検査の許可範囲が広がる。緩める向き）は、利用者が受け入れた（番号 226。#8234 の issuecomment-8253123058）。見逃しうる形: 後からこの trait に自由文を返す操作を足しても、この走査では気付けない（走査は trait のメソッド宣言を見ない）。いまの 8 つの操作に、自由文を直接受け渡すものは無い。

## 検証（版を上げる前。監査の指摘の直しの後）

基準は main の `2d2fb9304` を取り込んだ作業ツリー。

- 整形、`clippy`（`core`・`db-tests`・`adapter-pg`・`minimal-host` の全対象、警告を誤り扱い）、`make check`、`make secret-scan`、`make secret-expose` は終了コード 0。取り出しの一覧は変えていない。
- 試験は不合格 0。`core` 4518 件合格（除外 1）、`db-tests` 1286 件、`minimal-host` 394 件（除外 5）、`adapter-pg` 305 件（除外 378）。
- PostgreSQL の参照実装は、台帳・復旧・失効に関わる 15 対象 100 件が合格、不合格 0。
- 復旧だけ済んだ番号の照合を省く壊した形は、期待を足す前の表に合格し、足した後は `AUDB-68/recovery-refused-for-other-ledger` で落ちる。
- PostgreSQL の参照実装の全対象（126 対象。main の `15afd901f` を取り込んだ `7ea085bf1`）: 合格 376、不合格 2。不合格は `refresh_deadlock_absorb_repro_pg` と `refresh_deadlock_free_pg` で、どちらも「直す前の形ならデッドロックが起きる」ことを見る対照が 0 件だった。直した形の 64 並列 100 回のデッドロックは 0 件。
- 上の 2 件を、`main`（`539e58439` に契約テストと記録の追加だけを足した `ea41bef5e`）とこの変更で交互に 3 回ずつ流した。`refresh_deadlock_free_pg` は `main` が 3 回中 2 回、この変更も 3 回中 2 回の不合格。`refresh_deadlock_absorb_repro_pg` は `main` が 3 回中 1 回、この変更は 0 回。`main` でも同じ対照が落ちるので、この変更によるものではないと読む（記録者の読み）。試験は変えていない。
- その後、低い指摘 3 件を直し（`847f80d7e`）、main の `3a1c74634` を取り込んだ（`eedc8d94e`）。台帳・復旧・失効・セッション・発行に関わる 44 対象を流し直し、207 件すべて合格。うち `tombstone_ledger_pg` の 1 件は 1 回目に DB の容器の起動に失敗し（`StartFailed`）、この対象だけを流し直して 4 件とも合格した。残りの対象は、取り込みの後には流していない。

## 版の上げと差分検査

- 上げる前（`cargo semver-checks --release-type minor`）: base `3a1c74634042f3766adf004d110dfbf307b02d1d`、head `eedc8d94e7d638e78cc60c7143ec96d61363e454`。`core` は 2 件（`LedgerApplyError` の `non_exhaustive` と、`LedgerRecord::new` の引数の数）で、どちらも意図した変更。ほか 4 crate は 0 件。
- 検査に出ない破壊的変更: `append_ledger_entry` の戻りが `LedgerReceipt`、`apply_ledger_mark` の誤りが `LedgerApplyError` になった。
- 0.0.24 から 0.0.25 に上げた（番号 219。`D-2026-12-31-1` の (3)(d)）。
- 上げた後の差分検査: base は同じ、head `5064acd795073441125e514e9cb48a5eb02b404a`。結果は上げる前と同じ。この後のコミットは、この文書だけを変える。
- 版を上げた後（`1d2583846`）の workspace 全体の試験: 合格 8,346、不合格 0、除外 441。`make check`・`make secret-scan`・`make secret-expose`・`make lint` は終了コード 0。

## 2027-01-01 の追記（TASK-236 残り 4/5・#7992）: 削除の書き込みに操作中のセッションの条件

上の文は記録した時点のもので、書き換えない。条件を足すことは利用者の決定（`D-2026-12-26-1` の (3)(l)）。
返し方の分け方などは推奨で進めた扱いで、利用者が後で確かめる（番号 289・292）。公開の名前と形は仮置き。どの行も満たした・確定にすると書かない（ACPT-7）。

### 契約

- `CredentialRevocation::new(ActingSessionCondition, CredentialId, ActingSessionAfter)`。条件は省けない。
- 条件（未失効・絶対期限の内・無操作の期限の内・通常のスコープ・同じ本人）は、書き込みと同じ原子的な操作で確かめる。再認証の窓は見直さない。
- 拒否は理由を区別せず、行・記録・通知・台帳の番号を変えない（`THRT-25`）。
- 台帳の再適用は操作中のセッションが無い経路で、条件を掛けない。

### 入口の返し方

- 台帳へ書く前にも条件を確かめ、無効なら台帳にも DB にも書かない。
- 台帳へ書いた後の失敗は、DB の拒否も含めて「結果を確かめられない」（`PasskeyDeleteError::Unconfirmed`）。記録が残り、再適用で passkey が消えうるため。

番号 289 の代償の追加: 同じ本人の 2 つのセッションから並行に削除すると、後の削除が追記の後に拒否されうる。適用済みの番号が記録の手前で止まり、`ORST-10` の発行の停止をつなぐと、再適用まで全体の発行が止まる。1 人の利用者が繰り返し起こせる。今は入口も停止もつながっていない。扱いは未決で、つなぐ前に利用者に伺う（#1573）。

### 置き換えた期待（厳しくする向き）

- `keep_session` に保存先に無い値・別の本人・失効済みのセッションを渡した削除は、受け付けずに拒否する期待へ置き換えた。条件が「操作中のセッションが有効」を求めるため。
- 失効済みの `keep_session` の系列を残さないことを見ていたケース（`AUDB-18/recorded-removal-revokes-revoked-keep-lineages`）は、拒否して系列を変えないケース（`AUDB-18/recorded-removal-refused-for-acting-session-keeps-lineages`）に替えた。失効済みのセッションを残す指定は成立しなくなったため。
- 中断の系列のケースは、止まる点を書き込みの後に持つ削除が拒否に変わった分を、拒否の呼び出しに置き換えた。
- 参照実装の試験の、同じ passkey の並行の削除 2 件は、操作中を残す指定（`Keep`）で「2 件とも成功」を見る。残さない指定（`Revoke`）は、後が拒否される別の試験にした。
- 残す指定が無効なときだけ壊れる偽の実装は、受け付けて系列を残す形としては観測できなくなり、「拒否しない」ことで落ちる。

### 陰性対照と限界

- 条件を無視する・一部だけ見る・拒否して一部を書く偽の実装が、足した拒否のケースで落ちる。
- 直す前の表は、口の形が変わったため新しい偽の実装をそのまま流せない。今の表の前からあるケースに合格することで代える（拒否で台帳の番号を進める形は、前からある `AUDB-68/refused-removal-keeps-numbers` でも落ちる）。
- 通知と変更の記録が変わらないことは `revocation::credential_delete` と `ledger_backed` の表が見る。`credential::delete_condition` は認証手段とセッションだけを見る。
- 台帳へ書いた後に拒否された記録は台帳に残る。後の再適用がその passkey を使えなくする。
- 独立の監査（AI）を受けて、記録つきの削除の表に、絶対期限切れ・無操作の期限切れ・復旧のスコープの操作中を足した（準備の境界 `ledger_backed::UnusableSessionSeed`。仮称）。記録つきの経路だけ 1 条件を省く偽の実装は、足す前の表に合格し、足した後は操作中の拒否の 2 ケースで落ちる。メモリの実装（`minimal-host`）は台帳の trait を持たないので、この表は偽の実装と PostgreSQL の参照実装で流す。

## 追記: 停止と再開の操作（TASK-266 の 2/8。#1872）

- `PrincipalStateStore` の `suspend_principal`・`resume_principal` も、記録を添えれば DB の書き込みの中で台帳の ID を照らす。台帳の ID を登録した DB で記録が無ければ `LedgerRecordRequired` で拒否する。
- 記録の無い停止は、ID を登録していない DB でも同じ拒否にし、何も書かない（番号 362）。停止は API Key・PAT をまとめて失効させる義務があり（`HOST-11`）、失効は台帳の番号で表すので、記録が無いと表せない。記録の無い再開は、未登録の DB では通す（番号 292）。どちらも推奨で進めた扱いで、人の確認待ち（#1870）。
- 停止の操作だけでは、セッションの失効もログインの拒否も起きない。TODO(#2328)
- 停止が残すのは API Key・PAT の失効の番号だけである。鍵の検証がこの番号を見て拒否する契約はまだ無く、停止の前に発行した鍵は、それが入るまで通りうる。TODO(#5668)
- 版のある本人への停止・再開は、記録の番号が版より大きいことも要る（`LIFE-55`）。
- 表（`suite::principal_state`）は 28 件。偽の実装（`tests/ledger_fake/principal_state.rs`）の壊した形は、狙いのケースだけで落ちる。
  - 台帳の ID を照らさない形は `AUDB-68` の ID の違いと未登録の 4 ケース、ID を登録した DB で記録なしを通す形は記録なしの 2 ケース、未登録の DB で記録なしの停止を通す形は `AUDB-68/suspend-no-ledger` だけ（このケースを直す前の表では合格した）。
  - API Key・PAT の失効の番号を空のときだけ書く形は `HOST-11/suspend-revokes-api-keys` だけ、適用済みの番号を記録の番号まで進める形は `-unapplied-before` の 2 件だけ（どちらも、この 2 つを足す前の表の 24 件では合格した）。
  - 削除済みの本人も再開する形は `LIFE-50/resume-deleted` だけ、記録の番号と版の順を見ない形は `-stale-version` の 2 件だけ。
  - 版を比べない・操作者の状態を見ない・招待を残す・読んでから書く・拒みながら書く・拒みながら鍵を失効させる形、API Key・PAT を失効させない形も、狙いのケースだけで落ちる。正しい形と混雑の対照は全件合格。
- PostgreSQL の試験は `crates/adapter-pg/tests/principal_state_pg.rs`（表の 28 件と、確定の時点の失敗で何も残らないこと）と、`ledger_first_pg.rs`（台帳への追記の失敗で DB が変わらないこと）。
- PostgreSQL で試していないもの: 停止と削除の再適用の重なり、停止と招待の消費の重なり、crate の中の入口（`principal_state_change.rs`）からの通し。#8385 で追う。
- 流した結果（この行を足したコミット〔`349579fb5` の次〕の内容で流した。`main` の取り込みの後は下に書く）。どれも終了コード 0。
  - `cargo fmt --all --check` は差分なし。`cargo clippy --locked --workspace --all-targets -- -D warnings` は指摘なし。
  - `cargo test --locked --no-fail-fast -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-third-party-host`: 合格 6408、不合格 0、除外 7。
  - `cargo test --locked -p fandhe-auth-adapter-pg --test <対象> -- --ignored --test-threads=2`: `principal_state_pg` 2 件、`ledger_first_pg` 3 件、`ledger_application_pg` 29 件、`ledger_backed_ops_pg` 17 件、`invitation_contract_pg` 15 件、`principal_scope_pg` 12 件が合格。
  - `make check`・`make secret-expose` は合格。
- `main`（`79cd2bbc2`）を取り込んだ後の `c3ef930d6` で流した結果: `cargo test --locked` の workspace 全体は合格 8508・不合格 0・除外 461、`make lint`・`make secret-scan`・`make secret-expose` と `make check` の 16 種は終了コード 0、公開 API の差分検査（5 crate、base `79cd2bbc2`）は 0 件。PostgreSQL の試験を全対象で流した結果は PR に書く。
- 合格はどの行の確定にもならない。

## 追記: 削除の操作（TASK-266 の 3/8。#1873）

- `PrincipalStateStore::delete_principal` も、記録を添えれば DB の書き込みの中で台帳の ID を照らす（台帳の先の照合と合わせて 2 回）。
- 記録の無い削除は、ID を登録していない DB でも `LedgerRecordRequired` で拒否し、何も書かない。削除も API Key・PAT の失効を台帳の番号で表すため、停止の番号 362 と同じ理由を当てた（Claude の案で、人の確認待ち）。代償は、未登録の DB では削除ができないこと。
- 削除は戻せない。追記の後に DB が拒否・失敗した削除の記録も、再適用で効く。停止と競合して拒否した本人の削除も同じ。入口は crate の中だけで、外へはつながない（#2122・#8324・#8325）。
- 表（`suite::principal_state`）は 28 件から 47 件。偽の実装に壊した形を 3 つ足した（停止中からの削除を拒む・削除済みをもう一度削除する・未登録の DB で記録なしの削除を通す）。ケースを足す前の 28 件では 3 つとも合格し、足した後は狙いのケースだけで落ちる。台帳の ID を照らさない形と記録なしで通す形は、削除のケースでも落ちる。
- さらに壊した形を 2 つ足した（削除済みの操作者を通す・鍵の失効を本人を絞らずに書く）。ケースと確かめを足す前の 46 件では 2 つとも合格し、足した後の 47 件では狙いのケースだけで落ちる。鍵の失効の形に備えて、停止のケースにも操作者の分の確かめを足した。削除済みの操作者は、停止と再開のケースでは見ていない。
- 削除の後のセッション・refresh の失効は無い（#2349）。追記の後に DB が拒否した削除の再適用の扱いは #2122 で追う。
- PostgreSQL の試験は `principal_state_pg.rs`（表の 47 件と、確定の時点の失敗）と `ledger_first_pg.rs`（追記の失敗と応答の喪失）に削除を足した。削除とほかの操作の重なり、入口からの通しは試していない（#8417）。
- 版を 0.0.28 から 0.0.29 に上げた（必須メソッドの追加）。差分検査は `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` で、base `a450aa71c5ca2b51809363d9abd0cd6bdc9f1a5a`、head `b2018b5711bb629db0ff47f8b489d9c1dcdf8fe0`。`core` は `trait_method_added`（`delete_principal`）の 1 件、`db-tests`・`secret`・`client`・`plugin-oidc` は 0 件。この後のコミットは、この文書だけを変える。`make api-diff` は手元に `cargo-public-api` が無く流していない。
- PostgreSQL の試験: 版を上げたコミット（`build: 版を 0.0.29 に上げる`）の内容で adapter-pg の 130 対象を 1 つずつ流し、126 対象が合格した。不合格の `auth_code_contract_pg`（コンテナの起動の失敗 `StartFailed` の 1 件）・`refresh_deadlock_repro_pg`・`refresh_deadlock_absorb_repro_pg`（修正前の形のデッドロックが再現しない。負荷に左右される対照）は、流し直して合格した。`ops_registry_pg` は 2 件のうち 1 件が 9 分を超えて終わらず未検証。`principal_state_pg`・`ledger_first_pg` は `b2018b5711bb629db0ff47f8b489d9c1dcdf8fe0` でも合格した。`main` の取り込みで増えた対象は流していない。
- `it-harness` の Docker の試験 6 件は、`main` の後の取り込みより前の `b2ff4f075` の内容で合格した。
- 訂正（上の「この後のコミットは、この文書だけを変える」は合わない）: head `b2018b571` より後のコミットは、この文書のほかに `docs/records/t718-items.md` と、`crates/db-tests/src/contract/principal_state.rs`・`crates/db-tests/src/contract/principal_state/deletion.rs` の doc コメント各 1 行を変える。`.rs` の差はコメントだけで、差分検査と PostgreSQL の試験は流し直していない。
- 訂正 2: 上の訂正の後に `main` を取り込み、削除のケースと確かめも足して、`.rs` はコメント以外も変わった。取り込みの後の形での PostgreSQL の試験と公開 API の差分検査の結果は PR の本文に書く。上の結果はその形の結果ではない。

## 追記: 停止・再開とほかの操作の重なりと、入口からの通し（TASK-266。#8385）

上の「PostgreSQL で試していないもの」を試験で見た（上の文は記録した時点のもので、書き換えない）。足したのは試験だけで、本番の `src/`・SQL・公開 API は変えていない。

- `crates/adapter-pg/tests/principal_state_race_pg.rs`（重なり。順序は待ちの相手で作る）
  - 停止・再開と、削除の記録の再適用: 番号の順 2 通り × 確定の順 2 通り × 停止・再開の 8 通り。再適用が先なら操作は `StateMismatch`、操作が先なら後の再適用で削除済みになり、版は削除の記録の番号。ただし、削除の番号が小さく操作が先に確定した 2 通りでは、版が操作の番号から削除の番号へ下がる。`LIFE-55`・`RVPG-22` の「版が減らない」と合わない。以前からの参照実装の動きで、この試験はそれを写しただけである。扱いは決まっていない（#2694）。
  - デッドロック: 再適用の並びに停止自身の記録がある形と、行を逆の順に触れる形で、停止と再適用のそれぞれを負けさせた 4 通り。負けた側は `Retryable` だけで何も残さず、呼び直しと残りの再適用で重ならない場合と同じ終わりになる。DB のデッドロックの件数は 1 増える。
  - 停止と、停止する本人が発行した招待の消費: 停止が先なら消費は `AlreadyConsumed`。消費が先なら両方成功し、残りの招待は取り消し済みで後の消費は拒否。
- `crates/adapter-pg/tests/principal_state_entry_pg.rs`（親）と `crates/core/src/principal_state_change/tests/entry_bridge_tests.rs`（子）: 本物の入口を子で呼び、口を参照実装へ転送する。停止、停止中の停止の拒否、再開、人の確認なしと失効したセッションの拒否。
- 壊した形と落ちた判定: 状態と版を比べない停止・再開、番号の小さい削除を捨てる再適用（順序の組の判定）。番号の記録を先に確定する停止（デッドロックの判定）。発行者と取り消しを見ない消費、取り消しの trigger を外した DB（招待の判定）。台帳へ書かずに番号を返す形、DB を更新しない形、入口が渡した変更の記録の種別を落とす形（停止の判定）。
- 限界: 認可・監査は〔モック〕。セッションの値はプロセスの間で渡さず親が置き換えるので、提示の値が保存先まで届くことは見ていない。見たのは参照実装だけ。時間の値は試験の値。壊した形が無い判定: 再適用が負けるデッドロック、入口からの再開、入口の拒否（停止中の停止・人の確認なし・失効したセッション）。
- 残り: 本人の削除とほかの操作の重なりと削除の入口は #8417（前提の #1873 が `main` に無い）。
- 流した結果（どれも終了コード 0）: `make build`・`make lint`・`make check`・`make secret-expose`・`make secret-scan`。`make test` は合格 8700・不合格 0・除外 475。`cargo test --locked -p fandhe-auth-core --all-features` は合格 4759・不合格 0・除外 2。`cargo test --locked -p fandhe-auth-adapter-pg --test <対象> -- --ignored` は、`principal_state_race_pg` 3 件（10 回続けて合格）、`principal_state_entry_pg` 1 件、`principal_state_pg` 2 件、`registration_finish_pg` 1 件、`ledger_first_pg` 3 件、`ledger_application_pg` 29 件、`ledger_backed_ops_pg` 18 件、`invitation_contract_pg` 15 件が合格。PostgreSQL の全対象は流していない（保存先の SQL と既存の試験の準備は変えていない）。
- 上の結果は `4f94339c1` までの内容のもので、その後の判定と子の待ちの直し（`9bc5bbc02`）、`main` の取り込み（`959b1026a`）、独立の監査の低への直しを含まない。その後の形で `principal_state_race_pg` と `principal_state_entry_pg` を流した結果は、PR の本文にコミットの sha 付きで書く。
- 合格はどの行の確定にもならない（`ACPT-7`）。
