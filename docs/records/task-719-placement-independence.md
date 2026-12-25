# TASK-719 配備の形に依らないことと、運用の移管の境界の記録

## 1/6 配備の形（同居・分離）の比較の手順の下書き（#5242）

### 目的と範囲

組込み先の配備の形（同じプロセスに置く「同居」、発行者を別の配備単位にする「分離」）のどちらでも、
本体の判定が同じであることを確かめる手順の下書き。根拠は `LIB-17`（`TASK-719`。親は #5241）。

- この段は手順だけで、転送の層の実装・比較の実行・走査の実行はしていない。結果は無い。実行と記録は 2/6（#5243）が行う。
- 手順の形・分け方・案は、断りが無い限り Claude の案で、決定ではない。合否と `LIB-17` の扱いは人が判定する（`ACPT-7`）。
- 基準: この repo の `87918f0a`、spec の pin `09d2bfa`。前提の `TASK-716` の受け皿は `docs/records/task-716-minimal-host.md`。
- `LIB-18` は 3/6（#5244）・4/6（#5245）が扱い、この節では扱わない。

### `LIB-17` との対応

| `LIB-17` の部分 | この下書きの節 | 担当の段 |
| --- | --- | --- |
| 操作: 本体のソースと公開 API の文書の走査 | 「前提の記述の走査」 | 2/6 で比較と一緒に流す（案。人の確認待ち。走査を名指しする子 issue は見当たらない） |
| 操作: 最小の組込み先で、同居と転送の層の 2 通りで同じ契約テスト | 「2 つの形」「比較の対象」「手順」 | 2/6 |
| 期待: 配備の形を前提にする記述・コードが 0 件 | 「前提の記述の走査」 | 2/6。分類の確認は人 |
| 期待: 2 通りで合格し、本体の契約の意味が形で変わらない | 「比べる観点」 | 2/6 |
| 期待: 外部 HTTP 契約の意味が形で変わらない | 「対象外」（この比較では確かめない） | 未定（「未決」） |
| 分離の形で要る保証の確認 | 「対象外」 | 組込み先 |

判定の流れ（`judgement_flow.rs`）の比較は補いで、`LIB-17` の操作の「同じ契約テスト」の代わりにしない。

### 2 つの形

同居は、試験が最小の組込み先（`crates/minimal-host`）と本体を同じプロセスで直接呼ぶ形。
分離は、呼び出し側と「最小の組込み先＋本体」の間に薄い転送の層を置く形。

| 案 | 転送の層 | 言えること・言えないこと |
| --- | --- | --- |
| A | 同じプロセスの中で、入力と出力を一度データに直して渡す | 受け渡す値がデータで足りることは分かる。プロセスの境界は確かめられない |
| B（推奨の案） | 試験のバイナリを子プロセスとして起動し、stdin・stdout の行でやり取りする | 別のアドレス空間で動く。依存も公開 API も足さない。HTTP・ネットワークは確かめられない |
| C | 別プロセスをローカルの HTTP で呼ぶ | 実際の分離に最も近い。HTTP の受付は本体の範囲外で、依存か自作の解析が要る |

B を推すのは、先例（`crates/adapter-pg/tests/common/outbox_proc.rs`）があり、`minimal-host` の依存の方針を変えずに済むため。
`LIB-17` の根拠が引く `PoC-15` の手順 11 は C に近い方式で、B はそれより確かめる範囲が狭い。採否は人が決める〔提案〕。
どの案も、組込み先の分離の配備そのものではない。

B の子の入口は先例に合わせる。

- `#[ignore]` の試験にし、`current_exe` を `--exact` と `--ignored` つきで起動する。環境は `env_clear` する。
- argv に自分の名前があるときだけ動く。`--ignored` をまとめて流したときに、親の無い子が stdin を読みに行かないようにする。
- 要求と応答は 1 行 1 件で、試験の枠の出力と混ざらないように行頭の印で区別する。
- 保存先の状態は子が持つ。`run_cases` の factory はケースごとに新しい子を起動する。
- 本体はランタイムを持たない。`tests/support` の `run` は `Pending` を待てず panic し、`Pending` を待てる `block_on`
  （`memory_store/contract_tests.rs`）は `pub(super)` なので、`tests/` の側は自前の executor が要る。
- 転送は future の中で同期に（応答が来るまで止めて）行う（案）。

### 比較の対象

#### 契約テスト（`LIB-17` の操作の対象）

転送の層を持つ保存先の包み（試験の中の型）に契約 trait を実装し、`db-tests` の表を `runner::run_cases` で流す。
同居の側は同じ表を、準備用 trait が要らない表では `MemoryStore` に直接流す。
準備用 trait が要る表（順 2）は直接流せない。`MemoryStore` への実装は `src/memory_store/` の `#[cfg(test)]` の中にあって
`tests/` から見えず、孤児規則により `tests/` で実装し直すこともできない。このため同居の側も試験の中の newtype で包み、
準備用 trait を `MemoryStore` の公開の `seed_*`・`count_*` に委ねる（先例は `outbox_proc.rs` の「孤児規則のための包み」）。
準備の実装は 1 つだけ書き、分離の形の子も同じものを使う（以上は推奨の置き場の場合）。

下の表は base の読み取りで、実行していない。列の意味は次のとおり。

- trait の実装: `MemoryStore` に、表が呼ぶ操作の中身があるか。「今流している」は `memory_store/contract_*_tests.rs` が流す表。
- 型の組み直し: 引数と戻り値を、公開の構築子と読み取りで外から組み直せるか。署名まで確かめた表だけ「可」と書く。
- 準備用 trait: 表が要る準備用 trait を、`MemoryStore` の公開の `seed_*`・`count_*` で子の側に満たせるか。

| 表（件数） | 境界の trait | trait の実装 | 型の組み直し | 準備用 trait | 2/6 の順 |
| --- | --- | --- | --- | --- | --- |
| `session::insertion_cases`（5） | `SessionStore` | 今流している | 可（署名まで） | 不要 | 1 |
| `auth_code::cases`（3） | `AuthCodeStore` | 中身あり・未実行 | 未確認 | 公開の口で満たせる | 2 |
| `token.rs` の `rotation_cases`（2） | `TokenStore` | 今流している | 未確認（refresh の値を渡す） | 公開の口で満たせる | 2 |
| `pending_authz::cases`（5） | `PendingAuthzStore` | 中身あり・未実行 | 未確認 | 不要 | 3 |
| `webauthn_state::cases`（2） | `WebauthnStateStore` | 中身あり・未実行 | 未確認 | 不要 | 3 |
| `device_request::cases`・`user_code_cases`（4・4） | `DeviceRequestStore` | 中身あり・未実行 | 未確認 | 不要 | 3 |
| `signing_key::cases`（3） | `SigningKeyStore` | 中身あり・未実行 | 未確認 | 不要 | 3 |
| `issuance::cases`（6） | `IssuanceStore` | 中身あり・未実行 | 未確認 | 不要 | 3 |
| `external::cases`（6） | `ExternalStore` | 中身あり・未実行 | 未確認 | 不要 | 3 |
| `recovery_code::reissue_cases`（4） | `RecoveryCodeStore` | 中身あり・未実行 | 未確認 | 不要 | 3 |

流せない・後に回すもの:

- `session.rs`・`token.rs`・`audit.rs`・`revocation.rs`・`rate_limit.rs` の `cases` は 0 件の表。0 件は合格にしない。
- `credential::cases`・`identity_link::cases` は、`MemoryStore` の操作が `Err(StoreError::Unknown)` で、今のままでは通らない。
- 今流している表のうち、非公開の準備用 trait の実装（`#[cfg(test)]` の中）に頼るもの（失効と通知、認証の引き方、接続の失効など）は、
  `tests/` の側の包みからは準備できない。
- 途中で止める trait（`AuthCodePausedExchange`・`SessionPausedTouch`）を要る表は、同期の転送では停止と再開が噛み合わないおそれがあるので、初めは外す（案）。
- ここに無い表は調べていない。2/6 で流す前に同じ列を埋める。

包みの置き場は 2 案。

| 置き場 | 得失 |
| --- | --- |
| `crates/minimal-host/tests/` の下（推奨の案） | 公開 API だけで書けるかがそのまま確かめになる。順 1〜3 の表はここで足りる見込み |
| `src/memory_store/` の `#[cfg(test)]` の中 | 非公開の準備用 trait に届き、流せる表が増える。公開 API だけで足りる証拠は弱くなる |

守ること:

- 包みは、表が呼ぶ操作を全て子へ送る。送らない操作は `Err` を返し、成功を返さない。既定の実装がある trait のメソッドは、
  上書きを忘れると未対応の誤りになる。
- `non_exhaustive` の列挙（`StoreError`・`Rejection`・`ChangeKind`）に知らない値が出たら「比較不能」にし、別の値に丸めない。
- 組み直せない型が見つかったら、その表を「流せない」として理由を残す。直列化のためだけの公開 API・feature・依存は本体に足さない。
  どうしても要ると分かったら、未決として人に回す。
- 流せた表だけの合格を、「全ての契約テストが合格」と書かない。流した表と件数、流していない表を並べて書く。

#### 判定の流れ（補い）

`crates/minimal-host/tests/judgement_flow.rs` の正常 2 方式・未起動と停止済み・ポートごとの失敗・期限の境界を、同じ固定値で流す。

- 入力はケースの名前と固定値、出力は止まった段と種別（`Stop`）と到達の判定（`Trace`）の名前と、認可の拒否の外向きの文言
  （`Stop::Authz` の文字列）だけにする。
- `Setup`・`flow`・`Stop`・`Trace` は試験ファイルの非公開の項目なので、2 つの形が同じ関数を呼べるよう
  `tests/` の共有 module へ移す（2/6 の案）。
- この比較で境界を渡るのは名前と外向きの文言の文字列だけで、契約の型が渡れることは示さない。

### 比べる観点

| 観点 | 同じ入力の揃え方 | 比べる値 | 期待 | 記録（2/6） |
| --- | --- | --- | --- | --- |
| 正常な流れの判定 | 同じ方式・時刻・seed | 失効の前後の到達の判定 | 同じ。失効の後は通らない | |
| 認可の拒否 | 同じ認可の答え | 止まった段・外向きの文言 | 同じ拒否。許可にならない | |
| ポートの失敗（乱数・秘密・外向き通信） | 同じ失敗を注入 | 止まった段と種別 | 同じ | |
| 期限の境界（`AUDB-16`） | 直前・ちょうど・直後の時刻 | 判定 | 3 点とも同じ | |
| 未起動・停止済みの組込み先 | 同じ起動の状態 | 拒否の種別 | 同じ拒否 | |
| 保存先の失敗と拒否の種別 | 同じ状態と引数 | `StoreError` の種別 | 別の種別にならない。成功・有効に丸めない | |
| 副作用の件数 | 同じ操作の列 | 残るセッションの数など | 同じ | |
| 再現性（`DPOL-3`） | 同じ時刻と seed | 出力が一致したか | 一致。ハッシュの値は出さない | |
| 契約テスト | 同じ表を同じ順 | ケースごとの合否・件数・ケース ID の集合 | 同じ。0 件は不合格 | |

同じ ID を持つケースが 1 つの表に複数あるので、突き合わせは表の名前・表の中の順・ケース ID の組で行う。
2 つの形がどちらも不合格でも「差 0」で合格にせず、合否と差を別に記録する。

### 手順（2/6 が行う）

1. 流す表・ケースの一覧・入力・正規化で除く項目を、実行の前に固定して記録する。
2. 同居で流し、正規化した結果を作る。
3. 分離で同じ一覧を同じ順に流す。ケースごとに新しい子を起動し、状態を持ち越さない。
4. 突き合わせて差を数える。片方だけにあるケースも差に数える。
5. 正規化で除いてよいのは、毎回変わる値（実行時に作る秘密値など）だけ。差が出た後に除外を増やさない（`AUDB-6` の趣旨）。
6. 転送の失敗（子の異常終了・途切れ・読めない行・時間切れ）は「比較不能」とし、本体の拒否にも合格にも数えない。待ちに上限を置く。
7. 陽性対照を流す。試験の中だけに、転送の層が誤りの種別を取り違える版を作り、比較が差を見つけることを確かめる。見つけなければ、その比較を有効としない。
8. 差の件数（0 件でも）と差の一覧を記録する。差があっても期待を緩めず、原因の見立てと一緒に残す。

子の入口の安全の条件:

- 子の入口と包みは試験のコードの中だけに置く。本番の crate に転送の口を作らない。
- 要求は決まった操作名と型の決まった値だけを受け、シェルを通さない。読めない行は拒否する。
- 秘密値は実行時に作り、親子で渡すなら stdin・stdout のパイプだけを使う。argv・環境変数・誤り・panic の文・記録に出さない。
  ハッシュも記録しない（`SECR-6`・`SECR-23`・`SECR-26`）。
- 試験の中の取り出し（`expose`）は `make secret-expose` の一覧の照合の対象外（参考の件数だけ）。取り出しが本番の `src/` に
  漏れていないことを照合で確かめる。
- feature・環境変数で形や検証を切り替えない（`DPOL-30`〜`DPOL-32`）。待ち受けのポートを開かない。依存を足さない。

### 前提の記述の走査（`LIB-17` の操作の 1 つ）

対象は `crates/core`・`secret`・`db-tests`・`client` の本番のソースと rustdoc、公開 API の文書。
`plugin-oidc` は参考として分けて数え、試験のコードは除く。

| 探すもの | 検索語の案 |
| --- | --- |
| プロセス境界・プロセス間通信 | `process`・`std::process`・`ipc`・`socket`・`pipe`・`shared memory`・「プロセス」 |
| 固定のドメイン・ホスト | `://`・`localhost`・`127.0.0.1`・`.com`・`.example`・「ドメイン」 |
| HTTP の経路 | `"/` で始まる文字列・`/.well-known`・`path`・「経路」 |
| 形を前提にする文 | 「同居」・「分離」・「同じプロセス」・「別サービス」・`in-process`・`same origin`・「同一オリジン」 |

当たりは 3 つに分け、「配備の形の前提」が 0 件かを見る。分類は案で、人が確かめる。

| 分類 | 例 |
| --- | --- |
| 要求の規則・プロトコルの定数 | `https` の検査、開発用の localhost の例外、標準が定める経路の名前 |
| 文書・doc コメントの例 | 例の URL |
| 配備の形の前提 | 同居か分離のどちらかでないと成り立たない記述・コード |

検索語に掛からない前提は見つからないので、公開 API の文書は通して読む。
既存の `make core-calls` は `core` の直接のネットワーク呼び出しなど、`make lib-deps` は本体の依存を見る。
文書の記述と、ドメイン・経路の前提は見ない。機械の検査にするかは未決で、この段ではスクリプトを作らない。

### 対象外

- Cookie の範囲・障害の範囲・DB の分離・失効の経路は、組込み先で確かめる（`LIB-17` の期待）。
- 本体は HTTP を受けないので、実際の HTTP の応答は見ない。見るのは本体の判定と契約の結果が同じことまで。
  `LIB-17` の期待の「外部 HTTP 契約の意味は形によって変わらない」は、この比較では確かめない。扱う場所は未定（「未決」）。
- `LIB-18`（本体に残るものの一覧と、運用の実装の走査）。

### 記録の欄（2/6 が埋める）

| 項目 | 値 |
| --- | --- |
| 日時・base の commit・spec の pin | |
| コマンドと終了コード | |
| 流した表と件数（同居・分離） | |
| 流していない表と理由 | |
| 不合格の件数（同居・分離） | |
| 差の件数・比較不能の件数 | |
| 陽性対照（差を見つけたか） | |
| 走査の当たりの件数（分類ごと） | |

記録に残すのは件数・種別・ケース ID と上の欄の値だけにする。秘密値とそのハッシュ、ホームのパス、実機の名前、
内部のアドレスは書かない。

### 限界

- 結果は〔仮想〕〔モック〕になり、`LIB-17` は検討中のまま（`ACPT-7`・`CG-2`）。
- 同期の転送では 1 つのケースの中の並行の呼び出しが直列になる。同時の消費のケースが分離で通っても、
  境界をまたぐ同時実行については何も示さない。メモリの保存先なので、プロセスをまたぐ原子性の証拠でもない。
- `task-716-minimal-host.md` の「限界・残り」のうち、外部ログインの通しが無いこと、`AuthEventSink` を判定に通せないこと、
  契約テストが一部の表だけであることは、この比較にも掛かる。
- 件数と「中身あり」は base の読み取りで、2/6 の実行の前に数え直す。

### 未決（決める人は利用者）

- 分離の形の案（B を推す）と、包みの置き場。
- 流す契約テストの範囲と、流せない表が残る状態を `LIB-17` の操作の達成とどう扱うか。
- 走査の担当の段と、走査を機械の検査にするか。
- 外部 HTTP 契約の意味が形で変わらないこと（`LIB-17` の期待）をどこで扱うか。

### 人の判定

未記入。

## 2/6 同居と分離の比較の実行（#5243）

手順は 1/6 の節。この節の形の選び（分離は案 B、包みは `crates/minimal-host/tests/` の下、流す表の範囲）は Claude の案で、決定ではない。
1/6 の「未決」は未決のまま（決める人は利用者）。結果は〔仮想〕〔モック〕で、`LIB-17` は検討中のまま（`ACPT-7`・`CG-2`）。

### 固定した項目（試験のコードに固定）

- 流す表と件数は下の「契約テストの結果」の 15 表・49 件。入力は各表の固定値と、表が実行時に作る値。
- 判定の流れは `tests/placement_rpc/flow_cases.rs` の 34 件（正常 2 方式・未起動・停止済み・ポートの失敗 17・期限の境界 6・保留の保存先の失敗 6・再現性 1）。
  保留の保存先の失敗の 6 件は、指定の誤りを返す試験の型を各側で使い、`MemoryStore` は通らない。
- 比べる値は、ケースの合否と、操作ごとの名前と結果の種別・件数の列。突き合わせは表・表の中の順・ケース ID。
- 正規化で除いた項目: 値・ID・ハッシュ・`kid`・時刻の戻り値は操作の記録に入れない（戻り値の中身の判定は各表の合否に任せる）。流した後に除外は増やしていない。
- 分離の側は、ケースごとに子プロセスを起動し、子の `MemoryStore` を stdin・stdout の行で呼ぶ。記録の種別の列は全部送る。
  この行と「比べる値」の行は契約テストの表の話で、判定の流れ 34 件は流れの全体が子プロセスの中で走り、境界を渡るのはケース名と要約の文字列だけ、比べるのもその文字列の一致だけ。

### 記録の欄

| 項目 | 値 |
| --- | --- |
| 日時・base の commit・spec の pin | 2026-12-24。契約テストと判定の流れは `fa42b78f` を取り込んだこのブランチで流し直した（下の集計の行は同じ）。走査は最初の記録（base `cdc7d158`）のままで流し直していない。spec の pin は `09d2bfa` |
| コマンドと終了コード | `cargo test -p fandhe-auth-minimal-host --test placement --locked -- --nocapture`（0） |
| 流した表と件数（同居・分離） | 15 表・49 / 49 件 |
| 流していない表と理由 | 下の「流していない表」 |
| 不合格の件数（同居・分離） | 0 / 0 |
| 差の件数・比較不能の件数 | 0・0（判定の流れ 34 件も 0・0） |
| 陽性対照（差を見つけたか） | 見つけた（下の「陽性対照」） |
| 走査の当たりの件数（分類ごと） | 分類していない（下の「前提の記述の走査（参考）」） |

### 契約テストの結果

| 表 | 件数（同居 / 分離） | 不合格（同居 / 分離） | 差 | 比較不能 |
| --- | --- | --- | --- | --- |
| `session::insertion_cases` | 5 / 5 | 0 / 0 | 0 | 0 |
| `auth_code::cases` | 3 / 3 | 0 / 0 | 0 | 0 |
| `auth_code::binding_mismatch_cases` | 2 / 2 | 0 / 0 | 0 | 0 |
| `auth_code::grant_reflection_cases` | 1 / 1 | 0 / 0 | 0 | 0 |
| `token::rotation_cases` | 2 / 2 | 0 / 0 | 0 | 0 |
| `token::reuse_cases` | 1 / 1 | 0 / 0 | 0 | 0 |
| `token::lineage_revocation_cases` | 1 / 1 | 0 / 0 | 0 | 0 |
| `pending_authz::cases` | 5 / 5 | 0 / 0 | 0 | 0 |
| `webauthn_state::cases` | 2 / 2 | 0 / 0 | 0 | 0 |
| `device_request::cases` | 4 / 4 | 0 / 0 | 0 | 0 |
| `device_request::user_code_cases` | 4 / 4 | 0 / 0 | 0 | 0 |
| `signing_key::cases` | 3 / 3 | 0 / 0 | 0 | 0 |
| `issuance::cases` | 6 / 6 | 0 / 0 | 0 | 0 |
| `external::cases` | 6 / 6 | 0 / 0 | 0 | 0 |
| `recovery_code::reissue_cases` | 4 / 4 | 0 / 0 | 0 | 0 |

集計の行（出力のまま）:

```text
total tables=15 local=49 remote=49 local_failed=0 remote_failed=0 diff=0 incomparable=0
flow cases=34 diff=0 incomparable=0
```

「比べる観点」との対応: 正常な流れ・認可の拒否・ポートの失敗・期限の境界・未起動と停止済み・再現性は判定の流れの 34 件、
保存先の拒否の種別と副作用の件数は契約テストの操作の記録と判定の流れの残ったセッションの件数で比べ、いずれも差は 0。

### 陽性対照

| 対照 | 出力 |
| --- | --- |
| 親の復号で `AlreadyRegistered` を `AlreadyConsumed` に取り違える（`session::insertion_cases`） | `local_failed=0 remote_failed=2 diff=2 incomparable=0` |
| 子を起動の直後に止める（同じ表） | `remote_failed=0 diff=0 incomparable=5` |

### 流していない表

| 分け | 表 |
| --- | --- |
| 0 件の表（合格にしない） | `audit::cases`・`rate_limit::cases`・`revocation::cases`・`session::cases`・`token::cases` |
| 途中で止める trait を要る | `auth_code::session_validity_cases`・`session::revocation_race_cases` |
| `MemoryStore` の操作が未実装（読みで、この段では流していない） | `credential::cases`・`credential::counter_race_cases`・`identity_link::cases`・`identity_link::summary_cases` |
| 要る trait は足りるが、この比較の包みが送らない操作（再認証の記録など）を呼ぶ | `session::reauth::reauthentication_cases` |
| 上の 4 行以外で、この比較の包みに無い準備・読み返し・注入などの trait を要る（非公開の実装に頼るものを含む。公開の口で満たせるかは確かめていないものがある） | 下の一覧 |

最後の行の表:

- `audit` の `append_cases`・`sector_kinds_cases`・`append_only_cases`・`failure_cases`・`copy::copy_cases`、`type_roundtrip::cases`
- `auth_code::injection::injection_cases`、`token::injection_cases`
- `credential::lifecycle::lifecycle_cases`、`enrollment` の `cases`・`grant::grant_cases`・`grant::injection::grant_injection_cases`
- `identity_link` の `boundary::boundary_cases`・`boundary::unlink_boundary_cases`・`unlink::unlink_cases`
- `invitation` の `cases`・`reinvitation_cases`、`issuance::stop_race_cases`
- `pairwise_id` の `cases`・`tamper::tamper_cases`・`use_order::use_order_cases`、`principal::cases`
- `recovery_code::cases`、`recovery_flow` の `cases`・`race::race_cases`・`start::start_cases`
- `revocation` の `outbox_lease_cases`・`credential_delete::credential_delete_cases`・`notice::notice_cases`・`principal_injection::principal_injection_cases`・`principal_notice::principal_notice_cases`・`principal_notice_only::principal_notice_only_cases`・`principal_scope::principal_scope_cases`
- `session` の `connection_revocation_cases`・`lineage_revocation_cases`・`authenticate::revoked_authentication_cases`・`renew::session_renewal_cases`・`renew_notice::session_renewal_notice_cases`・`renew_record::session_renewal_record_cases`・`revocation_records::connection_revocation_record_cases`・`rotate::session_rotation_cases`・`times::session_times_cases`
- `token` の `agent_reuse::agent_reuse_cases`・`agent_reuse::injection::agent_reuse_injection_cases`・`session_renewal::session_renewal_token_cases`・`session_validity::session_validity_cases`

### 前提の記述の走査（参考）

分類と人の確認はしていない。「配備の形の前提」の件数は出していない。担当の段は未決（1/6 の「未決」）で、スクリプトも作っていない。
数えたのは一致した行の数で、`grep -rF --include='*.rs' --exclude='*_tests.rs' --exclude='tests.rs' --exclude-dir=tests -e <検索語>`。
ファイル内の試験 module と通常のコメントは除けていない。公開 API の文書の通読はしていない。

| 検索語 | `core`・`secret`・`db-tests`・`client` の `src` | `plugin-oidc` の `src` |
| --- | --- | --- |
| `process` / `std::process` / `ipc` / `socket` / `pipe` / `shared memory` / 「プロセス」 | 32 / 0 / 0 / 0 / 0 / 0 / 57 | 0 / 0 / 0 / 0 / 0 / 0 / 2 |
| `://` / `localhost` / `127.0.0.1` / `.com` / `.example` / 「ドメイン」 | 273 / 168 / 7 / 68 / 124 / 8 | 19 / 0 / 0 / 3 / 11 / 0 |
| `"/` / `/.well-known` / `path` / 「経路」 | 44 / 3 / 99 / 177 | 0 / 2 / 0 / 4 |
| 「同居」/「分離」/「同じプロセス」/「別サービス」/ `in-process` / `same origin` /「同一オリジン」 | 0 / 4 / 4 / 0 / 0 / 0 / 2 | 0 / 0 / 1 / 0 / 0 / 0 / 0 |

### 限界

- 流したのは一部の表で、全ての契約テストの合格ではない。流していない表が残る状態を `LIB-17` の操作の達成とどう扱うかは未決。
- 転送は同期で、1 ケースの中の並行の呼び出しは直列になる。境界をまたぐ同時実行・プロセスをまたぐ原子性は示さない。
- HTTP・ネットワーク・外部 HTTP 契約・組込み先の分離の配備は確かめていない。
- 両方の形が同じ `MemoryStore` を使うので、差 0 は転送の層を挟んでも結果が変わらないことまでを示す。

## 3/6 運用の移管後も本体の repo に残るものの一覧（#5244）

本文は 1 ファイルの予算（`context-budget.md`）のため分け、[`t719-remaining.md`](./t719-remaining.md) に置く。

## 4/6 運用の実装の走査（#5245）

本文は [`t719-remaining.md`](./t719-remaining.md) の末尾の節に置く。走査の範囲は `docs/rules/makefile/ops-impl-contract.md`。

## 5/6 比較結果と一覧の材料（#5246）

本文は [`t719-summary.md`](./t719-summary.md) に置く。上の文は記録した時点のもので、書き換えない。
