# TASK-787 失効・通知で公開する契約の記録

`TASK-787`（親 Issue #5323）の記録の置き場。対象のビヘイビアは `RVPG-60`（Must・検討中）。
1/4（Issue #5324）の節を埋めた。2/4〜4/4 は見出しだけ置く。

この文書は洗い出しの整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`RVPG-60` のステータスは検討中のまま変えない。spec の本文・疑似コード・PoC のシグネチャは逐語で写さず、ID と仮称で引く。
Hub の値・本文は写さず、Hub の ID だけで引く。

- 基準: `docs/spec` の pin は `5f97f38`。
- **仮称の宣言**: この文書に出る trait・型・関数の名前はすべて仮称で、この repo の公開 API ではない
  （`RVPG-60` の未確認の範囲、`library-boundary.md` の仮称の宣言、`D-2026-11-21-8`）。最終の名前は実装の TASK で付ける。
- 本節は候補の洗い出しまで。契約ごとの形（2/4）と契約 11 項目との突き合わせ（3/4）は書かない。

## 1/4 失効・通知で公開する契約の候補（#5324）

### 1. 候補の一覧（`RVPG-60` が挙げる差し替え点）

`RVPG-60` は、組込み先（Hub の `AEVT`・`ASTORE`・`ARUN`）が実装する差し替え点として 4 つを挙げる。

| 仮称 | 役割の要旨 | 実装する側・呼ぶ側 | 関係する RVPG の行（map の仮称の列） | spec 内の材料 |
| --- | --- | --- | --- | --- |
| `NoticeOutbox` | 通知の記録と、再送の対象の取り出し | 組込み先が実装、本体が呼ぶ | `RVPG-1`・`RVPG-28`・`RVPG-56` | `04-behavior/revocation-propagation.md`。PoC は各 `core/src/observer.rs` に出る |
| `NoticeSender` | 通知の送出と、再送してよいかを表す戻り値 | 同上 | `RVPG-10`・`RVPG-29` | 同 md。PoC の `core/src/provider.rs` に trait の形がある |
| `NoticeDestinationRegistry` | 登録済みの宛先の解決 | 同上 | `RVPG-18` | `04-behavior` の同 md のみ。PoC に出現なし |
| `ChangeFeed` | 変更のフィードの読み出し（`read_since`） | 同上 | `RVPG-31`・`RVPG-38`・`RVPG-41`・`RVPG-42` | 同 md。PoC の `core/src/provider.rs` にある |

- 契約テストの対象行（`RVPG-60` の操作が挙げる）: `RVPG-1`・`RVPG-3`・`RVPG-8`・`RVPG-23`・`RVPG-24`・`RVPG-26`・`RVPG-51`・`RVPG-42`。
- 契約に含まれない振る舞い（再送の間隔・取り出し間隔・タイムアウトの値）は組込み先の設定で、本体の契約は R ≥ F ≥ B の検査（`RVPG-30`）だけと読める（`RVPG-60` の期待）。
- PoC の材料は〔モック〕の範囲で、確定の根拠にしない。出現は `results/` の写しを除いて数えた。

### 2. 周辺の仮称と食い違い（人が決める点）

`RVPG-60` の契約テストの対象行には、一覧の 4 つとは別の仮称が付いた行がある（`library-boundary-map.md` の仮称の列）。
4 つの差し替え点へ足すか外すかは人が決める。下の「区分の目安」は書き手の読みで、決定ではない。

| 仮称 | 元の ID | 区分の目安（書き手の読み） |
| --- | --- | --- |
| `Revoker` | `RVPG-1`・`RVPG-3`・`RVPG-15`・`RVPG-21`・`RVPG-53`・`RVPG-57`・`RVPG-59` | 本体の型・関数（失効の実行。差し替え点かは未判定） |
| `NoticeId` | `RVPG-8` | 本体の型 |
| `NoticeReceiver::apply` | `RVPG-23`・`RVPG-36` | 本体の関数（受け側の適用規則） |
| `EgressPolicy` | `RVPG-24`・`RVPG-26`・`RVPG-27`・`RVPG-50`・`RVPG-51` | 他の契約と重なる（外向き通信は `HOST-7`。宛先・https・リダイレクト不追従の要求は各 ID で引く） |
| `NoticeRetentionConfig::validate` | `RVPG-30`・`RVPG-43` | 本体の設定の検査（`RVPG-60` の期待が本体の契約として名を挙げる） |
| `StateVersionLedger` | `RVPG-22` | 他の契約と重なる（ストレージ契約。`ASTORE-38`） |
| `IssuanceRecord` | `RVPG-15`・`RVPG-25` | `RVPG-15` は契約で `ASTORE-25` と結ばれ、ストレージ契約と重なる。`RVPG-25` は map で本体（CORE）の分類 |
| `NoticeKind` | `RVPG-11` | map で契約（CONTRACT）の分類。型とストアの制約の両面があり、ストレージ契約（`ASTORE-25`）と重なる |
| `NoticeRouter` | `RVPG-17` | 本体の関数 |

### 3. 一覧から外すもの（理由と受け先）

- `HeartbeatEmitter`: 生存確認の送出は Hub の仮称へ移した（`RVPG-60` の 2026-10-31 追記、`A-2026-10-31-3`、Hub `AEVT-23`）。
- `AuthStatusObserver`（`observe`・`probe`）: 本体が実装して組込み先が呼ぶ契約で、組込み先が実装する差し替え点ではない（`RVPG-62`）。受け先は `TASK-786`。
- Hub が実行する項目: map で `HUB` に分類された `RVPG-32`〜`RVPG-35`・`RVPG-37`・`RVPG-44`〜`RVPG-49`・`RVPG-52`・`RVPG-58`。
  再送の間隔・取り出し間隔・タイムアウト・dead letter などの実行値は Hub の `AEVT`・`AOPS` が持つ。

### 4. 取り違えない注意（書き手の読み）

- `crates/hub-stub` の変更のフィードの口は Hub 側の試験用 stub の口で、本体の `ChangeFeed` 契約ではない（`TASK-398` で置き換える予定の印が付いている）。
- `crates/core/src/recovery_notice.rs` は名前が似ているだけで、失効の通知の契約ではない。
- `NoticeOutbox` とストレージ契約（送信 outbox。`AUDB-22`・`AUDB-62`）との重なり、および `db_contract` の骨組みを足す open PR との関係は、論点として置くだけにする。置き場は決めない。

### 5. 未決と spec の欠けの候補

利用者に知らせる候補として置く。`docs/spec` はこの repo で直さない。

- `RVPG-60` の 4 つの仮称と、map の他の行の仮称（上の 2.）の対応が `RVPG-60` の本文に書かれていない。
- `NoticeDestinationRegistry` は `04-behavior` にしか出現せず、PoC に材料が無い。

## 2/4 各契約の形の整理

未着手（#5325）。

## 3/4 契約 11 項目との突き合わせ

未着手（#5326）。

## 4/4 一覧と突き合わせの結果のまとめ

未着手（#5327）。
