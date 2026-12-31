# TASK-759 最初の passkey の登録の許可の契約の形の記録

`TASK-759`（親 Issue #5567、MS-5）の記録の置き場。2/10 以降はこのファイルに追記する（予算を超えるなら主題で分ける）。
対象のビヘイビアは `IDLK-22`・`IDLK-23`・`IDLK-24`（いずれも Must・検討中。置き場は core。spec の `migration/library-boundary-map.md` の区分）。
1/10（#5568）は記述だけで、コード・試験・依存・CHANGELOG は変えない。

判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。型や試験があることを行を満たしたことと読まない（`CG-2`）。
名前は全て仮称〔提案〕。「Claude の案」「記録者の読み」は利用者の決定ではない。spec の本文も行の条件の再掲も置かず、コードの事実と ID で引く。

- 基準: コードは origin/main の `ad985807`。`docs/spec` の pin は `4f27db3`、spec repo の main は `d8ef8c2`。
  `IDLK-22`〜`IDLK-25`・`AUDB-79` の行と `05-tasks.md` の `TASK-759` の項は、この 2 つの版で同じであることを比べた。
  その後に進んだ spec repo の main の `53444cc8` でも、同じ行と項は `d8ef8c2` と同じである。
  `D-2026-12-20-1`・`D-2026-12-31-3` は `d8ef8c2` の `01-brainstorm.md` の該当の項で読んだ。

## 1/10 契約の形の整理（#5568）

### 1. 目的と分担

- 許可の保存の契約は `TASK-796`（#5604）で入っている。本 TASK はゼロから設計せず、「ある・無い・どの段の持ち分か」を仕分ける。
  `TASK-796` の記録は `docs/records/` の 接頭辞 `task-796-` を付けた `grant-store.md` と `grant-usage.md`。
- 境目: 登録状態と最初の登録のモードの規則は `TASK-758`、モードの結線は `TASK-782`、受諾の口の実装は `TASK-756`（#5546）、
  復元の後の手順の実行は `TASK-566`。
- `TASK-759` と `TASK-796` の持ち分そのものは未決（`D-2026-12-20-1` の (5)(c)）。上の境目は記録者の読み。
- spec の仮称 `FirstPasskeyEnrollmentGrant` は、実装の `FirstPasskeyGrant*`（`fandhe_auth_core::db_contract`）に当たる。改名はしない。

### 2. 契約の項目の一覧

#### 2.1 許可が持つ項目

| 項目 | 根拠 | 今のコード | 有無・受け持つ段 |
| --- | --- | --- | --- |
| 不透明な識別子 | `IDLK-22` | `FirstPasskeyGrantId`（空でないバイト列） | 型はある。`Rng` で作る口は無い（2/10） |
| 本人 | `AUDB-79` | `PrincipalId` | ある |
| 外部 Identity と接続 ID | `IDLK-22`・`AUDB-79` | `ExternalIdentityKey`（接続 ID・issuer・subject） | ある。外部 Identity の内部 ID で持つ形ではない（7 章） |
| 用途 | `IDLK-22` | 欄は無い。型と操作の名前で固定 | 示し方は 4/10 |
| 期限 | `IDLK-22`・`D-2026-12-18-5` の (3)(c) | `expires_at_ms`（絶対の時刻） | ある。設定と時計から作る口は無い（4/10） |
| `sid` | `IDLK-22` | `SessionId` | ある。由来の条件は無い（3 章） |
| 状態（未消費・消費済み・取り消し） | `AUDB-79` | 本体の型には無い。保存側が持つ | 操作の doc の条件として有る |
| 経路（受諾・JIT・再発行） | `IDLK-22` | `FirstPasskeyGrantRoute` | 型はある。保存の入力は再発行に固定 |

#### 2.2 操作・設定・記録

| 項目 | 根拠 | 今のコード | 有無・受け持つ段 |
| --- | --- | --- | --- |
| 発行（再発行） | `IDLK-22` の (3) | `EnrollmentStore::issue_first_passkey_grant` | 保存の口はある。本体側の発行の口は無い（2/10〜4/10 の範囲で誰が持つかは未決） |
| 発行（受諾） | `IDLK-22` の (1) | 無い | `D-2026-12-31-3` の (3)(ab)。#5546 |
| 発行（JIT） | `IDLK-22` の (2) | 無い | 未決（7 章） |
| 消費 | `IDLK-23`・`AUDB-79` | `consume_first_passkey_grant` | 保存の口はある。経路の結線は 6/10 ほか |
| 読み取り（保存側） | `AUDB-79` の (c) | `find_pending_first_passkey_grant`（`now_ms` を受ける） | ある |
| 読み取り（本体側） | `IDLK-22`・`PKEY-41` | `AuthenticatedPrincipal`・`pending_first_passkey_grant`・`PendingGrantView`・`GrantReadError` はコードに無い（保存側の戻り値 `PendingFirstPasskeyGrant` だけ） | 受け持つ段が決まっていない（7 章） |
| 登録状態の入口の事前確認 | `IDLK-21`・`IDLK-25` | `require_not_enrolled`（core の crate 内。`TASK-758` 4/6）。最初の登録のモードの入口の事前確認で、発行の口でも確定の判定でもない | ある。結線は `TASK-782` |
| 全部の取り消し（復元の後） | `ORST-23`・`D-2026-12-12-15` | 操作は無い。試験専用の口で模す（core の `TODO(TASK-796)`） | 置き場が未決（7 章） |
| 期限の設定 | `IDLK-22`・`HOST-17` | `first_passkey_grant_ttl`。`auth_config` の `validate.rs`・`time_rules.rs` が未設定・範囲（`MIN_`・`MAX_FIRST_PASSKEY_GRANT_TTL`）・`passkey_state_ttl` との関係を検査する | ある（`TASK-726`）。5/10 は差分の確認 |
| 記録の種別 | `IDLK-22`・`HOST-11` | `ChangeKind::FirstPasskeyGrantIssuance`・`FirstPasskeyGrantConsumption` | 発行と消費はある。取り消しは無い |
| 記録の欄 | `IDLK-22` | `ChangeRecord` が持つのは種別だけ | `IDLK-22` が監査に求める欄は無い（型の doc は `TASK-611`・#5277 以降で足すとする。どちらの issue も閉じている） |

保存の 3 操作は既定の実装が未対応の誤り。上書きしているのは試験用のメモリ実装と `minimal-host` の `MemoryStore`（#7947）で、
`adapter-pg` は上書きしていない（`credential.rs` の `TODO(TASK-759)`。#5573）。
契約テストは `grant_cases` と `grant_injection_cases`（`suite.rs` の `enrollment` に結線。`grant_suite` には結線しない）、
変異は `crates/db-tests/tests/mutation/enrollment_grant.rs`。

### 3. 結び付ける項目

結び付ける項目（`IDLK-22`）は次の 6 つ。

| 結び付ける項目 | 持ち方 | 照合の場所 | 欠け・注意 |
| --- | --- | --- | --- |
| 本人 | `PrincipalId`。消費では保存する credential の本人から取り、食い違わせて渡せない | 保存の条件の中 | なし |
| 外部 Identity の鍵 | `ExternalIdentityKey` | 同上 | 内部 ID との関係は未決 |
| 接続 ID | 上の鍵の中（別の欄は無い） | 鍵の一致で覆う | 接続が今も有効かは別の条件。接続だけが違う鍵の試験は無い（4 章） |
| 用途 | 型と操作の名前 | 型 | 用途違いを「型で作れない」で示すか「別のモードの拒否」で示すかは 4/10 |
| 期限 | 絶対の時刻（ミリ秒） | `now < expires_at`（`AUDB-16`） | 長さは設定から |
| `sid` | `SessionId`（秘密値の型。等値比較なし） | 保存の条件の中 | doc は確立済み（発行が確立した）セッションの `sid` とする。`sid` の由来を縛る型も doc も無い |

結び付けとは別の消費の時の条件は、`consume_first_passkey_grant` の doc が持つ。
判定に使う材料（連結・接続・本人の状態）の渡し方は未決。

### 4. `IDLK-22`〜`IDLK-24` との照合

行の条件の写しではない。条件は spec の `IDLK-22`〜`IDLK-24` を正とし、後の段は着手の前に原文と照合する。ここに無いことは、条件が無いことも、満たしたことも意味しない。

下の表に載せるのは、足りない点・試験が足りない点・未確認の点がある対象だけである。

| 対象 | 今のコード・試験の場所 | 足りない点 | 受け持つ段・issue |
| --- | --- | --- | --- |
| 識別子の生成 | `FirstPasskeyGrantId::new` | `Rng` で作る口が無く、任意の空でないバイト列から作れる（`HOST-2`） | 2/10 #5569 |
| 発行の入力の型 | `NewFirstPasskeyGrant::new`（公開） | 値を直接受け、外部ログインの結果や目的を受ける型が無い。目的で拒否するのは外部ログインの開始の当面の扱い（`TASK-752` まで）で、発行の口には無い | 3/10 の範囲かは未決。負の試験は 8/10。7 章の 6 |
| 発行の口（受諾・JIT） | `FirstPasskeyGrantRoute` の値だけ | 口が無く、ほかの書き込みと同じ単位の操作も途中の失敗の注入も無い。JIT の設定と判定の側からの確認は未確認 | 受諾は #5546（`D-2026-12-31-3` の (3)(ab)）。JIT は 7 章の 2 |
| 発行の口（本体側） | `issue_first_passkey_grant`（保存側）・`require_not_enrolled`（発行に未結線） | 本体側の口が無く、呼び出し元を型で縛らない（既存のセッションなどからの呼び出しも型では防がない） | 未決（7 章の 6）。結線は `TASK-782` |
| 再発行の `sid` | `grant_cases`・注入の再発行、core の参照モデルの試験 | 契約テストは旧い許可と同じ `sid` で再発行する。別の `sid` は参照モデルだけ（試験が足りない） | 4/10・9/10（記録者の読み） |
| `sid` の由来とセッションの確立 | `SessionId`（型と操作の doc） | 由来を縛らない。受諾・JIT でセッションを確立する口が無い | 3/10・4/10。受諾は #5546、JIT と再発行の単位は 7 章の 2・5 |
| 期限切れの旧い許可からの再発行 | `issue_first_passkey_grant` の doc、`grant_cases` | この形のケースが無い（試験が足りない） | 段は未確認 |
| 登録済みになった経路ごとの拒否 | `AUDB-79/enrolled-rejects`（`register_credential` で登録済みにする） | 受諾・再招待で登録した本人と発行を組にした試験は未確認 | 段は未確認 |
| 読み取りの口（本体側） | 保存側の `find_pending_first_passkey_grant`・`PendingFirstPasskeyGrant` | 2.2 の 4 つの型・口が無い。保存側は任意の `PrincipalId` と `SessionId` を受ける。`PendingFirstPasskeyGrant` に `#[non_exhaustive]` は無い（欄は非公開。`StoreError` には有る） | 7 章の 6 |
| 読み取りの障害 | 操作の doc、既定の実装の試験、メモリ実装の壊れたロックの試験 | 契約テストの表に読み取りの障害の注入が無い | `TASK-796` の記録で未対応（#5604 は閉じている）。段は未確認 |
| 発行の監査の欄 | `ChangeRecord`（種別だけ） | `IDLK-22` が監査に求める欄が無い | 型の doc は `TASK-611`・#5277（`TASK-724` の 4/10）以降とするが、どちらの issue も閉じている。#8338（2026-12-31 に起票） |
| 復元の後の停止 | なし（本段では見ていない） | 発行と消費が停止の入口に入るかは未確認（`AVLB-23`・`D-2026-12-12-14`） | 段は未確認 |
| 識別子の出し先の走査 | 型の `Debug`、`ChangeRecord` | 識別子を対象にした走査の試験は未確認 | 段は未確認 |
| 試験の規模 | `grant.rs`（`ATTEMPTS = 5`・`PARALLEL = 8`）・`grant/injection.rs`（`ATTEMPTS = 3`） | `IDLK-22`・`IDLK-23` の規模に届かない。その規模で別に流した記録は未確認 | 段は未確認 |
| 最初の登録の検証と通しの経路 | 消費の操作の doc | 本体側の検証が無く、呼ぶ順は呼び出し側の義務の記述だけ。受諾・JIT から passkey のログインまでの通しの経路と試験が無い | 検証は `TASK-782`。#5546・7 章の 2 |
| 消費の入力の由来 | `FirstPasskeyGrantRedemption` | `sid` と credential の本人を認証済みの主体（`PKEY-41`・`PKEY-42`）に由来させる縛りが、型にも消費の操作の doc にも無い | 段は未確認 |
| `adapter-pg` の消費 | `credential.rs` の `TODO(TASK-759)` | 保存の 3 操作を上書きしていない | 6/10 #5573 |
| 接続だけが違う鍵 | `binding-mismatch-uniform` の `other-key` | 接続と subject の両方が違う鍵を使う。接続だけが違うケースと、接続を見ない変異が無い（試験が足りない） | 8/10・9/10（記録者の読み） |
| 判定材料と解除の競合 | `inactive-binding-rejects`（順番の実行だけ） | 材料の渡し方は未決。解除との同時の競合は未作成 | 7 章の 2 |
| プロセスをまたぐ同時の消費 | `concurrent-consume-exactly-one` | 2 つのプロセスの試験が未作成（`AUDB-15`） | 段は未確認 |
| 成否不明の後の読み直し | 消費の操作と trait の doc（引くのは `AUDB-28`。`AUDB-5` は引かない）・`credential_enrollment` | 読み直しまでの通しの試験は未確認 | 段は未確認 |
| 失敗の試行の計数 | 消費の操作の doc、試行の制限の走査の表（`consume_first_passkey_grant` は対象外） | 数える部分は本段では確かめていない | 段は未確認 |
| 拒否の応答と監査 | 消費の戻り値（`AlreadyConsumed`・`Expired`・`AlreadyRegistered`） | 拒否では何も書かない。外向きの応答を作る口と拒否を監査する口が、本体側に確かめた範囲で無い | 段は未確認 |
| 登録を挟んだ通し（セッションと関門） | `record_passkey_reauthentication` と `SessionStore` の doc、`idlk_17_no_external_strength_satisfies_the_reauthentication_gate`、`external_strength_scan`（いずれも〔モック〕か走査の範囲） | 登録を挟んだ通しの試験が無い（セッションの記録、登録の直後の関門、外部の強度の設定、再認証の後） | 7/10（外部の強度の設定と再認証の後は記録者の読み） |
| 登録の完了とセッション | `consume_first_passkey_grant`（確立済みの `sid` を受け、値を返さない） | セッションを増やさないことを書いた doc・試験が確かめた範囲で無い | 7/10（記録者の読み） |
| 連結・解除の関門 | 保存の契約の操作。doc は step-up を呼び出し側の義務とする | 関門を通る本体側の入口が確かめた範囲で無い | `TASK-752` |
| 再認証の要求の区別 | `ReauthGateRefusal::ReauthRequired` | 最初の登録を求める誤りが無く、未登録の本人も同じ拒否になる（`TASK-236` の鮮度の記録の残り） | 7/10 |

今の doc・試験に対応があるもの（行を満たしたという判定ではない）:

- `grant_cases`: `AUDB-79/consume-roundtrip`・`consume-once`・`concurrent-consume-exactly-one`・`expiry-boundary`・`binding-mismatch-uniform`・`enrolled-rejects`・`duplicate-credential-rolls-back`・`reissue-at-most-one-pending`・`reissue-consume-race`・`inactive-binding-rejects`・`find-binding`、`ORST-23/revoke-all-then-consume-zero`。
- 注入: `AUDB-79/consume-injection`・`reissue-injection`。
- 変異（メモリ実装）: `SplitConsume`・`SeparateConsume`・`SeparateIssue`・`UnconditionalEnrollment`・`KeepsOld`・`StoreClock`・`InclusiveExpiry`・`RevokedConsumable`・`FindIgnoresSid`。
- 同時のケースは、決まった順の poll とメモリ実装の実スレッドの試験までで、複数の接続・プロセスの並行性の証拠ではない（`AUDB-15`・`LIB-6`）。

保存側の `find_pending_first_passkey_grant` が `now_ms` を受けるのは層の違いで、逸脱ではない（`AUDB-79` の (c)）。

### 5. 外に出さないもの

- 識別子と保存の入力の型の `Debug` は値を出さない。`PendingFirstPasskeyGrant` の `Debug` は経路だけを出す（`SECR-23`）。
- 識別子の出し先は `IDLK-22`、拒否の外向きと監査は `PLG-32`・`THRT-25`、誤りの中身は `AUDB-5` を正とする。
- `find_pending_first_passkey_grant` の doc は、呼び出し側が `Err` を `None` と読まないとする。

### 6. 段ごとの仕分け

| 段 | 既にあるもの | 残り |
| --- | --- | --- |
| 2/10 #5569 | 不透明な識別子の型 | `Rng` で識別子を作る口 |
| 3/10 #5570 | 本人・鍵の不一致の拒否、登録済みの本人への発行の拒否（契約テスト） | 判定材料の渡し方。発行の入力の型の縛り（4 章。受け持つ段は記録者の読みで、決定ではない） |
| 4/10 #5571 | 期限・`sid` の不一致の拒否（契約テスト） | 設定と `Clock` から期限を作る口。用途違いの示し方。`sid` の由来の縛り |
| 5/10 #5572 | 未設定の拒否・範囲・関係式（`TASK-726`） | 差分の確認だけ。作り直さない |
| 6/10 #5573 | メモリ実装の原子的な消費 | `adapter-pg` の消費の経路 |
| 7/10 #5574 | `auth_time` が無いセッションの扱い（`TASK-236`） | 登録を挟んだ通しの試験。再認証の要求と区別する誤り |
| 8/10 #5575 | 契約テストの負のケース | 本体側の口に対する負の試験 |
| 9/10 #5576 | `grant_cases`・注入・変異（`TASK-796` 5/6） | 差分だけ。別の名前で重複させない。足りないケースは、接続だけが違う鍵と、`sid` が変わる再発行（記録者の読み） |
| 10/10 #5577 | `TASK-796` の使い方の記録 | 本 TASK で増えた分の使い方と結果 |

本体側の読み取りの口と発行の口は、どの段の題名にも現れない。

### 7. 決まっていないこと

決める人は利用者。推奨は付けない。伺う時期が記録された項は、その時期を併記する。

2026-12-31 の注: 1・2・5・6 は、利用者の指示「今後の確認は推奨で進めてください」により、進める形を #5567 と各段の issue の追記（番号 311〜316）に書いた。
個別の答えではなく、最後に利用者が確認する。3 は答えが無く、承認済みの鍵の形のまま進め、最後の確認で伺う（番号 317）。4 は伺う時期のまま。

1. `TASK-759` と `TASK-796` の持ち分、全部の取り消しの操作の置き場（`TASK-566` との境目）と記録の種別（`D-2026-12-20-1` の (5)(c)。記録された時期は `TASK-796` の 5/6〔#5609〕の前）。#5609 は 2026-12-20 に閉じていて時期は過ぎた。`d8ef8c2` の該当の項に答えの印は見ていない。
2. JIT の発行の口、判定材料の渡し方、連結の解除との競合の試験の時期（`D-2026-12-20-1` の (5)(d)。記録された時期は `TASK-759` の着手前と #5609 の前の早い方。記録者の案）。受諾の口の置き方だけは `D-2026-12-31-3` の (3)(ab) で答えが出た。残りは、本段が `TASK-759` の 1/10 で #5609 も閉じているため時期が過ぎた。答えの印は見ていない。
3. 鍵で持つ形（利用者の承認は `D-2026-12-20-1` の (3)(d)）と `AUDB-79` の前提の内部 ID との関係、04 の行への追記が要るか（`D-2026-12-20-1` の (5)(f)。記録された時期は `TASK-794` の 3/6〔#5600〕と `TASK-796` の 3/6〔#5607〕の着手前の早い方。記録者の案）。#5600・#5607 は 2026-12-20 に閉じていて時期は過ぎた。`d8ef8c2` の該当の項に答えの印は見ていない。
4. 保存の 3 操作を必須にするか（`D-2026-12-20-1` の (5)(b)。記録された時期は必須にする変更の前。記録者の案）。
5. 再発行の単位に新しいセッションの確立を含めるか（`TASK-796` の記録に残る未決）。
6. 本体側の発行と読み取りの口を、どの段が受け持つか。読み取りの口の入力にする主体の型（`IDLK-22`・`PKEY-41`）は今は無い。

### 8. 受け入れ条件との対応

- 契約の項目の一覧がある: 2 章。
- `IDLK-22` に沿う: 4 章の照合。足りない対象があり、沿っているという判定はしていない。
- 結び付ける項目が列挙されている: 3 章。

### 判定

（空欄。記入は人）

## 2/10 識別子を `Rng` で作る口（#5569）

上の 1/10 の表と文は、記録した時点のもので書き換えない。名前は仮称。

- 足した口: `FirstPasskeyGrantId::generate(&dyn Rng)`（`crates/core/src/db_contract/first_passkey_grant.rs`。crate 内だけ）。
  全バイトが `Rng` の出力そのもので、接頭辞・連番・時刻・本人由来の値・符号化を入れない（`IDLK-22`）。
  `Rng` の失敗はそのまま返し、値を作らず、自動でやり直さない（`HOST-2`）。公開 API は変えない。
- 長さ 16 バイトは仮の値（Claude の案）で、人の確認待ち。`IDLK-22` は長さを定めていない。
- 秘密値の型にはしない（記録者の読み）。`HOST-2` の期待は生成した値を秘密値の型（`HOST-4`）で持つとするが、
  `IDLK-22` はこの識別子を秘密の値ではないとしているため、後者に合わせた。`Debug` が値を出さないことは変えない。
- 残り: 公開の `new`（保存済みの値の組み立て直しの口）があるので、`NewFirstPasskeyGrant::new` には今も任意の識別子を渡せる。
  呼ぶ側が渡せない形にするのは 4/10（#5571）。本番の呼び出し元はまだ無い。
- 試験は同じファイルの `mod tests` で、偽の乱数による確かめ。組込み先の乱数の質は確かめていない。
  手元の一時的な変異（先頭 1 バイトの固定・`fill` の誤りの無視）で試験が落ちることを見た（変異はコミットしない）。
- 行を満たした・確定にしたとは扱わない（`ACPT-7`）。「判定」は空欄のまま。
