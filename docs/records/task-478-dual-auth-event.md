# TASK-478 二重記録（認証イベント ID）

対象: `AAUD-4`（検討中のまま）。関連: `CLM-31`・`AAUD-2`・`AAUD-42`。
判定・値の決定・確定への変更は人が行う（ACPT-7）。名前はすべて仮称。基準は spec の pin `287e549`。

## 1/4 項目の設計（#1362）

足したもの（`crates/core/src/db_contract/audit.rs`。追加だけで、既存の公開 API は変えない）:

| 型 | 役割 |
| --- | --- |
| `AuditSectorAuthnEventId` | 発行した sector ごとの認証イベントの値。空は作れず、`Debug` は値を出さない（SECR-23） |
| `AuditAuthnEventPair` | 内部の `AuditAuthnEventId` と sector ごとの値の対。両方を必須の引数で作る |

- 両方を必須にし `Option` にしない。sector に属さないクライアントにも、そのクライアント単位の値がある（CLM-31 の (2)）。
- sector ごとの値は不透明なバイト列で受け、導出は持たない。導出は CLM-31 を実装する側の担当で、core に暗号を書かない（DPOL-47・LIB-21）。
- 項目名は `internal`・`sector` と型名だけで、クレーム名（TASK-14 で決まる文字列）を語に使わない。2/4 で足す保存の列名も同じ規則に従う。
  `Debug` の全体の形を試験で固定している。
- 内部の値を外へ出す口は足さない（AAUD-42）。

## 2/4 以降でする作業

- `AuditIssuance` の認証イベント ID の欄を対の型にする（公開 API の破壊的変更。`!` が要る）。
- 発行・更新の書き込み（`audit_writer`）・`adapter-pg` の列と CHECK・`db-tests` の契約の期待と fake・`replay` を合わせる。
- 外へ返す応答に含めないこと（AAUD-42）は 4/4・TASK-493。

## 人に伺う点（決めていない）

- バイト列の長さの上限・値の範囲。
- sector の識別子そのものを記録に持たせるか（今はクライアント ID から引ける前提）。
- `scripts/check-audit-ids.sh` の内部 ID の集合に、内部の認証イベント ID の型を入れるか（4/4・TASK-493）。

## 2/4 発行の記録への組み込み（#1363）

- `AuditIssuance` の第 3 項を `AuditAuthnEventPair` に替えた（公開 API の破壊的変更）。内部の値だけの発行の記録は型の上で作れず、`compile_fail` の doctest で固定した。
- 参照実装（`adapter-pg`）の列は `issuance_auth_event_internal`・`issuance_auth_event_sector` の 2 列。発行の 4 列が揃って NULL か揃って非 NULL かを CHECK で縛る。値は `$n` のパラメータだけで渡す。
- 契約テストの値は内部 `[0x30, n]`・sector `[0x40, n]` と別にし、fake の変異 `SwapsAuthEvent`（入れ替え）で取り違えを検知する。`replay` は 130 件の発行で、両方の値が揃い同じバイト列の組が 0 件であることを確かめる。値は試験の値で、導出ではない。
- 〔モック〕・参照実装での確認で、`AAUD-4` を確定にしない（ACPT-7）。
- 残り: 2 種類のクライアントの筋書き（3/4）、応答の走査（4/4・TASK-493）、`CLM-31` の (1)〜(3) の導出と単位、長さの上限（人に伺う点のまま）。

## 3/4 2 種類のクライアントでの確認（#1364）

- 筋書き: C1・C2 は自社 RP 用の sector のラベルで sector ごとの値を共有し、C3 は sector 外で自分の値を持つ。認証 2 回 × 各クライアント 2 回 = 12 件。値は試験の値で導出ではない。
- クライアントの種類はラベルで、`client_registry` とは結んでいない。
- 置き場: core の筋書き（`audit_writer/sector_kinds.rs`）、`db-tests` の `AAUD-4/sector-kinds`（`sector_kinds_cases`。既存の `append_cases` の期待は変えない）、fake の変異 `RejectsRepeatedSector`、PG 参照実装の `#[ignore]` の試験。
- `RejectsRepeatedSector`（sector ごとの値の重複を拒む形）は、値が全部違う既存のケースが見逃し、新しいケースだけが見つける。
- 〔モック〕・参照実装での確認で、`AAUD-4` を確定にしない（ACPT-7）。内部の値の単位と `CLM-31` の (1)〜(3) は確かめていない。
- 残り: 4/4（#1365・`TASK-493`）と、人に伺う点（上のまま）。

## 4/4 応答に含めないことの確認（#1365）

- 基準: `origin/main` の `2a032388`。
- 穴: `scripts/check-audit-ids.sh` の内部 ID の型の集合 T は `PrincipalId`・`AuditActor`・`AuditTarget` と名前の形だけで、`AuditAuthnEventId` は当たらない。この型は `audit_bytes_id!` マクロが作るので、定義の閉包でも拾えず、0 件に中身が無かった。
- 直し: T の基本の名前に `AuditAuthnEventId` を固定で足した（awk の 2 か所）。T は 27 名から 31 名になり、閉包で `AuditAuthnEventPair`・`AuditIssuance`・`Want` が増えた。`AuditSectorAuthnEventId` は AAUD-42 が外へ出す形に含めてよい値なので T に入れない。番兵（R0）に、マクロの引数の行 `AuditAuthnEventId` を足し、型の名前の変更で黙って合格しないようにした。
- 実際の木での結果: 終了コード 0。R1a〜R3d はすべて 0、`scan errors: 0`。試験専用メンバーの参考の件数は変わらない。一時的に `crates/client` へ `AuditAuthnEventId` を返す公開関数を足すと R1a=1・終了コード 1 になり、戻すと 0 に戻ることを確かめた。
- 試験: 走査の自己試験に、型を直接返す形・対の型を返す形（閉包。R1a=1）と、sector の値だけを返す形（0）を足した。`scripts/hooks/test-hooks-19.sh` に N11〜N13 と C1b（新しい番兵の欠けは検査不能 2）を足した。既存の期待は変えていない。
- TASK-493 へ結ぶ点: `TASK-493` は移管で、本体の不変条件は `AAUD-42`。本体は照会・エクスポートの口と外へ出す形（仮称 `AuditRecordView`）を持たない。本体の側の数えは `TASK-785` の走査（`make audit-ids`。`make check` に入る）で行い、T に内部の認証イベント ID の型を入れた。外へ出す形か照会の口が足されたときは R1c・R2・R3 が検出する。応答に載せる識別子の制限の実行は組込み先の担当として残る。
- 人に伺う点: T に `AuditAuthnEventId` を入れたのは安全側（厳しい側）の Claude の案で、外すかの判定は人が行う。ほかの 1/4 の節の点（長さの上限・値の範囲、sector の識別子を記録に持たせるか）は今のまま。
- 限界: マクロが作る `as_bytes` などの口は走査に見えない。他の sector の値と秘密値の取り違えは範囲外。0 件は「対象が無い」ことを含み、満たしたことの証明ではない。発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。`AAUD-4`・`AAUD-42` は検討中のままで確定にしない（ACPT-7）。
