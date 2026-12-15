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
