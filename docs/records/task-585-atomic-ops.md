# TASK-585 4/4: ADB-1〜26 の原子的な操作の形の一覧

対象は `TASK-585`（#700）の 4/4（#704）で、対象のビヘイビアは `AUDB-2`。
基準の spec は `docs/spec` の pin `9d9f12c`。

## 位置づけ

- この文書は設計の段の整理である。判定・確定への変更は人が行う（`ACPT-7`）。`AUDB-2` の充足・確定は主張しない。
- 今は core の契約 trait（`crates/core/src/db_contract/`）のうち、メソッドがあるのは `CredentialStore::register_credential`（`TASK-587` の 1/4）だけで、ほかの 13 trait にはメソッドが無い。`crates/db-tests` の契約テストの表も空である。
  0 件の表を充足の根拠にしない（`AUDB-6`）。
- 根拠は、各 trait の doc の「原子的な単位」と、PoC-1〔実機〕（旧構成・PostgreSQL の範囲。ADB-1〜26 を契約の操作として書き、変異 38/38 を検知。ADB-19 は台帳を足す是正の後に成立）である。
  新しい構成での実測ではなく、確定の範囲は PoC-1 の範囲のまま広げない。
- 新しい構成での確かめは、各領域の TASK（操作を足すときにこの表の行を実際の操作の名前へ直す）と `TASK-627`（全変異の検知）が持つ。
- trait の名前は core の仮称（人の確認待ち）で、操作の名前は `CredentialStore::register_credential` だけが入っている。ほかは未定で、表の「形」の括弧書きは操作の名前ではない。
- 形は自分の言葉で短く書き、spec の本文・他所有者の値は写さず ID で引く。置き場が移る予定の行（`D-2026-12-03-20`）も今の行として引く。

## 操作の形の区分

- A: 1 文の条件付き更新（または一意の条件つきの 1 文の書き込み）
- B: 1 つのトランザクション（複数の書き込みを全部残すか全部無かったことにする）
- C: 契約の書き込みの操作を足さない項目。ほかの ADB の操作に掛かる性質、別の行の規則、または組込み先の構成で扱う

「変異と Shape」の列は、固定した変異の番号（`02-poc-plan.md` の一覧。中身は写さず、変えない）と、枠（`crates/db-tests/tests/mutation/`）の 2 形のうち当てはまるものである。
対応は書き手の読みで、人が確かめる。当てはまらないものは「―」。

## 一覧

| ADB | 領域の trait（仮称） | 形 | 引く行 | 実装する TASK | 変異と Shape | 分割が避けられなかった |
| --- | --- | --- | --- | --- | --- | --- |
| ADB-1 | `CredentialStore` | A（登録は 1 操作 `register_credential`。一意の違反を「登録済み」に写す） | `AUDB-8` | `TASK-587` | M1-1 / `SplitReadThenWrite` | 0 |
| ADB-2 | `WebauthnStateStore` | A（期限の判定を含む 1 文の消費） | `AUDB-9` | `TASK-588` | M2-1・M2-2 / `SplitReadThenWrite` | 0 |
| ADB-3 | `AuthCodeStore`・`TokenStore` | B（交換はセッションの有効性の条件を含む 1 操作。再提示では系列の失効を同じ単位で行う） | `AUDB-10`・`AUDB-11` | `TASK-589` | M3-1〜M3-3 / ― | 0 |
| ADB-4 | `RecoveryCodeStore` | A（照合は呼び出し側。消費は条件付きの 1 操作） | `AUDB-12` | `TASK-590` | M4-1・M4-2 / ― | 0 |
| ADB-5 | `DeviceRequestStore` | A（遷移ごとに 1 操作） | `AUDB-13` | `TASK-591` | M5-1 / ― | 0 |
| ADB-6 | `InvitationStore::redeem_invitation`（仮称。人の確認待ち） | B（招待の消費・本人の作成・最初の credential の登録） | `AUDB-14` | `TASK-592` | M6-1 / `SeparateAutocommit` | 0 |
| ADB-7 | ―（ADB-2〜6 の消費に掛かる性質） | C（DB の条件が守る。プロセス内の排他に頼らない） | `AUDB-15` | `TASK-593` | M7-1 / ― | 0 |
| ADB-8 | ―（期限は呼び出し元が渡す時刻で判定） | C（操作の引数の規約） | `AUDB-16` | `TASK-593` | M8-1 / ― | 0 |
| ADB-9 | `TokenStore::rotate_refresh`（仮称。人の確認待ち） | B（旧いものの消費と新しいものの発行） | `AUDB-17` | `TASK-594` | M9-1 / `SeparateAutocommit` | 0 |
| ADB-10 | `TokenStore::rotate_refresh`（仮称。人の確認待ち）・`RevocationStore` | B（系列の失効と失効の記録） | `AUDB-18` | `TASK-594` | M10-1 / ― | 0 |
| ADB-11 | `TokenStore` | A（ADB-9 の条件付きの消費。負けた側は再利用として ADB-10 へ） | `AUDB-19` | `TASK-595` | M11-1 / `SplitReadThenWrite` | 0 |
| ADB-12 | `SessionStore` | A（延長は未失効のときだけの条件付き更新。失効も 1 更新） | `AUDB-21` | `TASK-598` | M12-1 / ―（読んだ行の全体を書き戻す形で、`SplitReadThenWrite` に近い） | 0 |
| ADB-13 | `RevocationStore` | B（失効の確定と通知の記録） | `AUDB-62` | `TASK-602` | M13-1 / `SeparateAutocommit` | 0 |
| ADB-14 | `RevocationStore` | A（貸出の期限つきの取り出し。完了も 1 操作） | `AUDB-22` | `TASK-599` | M14-1・M14-2 / ― | 0 |
| ADB-15 | `IssuanceStore` | A（要求 ID の一意つきの発行は 1 操作 `issue_with_request_id`。再試行の前の照会は読み取りだけの操作 `issuance_exists`（仮称）） | `AUDB-28` | `TASK-604` | M15-1 / ― | 0 |
| ADB-16 | ―（再試行はトランザクションの最初から。実行は組込み先） | C（契約の誤りの型は `TASK-586`。分類と上限は `TASK-605`） | `AUDB-29` | `TASK-605` | M16-1 / ― | 0 |
| ADB-17 | `SigningKeyStore` | A（登録は 1 操作。切替も方式ごとに 1 操作） | `AUDB-24` | `TASK-600` | M17-1・M17-2 / ― | 0 |
| ADB-18 | ―（復元の後の手順。台帳への追記は 1 操作） | C（台帳の操作は `AUDB-68`） | `ORST-18`・`AUDB-68` | `TASK-566`・`TASK-616`・`TASK-617` | M18-1 / ― | 0 |
| ADB-19 | ―（同上。削除した credential の墓標を台帳に持つ） | C（同上） | `ORST-18`・`AUDB-68` | `TASK-566`・`TASK-616`・`TASK-617` | M19-1 / ― | 0 |
| ADB-20 | ―（migration） | C（`AUDP-23` は `db-deployment.md` の移管の行で、実行は組込み先） | `AUDP-23`（移管済み） | ― | M20-1〜M20-3 / ― | 0 |
| ADB-21 | ―（型の往復。プール・TLS は組込み先） | C（時刻・型の規約は `AUDB-36`。接続まわりは移管済みで実行は組込み先） | `AUDB-36` | `TASK-593` | M21-1〜M21-3 / ― | 0 |
| ADB-22 | `AuditStore` | A（追記は 1 操作 `append_audit_entry`〔TASK-611 1/4〕。更新・削除の権限の分離は組込み先） | `AUDB-50` | `TASK-611` | M22-1・M22-2 / ― | 0 |
| ADB-23 | `AuditStore` | A（失敗の監査は 1 操作の追記。業務の巻き戻しの後に別の単位で書く） | `AUDB-26` | `TASK-601` | M23-1 / ― | 0 |
| ADB-24 | `RateLimitStore`（置き場が組込み先へ移る予定。今の行として引く） | A（計数を読まない 1 文の加算） | `AUDB-27` | `TASK-603` | M24-1 / `SplitReadThenWrite` | 0 |
| ADB-25 | ―（秘密値は呼び出し側でハッシュにしてから書く） | C（保存の形の規則） | `SECR-1`・`SECR-5` | `TASK-504`・`TASK-506` | M25-1・M25-2 / ― | 0 |
| ADB-26 | ―（スキーマに console の表を持たない） | C（静的な走査の規則） | `SESS-41` | `TASK-239` | M26-1 / ― | 0 |

## 集計

- 分母は 26（行を落としていない）。A は 12 件（ADB-1・2・4・5・11・12・14・15・17・22・23・24）、B は 5 件（ADB-3・6・9・10・13）、C は 9 件（ADB-7・8・16・18・19・20・21・25・26）で、合計 26。
- 非原子的な小さな更新への分割が避けられなかった件数は 0。根拠は、各行の形、PoC-1〔実機〕の結果、core の各 trait の doc の「原子的な単位」（上の表と食い違いは無い）。
- 汎用の DB 抽象 0 の確かめは数え直さない。`scripts/check-db-contract.sh` の群 B（`make db-contract`・`make check`）と `crates/core/tests/db_contract_write_ops.rs` の機械の走査を引く。
- 読み違えやすい点:
  - ADB-23: 監査を業務と別の単位で書くのは契約が求める形で、分割の失敗ではない。追記そのものは 1 操作（`AUDB-26`）。
  - ADB-4: 照合してから消費するが、消費は条件付きの 1 操作で、読んでから無条件に書く形ではない。
  - ADB-15: 再試行の前の照会は読み取りだけで、書き込みを割っていない。
  - C の 9 件は書き込みの操作を足さないので、分割の数え方の対象にならない。理由は表のとおり。

## 限界と申し送り

- 各 trait にメソッドが入った後は、各領域の TASK がこの表の行を実際の操作の名前に直す。区分の読みと Shape との対応の読みは、人が確かめる。
- 〔実機〕の旧構成の結果を新構成の実測と読まない（`ACPT-7`）。AI の確認の合格を安全の確定と扱わない（`CG-2`）。
- 枠の公開の形は `TASK-718`、全変異の検知は `TASK-627` が持つ。
