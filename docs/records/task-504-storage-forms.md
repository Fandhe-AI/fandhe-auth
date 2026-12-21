# TASK-504 1/8: 値の種類ごとの保存の形の一覧

対象は `TASK-504`（#686）の 1/8（#687）で、対象のビヘイビアは `SECR-1`・`SECR-34`。
基準のコードは `origin/main` の `d83a3eeb`。spec は `docs/spec` の pin `6a17f40` を基準とするが、
この表を書いた環境で読めた spec の checkout は pin より古い版だった（`SECR-1`・`SECR-2`・`SECR-4`・`SECR-7`・`SECR-9`・`SECR-34` の期待の文は同じ。pin だけにある追記は未確認）。

## 位置づけ

- 事実の整理である。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。`SECR-1`・`SECR-34` の充足は主張しない（`CG-2`）。規則 1 の確認の記録ではない。
- spec の本文は写さず ID で引く。要求値の正は spec の行で、食い違えば spec を優先する。
- 低エントロピーの値の形は `D-2026-12-18-6` の (3)(a)（HMAC と別に置く鍵）による。人が NIST の原文を読んで確かめた記録ではない。
- `crates/adapter-pg` は試験専用の参照実装で、本番の DB 実装は組込み先が持つ。「今の列」は参照実装の事実で、組込み先への要求ではない。

## 対応表（分母 8）

| # | 値の種類 | 区分 | ハッシュの種類 | 鍵 | 根拠 | 今の列（参照実装） | 実装・試験の TASK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 認証セッションの値 | 128 ビット以上 | 鍵なし SHA-256 | なし | `SECR-1`・`SECR-34` | `auth_sessions.session_id_sha256`（仮置き。下の未決） | `TASK-213` |
| 2 | refresh | 128 ビット以上（不透明な値） | 鍵なし SHA-256 | なし | `SECR-1`・`SECR-34`・`D-2026-10-17-80` | `refresh_sha256`（`token.rs`・`auth_code.rs`） | `TASK-504` の後続の段 |
| 3 | 認可コード | 128 ビット以上 | 鍵なし SHA-256 | なし | `SECR-1`・`SECR-34` | `auth_codes.code_sha256` | `TASK-504` の後続の段 |
| 4 | デバイスコード | 128 ビット以上 | 鍵なし SHA-256 | なし | `SECR-1`・`SECR-7`・`SECR-34` | 無い（`request_id` だけ） | `TASK-508` |
| 5 | 招待トークン | 128 ビット以上 | 鍵なし SHA-256 | なし | `SECR-1`・`SECR-34` | `invitations.secret_sha256`・`reinvitations.secret_sha256`・`registration_attempts.invitation_sha256` | `TASK-504` の後続の段 |
| 6 | 復旧コードの秘密部 | 128 ビット | 鍵なし SHA-256 | なし | `SECR-2`・`SECR-4`・`SECR-34`（`SECR-1` の対象に数えない） | `recovery_code.rs` の `secret_sha256` | `TASK-505` |
| 7 | ユーザーコード | 低エントロピー | HMAC | `SECR-9` の保管先 | `SECR-7`・`SECR-34`・`DGRT-23` | `device_requests.user_code_hmac`（仮置き） | `TASK-508`（一意性は #690） |
| 8 | 確認コード | 低エントロピー | HMAC | `SECR-9` の保管先 | `SECR-34` | 無い | #691 |

## 全行に共通の規則

- 平文・可逆な形の列は 0 件（`SECR-1`）。refresh は署名した JWT にしない（`D-2026-10-17-80`）。
- HMAC の鍵は認証 DB と同じ保存面に入れない（`SECR-9`・`SECR-34`）。保管先の具体の構成は未決で、ここでは固定しない。
- ユーザーコードの HMAC の列には、有効な要求の間の一意性の制約を置く（`DGRT-23`。書き方は DB ごと）。
- 暗号は既存の crate を使い、自前で書かない（`DPOL-4`・`DPOL-47`）。
- 値・ハッシュの実例・鍵は載せない。

## 分母の外の値（追跡先だけ）

client secret（`SECR-8`・`TASK-507`）、署名鍵（`SECR-5`・`TASK-506`）、KEK と DB パスワード（`SECR-6`）、
自社 API Key／PAT（`AMTH-17`・`TASK-766`）、メール・SMS の認証コード（`AMTH-8`・`AMTH-9`・`AUDB-76`）、
外部ログインの進行中の状態（`AUDB-73`・`TASK-793`）、保留の認可要求の鍵（`AUDB-48`・`TASK-609`。`pending_authz.key_sha256`）、
登録の結び付けの値（`registration_attempts.binding_sha256`）。
未分類の値が見つかったら、勝手に分類せず「未分類・人の確認待ち」としてここへ足す。

## 集計

分母 8。鍵なし SHA-256 が 6、HMAC が 2。今の列がある値が 6（#1〜#3・#5〜#7）、無い値が 2（#4・#8）。

## 未決・残り

- セッション値と `SessionId` の関係（`TASK-213`。決める人は利用者）。参照実装は提示値の SHA-256 の 16 進を `SessionId` とし、列にさらにその SHA-256 を置く二重のハッシュで、仮置きである。
- 復旧コードと NIST SP 800-63B-4 の保存の形の関係（`D-2026-12-18-6` の (5)(a)。伺う時期は `TASK-505` の着手前）。
- HMAC の鍵を受ける口が core に無い（範囲が未決。3/8 の #689 に関わる）。（→ 3/8 で用途を絞った口を置いた。下の節）
- `SECR-34` は種類の記録を spec の行の中に求めると読める。この文書では代えられず、spec への反映は利用者の指示を待つ。
- 走査（各種 1,000 件）・変異 M25-1・照会の試験は #691〜#694 で、この段では未実施。

## 2/8（#688）鍵なし SHA-256 の保存の形

- 型は `KeylessSha256Hash`・`HighEntropyKind`（`crates/core/src/keyless_hash.rs`）。名前・置き場は仮称で、core の crate 内に置き、人の確認待ち（`LIB-15`）。
- 対象は #2 refresh・#3 認可コード・#5 招待トークンの 3 種類。#1 セッション値（`TASK-213`）・#4 デバイスコード（`TASK-508`）・#6 復旧コードの秘密部（`TASK-505`）は各 TASK で足す。低エントロピーの値の種類は置かず、HMAC は #689 で別に置く。
- 保存してよい形は値の全体を 1 回 SHA-256 にかけた 32 バイトだけで、参照実装の列（`bytea` 32 バイト）と同じ。生のバイト列から作る口は無い。比較は `subtle` の定数時間（時間差は未計測）。`Debug` は固定の文字列。
- 公開の形と `db_contract`（今は平文の `SecretString` を渡す）への結線、値の長さの下限の検査は未決で、決める人は利用者。この型を置いただけでは `SECR-1`・`SECR-34` を満たしたことにならない。
- 全表のダンプの走査・変異 M25-1 は #692〜#694 で、この段では未実施。

## 3/8（#689）低エントロピーの値の HMAC の保存の形

- 型は `LowEntropyHmac`・`LowEntropyKind`・`LowEntropyMacPort`（`crates/core/src/low_entropy_hmac.rs`）。名前・置き場・口の引数・用途の語は仮称で、core の crate 内に置き、人の確認待ち（`LIB-15`・`D-2026-12-19-6` の (5)(a)。口の一覧の伺いは未了で、自動運転のため仮称で進めた）。
- 対象は #7 ユーザーコード・#8 招待の確認コードの 2 種類。高エントロピーの種類（`HighEntropyKind`）とは型を分けた。メール・SMS のコード（`AMTH-8`・`AMTH-9`）はこの分母の外で結線しない。
- 口は処理（HMAC-SHA-256）だけを頼む形で、鍵を返すメソッドは無い（`D-2026-12-19-6` の (3)(a)）。鍵は型の欄にも返り値にも無い。口が失敗したら `Unavailable` を返し、鍵なしのハッシュ・平文では代替しない。
- 出力は、用途の語と値を u32 BE の長さ前置きで連結した入力の HMAC-SHA-256（32 バイト）で、決定的である（値ごとの salt なし。`DGRT-23` の一意性の制約は #690）。種類ごとに用途の語が違う。
- 範囲外: 鍵の保管先の構成・取得・回転（`TASK-509`・`SECR-9`）、ユーザーコードの正規化（`TASK-508`・`DGRT-17`。渡された値をそのまま MAC にかける）、確認コードの保存と照会の試験（#691）、全表のダンプの走査・変異 M25-1（#692〜#694）、`db_contract` への結線と公開の形（未決）。
- この型を置いただけでは `SECR-34`・`SECR-9` を満たしたことにならない（`ACPT-7`）。

## 更新の仕方

値の種類や列を足す PR が同じ変更で行を直す。`TASK-505` は #6 の行を更新する。値の種類の追加・例外は spec の原文を確かめ、決まっていなければ利用者に伺う。

## TASK-764 2/10（#5633）メール・SMS のコードの保存の形（3/8 の追記。分母 8 は変えない）

- 3/8 の「分母の外で結線しない」を書き換えず、ここに追記する。`LowEntropyKind` に `DeliveredLoginCode`（`AMTH-9`）・`RecoveryConfirmationCode`（`LIFE-63`）を足し、用途の語を 2 つ足した。新しい MAC の型・口・鍵の型は作らず、`LowEntropyMacPort` を使う（`D-2026-12-19-5`・`D-2026-12-19-6` の (3)(a)）。招待の確認コード（#8）は流用していない。
- 保存の形は `StoredCodeDigest`（`crates/core/src/delivered_code.rs`）で、平文の欄を持たず、`Debug` は固定の文字列。口の失敗では `Unavailable` を返し、代替しない。
- 鍵を秘密値の型で扱う条件は、鍵が口の実装の中だけにあり core の型・返り値・誤りに出ない形で読む（Claude の読みで、決定ではない）。
- 範囲外: 提出されたコードとの照合の関数、期限・一度だけの消費、計数、保存の契約、`db_contract` への結線。
- 未決: 列挙子名・型名・用途の語は仮称で人の確認待ち（`LIB-15`）。要求の ID を MAC の入力に入れるかは後の段で扱う。ダイジェストは検索の鍵・一意の鍵にしない。
- `AMTH-9`・`AUDB-76`・`SECR-34`・`SECR-9` を満たしたことにはならない（`ACPT-7`）。

## 4/8（#690）有効な要求の間のユーザーコードの HMAC の一意性（3/8 の追記。分母 8 は変えない）

- 契約: `DeviceRequestStore::insert_unique_user_code`（仮称。互換を保つため安全側の拒否 `Unknown` を返す既定の実装つき。HOST-23）、運び手 `UserCodeHmac`（32 バイト。鍵・平文を持たない）、拒否の種類 `Rejection::Collision`。
  有効とは `Pending`・`Approved` かつ `now_ms < expires_at_ms`（`AUDB-16`）。同じ ID は `AlreadyRegistered` で、衝突と区別する。
- 未決（決める人は利用者）: 名前・置き場（`LIB-15`）、終端・期限切れの要求が持つ HMAC を再び使えるようにするか（契約は縛らない。参照実装は使えるようにする）。
- 参照実装（`adapter-pg`。試験専用）: 列 `user_code_hmac` と、`state IN ('pending','approved')` の部分一意索引。1 つのトランザクションで、期限切れの保持を外す UPDATE と INSERT を流し、違反は索引名で `Collision` に分類する。
- 試験: `user_code_cases`（衝突・同時の競合・異なる HMAC・同じ ID）。偽の実装の合格と変異 4 種の検知は `db-tests/tests/device_request_user_code.rs`（spec に変異 ID は無い）。PostgreSQL は `device_request_contract_pg.rs`（`make it-db`）。
- 対応表 #7 の「今の列」は参照実装の `device_requests.user_code_hmac`（仮置き）。3/8 の `LowEntropyHmac`（用途 `UserCode`）からの結線と本物のユーザーコードの生成は `TASK-508`。
- 範囲外: 衝突後の作り直し・`503`・監査（`TASK-414`）、3 つの鍵の結び付け（`TASK-612`）、確認コードの保存（#691）、全表のダンプの走査（#692〜#694）、鍵の保管（`TASK-509`）。
- `UserCodeHmac` は HMAC の出力だけを運び、値は `fandhe-auth-secret` の `SecretString`（16 進）で持つ（`WebauthnStatePayload` と同じ形）。取り出しは `expose()` の 1 つだけで、`as_bytes()`・公開の欄は無い。秘密値扱いは安全側の暫定で、秘密値の一覧に含めるか、3/8 の `LowEntropyHmac` との統合（置き換え）は `TASK-508` で扱い、人の確認待ち（`SECR-15`・`SECR-31`・`ACPT-7`）。
- 参照実装の schema の進化: `install_device_request_schema` は `ADD COLUMN IF NOT EXISTS` で旧い試験用の表に列を足してから索引を作る。試験専用で、本番の migration は組込み先。
- 既定の実装を置く根拠は、互換を保つ追加にするため（`HOST-23`）。上書き漏れの実装は実行時に `Unknown` で現れるため、契約テストの `user_code_cases` を流して確かめる（`user_code_cases` を流さない実装は検知できない。`grant_suite` への結線・必須の関連型・契約側の走査は未決で、決める人は利用者）
- 許可リスト（`db_contract_classify/contract_side.rs` の `UNSUPPORTED_ALLOWED`）に足した項の承認は未取得（人の確認待ち）。範囲は `insert_unique_user_code` の既定の実装 1 件、見直しの契機は必須の関連型への変更か `DeviceRequestStore` の改版。
- この追加で `DGRT-23`・`SECR-34` を満たしたことにはならない（`ACPT-7`・`CG-2`）。
