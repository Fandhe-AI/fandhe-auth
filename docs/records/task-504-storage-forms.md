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
| 6 | 復旧コードの秘密部 | 128 ビット | 鍵なし SHA-256 | なし | `SECR-2`・`SECR-4`・`SECR-34`・`D-2026-12-19-5` の (3)(a)（`SECR-1` の対象に数えない） | `recovery_codes.secret_sha256`（`recovery_code.rs`。参照実装） | `TASK-505`（#737〜#742） |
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
  （→ `D-2026-12-19-5` で今の形のまま進める利用者の決定が記録された。人が NIST の原文を確かめた記録ではなく、同 (5)(a) は残る。）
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

- 契約: `DeviceRequestStore::insert_unique_user_code`（仮称。必須のメソッドで既定の実装は置かない。HOST-23）、運び手 `UserCodeHmac`（32 バイト。鍵・平文を持たない）、拒否の種類 `Rejection::Collision`。
  有効とは `Pending`・`Approved` かつ `now_ms < expires_at_ms`（`AUDB-16`）。同じ ID は `AlreadyRegistered` で、衝突と区別する。
- 未決（決める人は利用者）: 名前・置き場（`LIB-15`）、終端・期限切れの要求が持つ HMAC を再び使えるようにするか（契約は縛らない。参照実装は使えるようにする）。
- 参照実装（`adapter-pg`。試験専用）: 列 `user_code_hmac` と、`state IN ('pending','approved')` の部分一意索引。1 つのトランザクションで、期限切れの保持を外す UPDATE と INSERT を流し、違反は索引名で `Collision` に分類する。
- 試験: `user_code_cases`（衝突・同時の競合・異なる HMAC・同じ ID）。偽の実装の合格と変異 4 種の検知は `db-tests/tests/device_request_user_code.rs`（spec に変異 ID は無い）。PostgreSQL は `device_request_contract_pg.rs`（`make it-db`）。
- 対応表 #7 の「今の列」は参照実装の `device_requests.user_code_hmac`（仮置き）。3/8 の `LowEntropyHmac`（用途 `UserCode`）からの結線と本物のユーザーコードの生成は `TASK-508`。
- 範囲外: 衝突後の作り直し・`503`・監査（`TASK-414`）、3 つの鍵の結び付け（`TASK-612`）、確認コードの保存（#691）、全表のダンプの走査（#692〜#694）、鍵の保管（`TASK-509`）。
- `UserCodeHmac` は HMAC の出力だけを運び、値は `fandhe-auth-secret` の `SecretString`（16 進）で持つ（`WebauthnStatePayload` と同じ形）。取り出しは `expose()` の 1 つだけで、`as_bytes()`・公開の欄は無い。秘密値扱いは安全側の暫定で、秘密値の一覧に含めるか、3/8 の `LowEntropyHmac` との統合（置き換え）は `TASK-508` で扱い、人の確認待ち（`SECR-15`・`SECR-31`・`ACPT-7`）。
- 参照実装の schema の進化: `install_device_request_schema` は `ADD COLUMN IF NOT EXISTS` で旧い試験用の表に列を足してから索引を作る。試験専用で、本番の migration は組込み先。
- 既定の実装は置かない（権限を緩めない・契約側の走査 C2 の許可リストを広げない。HOST-23・AUDB-6）。上書き漏れはコンパイルで止まるため、破壊的変更として印を付けた。
- この追加で `DGRT-23`・`SECR-34` を満たしたことにはならない（`ACPT-7`・`CG-2`）。
- 2026-12-21 の追記（#7318。上の文は記録した時点のもので、書き換えない）: `start_device_request` の doc に、ユーザーコードの保存には `insert_unique_user_code` を使うことと、この口が HMAC の一意性を検査しないことを明記した。保存を 1 本にまとめるかは未決で、決める人は利用者（まとめると互換を壊す変更になる）。doc で明記する道は Claude の案で、決定ではない。版は上げていない。試験の `block_on` には poll の上限を設け、完了しない実装は失敗として表に出る（`AUDB-6`）。

## 5/8（#691）確認コードの保存と照会の試験（分母 8 は変えない）

- 置き場: `crates/core/src/low_entropy_hmac/tests/confirmation_store.rs`（core の crate 内の試験だけ。公開 API・契約・参照実装は変えない）。
- 照会の模型は試験の中のメモリの表で、記録を ID（秘密でない連番）で引いてから `matches_stored`（定数時間）で比べる。ダイジェストは検索の鍵にも一意の鍵にもしない（同じコードの 2 件が両方通ることを試験した。一意性の制約はユーザーコードだけ。`DGRT-23`）。
- 確かめたこと: 正しいコードの一致、誤り・1 文字違い・別の種類（`UserCode`）・別の鍵の不一致（成功 0 件）、無い ID は `NotFound`、口の失敗は `Unavailable` で行を足さず一致にもしない、保存した状態に生・16 進（大小）・base64（標準の有無・URL 安全）・鍵の一致 0 件。
- 代わりの値は `LIFE-16` の 20 文字の集合で 8 文字。本物の生成は `TASK-413`、正規化は `TASK-508`。
- 表 #8 の「今の列: 無い」は変わらず、#692 の全表のダンプに確認コードの列は入らない。
- 範囲外: 保存の契約・参照実装の列と本物の発行・検証（`TASK-251`）、試行の制限（`THRT-26`）、鍵の保管（`TASK-509`）、公開の形（`LIB-15`）。
- `SECR-34` を満たしたことにはならない（`ACPT-7`・`CG-2`）。

## 6/8（#692）全表のダンプと発行値（分母 8 は変えない）

- ダンプの口（仮称 `DumpHandle`・`DumpError`。`it-harness`。名前と置き場は人の確認待ち。`LIB-15`）: 起動前に `Database::dump_handle()` で取り、起動後に `plain_dump()` でコンテナの中の `pg_dump --format=plain` を流す。パスワードは子プロセスの環境変数だけで argv に載せない（`SECR-6`）。出力はメモリのバイト列だけでファイルに書かず、誤りは理由の種類だけを持つ。圧縮形式は作らない。`TASK-510` の #1395（DB 全体の出力の取り出し）から再利用できる形にしたが、#1395 は閉じない。
- 試験: `crates/adapter-pg/tests/storage_dump_pg.rs`（`make it-db`）。駆動は `tests/common/storage_dump.rs` で、種類ごとに 1,000 件を発行して群に分け（使用・消費・失効・期限切れ・手つかず）、期限切れは操作の `now_ms` を期限より後にして起こす（`AUDB-16`）。回転・交換で生まれる refresh も登録する（refresh は 1,000 件を超える）。refresh の駆動は契約の trait で受け、変異の store に差し替えられる（#694）。
- 対象の種類: セッション値・refresh・認可コード・招待・ユーザーコード（生のコード）と、そのコードの HMAC の試験用の鍵 1 件。確かめること: 種類ごとの登録が 1,000 件以上・状態ごとの操作と行が 0 でない・ダンプの表の集合がカタログと一致・陽性対照（期待のハッシュがダンプに入る）。
- 範囲外と追跡先: デバイスコード（`TASK-508`）・確認コード（参照実装に列が無くダンプに入らない）・復旧コード（`TASK-505`）・再招待（本人の準備が要るため入れていない）。登録の結び付けの値（`registration_attempts.binding_sha256`）は分類が未決で登録しない（未分類・人の確認待ち）。派生の `SessionId` は発行値ではないので登録しない（二重のハッシュは `TASK-213`）。
- 値の走査（値・base64 の標準と URL 安全・16 進）と一致 0 件の判定は #693、refresh を平文で持つ変異 M25-1 は 8/8（#694）。値・ハッシュの実例・鍵はここに載せない。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-1`・`SECR-34` を満たしたことにはならない（`ACPT-7`・`CG-2`）。

## 7/8（#693）全表のダンプの走査（分母 8 は変えない）

- 置き場: `crates/adapter-pg/tests/storage_dump_pg.rs` の (e) と、補助 `scan_dump`（`tests/common/storage_dump.rs`）。`make it-db` で流す（`#[ignore]`。CI の外）。`scan_dump` は登録簿とダンプを受けるので、#694 から変異の store で流した結果にも使える。
- 走査: `it-harness` の `checked_scan` に、登録簿の全ての値の針（生・base64 標準・base64url・16 進の大小と、復号・ずらし・10 進の細目、JWT の形）を `DbDump` の面として掛ける。検出力の対照（`builtin_control`）を通すので、対照の無い 0 件は合格にしない。
- 確かめること: 対照の合格・各形の一致 0 件・細目と JWT の一致 0 件・検査不能 0 件・針の数が 0 でない・面を全バイト走査・終了コード 0。
- `skipped_variants` は条件にしない。ユーザーコードは base64 としても読めて短い値に復号されるため、件数が出るのは正しい（報告だけで終了コードに入らない）。
- 出力は `summary()`（件数と固定の語）だけで、失敗の文言も同じ。値・針・ダンプの本文は出さない（`SECR-23`）。値を漏らさない出力の陽性は `secret_scan_builtin.rs` の `summary_does_not_leak_values_on_match` を根拠にする。
- 範囲外と追跡先: 変異 M25-1（#694）、デバイスコード（`TASK-508`）、確認コード（列が無い）、復旧コード（`TASK-505`）、`registration_attempts.binding_sha256`（分類は人の確認待ち）。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-1`・`SECR-34` を満たしたことにはならない（`ACPT-7`・`CG-2`）。

## 8/8（#694）refresh を平文で保存する変異 M25-1 の検知（分母 8 は変えない）

- 置き場: `crates/adapter-pg/tests/storage_dump_m25_1_pg.rs`（`make it-db`。`#[ignore]`）。Docker を使わない判定の試験 `reading_detects_only_plain_refresh` は CI の `make test` で流れる。駆動は 6/8 の `run_with`（`tests/common/storage_dump.rs`）で、refresh の store だけ変異に差し替える。
- 変異の形（Claude の選択で、決定ではない）: PoC の M25-1 は鍵の列に平文を入れる形だが、参照実装の `refresh_sha256` は 32 バイトの CHECK が付き、試験の値は弾かれる。走査でなく制約が落とす見かけの検知になるので、専用の DB にだけ平文を書く `text` 列を足す形にした。変異は試験の中の store に閉じ、cargo feature・環境変数・引数の切り替えは作らない（DPOL-30〜32）。
- 確かめたこと: 変異の DB のダンプで refresh の種類だけに一致が出て（他の種類は 0 件）、対照が通り検査不能 0 件・終了コード 1。変異の DB では refresh_tokens の文字列の列が 1 件、対照（7/8）では 0 件。
- refresh が不透明な値で JWT でないこと（`D-2026-10-17-80`）: 平文が見える変異のダンプでも、駆動の refresh の JWT の形は 0 件。同じ DB に実行時に組んだ JWT の形を入れると 1 件以上数えられ、0 件が検出器の不調でないことを示す（`AAUD-31` と同じ考え方）。
- 範囲外と追跡先: refresh の発行の実装がまだ無く、その値が不透明であることは発行の TASK で確かめる。署名鍵の M25-2（`TASK-506`）、復旧コードの M4-2（`TASK-505`）、デバイスコード（`TASK-508`）、`fandhe-db` での実測（`CG-7`）、`registration_attempts.binding_sha256` の分類（人の確認待ち）。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-1`・`SECR-34` を満たしたことにはならない（`ACPT-7`・`CG-2`）。親 #686 を閉じるか、成果物が spec とそろうかの判定は人が行う。値・ハッシュの実例は載せない。

## TASK-505 1/6（#737）復旧コードの保存の列の形（分母 8 は変えない）

- 列の形は既存（`recovery_codes`: `code_id`・`principal_id`・`secret_sha256`〔32 バイトの CHECK〕・`consumed`・`revoked`）のまま。形は spec の `D-2026-12-19-5` の (3)(a)（128 ビット・鍵なしの SHA-256・salt なし）による。人が NIST の原文を確かめた記録ではなく、同 (5)(a) の差が残る。salt・HMAC・argon2 は足していない。
- 足したもの: `HighEntropyKind::RecoveryCodeSecret`（名前は仮称で人の確認待ち。`LIB-15`）と、秘密部だけの SHA-256 であることの単体試験。契約の発行の経路（`reissue_recovery_codes`）で 8 本が 8 行になり、秘密部が 32 バイトの SHA-256 だけで、文字列・直列化の型の列が 0 件であることの `make it-db` の試験（`recovery_code_pg.rs`）。
- 範囲外と追跡先: 対応表の #6 の行の更新は #738、ダンプの走査は #740、変異 M4-2 は #741、client secret は #742。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を確定にしない（`ACPT-7`・`CG-2`）。

## TASK-213 2/8（#760）セッション値の保存の形（分母 8 は変えない）

- 足したもの: `HighEntropyKind::Session`（名前は仮称で人の確認待ち。`LIB-15`）と、crate 内の `session_value`（`issue_session_value`・`session_value_hash`・`IssuedSessionValue`）。対応表の #1 の行は書き換えない。
- 保存の形は値の全体の SHA-256 の 32 バイトで、`SessionValueHash` に移す（`SECR-1`・`SECR-34`）。発行も提示の照会も同じ `session_value_hash` を通す。平文は発行の戻り値から 1 回だけ move で渡す。乱数が失敗したら値もハッシュも作らない（`HOST-2`）。
- 長さは 32 バイト（256 ビット）で、仮の値。spec が定めるのは 128 ビット以上までで、決める人は利用者（`ACPT-7`）。const assert で 128 ビットを下回らないことだけ縛る。
- 未決: 長さ・`SessionId` と系譜 ID との関係・ハッシュ化の置き場（`SESS-2` の追記は本体、`PresentedSession` の doc は実装側）・`SessionValueHash::new` が公開で任意のバイト列から作れること（口を狭めるのは公開 API の変更で、#761・#762 の設計と人の確認に回す）。
- 範囲外と追跡先: 作成・保存の操作と `SessionStore` は #761、照会は #762、全表のダンプ走査は #765・#766。
- この合格は単体試験での確かめで、`SESS-2`・`SECR-1`・`SECR-34` を満たしたことにはならない（`ACPT-7`・`CG-2`）。

## TASK-505 2/6（#738）ハッシュの種類の一覧への記載（分母 8 は変えない）

- 対応表の #6 の行を、「更新の仕方」が `TASK-505` に割り当てた更新として直した。区分（128 ビット）・ハッシュの種類（鍵なし SHA-256）・鍵（なし）は変えず、分母 8 と集計（鍵なし SHA-256 が 6、HMAC が 2、今の列がある値が 6）も変わらない。
- core の種類は `HighEntropyKind::RecoveryCodeSecret`（仮称。`LIB-15`）。
- 「argon2・鍵付きの列が 0 件」の範囲は `recovery_codes` に限る。client secret の argon2id（`TASK-507`・#742）と #7 の `user_code_hmac` は別の行で、repo 全体の 0 件ではない。
- 確かめの置き場: 列の集合が許可の集合（`code_id`・`principal_id`・`secret_sha256`・`consumed`・`revoked`）と完全一致し、秘密部の列が 32 バイトの bytea 1 つだけであることの単体試験と、入力が秘密部のバイト列だけであることの単体試験（`recovery_code.rs`。CI の `make test`）。PG の `information_schema` の列の集合の完全一致（`recovery_code_pg.rs`。`make it-db`。CI の外）。
- 範囲外と追跡先: 復旧の試験（#739）、ダンプの走査（#740）、変異 M4-2（#741）、client secret（#742）。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を満たした・確定にしたことにはならない（`ACPT-7`・`CG-2`）。

## TASK-505 3/6（#739）復旧の試験と SHA-256 の保存（分母 8 は変えない）

- 置き場: `crates/adapter-pg/tests/recovery_sha256_pg.rs`（`#[ignore]`。CI の外）。契約の発行（`reissue_recovery_codes`）→ 照合 → 開始 → 完了と再発行 → 再開始を 1 つの DB で続け、各段の保存が鍵なしの SHA-256（32 バイト）で 1 コード 1 行、どの列にも平文が無いことを確かめる。期待値は Rust 側（`ring`）で計算する。
- 対照: 誤った秘密部・別の本人は同じ拒否で、行は未消費のまま。失効した旧いコードも拒否。
- 流した試験（実行日 2026-12-21、対象の 5 ファイルを `cargo test -p fandhe-auth-adapter-pg --test <名前> -- --ignored` で流し、全て passed・failed 0）: 新規の `recovery_sha256_pg`、既存の `recovery_code_pg`・`recovery_code_contract_pg`・`recovery_flow_pg`・`recovery_flow_contract_pg`。`make it-db` 全体は時間内に終わらず未検証。
- 範囲外と追跡先: 確認コードを含む流れは `TASK-257`、ダンプの走査は #740、変異 M4-2 は #741、client secret は #742、NIST の原文の確かめは `D-2026-12-19-5` の (5)(a)。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を満たした・確定にしたことにはならない（`ACPT-7`・`CG-2`）。

## TASK-505 4/6（#740）全表のダンプの復旧コードでの走査（分母 8 は変えない）

- 置き場: 駆動は `crates/adapter-pg/tests/common/storage_dump_recovery.rs`、確認は `storage_dump_pg.rs` の (f)（`#[ignore]`。CI の外）。本人 100 人に 8 本（800 本）を契約の発行の口で入れ、25 人ずつの群で 消費（照合・再提示の拒否を含む）・失効・再発行（+200 本）・手つかず に分ける。合計 1,000 本で、1 本につき秘密部と全体の 2 件、針は 2,000 件。
- 「全体」は試験専用の仮の形（識別部の 16 進 + `.` + 秘密部）で、発行・表示の形は未決（人の確認待ち。発行・表示の TASK で決める）。識別部は `code_id` として正当にダンプへ入るので、単独では針にしない。
- 確かめたこと: 針が 2,000 件、行が 1,000 行、消費済み・失効のみ・未使用の行と記録の行がある、ダンプの表に復旧の 2 表が入る、`RecoveryCode` の一致が 0 件（既存の全形の 0 件・対照・検査不能 0 件に加えて）、`recovery_codes` に文字列・直列化の列が 0 件、手つかずの 1 本の SHA-256（bytea の 16 進）がダンプに入る（空振りの防止）。Docker なしの `#[test]` で、秘密部・全体・base64url の検出と、SHA-256 の 16 進と識別部だけでは検出しないことを確かめる（CI の `make test`）。
- 流した試験（2026-12-21）: `storage_dump_pg`・`storage_dump_m25_1_pg` を `-- --ignored` で流し、どちらも passed・failed 0（M25-1 の判定は変わらない）。出力は件数と固定の語だけ。
- 範囲外と追跡先: 変異 M4-2 は #741、client secret は #742、確認コードを含む流れは `TASK-257`、NIST の原文の確かめは `D-2026-12-19-5` の (5)(a)。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を満たした・確定にしたことにはならない（`ACPT-7`・`CG-2`）。
