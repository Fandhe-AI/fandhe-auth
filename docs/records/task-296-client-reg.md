# TASK-296 登録済みクライアントの登録の項目の記録

`TASK-296`（親 Issue #417。MS-2）の記録の置き場。対象のビヘイビアは `OCL-1`・`OCL-3`・`OCL-5`。
1/8（Issue #418）の節を埋め、2/8〜8/8 は見出しだけ置く。

この文書は設計の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`OCL-1`・`OCL-3`・`OCL-5` のステータスは検討中のまま変えない。spec の本文は転記せず、ID で引く。

- 2026-12-05 追記: 項目名 `host_facing` を `first_party_rp` に替えた（spec の語に合わせた。利用者の回答）。基準の spec の pin は記録時のまま。2026-12-09 に、この追記の文を含め、記録中の項目名を中立の名前（`host_facing`）へ置き換え、ファイル名を短くした。結果・判定・数値は変えていない。
- 基準: `docs/spec` の pin は `5f97f38cddf6e3d4e813ec2a416243968e53294c`（`git ls-tree origin/main docs/spec` の値）。

## 1/8 登録の項目の一覧（#418）

### 目的と分担

- 分担は `D-2026-10-30-1`。登録は本体が読み取り専用の契約（仮称 `ClientRegistry`。TASK-297 系）で受け取る。
  検査は本体の検査関数（仮称 `AuthConfig::validate`）が持ち、起動時の呼び出しは組込み先の担当。
- 型は `crates/core/src/client_registry.rs`、項目名の定数は `CLIENT_REGISTRATION_ITEM_NAMES`。名前はすべて仮称〔提案〕で、決めるのは人。
  人の判断待ちのため module ごと crate 内（`pub(crate)`）にとどめる（2026-12-01 の利用者の決定）。公開の範囲は #419 以降で決める。
- フィールドは非公開、公開の生成の口は無い（検査を経ない登録を作らせない）。口は #419 が足す。
- 種別と資格情報の欄は `Option` のまま持つ。誤った組み合わせを項目名つきで拒否する検査（#422）の対象を残すため。

### 項目の一覧

| 項目名〔提案〕 | 根拠 | 値の形 | 省略の扱い | 検査の担当 | 型 |
| --- | --- | --- | --- | --- | --- |
| `client_id` | `OCL-3`・`OCL-41` | 文字列の newtype | 必須（〔提案〕。決めるのは #420 と人） | #2146・#2148 | あり |
| `client_type` | `OCL-3`・`OCL-5` | `Public` / `Confidential` | 必須（〔提案〕） | #422 | あり |
| `redirect_uris` | `OCL-3`・`OPRV-7` | 文字列の列。正規化しない | 〔提案〕。決めるのは #420 と人 | #420 | あり |
| `default_scopes` | `OCL-3`・`OCL-11` | 文字列の集合 | 〔提案〕。決めるのは #420 と人 | #420 | あり |
| `grantable_scopes` | `OCL-3`・`OCL-11` | 文字列の集合 | 〔提案〕。決めるのは #420 と人 | #420 | あり |
| `token_lifetime_secs` | `OCL-3`・`OCL-6` | 整数の秒（`D-2026-10-21-19` の (1)） | 必須（〔提案〕） | TASK-298 | あり |
| `declared_max_lifetime_secs` | `OCL-3`・`OCL-7` | 整数の秒 | 必須（〔提案〕） | TASK-298 | あり |
| `dpop_required` | `OCL-3`・`OCL-12` | 真偽 | 〔提案〕。黙って偽にしない安全側として「必須」を推す。決めるのは #420 と人 | #420 | あり |
| `backchannel_logout_uri` | `OCL-3`・`OCL-13` | 任意の文字列 | 任意（〔提案〕） | #431 | あり |
| `id_token_alg` | `OCL-3`・`OCL-14`・`OCL-15`・`SIGN-1`・`SIGN-2` | `Es256` / `Rs256` の任意 | 省略は ES256（`OCL-14`）。解決は #3699 | #3699 | あり |
| `token_endpoint_auth_method` | `OCL-3`・`OCL-17`〜`OCL-19` | `PrivateKeyJwt` / `ClientSecretBasic` の任意 | 〔提案〕。public は持たない（`OCL-5`） | #422・#3562 | あり |
| `verification_keys` | `OCL-3`・`OCL-16`・`OCL-17` | 文字列の仮置きの列 | `private_key_jwt` で必須（`OCL-17`） | #3028 | あり（仮置き） |
| `client_secret_hash` | `OCL-3`・`OCL-18`・`SECR-8` | `SecretString` の任意 | public は持たない（`OCL-5`） | #3562 | あり |
| `sector_identifier` | `OCL-3`・`CLM-9`・`OCL-39` | 文字列の newtype | 〔提案〕。決めるのは #420 と人 | #2137 | あり |
| `first_party_rp` | `OCL-3`・`OCL-40` | 真偽 | 〔提案〕。「必須」を推す | #2137 | あり |
| `introspect_audiences` | `OCL-3`・`OCL-57`・`OCL-58` | 文字列の集合 | 省略は空（`OCL-3`） | #3062 | あり |
| `client_name` | `OCL-3`・`OCL-63` | 文字列の newtype（表示名） | 必須（`D-2026-12-11-1` の (3)(問5)(i)）。欠落の拒否は #420 | #6292（名前の検査） | あり |
| `stateless_verification_only` | `OCL-10`・`D-2026-10-21-11` の (1)・`OCL-40`（流儀） | 真偽 | 〔提案〕。「必須」を推す（黙って偽にしない安全側） | TASK-299（#467・#468） | あり |

`client_secret_post` は認証方式に入れない（`OCL-19`。扱いは TASK-305）。ID トークンの署名方式は閉じた列挙で `none`・HS 系を表せない。

### sub・sid の単位を切り替える項目は置かない

`OCL-3`・`CLM-9`・`D-2026-10-16-24` の (2)。`sector_identifier` は `sub` の単位を決める登録の値で、切り替えの項目ではない。
確かめる試験: `crates/core/src/client_registry/item_names_tests.rs` の `no_item_switches_sub_or_sid_unit`。

### OCL-3 と TASK-296 の項目の差（人の判断が要る点）

- 「ステートレス検証のみ」の印（`OCL-10`）は型に入れていない。追跡は #463（TASK-299）。
- 「トークン交換を許す」の印（`OCL-61`。延期、`D-2026-11-06-4`）は型に入れていない。追跡は #3353。
- 省略の扱いが spec に無い項目（上の表で〔提案〕としたもの）を必須にするか任意にするかは #420 で人が決める。
- 検証鍵の表現は仮置き（#3028）。
- `OCL-3` の 2026-11-30 の追記（`D-2026-11-30-4`）で加わった「クライアントの表示名」と、その名前の検査の行 `OCL-63` が、上の一覧・型・この記録に無い。
  項目の識別子・必須か任意か・名前の検査の値（長さ・文字種）は未決で、決めるのは人。追跡は #6292（コードの一覧の近くに `TODO(#6292)`）。pin の `docs/spec` の `OCL-3`・`OCL-63` の原文で確かめた。

### 残り

- `OCL-1`: 3 つの confidential クライアント（`private_key_jwt` 2・Basic 1）を型で表せることを単体試験で確かめただけ。発行 3,000 件は #424、ID トークンの検証は #425 の担当で、未検証。
- `OCL-3` の拒否は #420・#421、`OCL-5` の組み合わせの拒否は #422、PKCE は #423。いずれも未実装。

## 2/8 静的な登録の読み込み（#419）

名前・形はすべて仮称・提案で、決めるのは人。`OCL-1`・`OCL-3` のステータスは変えない（`ACPT-7`）。

- 分担: 組込み先が設定を読み、項目名と値の組（`RegistrationEntry`）に詰めて渡す。core はファイル・環境変数・書式を扱わない（`HOST-22`）。依存は足さない。
- 入力は型を付けない値（`RegistrationValue`）にした。型付きの組み立てにすると、欠け・型の誤り・一覧に無い項目を表せず #420・#421 の検査の対象が無くなるため。`client_secret_hash` は `Secret` だけ、`id_token_alg` は `Alg` だけを受ける（文字列からの変換は #3700）。
- 結果（`LoadedRegistrations`）は不変で、変更・再読み込みの口と内部可変性を持たない。1 件でも拒否すれば全体を `Err` にする。誤りは位置と項目名だけで、入力の値を持たない。
- 仮の扱い（人が決める）: 一覧の必須・任意の区分（#420。spec に無い項目は既定値を作らず拒否に倒した）、`client_id` の重複の拒否、空の入力は空の結果、`UnknownItem` が名前を持たないこと（#421）。
- 範囲外: 種別と認証方式の組み合わせ（#422）、`client_name` と `OCL-63`（#6292）、検証鍵の解析（#3028）。起動の停止・記録は組込み先。公開の範囲は #420〜#422 の後に人が決める（`pub(crate)` のまま）。
- 管理 API が無いこと: 登録を変える口を作っていない。`OCL-2`・`OCL-8` を満たしたとは書かない（変更の経路の列挙は #2925 以降と組込み先）。
- 検証: `cargo test -p fandhe-auth-core --locked --lib client_registry` が全件合格。そのほかの make ターゲットはコミットの記録（PR 本文）に書く。

## 3/8 必須の項目の欠けの検査（#420）

`load::load_registrations` が必須の項目の欠けと表示名（`OCL-63`）を検査し、1 件でも拒否なら全体を `Err` にする。
理由は `registration {位置}: missing item {項目名}`・`registration {位置}: rejected item {項目名}: {理由}` の形で、入力の値・長さは載せない。

必須・任意の区分（〔提案〕。決めるのは人。省略時の既定値を黙って作らない側に倒した）:

| 区分 | 項目 | 根拠 |
| --- | --- | --- |
| 必須（10） | `client_id`・`client_name`・`client_type`・`redirect_uris`・`default_scopes`・`grantable_scopes`・`token_lifetime_secs`・`declared_max_lifetime_secs`・`dpop_required`・`first_party_rp` | `client_name` は `D-2026-12-11-1` の (3)(問5)(i)。ほかは `OCL-3` に省略時の扱いの記載が無い |
| 任意（4） | `id_token_alg`（省略は ES256。`OCL-14`）・`introspect_audiences`（省略は空。`OCL-3`）・`sector_identifier`（省略は `client_id` を sector とみなす。`CLM-7`・`CLM-9`）・`backchannel_logout_uri` | 左のとおり |
| 条件つき（3） | `token_endpoint_auth_method`・`verification_keys`・`client_secret_hash` | 種別との組み合わせ（`OCL-5`）。#422 が検査する |

分担（`D-2026-10-30-1`）: 本体は項目名つきの理由で拒否を返すまで。起動時の呼び出し・待ち受けを始めないこと・終了コード・ログへの記録は組込み先で、ここでは未検証。

人の判断が要る点:

- 必須・任意の区分の確定（特に `backchannel_logout_uri` の任意、`dpop_required`・`first_party_rp` の必須）。
- 空の一覧（例 `redirect_uris: []`）を欠けとみなすか。今は受理のまま。
- `OCL-3`・`OCL-63` のステータスは変えない（`ACPT-7`）。

## 4/8 型の誤りと、一覧に無い項目の検査（#421）

型の誤りは `LoadFailure::InvalidItem(項目名)`（`registration {i}: invalid item {項目名}`）、一覧に無い項目は `LoadFailure::UnknownItem`（名前・形は仮称）で、どちらも全体を `Err` にする。判定は欠け・型より先に未知の項目を見る。

- 未知の項目の名前は入力そのものなので、保持も出力もしない。常に位置だけを出す（`registration {i}: unknown item at position {p} (name withheld)`。位置はその登録の中で 0 始まり）。
  理由は、改行・制御文字によるログの偽装と、値とキーの取り違えで秘密値（小文字だけの短い値を含む）が名前として出ることを避けるため（`SECR-11`・`SECR-13`・`SECR-23`・`SECR-30`）。文字種・長さで出す条件を作ると、条件に合う秘密値が出るので置かない。
  残る危険は、利用者が項目名を知る手がかりが位置だけになる点で、設定の誤りの特定に手間がかかる。
- `OCL-10`・`OCL-61` の印は、#463・#3353 が項目を足すまで未知の項目として拒否される。
- 試験: 型の誤り 10 件と未知の項目 10 件の理由の全文、名前を伏せる形、41 バイトの名前・小文字だけの長い名前・改行を含む名前が Display・Debug のどちらにも出ないこと、2 件目の位置、秘密値が項目名の側に入った場合。
- 未検証: 待ち受けが始まらないこと・終了コードが 0 以外になること・ログへの記録は組込み先の担当（`D-2026-10-30-1`）。本体は `Err` を返すまで。`OCL-3` は検討中のまま（`ACPT-7`）。
- 人の判断が要る点: 未知の項目で名前を出さず位置だけにすることが `OCL-3` の「項目名つき」を満たすか。
- 残り: `TASK-296` の工数の直し（`D-2026-12-19-2` の (5)(b)）は人が決める。

## 5/8 種別と認証方式の組み合わせの検査（#422）

`load::load_registrations` が `credentials::check_credentials`（名前は仮称）を必ず呼び、1 件でも拒否なら全体を `Err`（`LoadFailure::RejectedCombination`）にする。
理由は `registration {位置}: rejected combination {項目名}: {理由}` の形で、項目名と種類だけを持つ（登録・鍵・secret を持たない）。secret は有無だけを見て `expose` しない。

受理は 3 通りだけ（許可リスト）:

| 種別 | 認証方式 | 検証鍵 | secret のハッシュ |
| --- | --- | --- | --- |
| public | 無し | 無し | 無し |
| confidential | `private_key_jwt` | 1 件以上 | 無し |
| confidential | `client_secret_basic` | 無し | 有り |

拒否の順（最初に当たった 1 件）と理由:

| 順 | 条件 | 項目名 | 理由（英語の文） | 出どころ |
| --- | --- | --- | --- | --- |
| P1 | public で認証方式あり | `token_endpoint_auth_method` | not allowed for a public client | 〔提案〕 |
| P2 | public で検証鍵あり | `verification_keys` | 同上 | `OCL-5` (3) |
| P3 | public で secret あり | `client_secret_hash` | 同上 | `OCL-5` (3) |
| C1 | confidential で認証方式なし | `token_endpoint_auth_method` | required for a confidential client | `OCL-5` (1) |
| C2 | `private_key_jwt` で検証鍵なし | `verification_keys` | required by the registered authentication method | `OCL-5` (2)。secret だけある場合は〔提案〕 |
| C3 | `client_secret_basic` で secret なし | `client_secret_hash` | 同上 | `OCL-5` (2)。鍵だけある場合は〔提案〕 |
| C4 | `private_key_jwt` で secret もあり | `client_secret_hash` | not used by the registered authentication method | 〔提案〕 |
| C5 | `client_secret_basic` で検証鍵もあり | `verification_keys` | 同上 | 〔提案〕 |

- 試験: 24 通り（種別 2 × 方式 3 × 鍵 2 × secret 2）の期待をリテラルで持ち、受理がちょうど 3 通りであること。読み込み経由で `OCL-5` の 3 件の理由の全文、2 件目だけが誤りのとき位置 1 で全体を拒否すること、拒否の出力に secret・鍵が出ないこと。
- 空文字列の鍵・ハッシュは「有り」と数える（中身の検査は #3028・#3562）。`verification_keys: []` は省略と区別できず、public で受理される。
- 未検証: 待ち受けが始まらないこと・終了コード・ログへの記録は組込み先の担当（`D-2026-10-30-1`）。本体は `Err` を返すまで。`OCL-5` は検討中のまま（`ACPT-7`）。
- 範囲外: public の PKCE の必須（#423）、`introspect_audiences` の拒否（#3062）、`AuthConfig::validate` への結線（#5294）。
  2026-12-26 の追記: #5294 は閉じた。本ファイルの `#5294` への結線の記述（この行と、6/8 の「未検証」、表示名の検査の「残り」）は全て、登録の読み込みを公開の口に結ぶ作業の追跡先を #7977 と読み替える（形の答えは #7976。未回答）。
  2026-12-26 追記（#7977）: 登録の読み込みの公開の入口 `client_registry::load_registrations` を実装した（`task-726-reg-loader.md` の 13 章）。前に書いた「crate 内にとどめる」のうち、入口と引数・戻り値の型は公開に改めた（`ClientRegistration` は crate 内のまま）。
- 人の判断が要る点: 〔提案〕の P1・C4・C5 と方式に合わない資格情報だけの場合の拒否、`verification_keys: []` を省略と同じに扱うこと、型と module の名前。

## 6/8 public クライアントは資格情報を要さず、PKCE を必須にする（#423）

- 実装: `client_registry/public_exchange.rs` の `check_public_code_exchange(reg, credentials, pkce)`（名前は仮称）。評価順は、種別が confidential なら `NotPublic`、資格情報の提示ありなら `CredentialsPresented`、PKCE なしなら `PkceMissing`、それ以外は `Ok`。
- コードの無効化: `invalidates_code()` は `PkceMissing` だけ真（`OPRV-32`・`OPRV-33`）。呼び出し側は `pkce` が `None` の `AuthCodeBinding` で `exchange_auth_code` を呼んで消費させる。結線は #3579・#3582。
- `Ok` は PKCE の一致を意味せず、public の `client_id` はクライアント認証の証拠にならない。confidential の PKCE は別の TASK（#2936・#3579）。
- 人の判断が要る点（〔提案〕）: public が資格情報を提示した要求を拒否すること、その拒否でコードを無効化しないこと、module の公開の範囲と名前。
- 試験: 種別 2 × 資格情報 2 × PKCE 2 の 8 通り（`Ok` はちょうど 1 通り）、`invalidates_code`、契約の `matches` とのつなぎ、読み込み経由。
- 未検証: `/token` に届く要求での拒否。`OCL-5` は検討中のまま（`ACPT-7`）。範囲外: 認可要求の PKCE（#2936・#2941）、`code_verifier` の検査・SHA-256・消費（#3579〜#3582）、資格情報の取り出し（#3028・#3564）、応答の形（#3606）、`AuthConfig::validate` への結線（#5294）。
  2026-12-26 の追記: #5294 は #7977 と読み替える（5/8 の追記）。

## 7/8 3 つの confidential クライアントで発行する試験（#424）

## 8/8 openidconnect の client で検証する（#425）

2026-12-19 の注（TASK-330 2/8・#472）: `sector_identifier` の欄の型は `Option<SectorId>` になった（省略を値として表すだけ）。省略の扱い（必須か任意か）の決定は今も #420 と人で、上の表の行は書き換えない。

2026-12-19 の注（#6292。上の文は記録した時点のもので、書き換えない）: 表示名 `client_name` の項目と名前の検査（`OCL-63`）を足した。

- 項目: 一覧の末尾に `client_name`（必須）。`ClientRegistration` に欄と読み取りを足した。型は `ClientName`（検査前の値。`Debug` は値を出さない）。
- 検査（`client_registry/client_name.rs` の `check_client_name`。名前は仮称）: Unicode のスカラー値で 1〜64、拒否する符号位置を含まない、前後に White_Space が無い、NFC である。
  この順に見て、値は削らず書き換えない。拒否は項目名と理由の列挙だけを持ち、値・長さ・該当した文字を出さない。検査を外す設定は置かない。
- 値の出どころ: 長さは `D-2026-12-01-1`、前後の空白と NFC は `D-2026-12-11-1` の (3)(問5)(ii)、拒否する符号位置は `D-2026-12-11-3` の (3)(表8) と `D-2026-12-18-6` の (3)(b)(ii)
  （Cc・Cf・Zl・Zp と Default_Ignorable_Code_Point の和集合。その外には足さない）。
- 版と表: Unicode 18.0.0 に固定（定数 `UNICODE_VERSION`）。表は `scripts/gen-unicode-tables.sh` の生成物（`crates/core/src/unicode_text/tables.rs`）で、入力の SHA-256 と件数を検算する。
  外部 crate は試験の突き合わせだけ（`icu_properties`・`unicode-normalization`。core の dev-dependencies。`D-2026-12-19-2` の (3)(b)(i)。crate の選びは Claude の案）。
  拒否の判定は `unicode_text::is_rejected_code_point` の 1 つで、`TASK-412`（#3871）も同じ関数を使う（`D-2026-12-18-6` の (3)(b)(iii)）。Unicode のデータ由来の表は `LICENSE-UNICODE`（Unicode License v3）を添える。
- 試験: `client_registry/client_name/tests.rs`（境界・拒否・NFC・値を出さない・項目名）と `unicode_text/tests.rs`（版・件数・整列・全スカラー値での外部 crate との突き合わせ）。
- この検査は HTML へ出す前のエスケープ（`UISF-2`）の代わりにならない。検証関数の起動時の呼び出しは組込み先が持つ。
- 残り: 検証関数への結線（#419〜#421・#5294）、`DGRT-33` 側の利用（#3871）。`TASK-296` の工数の直し（`D-2026-12-19-2` の (5)(b)）は人が決める。
  `D-2026-12-19-2` は `docs/spec` の pin（`6a17f40`）の外で、spec の `bec70e0` にある。`OCL-3`・`OCL-63` は検討中のまま（`ACPT-7`）。
  2026-12-26 の追記: 上の #5294 は #7977 と読み替える（5/8 の追記）。

### 2026-12 追記: 「ステートレス検証のみ」の印（TASK-299 4/6・#467）

- 上の「OCL-3 と TASK-296 の項目の差」の最初の行（印は型に入れていない）は記録時点の文で、#467 で印 `stateless_verification_only` を型・一覧・読み込みに入れた。名前は仮称で、決めるのは人。
- 必須は〔提案〕で決めるのは人。必須の数は 11 になった（3/8 の表は記録時点のまま）。読み込みの引数に例外の上限を必須で足し（`HOST-17`）、印ありの寿命が上限を超えると全体を拒否する（`check_stateless_exception_lifetime`）。値は組込み先が定め、本体に置かない。
- 人の判断が要る点: 印ありかつ `first_party_rp` の登録に L も掛けている（緩めない側。例外の上限が L より長いと `OCL-10` の「上限ちょうどは受理」と衝突しうる）。「印なしは L 以内」は `first_party_rp` の登録に限る今の形のまま。印と `first_party_rp` の組み合わせの制約は置いていない。
- 残り: 境界の網羅と `exp − iat` の一致は #468、実物との照合までの扱いは #469。`OCL-10` は検討中のまま（`ACPT-7`）。

### 2026-12 追記: 例外の上限の境界の試験（TASK-299 5/6・#468）

- 足したもの（試験のみ。検査の実装は変えていない）: `lifetime_limit/stateless_exception_boundary_tests.rs`（上限ちょうど・1 秒超・位置によらない全体の拒否・他の上限が緩いときの拒否・印なしは対象外・`i64::MAX` で溢れない）と、
  `lifetime_limit/stateless_exception_issued_tests.rs`（読み込んだ印つきの登録から発行した `exp − iat` が登録の寿命と一致する件数、期待をずらした自己試験）。
- 他の上限（宣言・共通・L）は緩くし、例外の検査だけが拒否するようにした。拒否は理由・項目名・位置まで確かめる。表の値は試験の値で要件の値ではない。
- 結果は〔モック〕の範囲で、`OCL-10` は検討中のまま（`ACPT-7`）。上の 4/6 の追記の「残り」のうち境界の網羅と `exp − iat` の一致はこの追記で足した。
- 残り（人の判断を含む）: 印ありかつ `first_party_rp` で例外の上限が L より長い場合の扱い（今は L も掛かる。どちらの結果も固定していない）、「印なしは L 以内」の対象の広げ方、
  印なしの本人トークンがステートレス検証で受理される件数 0（下流の検証部の範囲）、実物との照合までの扱い（#469）。

### 2026-12 追記: 実物との照合までの扱い（TASK-299 6/6・#469）

基準は `docs/spec` の pin（`503b0ee`）。spec の本文は写さず ID で引く。

- 位置づけ: 1/6〜5/6（#464〜#468）の検査と試験は〔モック〕の範囲（本体の検査関数と単体の試験）で、実物の組込み先・自社 RP での確認ではない。
  stub と単体の試験の合格を実物の合格に数えない（`A-2026-10-28-9`）。
- `OCL-10`（例外の識別と例外の上限）: 組込み先の例外の規則が検討中のため、`TASK-326`（#4994）で値を当てた後も、
  自社 RP の実物との照合（`TASK-106`・#4962。CG-10・`ACPT-28`）までは検討中として扱う（pin の `TASK-299` の内容による）。
- `OCL-9`（L と共通の上限）: 検討中のまま。再試験の区分は CG-11（`ACPT-29`・`TASK-108`・#4980）で、値の当てはめは `TASK-326`。`TASK-106` の側にはまとめない。
- ステータス: 1/6〜6/6 のどの段でも `OCL-9`・`OCL-10` のステータスは変えていない。`docs/spec` の pointer も変えていない（`ACPT-7`）。
  `TASK-106`・`TASK-108` の合格をもって確定になるとは書かない。「確定」への変更は人が記録する。
- 値: L・例外の上限・例外の印の実値は組込み先が正本で、本体には置かず設定で受ける。この記録にも書かない。
- 残り（人の判断を含む。5/6 の「残り」を引き継ぎ、ここでは決めない）:
  - 印ありかつ `first_party_rp` で例外の上限が L より長い場合の扱い。
  - 「印なしは L 以内」の対象の広げ方。
  - 印なしの本人トークンがステートレス検証で受理される件数 0（下流の検証部の範囲）。
  - `token_lifetime/tests.rs` の注にある 0.999 秒（ミリ秒）の境界の試験。`TASK-299` の担当とされるが 1/6〜5/6 では足していない。追跡先は #463 で、要否は人が決める。
  - #463 の受け入れの判定（spec の成果物とそろっているか）。判定は人が行う。

### 2026-12-26 追記: どちらの印も無い登録の L（#8030・`TASK-726`）

根拠は `task-726-reg-loader.md` の 11 章の (8)（利用者の一括の答え「推奨で」。個々の問いへの答えではない。同章は `D-2026-12-26-3` の (3)(r) を引く。この作業では `docs/spec` を取得しておらず、spec の原文は読んでいない）。
上の「`first_party_rp` の登録に限る」「対象の広げ方」は記録した時点の文で、書き換えない。

- 足した検査: `check_unmarked_lifetime`（`load_registrations` が呼ぶ）。どちらの印も無く寿命が L を超える登録があれば全体を拒否する（L ちょうどは受理）。理由は `UnmarkedOverLimit`。検査を外す引数・設定は無い。
- 試験: `lifetime_limit/unmarked_tests.rs`。印の無い 301 秒の受理を期待していた既存の試験 2 つは、拒否の期待に直した（厳しくする向き）。

| `first_party_rp` | `stateless_verification_only` | L | 例外の上限 |
| --- | --- | --- | --- |
| 偽 | 偽 | 掛ける（今回） | 掛けない |
| 真 | 偽 | 掛ける | 掛けない |
| 偽 | 真 | 掛けない | 掛ける |
| 真 | 真 | 掛ける | 掛ける |

- 残り: 両方の印がある登録の扱い（人の判断待ち。緩めない側のまま）、印なしの本人トークンがステートレス検証で受理される件数 0（下流の範囲）、実物との照合。
- 結果は〔モック〕の範囲で、`OCL-10` は検討中のまま（`ACPT-7`）。監査用のサブエージェントはこの作業では起動しておらず、実装者の OWASP 観点の自己確認だけ。

2026-12-31 追記（#3563。上の文は記録した時点のもので、書き換えない）: 一覧の末尾に任意の項目 `allow_post`（`OCL-19`。省略は偽、真は拒否）を足した。詳細は `TASK-305` の記録。
