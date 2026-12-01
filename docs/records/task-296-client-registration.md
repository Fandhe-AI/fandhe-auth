# TASK-296 登録済みクライアントの登録の項目の記録

`TASK-296`（親 Issue #417。MS-2）の記録の置き場。対象のビヘイビアは `OCL-1`・`OCL-3`・`OCL-5`。
1/8（Issue #418）の節を埋め、2/8〜8/8 は見出しだけ置く。

この文書は設計の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`OCL-1`・`OCL-3`・`OCL-5` のステータスは検討中のまま変えない。spec の本文は転記せず、ID で引く。

- 基準: `docs/spec` の pin は `5f97f38cddf6e3d4e813ec2a416243968e53294c`（`git ls-tree origin/main docs/spec` の値）。

## 1/8 登録の項目の一覧（#418）

### 目的と分担

- 分担は `D-2026-10-30-1`。登録は本体が読み取り専用の契約（仮称 `ClientRegistry`。TASK-297 系）で受け取る。
  検査は本体の検査関数（仮称 `AuthConfig::validate`）が持ち、起動時の呼び出しは Hub の `ARUN-4`。
- 型は `crates/core/src/client_registry.rs`、項目名の定数は `CLIENT_REGISTRATION_ITEM_NAMES`。名前はすべて仮称〔提案〕で、決めるのは人。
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
| `hub_facing` | `OCL-3`・`OCL-40` | 真偽 | 〔提案〕。「必須」を推す | #2137 | あり |
| `introspect_audiences` | `OCL-3`・`OCL-57`・`OCL-58` | 文字列の集合 | 省略は空（`OCL-3`） | #3062 | あり |

`client_secret_post` は認証方式に入れない（`OCL-19`。扱いは TASK-305）。ID トークンの署名方式は閉じた列挙で `none`・HS 系を表せない。

### sub・sid の単位を切り替える項目は置かない

`OCL-3`・`CLM-9`・`Hub D-2026-10-16-16`・`D-2026-10-16-24` の (2)。`sector_identifier` は `sub` の単位を決める登録の値で、切り替えの項目ではない。
確かめる試験: `crates/core/tests/client_registry_items.rs` の `no_item_switches_sub_or_sid_unit`。

### OCL-3 と TASK-296 の項目の差（人の判断が要る点）

- 「ステートレス検証のみ」の印（`OCL-10`）は型に入れていない。追跡は #463（TASK-299）。
- 「トークン交換を許す」の印（`OCL-61`。延期、`D-2026-11-06-4`）は型に入れていない。追跡は #3353。
- 省略の扱いが spec に無い項目（上の表で〔提案〕としたもの）を必須にするか任意にするかは #420 で人が決める。
- 検証鍵の表現は仮置き（#3028）。

### 残り

- `OCL-1`: 3 つの confidential クライアント（`private_key_jwt` 2・Basic 1）を型で表せることを単体試験で確かめただけ。発行 3,000 件は #424、ID トークンの検証は #425 の担当で、未検証。
- `OCL-3` の拒否は #420・#421、`OCL-5` の組み合わせの拒否は #422、PKCE は #423。いずれも未実装。

## 2/8 静的な登録の読み込み（#419）

## 3/8 必須の項目の欠けの検査（#420）

## 4/8 型の誤りと、一覧に無い項目の検査（#421）

## 5/8 種別と認証方式の組み合わせの検査（#422）

## 6/8 public クライアントは資格情報を要さず、PKCE を必須にする（#423）

## 7/8 3 つの confidential クライアントで発行する試験（#424）

## 8/8 openidconnect の client で検証する（#425）
