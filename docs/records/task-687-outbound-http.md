# TASK-687 外向き通信の口の記録

`TASK-687`（親 Issue #1071）の記録の置き場。根拠は `DPOL-46`・`HOST-7`（どちらも検討中）。
1/8（Issue #1072）の節を埋め、依存の検査（#1075）と暗号の向き（#1078）は各 Issue で節を足す。

この文書は時点の記録で、規則の正本ではない。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
`LIB-15` の判定の記録にも、置き場の移し替えの確認（`D-2026-12-03-20` の (4)(c)(i)）の記録にも当たらない。
`DPOL-46`・`HOST-7` の要求値とステータスは変えない。spec の本文は転記せず ID で引く。

## 1/8 外向き通信の口の契約と条件（#1072）

### 1. 目的と範囲

- 本体に残る外向き通信の口の契約と、実装が守る条件を記録する。
- Issue の題と元の受け入れ条件は「`reqwest` の構成を選ぶ」だが、2026-12-22 の利用者の決定（`D-2026-12-22-7` の (3)(l)）による
  読み替えを正とする。この段は HTTP クライアントを選ばず、依存にも足さない。
- 範囲外: 依存の検査（#1075）、暗号の向き（#1078）、契約テストと試験専用のクライアント（`TASK-401`・#1269）、
  接続ごとの許可リストの型と Plugin に渡す口（`TASK-723` の #5264〜#5267）。

### 2. 基準

- 実行時の base: `origin/main` の `d7b484b0`。
- spec の pin: `e28b49f5e2c91de86b8f8f6541a26b7ee8ae07a7`（`docs/spec`）。この ref の内容を GitHub の API で読んだ。
  決定の内容は、引いた行と `05-tasks.md` の追記から読み、決定の記録そのものは開いていない。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 測り方

feature の指定は無し（`PROD_FEATURES` が空の場合に当たる）。

| 順 | 対象 | コマンド | 終了コード・結果 |
|---|---|---|---|
| 1 | 本体の 4 crate の禁止の依存 | `make lib-deps` | 0。自己試験が通り、各 crate 0 件 |
| 2 | workspace の `reqwest` の逆引き | `cargo tree --locked --workspace -e normal,build --target all -i reqwest` | 101。`package ID specification` の `reqwest` が `did not match any packages`（一致なし） |
| 3 | workspace の具象クライアントの名前 | `cargo tree --locked --workspace -e normal,build --target all --prefix none` の行を `reqwest`・`ureq`・`isahc`・`surf` の名前で数える | 0 件 |
| 4 | `core`・`secret`・`db-tests`・`client`・`plugin-oidc` の各木 | `cargo tree --locked -p fandhe-auth-<名前> -e normal,build --target all --prefix none` を同じ 4 名で数える | 各 0、各 0 件 |
| 5 | manifest と lock の差分 | `git diff --stat origin/main -- Cargo.toml Cargo.lock 'crates/*/Cargo.toml'` | 0。差分なし |

### 4. 契約と条件

契約は `crates/core/src/outbound_http.rs` の trait `OutboundHttp`（`send`）と、要求・応答・誤りの型
（`OutboundRequest`・`OutboundResponse`・`OutboundError`）。実装は本体に無い（`HOST-7`）。名前と置き場は同ファイルの記載のとおり提案で、
人の確認待ち。`crates/minimal-host` の実装は固定の値を返す代役で、通信しない。

今の試験 `crates/core/tests/outbound_http.rs` は、型の性質（誤りの種別の伝わり方、`Send`、`Debug` が値を出さないこと）を見る。
下の 4 条件を通信で確かめる試験ではない。

| 条件 | 根拠 ID | 今の所在 | 通信で確かめる試験の追跡先（未実装） |
|---|---|---|---|
| (1) 信頼する CA は設定で渡されたものだけにし、OS のストアを使わない | `HOST-7` の (1)・`DPOL-46`・`RVPG-50` | `OutboundHttp` の rustdoc の義務 1。失敗の種別は `OutboundError::Tls` | 契約テスト（#1269 の下の #1271・#1276、#5271、`HOST-24`） |
| (2) リダイレクトを追わない | `HOST-7` の (2)・`DPOL-46`・`RVPG-51` | 同 義務 2。呼び出し側の `plugin-oidc` の GET は `Location` を読まない | #5266・#5269・#1272・#1277 |
| (3) 打ち切り時間を持つ。値は設定で、境界は `HOST-17` の検査関数が持つ。値はここに書かない | `HOST-7` の (3)・`DPOL-46`・`HOST-17` | 同 義務 3。失敗の種別は `OutboundError::Timeout`。`core` の設定の型に、この打ち切り時間の項目は見当たらない | #1270・#1274 |
| (4) 失効の通知の送信器と JWKS の取得で同じ設定を使う | `DPOL-46`・`RVPG-50`・`OCL-32`・`HOST-8` | `OutboundHttp` の rustdoc は、送出の口も義務 1〜3 を共有すると書く。型では保証していない | 実装する側（組込み先）の義務。追跡先の issue は特定していない |

### 5. 条件が掛かる口

| 口 | 掛かる条件 | 今の所在 |
|---|---|---|
| Plugin に渡す口（外部 IdP との通信） | (1)〜(3) と、接続ごとの宛先の許可リストと宛先の拒否（`HOST-7` の (4)・`HOST-8`） | `OutboundHttp` の rustdoc の義務 4・5。`plugin-oidc` の discovery と JWKS の取得がこの trait を通す。公開の口 `JwksFetch`（`jwks.rs`）の rustdoc は、本体の口を通す・リダイレクトを追わない・打ち切り時間を持つを実装の義務に書き、実装は `OutboundJwksFetch`。絞る型と検査は #5264・#5265 |
| 本体の外部ログインのコード交換の口 `CodeExchangePort`（外部 IdP へ `code_verifier` つきで送る） | Plugin の外部 IdP との通信（`HOST-7` のコード交換）なので、前の行と同じ (1)〜(3) と、接続ごとの宛先の許可リストと宛先の拒否（`HOST-7` の (4)・`HOST-8`） | `crates/core/src/external_login/pkce_exchange.rs`（`pub(crate)`）。本番の実装は結線されていない |
| 失効の通知の送出の口 | (1)〜(3) を共有し、4 章の (4)（JWKS の取得と同じ設定）も掛かる。許可リストと宛先の拒否（`HOST-7` の (4)・`HOST-8`）は掛けず、宛先の規則は `RVPG-24`・`RVPG-26`・`RVPG-27`・`RVPG-63`・`RVPG-64` | コードに無い。下書きは `docs/records/` の `TASK-787` の記録（`OutboundHttp` との境目は同記録の論点 7 で未決） |
| 登録済みの自社クライアントの JWKS の取得 | `OCL-32`・`DPOL-46`。送出の口と同じ設定 | コードに無い |
| `client` の `ProviderMetadataSource`・`CodeExchangePort` | rustdoc が、TLS の検証・リダイレクトを追わない・有限の時間・CA の限定を実装の義務に書く（CA の限定は、同じ条件を当てる読み） | `crates/client/src/authorization_start/`。本番の実装は無い |
| `client` の `JwksSource` | rustdoc が、設定した発行者だけから取ることと、有限の時間を書く | `crates/client/src/thin_verifier/jwks_refresh.rs`。本番の実装は無い |

（→ 2026-12-23 追記。上の 1 章と表は記録した時点のもので、書き換えない。Claude の記録で、決定ではない）
受け先に挙げた #5264 は、許可リストの型と検査を足すまでで、口への結線はしない。残りの受け先は #5265（結線）と `TASK-743`（登録の検査）。

### 6. 実クライアントの選定の所在

- 実クライアントの選定は組込み先が行う（`D-2026-11-20-4`・`D-2026-11-20-11`・`D-2026-12-22-7` の (3)(l)）。本体が持つのは口と契約テスト（契約テストは未実装）。
- `DPOL-46` に残る具体の crate と feature の名前は、旧構成の PoC の構成の記録として読む（`DPOL-46` の `D-2026-11-20-4` の追記。
  spec 上も main の読み）。
- 置き場の予定が組込み先でも、受け先の行が同じ強さで持つことを人が確かめて記録するまで、`DPOL-46` の要求値は今のまま有効
  （`D-2026-12-03-20` の (4)(c)(i)）。
- TLS の実装も組込み先が選び、本体は固定しない（`D-2026-12-19-4` の (3)(f)）。暗号の向きは #1078 で記録する。

### 7. 依存の結果と限界

- 「3. 測り方」の順 1〜5 の範囲で、HTTP クライアントの具象 crate は現れない。この段は `Cargo.toml` と `Cargo.lock` を変えていない。
- 限界: 機械の照合は名前の一覧との一致で、一覧に無い具象クライアントはレビューで見る。
- `make lib-deps` の対象は本体の 4 crate で、`plugin-oidc` を含まない。`plugin-oidc` は順 4 で別に数えた。
- features と逆依存の検査は #1075 の範囲で、この節では行っていない。

### 8. 気づき（この段では直さない）

- `JwksSource` の rustdoc の実装の義務に、CA の限定とリダイレクトの記述が無い（`client` の `ProviderMetadataSource`・`CodeExchangePort` にはある）。
  追跡先は `TASK-372`（取得関数の差し替え。CA の限定は #5102 の受け入れ条件にある。rustdoc の記述の追加とリダイレクトは受け入れ条件に見当たらない）。
- `core` の `CodeExchangePort` の rustdoc には、CA の限定・リダイレクトを追わない・打ち切り時間・`OutboundHttp` を通すことの義務がいずれも書かれていない。
  コードの `TODO(TASK-714)` は公開の型への置き換えを指し、この義務の記述の追跡先は未定。
- `outbound_http.rs` の rustdoc は、失効の通知の宛先を「登録済みと https」で限ると書き、`RVPG-27` の 2026-12-03 の追記
  （登録した許すネットワークの検査）を書いていない。`docs/records/` の `TASK-787` の記録の E-10 に記録がある。
  読みの正は `RVPG-27` の側（`HOST-8` の 2026-12-11 の追記）。

### 9. 受け入れ条件との対応と判定

| 読み替え後の受け入れ条件 | 対応する節 |
|---|---|
| `OutboundHttp` の契約（`HOST-7`）と、実装が守る 4 条件を ID で記録する | 4・5 |
| 実クライアントの選定が組込み先にあることを記録する | 6 |
| 本体の依存に HTTP クライアントの具象 crate を足していない | 3・7 |

この記録は、`HOST-7`・`DPOL-46` を満たしたことを示さない。通信で確かめる試験は未実装である。

判定: （空。人が記入する）
