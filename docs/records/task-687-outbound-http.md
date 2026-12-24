# TASK-687 外向き通信の口の記録

`TASK-687`（親 Issue #1071）の記録の置き場。根拠は `DPOL-46`・`HOST-7`（どちらも検討中）。
1/8（Issue #1072）・4/8（依存の検査。#1075）・7/8（暗号の向き。#1078）の 3 件の節を持つ。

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

## 4/8 features と逆依存の検査（#1075）

### 1. 目的と範囲

- 段階 1 の crate の feature つきの依存の木・重複版・`openssl`・`native-tls`・`rsa` の逆依存を調べ、`TASK-680` の 4 検査の結果を引く。
- #1075 の本文にある読み替え（2026-12-22 の利用者の決定。経緯は #1071）を正とする。範囲外は暗号の向き（#1078。`ring`・`aws-lc-rs` の現状もそこで扱う）、HTTP クライアントの選定、依存の更新。
- 段階 1 の crate は `core`・`secret`・`db-tests`・`client`・`plugin-oidc` の 5 つ。うち本体は `plugin-oidc` を除く 4 つ（`LIB-14`。`scripts/check-lib-deps.sh` の `BODY_PKGS`）。

### 2. 基準

- 対象: commit `709ec8a1`。blob は `Cargo.lock` `f4332209`、`crates/trial-deps/fuzz/Cargo.lock` `91248f83`、`deny.toml` `02903d47`。spec の pin は `e28b49f5`。
- cargo 1.100.0（`3acc79c0c` 2026-11-05）、rustc 1.100.0（`0ef1bc386` 2026-11-09）、cargo-deny 0.19.8。2026-12-23 に測った。

### 3. 測り方

`cargo tree --locked --target all` を、`-p` に 5 crate か本体 4 crate を並べて流した。`PROD_FEATURES` は未設定。

| 記号 | 対象と指定 | 終了コード・結果 | 扱い |
| --- | --- | --- | --- |
| A | 5 crate、`-e features,normal,build`（有効な feature は crate ごとの `--prefix none -f "{p} [{f}]"` で読んだ） | 0 | 合否の材料 |
| B | 5 crate、`-d -e normal,build` | 0。stdout は空、stderr は `nothing to print` | 記録 |
| C・D | `-e normal,build -i <名前>`。C は 5 crate、D は本体 4 crate | 6 章 | 合否の材料 |
| E | B・C・D に `dev` を足す | 5・6 章 | 参考 |
| F | A・C に `--all-features` を足す | 4・6 章 | 参考（合否に使わない。`DPOL-31`） |
| G | 2 つの `Cargo.lock` の `name = "<名前>"` の項を数える | 6 章 | 参考 |

既存の検査も新規に流した。`make lib-deps`・`make ssl-roots`・`make ssl-direct`・`make no-vendored`・`make rsa-absent` はいずれも終了コード 0 だった。

### 4. 結果: features

A の木（通常と build の依存）。内部の crate どうしの辺は除いて書く。どの crate にも、有効な feature の付くものは無かった。

| crate | 外部 crate（版） | 有効な feature |
| --- | --- | --- |
| `secret`・`client` | 無し | 無し |
| `core`・`db-tests`・`plugin-oidc` | `psl` 2.1.278、`psl-types` 2.0.11、`subtle` 2.6.1（`db-tests`・`plugin-oidc` は `core` 経由） | 3 つとも一覧は空（`psl-types` は木の辺に `feature "default"` と出る） |

参考の F では、`secret` の `serde` feature が有効になり、`serde` 1.0.230（`alloc`）と `serde_core`、派生マクロ系の `serde_derive`・`syn`・`quote`・`proc-macro2`・`unicode-ident` が増える。
派生マクロ系が木に出るのは、`serde_core` 1.0.230 の `[target."cfg(any())".dependencies.serde_derive]`（どの target でも成立しない指定）を `--target all` が拾うためで、`--target all` を外した `cargo tree --locked --all-features -e normal,build -p fandhe-auth-secret` で増えるのは `serde` と `serde_core` だけであり、派生マクロ系はビルドされない。
crate を 1 つずつ指定して `--all-features` を流すと、`secret` 以外の 4 crate の外部 crate は A と同じだった。

### 5. 結果: 重複版

- 通常と build の依存（B）: 5 crate の範囲で重複版は 0 件。
- 参考（dev を含む）: `getrandom` の 2 版（0.2.17・0.4.3）が出る。どちらも dev-dependencies からの経路である。
- workspace 全体の件数は数え直さない。`docs/records/task-682-dep-update.md` の 2/4（同じ lock の blob）を引く。

### 6. 結果: 逆依存

| 名前 | 本体 4 crate（D） | 5 crate（C） | 参考（E・F） | 2 つの `Cargo.lock` の項（G） |
| --- | --- | --- | --- | --- |
| `openssl` | 0 件 | 0 件 | 0 件 | 0 |
| `openssl-sys` | 0 件 | 0 件 | 0 件 | 0 |
| `native-tls` | 0 件 | 0 件 | 0 件 | 0 |
| `rsa` | 0 件 | 0 件 | 0 件 | 0 |

- C・D・E・F の 0 件は、全て終了コード 101・`did not match any packages` の形だった（stdout は空）。`rsa` では似た名前の crate（`psl`）を示す help の行も出た。
- `openssl-sys` は Issue の名指しに無いが、`openssl` の下回りとして足した（`docs/records/task-665-openssl-deps.md` と同じ）。

### 7. `TASK-680` の 4 検査の結果（引用）

監査の run は新しく起動していない。`main` への push の run 51375294009（`42b47d88`、conclusion は success）のジョブのログを、2026-12-23 16:30Z 頃に読んだ。
対象の commit の run は未完了で、その間の commit の run は取り消しか実行中だったので、この run を引く。
`42b47d88` と `709ec8a1` の間で、`Cargo.toml`・`Cargo.lock`・`crates/*/Cargo.toml`・`crates/trial-deps/fuzz`・`deny.toml`・`scripts` の差は無い（`git diff --stat` の出力が空）。

- `deps-audit`（job 158736538437、success）: advisory DB `6c06395c`。`exception expiry`・`deny settings`・`exception basis` は ok、`invariant: unchanged`、`result: ok`。
- `lint`（job 158736538946、success）: `check-rsa-absent.sh`（B1 0、T1 `NONE`）・`check-lib-deps.sh`・`check-openssl-roots.sh`・`check-openssl-direct.sh`・`check-openssl-vendored.sh` が ok。

| 検査 | ルート（exit・errors・warnings） | fuzz（exit・errors・warnings） |
| --- | --- | --- |
| advisories | 0・0・0 | 0・0・0 |
| bans | 0・0・4 | 0・0・0 |
| licenses | 0・0・3 | 0・0・8 |
| sources | 0・0・0 | 0・0・0 |

- 5 つ目の `cargo-audit` は、両方とも exit 0・vulnerabilities 0・warnings 0。
- これらは workspace 全体と fuzz が対象で、段階 1 の crate だけの結果ではない。advisory DB の 1 時点の結果である。
- ジョブの表示名は「tool install only」を含むが、実際には検査を流している（`docs/records/task-680-deps-audit-ci.md` の 2/6）。

### 8. 限界

- 名前の一致で見るので、別名の crate や、crate に同梱されて静的に取り込まれるものは見えない。
- 0 件は検査の検出力を示さない。陰性対照は既存の検査の自己試験が持つ。
- 組込み先の最終のバイナリと、組込み先が選ぶ TLS の実装は対象外である。
- 依存を更新すると結果は変わりうる。

### 9. 受け入れ条件との対応と判定

| 読み替え後の受け入れ条件 | 対応する節 |
| --- | --- |
| 段階 1 の crate の feature つきの木・重複版・`openssl`・`native-tls`・`rsa` の逆依存を調べて記録する（本体の通常の依存で 0 件） | 3〜6 |
| `TASK-680` の 4 検査の結果を既存の入口から引用する | 7 |

この記録は、`DPOL-46` を満たしたことを示さない。

判定: （空。人が記入する）

## 追記: 接続に絞った口（2026-12-23。TASK-723 3/10・#5265）

上の文は記録した時点のもので、書き換えない。

- Plugin に渡す口の型として core に `ConnectionOutbound` を足した（名前・置き場は〔提案〕で人の確認待ち）。`send` の前に `OutboundAllowlist::check` を通し、外れた要求は内側の口を呼ばない。
- `plugin-oidc` の discovery と JWKS の取得はこの型だけを受け、取得する接続と口の接続 ID が違えば送らない。
- `plugin-*` の `src` と `Cargo.toml` に直接通信の手段の語が無いことは、`crates/core/tests/plugin_stateless/network.rs` が走査する。
- `cargo tree --locked -p fandhe-auth-plugin-oidc -e normal,build --target all --prefix none` の重複を除いた結果は 6 件（`fandhe-auth-core`・`fandhe-auth-plugin-oidc`・`fandhe-auth-secret`・`psl`・`psl-types`・`subtle`）で、HTTP クライアントの具象 crate は 0 件。
- 限界: 走査は語の照合で、推移の依存・マクロ・外部 crate の中は見えない。型は誤りを防ぐ絞り込みで、悪意のあるコードからの隔離ではない（`PLG-22`）。`ExternalLoginPlugin` の trait はまだ無く（`TASK-714`）、ほかの Plugin が絞っていない口を受ける形は型で止められない。名前解決の結果の検査（#5267）とリダイレクトの扱い（#5266）は含まない。
- 判定は書かない。この追記は `HOST-8`・`HOST-9` を満たしたことを示さない（`ACPT-7`）。

## 追記: リダイレクトを追わない扱い（2026-12-24。TASK-723 4/10・#5266）

上の文は記録した時点のもので、書き換えない。

- `OutboundHttp` の義務 2 を「`Location` の宛先へ送らず、3xx は受けた状態のまま `Ok` で 1 回だけ返す」とした。
- `OutboundError::Redirected` を足し、`ConnectionOutbound::send` は内側の応答が 300〜399（304 を含む）ならこれを返して応答を捨てる。`plugin-oidc` と `minimal-host` の模擬 Plugin は `InvalidResponse` にする。
- `HOST-7`・`DPOL-46` が求めるのは追わないことまでで、`Err` で返す形・種別の名前・範囲は〔提案〕で人の確認待ち。
- 限界: 確認は模擬の口によるもので、組込み先の実装が内部で追わないことの証拠ではない（core は検知できない）。絞っていない口では 3xx の扱いは使う側に残る。
- 残りの受け先: リダイレクトの負の試験の組（#5269）・契約テスト（#5271）・試験専用クライアントでの通信の確認（#1272・#1277）。
- 判定は書かない。この追記は `HOST-7`・`DPOL-46` を満たしたことを示さない（`ACPT-7`）。

## 追記: 名前解決の結果の検査（2026-12-24。TASK-723 5/10・#5267）

判定の関数 `check_plugin_resolution` を足した。SSRF の観点の一覧と限界は `task-723-outbound-ssrf.md`。

## 7/8 暗号 backend の向き（#1078）

### 1. 目的と範囲

- #1078 の本文にある読み替え（2026-12-22 の利用者の決定。経緯は #1071）を正とする。向きの 4 点と、署名などの crate を足すときの反映の手順を記録する。
- 範囲外: 署名の crate の追加・版の更新、HTTP クライアントと TLS の実装の選定、`DPOL-46` の変更。

### 2. 基準

- 対象: `origin/main` の `289e5cd7`。`Cargo.lock` の blob は `5a583edd`。cargo 1.100.0、rustc 1.100.0。2026-12-23 に測った。
- spec の pin: `e28b49f5`。GitHub の API で読んだ。`D-2026-12-19-4`・`D-2026-12-17-5` は 01 の決定の記録を、`D-2026-12-22-5` の (3)(a) は `DPOL-46` の追記と `05-tasks.md` の扱いの行を読んだ。

### 3. 決まっている向き

詳細は `task-32-crypto-backend.md` の 2/4-4・3/4・「fandhe-backend 0.8.1 での確かめ直し」の節を引く。

| 点 | 内容 | 根拠 |
| --- | --- | --- |
| 本体の向き | 暗号の backend の向きは `aws-lc-rs` | `D-2026-12-19-4` の (3)(f) |
| TLS | 実装は組込み先が選び、本体は固定しない | 同上 |
| 試験専用の `ring` | 残す | 同上 |
| `fandhe-backend` の部品 | `ring` を使うので、完全に 1 つになるとは限らない。版・宣言は写さない | 同上、`task-32-crypto-backend.md` の 1/4・0.8.1 の節 |

今の状態: 向きは決定済みで、`TASK-32` の成果は受け入れ済み（`D-2026-12-22-5` の (3)(a)）。`DPOL-46` は検討中で、今の行が有効である。

### 4. 測り方と今の状態

逆引きは `cargo tree --locked --target all -i <名前>` に下の指定を足した。`PROD_FEATURES` は未設定。

| 指定と名前 | 終了コード・結果 |
| --- | --- |
| `--workspace -e normal,build,dev`、`ring` | 0。根は下の 1 つ目 |
| 同、`aws-lc-rs` | 0。根は `trial-deps` の dev だけ（直接と `jsonwebtoken` 経由） |
| 同、`rustls` | 0。根は `adapter-pg` の `sqlx`（`sqlx-core`）だけ |
| `-p` に段階 1 の crate、`-e normal,build`、`ring` | `core`・`plugin-oidc` は 0（`nothing to print`）。`secret`・`db-tests`・`client` は 101（`did not match any packages`） |
| 同、`aws-lc-rs`・`rustls` | 5 crate とも 101（`did not match any packages`） |
| `--workspace -e features`、`rustls` | 0。`rustls` の feature `ring` が有効 |
| `make lib-deps` | 0。本体 4 crate の禁止の依存は 0 件（禁止の表に `ring`・`aws-lc-rs` は無い） |
| `make jwt-backend` | 0。出力は `jwt crates=0`・`backends=0`。本番の木に JWT の crate が無いための合格で、backend を確かめた結果ではない |

- `ring` の根は、2/4-4 の表に無い `minimal-host`（試験専用）の通常の直接の依存が加わった。ほかは表と同じ形である。通常の依存は試験専用の `adapter-pg`・`minimal-host`・`rp-stub`、dev の直接の依存は `core`・`plugin-oidc`・`it-harness`・`load-harness`。ほかに `rustls` と `rustls-webpki`（`sqlx` 経由）からの辺がある。
- 段階 1 の 5 crate の通常と build の依存に、`ring`・`aws-lc-rs`・`rustls` は現れない。

### 5. 本体に署名などの crate を足すときの手順

この手順は Claude の案で、規則の正本ではない。食い違うときは spec と `.claude/rules/dependency-policy.md` を正とする。
対象は、段階 1 の crate の通常・build の依存に、署名・検証・MAC・ハッシュなどの暗号の crate を足す変更である。

1. 足す前に伺う。段階 1 の crate の本番依存の新規は利用者の承認が要る（2026-12-14 の常設の承認は本番のビルドに入らないものが対象）。置き場（`LIB-15` の判定）が未決なら、それも先に伺う。
2. 暗号の backend は `aws-lc-rs` を選び、`ring` を通常・build の依存に足さない。`aws-lc-rs` で満たせないときは `ring` を黙って選ばず、理由を添えて伺う。今の試験専用の `ring` は、この手順では置き換えない。
3. 間接の依存も合わせる。backend を feature で選ぶ crate は `default-features = false` にして `aws-lc-rs` の側だけを有効にする。`jsonwebtoken` を使う場合は `aws_lc_rs` だけで、`rust_crypto` は有効にしない（`DPOL-17`。採否は人が決める）。
4. 本体の依存に TLS の実装を足さない。
5. 署名に `aws-lc-rs` を使う場合は `D-2026-12-17-5` の (3)(c) の条件（版の下限と固定、更新時の確かめ、DRBG の運用の条件、jitter の設定）に従う。確かめの手順の置き場と FIPS の任意の feature は同 (5)(c) で未決なので、その時点で伺う。
6. `dependency-policy.md` の「依存を足す・更新するときの確認手順」を流し、`make lib-deps`・`make jwt-backend`・`make jwt-features`（`DPOL-17`）・`make rsa-absent` と 4 章の逆引きも流す。非既定の feature を足すなら `PROD_FEATURES` にその `<crate>/<feature>` を指定し、これらの確認もその値を付けて流す。ただし `make lib-deps` に渡す `PROD_FEATURES` は本体の 4 crate（`core`・`secret`・`db-tests`・`client`）の要素だけにする。`plugin-oidc` などほかの crate の要素が混じると検査不能（2）になる。残る要素が無ければ、`PROD_FEATURES` を空にして流す。`ring` が通常・build の木に現れないことは、`cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i ring` の出力で確かめる。試験専用 crate の根は出るので、段階 1 の crate がどの経路にも出ないことを読む（4 章の逆引きは `PROD_FEATURES` が未設定の値で、この確認の代わりにしない）。
7. 承認の所在・理由・範囲・確かめの結果を `Cargo.toml` のコメントと PR 本文に書く。この節は書き換えず、日付を付けて追記する。`DPOL-46` のステータスは変えず、spec の更新が要るなら利用者に知らせる。

この向きは、今の要求を緩めない。`rsa`・`openssl`・`native-tls` の禁止、`DPOL-10`・`DPOL-11`・`DPOL-17`、暗号の自作の禁止（`DPOL-47`）は、そのまま守る。

### 6. 限界と気づき

- 通常・build の依存に `ring` が入ることを止める専用の検査は無い。`make jwt-backend` が許す backend は `aws-lc-rs` と `ring` の両方である。`make secret-deps` の許可の表は `secret` だけに掛かる。レビューで見る。検査を足すかは人が決める。
- `make lib-deps` が検査するのは本体の 4 crate だけで、`plugin-oidc` とその feature は対象外である（`scripts/check-lib-deps.sh` の限界）。検査を広げるかは人が決める。
- `Cargo.lock` の `aws-lc-rs` は 1.19.0（`trial-deps` の dev だけ）で、`D-2026-12-17-5` の (3)(c)(i) の下限 1.20.0 より前の版である。この段では上げない。
- 組込み先の最終のバイナリは対象外である。
- CI は `PROD_FEATURES` を設定していないので、これを読む検査は、非既定の feature を自動では合否の対象にしない。手順の 6 の指定は手で行う。

### 7. 受け入れ条件との対応と判定

| 読み替え後の受け入れ条件 | 対応する節 |
| --- | --- |
| 向きは `aws-lc-rs`・TLS は組込み先が選ぶ・試験専用の `ring` は残る・`fandhe-backend` の部品は `ring` を使うことを記録する | 3・4 |
| 本体に署名などの crate を足すときに、この向きを反映する手順がある | 5 |

この記録は、`DPOL-46` を満たしたことを示さない。

判定: （空。人が記入する）
