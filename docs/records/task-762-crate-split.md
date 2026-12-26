# TASK-762 TOTP を別 crate にするかの判定の材料

`TASK-762`（親 Issue #5611）の置き場を決めるための材料。根拠は `LIB-15`（切り出しの 4 つの基準）・`AMTH-1`〜`AMTH-7`・`D-2026-12-03-20`。

**この文書は判定も推奨もしない。** `LIB-15` の判定・形の選び・記録は利用者が行い、答える欄（9 章）は人だけが記入する（`ACPT-7`）。
「合う材料」「合わない材料」は、基準に照らすときに読む事実の並べ方で、並べ分けは Claude の読みである。多さや順番に意味は無い。

- 基準の commit: `e054c656`。spec は `7fbbbb0`（この repo の `docs/spec` の pin は `503b0ee` で、それより古い）。spec の本文は写さず ID で引く。
- 取得日: 2026-12-22（UTC）。

## 1. 経緯と決定

利用者の決定（2026-12-22。#5611 の 3 つのコメント。spec は `D-2026-12-22-10` の (3)(d)(f)(k)）:

- 時刻のずれは、既定も上限も前後 1 段（1 段は 30 秒）。組込み先は 0 段へ締めることだけできる。
- 計算には `totp-rs` 6.0.0 を、別の人の承認を条件に使う（調査は `docs/records/task-762-totp-crates.md`）。
- 置き場は、別 crate にするかの判定（`LIB-15`）を先に行う。判定の記録と `totp-rs` の承認（#6325）が済むまで、crate を作らず、依存も足さず、`hold:boundary` も外さない。

前からの決定（`D-2026-12-03-20`）:

- TOTP・コード・API Key の検証は任意の別 crate に置く向き（(3) の F-amth）。`crate-amth` は仮の呼び名で、名前と段階（1 か 2 か）は未決（(5)(d)）。
- 別 crate を workspace に足すのは、`LIB-15` の判定を人が記録した後（(4)(c)(ii)）。それまでは今の行の置き場で扱う。
- 任意の別 crate を使うかどうかで、行の要求の掛かり方は変わらない（(4)(b)）。

## 2. 今の repo の構成（事実）

| 項目 | 今の状態 |
| --- | --- |
| TOTP の実装 | 無い。core にあるのは、公開の列挙 `AuthEvent` の `TotpRejected` と、`Rng` の説明の中の語だけ |
| 同じ `crate-amth` の予定の部品 | API Key（`api_key`）と届けるコード（`delivered_code`）は core の非公開の module。`lib.rs` の `api_key` の注記は、置き場（`LIB-15`）と公開が人の決定まで非公開とする |
| 時刻と乱数の口 | `ports::Rng` は公開。`Clock` は `pub(crate)` で、公開の形は人の判断待ち（#5234） |
| ハッシュ・HMAC・署名 | core は口（port）で受け、計算する crate を本番の依存に持たない。本番の外部の依存は `psl`・`psl-types`・`subtle` の 3 個 |
| `AttemptGate` | `crates/` に 0 件。#6476 で core に置く予定 |
| feature | core に `[features]` は無い。本体の 4 crate では `secret` の `serde` だけ |
| 版と公開 | workspace の版は 0.0.1 で、`publish = false`。crates.io へ公開するかは別に決める（`D-2026-10-27-8`） |

## 3. 判定の単位（先に決まっていないこと）

`D-2026-12-03-20` の向きは、TOTP・コード・API Key をまとめて 1 つの呼び名で呼んでいる。
#5611 で伺ったのは TOTP の置き場で、次のどれを判定するのかは、どの記録にも書かれていない。

- TOTP だけの crate。
- TOTP・コード・API Key をまとめた crate。core の `api_key`・`delivered_code` を移すかの判断も要る。
- まとめた crate を TOTP だけで始め、残りは後で決める。

単位が変わると、基準 (1) の利用側の数え方と、基準 (2) の契約の範囲が変わる。

## 4. `LIB-15` の基準ごとの材料

基準は番号で引き、見出しは `.claude/rules/library-boundary.md` の「crate の段階」の短い言い方を使う。

### (1) 2 つ以上の利用側、または安全の境界として独立させる理由

| 区分 | 材料 |
| --- | --- |
| 事実 | この repo の中に TOTP を呼ぶ側は無い。`AMTH-5` は、TOTP を第 2 の要素とし、単独のログイン手段にしない |
| 合う材料 | TOTP を使わない組込み先は、`totp-rs` とその依存（外部の crate 21 個。数え方は `docs/records/task-762-totp-crates.md` の 4 章の `--target all`）を取り込まずに済む（別 crate と feature に共通）。ほかの依存と重なる分は減らない |
| 合う材料 | 値を `Display` で出す `Secret`・`Token` を触る範囲を、1 つの crate の中に閉じられる（`AMTH-6`） |
| 合う材料 | core は今、ハッシュを計算する crate を本番の依存に持たない。別 crate ならその状態が続く |
| 合わない材料 | 2 つ目の利用側を示す記録は、読んだ範囲（この repo のコードと記録、spec の `AMTH`・`LIB-15`・`D-2026-12-03-20`）に見当たらない |
| 合わない材料 | crate を分けても同じプロセスで動く。分けられるのは依存と公開範囲で、実行時の隔離ではない |
| 合わない材料 | 依存を任意にするだけなら、core の feature でもできる |
| 分からないこと | 依存の範囲を分けることを「安全の境界」と数えてよいか。組込み先のうち何か所が TOTP を使う予定か |

### (2) 契約の安定と、契約テストでの置き換えの確かめ

| 区分 | 材料 |
| --- | --- |
| 事実 | TOTP の契約は、検証の関数、使用済みの段の保存（`AMTH-4`・`AUDB-75`）、`AttemptGate`（`HOST-26`）の 3 つに分かれる。どれも、この repo のコードには無い |
| 合う材料 | 計算は RFC 6238 で決まっていて、付録の試験ベクトルで実装の置き換えを確かめられる（`AMTH-3`） |
| 合う材料 | 使用済みの段を進める操作は、`PoC-18` がメモリと PostgreSQL の両方の実装で契約テストに掛けた（検証用のコードで、本番の契約ではない） |
| 合う材料 | ずれの幅と `AttemptGate` の形は、2026-12-22 に決まった |
| 合わない材料 | `Clock` の公開の形が決まっておらず、別 crate からは今は使えない（#5234）。招待の判定のように時刻を値（`now_ms`）で受ける形なら要らない |
| 合わない材料 | `AttemptGate` を受ける Rust の型の書き方（総称型か `dyn` か）が決まっていない（#6476 の計画で示す。`D-2026-12-22-9` の (5)(c)） |
| 合わない材料 | `AMTH-1`〜`AMTH-7`・`AUDB-75` は検討中で、本番の契約テストは無い |
| 分からないこと | 失敗が続いた値を使えなくする規則（`AMTH-7` の 2026-12-11 の追記）を何の単位で数え、どこに置くか（`D-2026-12-11-5` の (5)(b)） |
| 参考 | `crates/backend` の判定では、2026-12-17 に利用者が (2) を「今は満たさない」とした（`docs/interim/README.md`）。TOTP の判定ではない |

### (3) 組込み先の DB・組織モデル・配備への非依存

| 区分 | 材料 |
| --- | --- |
| 事実 | 秘密の保管・使用済みの段の保存の実装・登録画面・試行の計数は組込み先が持つ（`AMTH-1`・`AMTH-4`・`AMTH-6`・`AMTH-7` の予定の分担） |
| 合う材料 | 検証に要る入力は、秘密・コード・時刻・使用済みの段・port で、組織や DB の具象型は要らない |
| 合う材料 | `totp-rs` は `std` を外すと OS の時刻を読まず、時刻を引数で受ける（`HOST-1`） |
| 合わない材料 | 別 crate にすること自体から来るものは、見当たらない |
| 分からないこと | ずれの設定を core の設定の型（`AuthConfig`）に置くか、方式の crate の型に置くか。登録の前に求める本人のセッションと最近の認証（`AMTH-2`）を、core のどの公開の型で受けるか |

### (4) 暗号の基本処理を自作しないこと

| 区分 | 材料 |
| --- | --- |
| 事実 | 計算は `totp-rs`、HMAC と SHA-1 は同 crate が使う `hmac`・`sha1`、比較は `constant_time_eq` が行う |
| 合う材料 | こちらで書くのは、値を出さない包み・ずれの幅の制限・使用済みの段の拒否で、ハッシュや比較は書かない |
| 合う材料 | `make crypto-scan` は、どの形でも掛かる（新しい member は、分類するまで検査不能で止まる） |
| 合わない材料 | `totp-rs` の承認がまだ無い（#6325）。承認されないと、この材料は成り立たない |
| 分からないこと | `totp-rs` の外部の監査の有無。同 crate の試験に RFC のベクトルが無い点（`PoC-18` の記録）を、こちらの試験で補えば足りるか |

## 5. 3 つの形の比較

| 見る点 | 別 crate | core の任意の feature | core の通常の依存 |
| --- | --- | --- | --- |
| `totp-rs` が入る組込み先 | その crate を依存に書いた所だけ | feature を有効にした所。同じビルドの中でほかの crate が有効にすると、全体で有効になる（Cargo の feature の統一） | 全ての組込み先 |
| core の公開 API | TOTP の型は増えない。方式の crate が使う core の型と口は公開が要る（今は `Clock` が非公開。時刻を値で受けるなら要らない） | feature を有効にしたときだけ TOTP の型が増える | TOTP の型が常に増える |
| 今の検査の届き方 | crate 間の依存・暗号の走査などは、分類を足せば届く。本体の 4 crate だけを見る検査（公開 API の差分・禁止の依存など）には、足さない限り入らない | `make build`・`make test`・clippy は feature を付けずに流すので、有効にして流す口が要る。`cargo deny` は全 feature、`make lib-deps` は既定と `PROD_FEATURES` の分を見る | 今の検査がそのまま掛かる |
| 作るときに直す所（grep で見つけた範囲） | workspace の `members`、`coding-rust.md` の crate の表、`check-crate-deps.sh` の許可表、本番の member を並べる検査（暗号・HTML・監査の ID・試験の経路・`vendored` など）とその回帰テスト | `Cargo.toml` の `[features]`、`PROD_FEATURES` の扱い、feature を有効にした試験 | `Cargo.toml` の依存 |
| 規約の手続き | 判定の記録の後も、作る前に利用者に確かめる（`library-boundary.md`） | 本体の本番の依存の新規は伺う（`dependency-policy.md`）。同規約は「既存 crate への新しい feature の追加」も伺う対象に挙げる | 本体の本番の依存の新規は伺う（同左） |

依存の向き: 方式の crate は core と `fandhe-auth-secret` に依存する形になる（同じ向きの例は `fandhe-auth-plugin-oidc`）。core から方式の crate への依存は循環になるので作れない。

### 後から移すときの手間（Claude の読み）

| 移し方 | 手間 |
| --- | --- |
| core（feature・通常の依存）→ 別 crate | core の公開項目と feature が消える。どちらも Cargo の semver の案内では major。core は別 crate に依存できないので、core から再公開して残すこともできない |
| 別 crate → core | 別 crate が core の型を再公開すれば、利用側の書き方を保てる。空になった crate をいつ消すかは残る |
| core の feature → 通常の依存 | 利用側は壊れない。feature の名前を残すかを決める |
| core の通常の依存 → feature | 有効にしない利用側から公開項目が消えるので、互換を壊す。既定で有効にすれば、既定の feature を切った利用側だけに及ぶ |

- 今は公開しておらず、版は 0.0.1。公開 API の差分検査は掛かり、版を上げられるのは人が出すリリースの PR だけである（`D-2026-12-17-4` の (3)(b)。#7295 での版上げは、その PR に限った例外で、`D-2026-12-21-1`）。通常の実装の PR では版を上げて通せないので、互換を壊す移し方は、その前に利用者への確認と個別の判断が要る。 （→ 2026-12-25: 最初の公開までの意図した破壊的変更の PR は、`D-2026-12-25-4` の (3)(j) で改められた。`task-717-versioning.md` の「追記: 版を上げる手順」）
- 非公開の module として core に置いておく間は、移しても公開 API は変わらない。今の `api_key` がこの形である。

出典: Cargo Book の「SemVer Compatibility」（公開項目の削除・feature の削除は major、feature と依存の追加は minor）。

## 6. 形の選びに掛かるほかの点

### `AttemptGate`

決定（2026-12-22）:

- 形と確かめ方は、#6470 と #6475 のコメント（spec は `D-2026-12-22-9` の (3)(d) と `D-2026-12-22-10` の (3)(g)）にある。要点は、検証の関数が port を引数で受けて検証の前に呼び、拒否なら検証に進まないこと。

Claude の読み（決定ではない）:

- port の定義は、どの形でも core に置く（復旧コードや招待の検証も使う）。port のメソッドが `async` なので、TOTP の検証の関数も `async` になる。
- #6470 のコメントは、本体が検証の前に port を呼ぶと書く。別 crate では、この「本体」を、方式の crate の検証の関数と読むことになる。`HOST-26` の前提は、方式の crate も検証の前に上限が掛かることを引く側に数えている。
- feature では、走査が既定の feature だけを見ると TOTP の関数を見落とす。別 crate では、走査の対象にその crate を足さないと見落とす。

分からないこと: #6479 の走査がどの crate と feature を見るか。`TASK-762` の前提に `TASK-815` が無いので、どちらを先に作るか。

### 契約テストの置き場

- `scripts/check-lib-deps.sh` は、本体の 4 crate（`db-tests` を含む）が、4 crate の外の `fandhe-` で始まる crate に依存すると失敗にする。
- 別 crate に使用済みの段の保存の trait を置くと、今の検査のままでは `db-tests` にその契約テストを置けない。方式の crate の中か、別の試験の crate に置くか、trait だけを core に残すかを選ぶ。
  任意の crate の store の契約はその crate が持つ向き（`D-2026-12-03-20` の B-store）で、`AUDB-75` は core の担当表から外す案になっている（`docs/records/` の `TASK-824` の記録）。
- feature にすると、`db-tests` にも同じ feature を通す口が要る。通常の依存なら、今の `db-tests` に足せる。
- どこに置いても、組込み先が `dev-dependencies` で流せる公開の形が要る（`LIB-11`・`LIB-12`）。
- `make db-contract` の走査の範囲は `crates/db-tests/` と core の `db_contract` で、方式の crate の中は見ない。

### crate の名前（決めない。候補の付け方だけ）

- 接頭辞は `fandhe-auth-`、ディレクトリは `crates/<接頭辞を除いた名前>`（`D-2026-10-28-1`）。
- 付け方は、方式の名前（TOTP だけの単位のとき）か、方式をまとめた名前（まとめる単位のとき。`PoC-18` は検証用の crate で複数形の総称を使った）。
- `fandhe-auth-plugin-` で始めると、`check-lib-deps.sh` が外部ログインの Plugin として扱う。`crate-amth` は仮の呼び名で、候補ではない。
- crates.io で名前が空いているかは調べていない。

### 段階

- 段階 1 に入れると、`publish.workspace = true` を継ぐ形になり、最初のリリースのメンバーになる。「本体の 4 crate」と「段階 1 の一覧」の文（`LIB-1`・`LIB-14`）をどう直すかも決めることになる。
- 段階 2 に入れると、`publish = false` を直接書く形になり、最初のリリースに入らない。TOTP を v1 に入れる決定（`D-2026-10-30-3`）との関係を決めることになる。
- feature と通常の依存では、新しい crate が無いので段階の問いは起きない。

## 7. 先行の例

どの例も、既定ブランチの `Cargo.toml` を 2026-12-22 に読んだ。`torii` は公開版と既定ブランチで分け方が違うので、crates.io の配布物も読み、2 つを分けて書く。どれに倣うかは書かない。事情が違うので、数だけを比べない。

| 例 | 分け方 | 一次の出典 |
| --- | --- | --- |
| `webauthn-rs`（passkey。`b7b4300c`） | 1 つの workspace の中で crate を分ける。利用側向けの `webauthn-rs`、低い層の `webauthn-rs-core`、共有の型の `webauthn-rs-proto` | `github.com/kanidm/webauthn-rs` の `Cargo.toml`・`README.md` |
| `password-auth`（RustCrypto。`b26f94fc`） | 方式（`argon2`・`pbkdf2`・`scrypt`）は 1 つずつ別の crate。束ねる crate が、それを任意の依存として feature で選ばせる。既定は `argon2` だけ | `github.com/RustCrypto/password-hashes` の `Cargo.toml` と `password-auth/Cargo.toml` |
| `mongodb`（公式の driver。`fcbb705d`） | 1 つの crate の中の feature。`aws-auth`・`azure-oidc`・`gcp-oidc`・`gssapi-auth` が、その方式だけの依存を引く。どれも既定では無効 | `github.com/mongodb/mongo-rust-driver` の `driver/Cargo.toml` |
| `torii` の公開版（認証の部品集。`torii` 0.5.3・`torii-core` 0.5.2。どちらも 2025-12-23） | 方式は core の中。`torii-core` の `src/services/` に password・passkey・OAuth などがある。前は方式ごとの別 crate で、`torii-auth-password`・`torii-auth-passkey` は 0.3.1（2025-07-04）が最後 | crates.io の各 crate と配布物 |
| `torii` の既定ブランチ（`fdaf730c`。crates.io には未公開） | 方式をまとめた別 crate の `torii-services` に出し直している。2026-08-11 の commit「refactor!: move services out of torii-core」（`787d0798`）で移した | repo の commit と `Cargo.toml`（個人アカウントの repo。パスは書かない） |

## 8. 確かめていないこと

- 3 つの形を実際に組んだビルド・検査・試験。5 章は、今のファイルと script を読んだ結果である。
- 「作るときに直す所」の網羅。script の中の member の一覧を grep で探しただけである。
- 組込み先が TOTP を使う予定と時期。
- `torii` が、方式ごとの crate を core の中へ入れた理由（調べていない）。既定ブランチで出し直した理由も、commit の本文（Tokio に依存する部分を外し、core をブラウザの WASM でもコンパイルできるようにする）のほかは調べていない。

## 9. 利用者が答える欄（人が記入する。Agent は書かない）

| 決めること | 利用者の答え |
| --- | --- |
| 判定の単位（TOTP だけ・TOTP とコードと API Key・ほか） | （空欄） |
| 基準 (1) | 未記入（人が記入） |
| 基準 (2) | 未記入（人が記入） |
| 基準 (3) | 未記入（人が記入） |
| 基準 (4) | 未記入（人が記入） |
| 選ぶ形（別 crate・core の任意の feature・core の通常の依存・ほか） | （空欄） |
| 別 crate のときの名前と段階 | （空欄） |
| 判定した日と `D-` の番号 | （空欄） |
