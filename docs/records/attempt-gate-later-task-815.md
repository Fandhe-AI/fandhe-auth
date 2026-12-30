# TASK-815 後から足す検証の関数に掛かる走査（7/8・#6482）

対象は `HOST-26`（検討中）。変更は試験と記録だけで、本番の関数・公開 API・依存・CI は変えていない。
規則 ID（G7・G8）・区分・表の形は Claude の案で、人の確認待ち。結果は〔仮想〕の静的な走査で、ステータスは変えない（`ACPT-7`）。
走査の本体と G1〜G6 は [attempt-gate-scan-task-815.md](attempt-gate-scan-task-815.md)。

## 塞いだ穴

| 穴 | 仕組み（`crates/core/tests/attempt_gate_scan/later.rs`） |
| --- | --- |
| 新しい crate をディスクから拾う経路の試験が無かった | 合成の crate を `CARGO_TARGET_TMPDIR` の下に作り、実物と同じ読み方で読んで判定する。口を取らない検証の関数は G1、口を取る形は G3（固定の一覧に無い）、口の実装は G5。`src` の無いディレクトリは `Err` |
| `crates/<名前>` 以外のメンバーは走査の外 | ルートの `members` が全て `crates/<1 段の名前>` で、走査する本番の crate と試験専用の一覧の和と一致することを固定する |
| `pub struct TotpCode(SecretString)` を動詞でない `enter` で受けると通る（ほかの合成例は `host26_scan_detects_unclassified_secret_holders`） | G7 |
| 外部の trait の実装: `host26_scan_detects_foreign_trait_methods` の合成例（指す型がタプル・配列で `self` で受ける例を含む）と、`impl ext::V for X` の関数ポインタの定数 | G8 |
| 本体の総称の trait に秘密の型を入れて書いたメソッド・関連定数: `host26_scan_detects_secrets_through_own_generic_traits`・`..._through_trait_consts` の合成例 | G8 |
| 同じ形の空の実装が継ぐ既定のメソッド・定数: `impl W<PresentedRefresh> for X {}`・境界・`W<Self>`・`use .. as ..` の別名（波括弧・2 段）の合成例 | G8 |

## 規則

- G7: `SecretString`（別名を含む）を欄か型引数に持つ公開の型（非公開・`pub(..)` の型を挟む形を含む）は、種の型か固定の表にある。公開の型に届いたら、そこから先へは広げない。
  - `pub(..)`・非公開の型の名前は、定義した crate（非公開は module）の中だけで当てる。別の crate の同じ綴り（列挙子名など）には当てない。
  - マクロの変数の型名（`$name`）は表の行にしない。`pending_authz.rs` の `opaque_secret!` の呼び出しが `PendingAuthzNonce`・`PendingAuthzState` の 2 つであることを固定し、ほかの場所は違反。
  - 表にだけ残る行も違反。
- G8: 本番に宣言の無い trait の実装のメソッドが、秘密の型を引数・囲みの型引数・trait の型引数・`self` で受けるか、検証の動詞で始まれば違反。
  除くのは `Debug::fmt` と `Drop::drop` の 2 つだけ。
  本番に宣言のある trait の実装は、秘密の型を引数・囲みの型引数・trait の型引数で受け、宣言の側が G1 の候補でも口を取る形でもなければ違反
  （非公開の trait は除く。同じ綴りの trait とメソッドの宣言は全てが満たすこと）。`self` の受け手と動詞の名前は、実装の側では見ない。
- G8 の外部の trait で `self` を受けるメソッドは、指す型の字句の全体を見る。本体の trait の名前は、継がれる既定の項目では `use .. as ..` の別名を元の名前に戻して照合する。
- G8（関連定数）: trait の実装の定数は、型に秘密の型（別名・参照・`Option`・関数ポインタの中を含む）があるか、囲みの型引数の境界・`where`・指す型の型引数に秘密の型があれば対象。
  trait の型引数だけが秘密で定数の型に現れないものは数えない。本体の trait は、同じ綴りの宣言が全て非公開か型に秘密の型を持てば違反にしない（G1 の側で見る。宣言の境界は数えない）。
  外部の trait は対象なら違反。定数の名前の動詞は見ない。
- G8（継がれる既定の項目）: 本体の trait の実装で、trait の型引数（`Self` は指す型）か囲みの型引数の境界に秘密の型があれば、その trait の既定の本体を持つメソッドと値を持つ定数も、
  上の宣言の条件を満たすこと。実装が上書きしているかは見ない（厳しい側）。

## 測った件数（`origin/main` の `c479fad46` の上）

- 走査したファイル 360・公開の関数 1325・表に要らない `new` 15・G1 の表 179 行（判定待ち 35）。G1 の表と判定待ちの件数は変えていない。
- G7: 固定の表 19 行と、マクロの定義 1 件（`main` の `d5380ea0` を取り込んだ後は 21 行。下の表の `PluginFlow`・`IdpAnswer`）。
  2026-12-27 の追記（#7952。上の文は記録した時点のもの）: `SessionHandle` は秘密値の型ではなくなった（値を `SecretString` で持たない）ので、固定の表から外して 20 行にした。下の表の `SessionHandle` の行は当時の記録として残す。
  2026-12-27 の追記（#5435）: `AuthEvidence` が `nonce` の観測値を持つので 1 行足して 21 行にした（下の表。Claude の読み）。
  2026-12-27 の追記（#7906。上の文は記録した時点のもの）: `IssuedTokenSet` は `SecretString` を直接持たず `NewRefresh`（表の行）で受ける形になったので、固定の表から外した（2026-12-28 の `main`〔`3dc4a73e`〕を取り込んだ版で 21 行）。下の表の `IssuedTokenSet` の記載は当時の記録として残す。
- G8（メソッド）: 除外を外すと 41 件が当たり、`Debug::fmt` が 40 件、`Drop::drop` が 1 件（`c479fad46` の上で測った値）。除外を掛けると 0 件。
- G8（関連定数・継がれる既定の項目）: 実物のソースで 0 件。

## G7 の固定の表の理由

区分は「提示された値を受ける型でない」という読み（Claude の読みで、決定ではない）。

| 型 | 理由 |
| --- | --- |
| `RenewedTokens`・`StoredRefresh`・`NewRecoveryCode`・`IssuedTokenSet`・`NewRefresh` | 発行した値か、受け取って保存する値 |
| `SessionValueHash`・`WebauthnStatePayload` | 保存する本体と保存用のハッシュ |
| `OutboundRequest`・`OutboundResponse`・`ConnectionSecrets` | 自分の側の秘密と通信の入れ物 |
| `SessionId` | 内部の識別子。値との関係は未決（`TASK-213`） |
| `SessionHandle` | 認証に使わない識別子 |
| `StateToken`・`BeginOutcome` | 本体が作って渡す値 |
| `FlowState` | 保存する進行中の状態（比較用の形と封じた値） |
| `AuthEvidence` | Plugin の観測値を運ぶ認証根拠。外からは観測値を付けられない（`with_verified` は crate 内）。Plugin の入口（#7788）で公開するときに見直す |
| `SessionRefresher` | 束ねの結果に更新後の値を持つ入口。`run` は G1 の表の判定待ち |
| `RegistrationValue`・`LoadedRegistrations` | 組込み先が読み込む登録の項目の値と、その束 |
| `PrincipalScopeFixture` | 契約テストの準備の束 |
| `PluginFlow`・`IdpAnswer` | 外部ログイン Plugin の契約テストが作って渡す流れの値と、模擬 IdP の応答（作るのは `db-tests` だけ。#5233 で入った型） |

このうち `SessionRefresher`・`RegistrationValue`・`LoadedRegistrations`・`FlowState`・`BeginOutcome`・`PrincipalScopeFixture` の 6 件は、
4/8 の記録の「足さない公開の型と理由」に無く、今回定義を読んで足した読み。
`PluginError` は、別の crate の `pub(crate)` の型と列挙子 `Nonce` の綴りが同じことだけで当たったので、名前を crate の中に絞って外した（表の行にしていない）。

## 検証の関数・方式の crate を足すときの手順

1. 人が `LIB-15` の判定を記録し、crate を `scripts/check-crypto-primitives.sh` の分類と `main.rs` の `PRODUCTION` に足す。置き場は `crates/<名前>` にする。
2. 提示された値の型は `main.rs` の `SEEDS` に足す。提示を受ける型でなければ、G7 の表に理由を書く。
3. 検証の関数は口（`AttemptGate`）を引数で受け、`GATED` に 1 行足す。
4. 呼び出しの試験（拒否なら進まない・1 回呼ぶ・種類と本人が合う）を足す（2026-12-24 の利用者の決定。#6475 のコメント。
    [task-815-attempt-gate.md](task-815-attempt-gate.md) の「利用者の決定」は spec への記録はまだと書く。この 3 点の決定 ID と項は未確認）。（→ 2026-12-28: この 3 点は `D-2026-12-24-3` の (3)(b) に記録された。上の文は記録した時点のもの）
    期待を型と試験の両方で確かめることは `D-2026-12-22-10` の (3)(g)。

## 限界

字句の走査なので、別名・マクロ・総称を組み合わせた形は一般に漏れうる。下の一覧は確かめた分であって全部ではなく、人のレビュー（`TASK-83`）の代わりにならない。

- `&str`・`[u8; N]` などの生の値を、動詞でない名前の関数で受ける形は候補に入らない。
- 表にある公開の型を包むだけの新しい公開の型（`pub struct X(StateToken)` の形）は、広がりが公開の型で止まるので G7 にも G1 にも出ない。
- G7 は `SecretString` だけを起点にする（`fandhe-auth-secret` が公開する型は今はこれだけ）。秘密を `String`・`Vec<u8>` で持つ型は見ない。
- マクロが組み立てる名前、`derive` が作る比較などの実装は見えない。
- trait は名前で見るので、本体の trait と同じ名前の外部の trait は本体の側と読む。`Debug`・`Drop` と同じ名前の別の trait の `fmt`・`drop` も除く。
- 本体の trait を秘密の型に実装して `self` で受ける形（宣言が秘密の型を名指さず、動詞でもない）は、G1 にも G8 にも出ない。
- マクロの呼び出しで `,` の後ろに実装を渡す形（`m!(X, impl Service for X { .. });`）の中の実装は出ない。
- 総称の struct の固有メソッド（`impl<T> Ck<T> { pub fn enter(&self, v: T) {} }` と `pub type Rc = Ck<PresentedRefresh>;`）は出ない。
- マクロを別名で呼ぶ形（`use opaque_secret as os; os!(ZzCode);`）は出ない。
- G8 は戻り値だけに秘密の型が現れる形（外部の trait で秘密の型を作る形）を見ない。
- 宣言の側が G1 の候補になる項目（例 `fn issue(&self, v: T) -> SecretString`、定数 `const issue: fn(T) -> SecretString`）は、実装の側で数えない。
  G1 の表に行があれば、後から `T` に提示された値の型を入れる実装は G1 にも G8 にも出ない（表に行を一時的に足した状態で、2 つとも確かめた）。
- 秘密の型が字句に現れない実装は出ない: 全ての型を受ける `impl<T> S<T> for X`（メソッドも定数も）、型をマクロの変数で受ける実装（`impl S<$t> for X` と `m!(PresentedRefresh)`）。
- 呼ぶ項目の無い形は出ない: 使い道の無い関連型（`type F = fn(PresentedRefresh) -> bool;` だけ）。
- 関連型に入れた秘密の型は、実装の側の規則でなく別名の扱いで当たる（`type Req = PresentedRefresh;` があると、`Req` という字句が全体で秘密の型になる）。
  その名前を使う宣言・実装が G1・G8 に出る。実物の型引数と同じ短い名前だと、無関係な G1 も出る。
- 継がれる既定の項目は、本番に宣言のある trait だけ。外部の trait の既定の項目と、秘密の型が指す型だけにある実装（`impl S for PresentedRefresh {}`）は見ない。
- 外部の trait の定数が、`&str` などの生の値を受ける関数ポインタを持つ形は出ない。
- `members` に書かれていない path 依存の crate（cargo が自動でメンバーにする形）と、別の workspace に置いた crate は見ない。
- `scripts/check-crypto-primitives.sh` の照合は `crates/<1 段の名前>` のメンバーだけを見る。ほかの形は上の試験が落とす。
- タプル・配列を指す `impl` の中で `Self` を使う形（関連定数の型・`self` でない引数）は、`Self` が指す型の末尾の 1 語に置き換わるので、秘密の型を見落とす。
  8/8 で合成例 4 つ（`(PresentedRefresh, u8)`・`[PresentedRefresh; N]` の 2 形 × 定数の型と引数）を一時的に掛け、違反は 0 件だった。走査は広げていない。
- `single_use_contract.rs`（6/8）は `core` の試験の中だけの部品で、別の crate からは使えない。
- 追跡先は #6475、CI の確かめは #6483。走査の合格は、前段の制限があることや `HOST-26` を満たしたことを示さない（`D-2026-12-03-20` の (4)(c)(i)）。人のレビュー（`TASK-83`）の代わりにもならない（`CG-2`）。

## 検証の結果

`origin/main` の `c479fad46` を基点にした作業ツリーで実行した。「足す前」と書いた項は、関連定数と継がれる既定の項目を足す前に実行した値。

- 変更の前の走査に穴の合成例（種の型に無い秘密の型を動詞でない関数で受ける形、外部の trait の実装 3 例）を足すと、違反は 0 件だった。
- レビューの指摘の後、本体の総称の trait に秘密の型を入れる合成例を足すと、直す前の違反は 0 件だった。直した後は G8 が出て、実物のソースの違反は 0 件。
- その後の指摘で、同じ trait の関連定数と空の実装の合成例を掛けると、直す前の違反は 0 件だった。直した後は G8 が出て、実物のソースの違反は 0 件。
  足した条件を 1 つずつ外すと、それぞれ試験が落ちることを確かめてから戻した。
- `cargo test -p fandhe-auth-core --test attempt_gate_scan --locked`: 終了コード 0（35 passed・0 failed）。
- `cargo test -p fandhe-auth-core --test free_text_judgement_scan --locked`: 7 passed・0 failed。
- 足した後: `cargo clippy -p fandhe-auth-core --tests --locked -- -D warnings`・`cargo fmt --all --check`・`make check`: 終了コード 0。
- 足す前: `make lint`・`make build`・`make secret-scan`: 終了コード 0。
- 足す前: `make test`: 終了コード 0（7241 passed・0 failed・346 ignored）。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。
- 2026-12-27: AI による一次監査を 2 回した（上の「未実施」は、その前の時点の文）。1 回目の中 1 件（`use .. as ..` の別名で継ぐ形と、タプル・配列に `self` で受ける形の漏れ）と低 1 件を直し、2 回目は高 0・中 0・低 1（この行の追記）。足した判定を 1 つずつ外すと `attempt_gate_scan`（35 passed）が落ちることを確かめた。人のレビュー（`TASK-83`）の代わりにならない。
- 2026-12-27: `main` の `d5380ea0` を取り込むと、#5233 で入った `PluginFlow`・`IdpAnswer` を G7 が検出して試験が落ちた。定義を読み、契約テストの部品として表に 2 行を足した（Claude の読み）。足した後は `attempt_gate_scan` が 35 passed。
- 2026-12-27（8/8 で足した注。上の監査の 2 項の関係）: 「`security-auditor` の監査は未実施」はその項を書いた時点の文。その後に AI の一次監査を 2 回した。人のレビュー（`TASK-83`）はこれとは別で、AI の監査は代わりにならない。
- 2026-12-27 追記（#5234。上の数は記録した時点のもの）: 依存ポートの契約テストの模擬の部品 `mock::FixedSecrets` を G7 が検出した。返すために持つ試験の値で、提示された値を受ける型でないという読み（Claude の読みで、人の確認待ち）で、固定の表に 1 行を足した（22 行。その後 `main` の #8068 を取り込んで 21 行、2026-12-28 の `main` を取り込んで 22 行）。

## 8/8 CI で流れることと、読み方の確かめ（#6483）

2026-12-27。`origin/main` の `eb7dbcde6` を基点にした作業ツリー。変更は試験・`attempt_gate.rs` の doc 1 文・記録で、本番のコード・公開 API・依存・CI の設定は変えていない。
`HOST-26` のステータスは変えず、満たしたとは扱わない（`ACPT-7`・`CG-2`）。

### CI で流れる仕組み

- `.github/workflows/ci.yml` の `build-test` ジョブ（check 名 `make build + make test`）が `make test`（`cargo test --workspace --locked`）を流す。走査（`crates/core/tests/attempt_gate_scan/`。G1〜G8）と呼び出しの試験は通常の試験なので、この中に入る。`#[ignore]` は走査に 0 件。
- 過去の実績（この段より前の PR #8100。run `52066926069`・`b15068fe1`。ログを読み直した）: `attempt_gate_scan` 35 passed・0 failed・0 ignored。`attempt_gate::*`（`single_use_contract` を含む）、`invitation::tests::redeem_tests` の `HOST-26` の 6 件、`recovery_code_redeem::tests` の 2 件、`invitation_start`（9 passed）・`invitation_registration_paths`（13 passed）、`host26_denied_attempt_stops_at_the_invite_step`・`host26_one_admission_is_not_reused_by_a_second_attempt`、`attempt_gate.rs` の doctest（`compile_fail` を含む）が `ok`。
- この段の PR の CI の結果は PR 本文に書く。
- CI で `make test` が流れることを見る Rust の試験は足していない。その試験も同じ `make test` で流れるので、外されると一緒に消える（Claude の案）。

### この段で足したもの

- 走査の空振り防止の下限を、実測（ファイル 378・公開の関数 1403・表に要らない `new` 15）の約 9 割に合わせ、ファイルと公開の関数を 340・1262 へ上げた（`new` の 13 は据え置き）。
- `opaque_secret!` の違反の文に、呼び出しのあるファイルと型の名前の組を出す。判定は変えていない。別ファイルに呼び出しを足す変異は、直す前は落ちた。
- 常に許可する口では本体が試行を止めないことの試験を 2 件足した（招待・復旧コード。各 `always_allowing_gate_is_never_stopped_by_the_core`。件数 100 は上限の値ではない）。本体に一時的な打ち切りを入れると 2 件とも落ちることを確かめて戻した。
- `attempt_gate.rs` の doc に、前段の制限が無い構成を本体の要求を満たす構成と読まないことを足した。「常に許可を返す実装を含む」は Claude の読み。

### 計数・既定値・上限を作っていないことの確かめ

- `TASK-815` の 1/8〜7/8 のマージのコミットが `crates/*/src/` に足した行（試験専用のファイルを除く）を語の grep で調べた。計数の変数・上限や窓の定数・既定値・設定の欄は見つからなかった（当たりは `attempt_gate.rs` の試験の module の中だけ）。
- `attempt_gate.rs` の試験以外は、列挙 2 つと trait だけ。`check_value_reason`・`verify_recovery_code` は口を 1 回呼び、数えない。
- `AuthConfig` の `authz_requests_per_source`（`OPRV-24`・`THRT-30`）と `delivered_code_max_failures`（`AMTH-9`・`LIFE-63`）は別の行の設定で、`TASK-726`（#7801）が足した。`TASK-815` が作ったものではなく、変えていない。

### 読み方の確かめ

- `eb7dbcde6` の上で `HOST-26`・`AttemptGate`・「前段の制限」「前段の試行」を grep した（行数は `docs/` 106・`CHANGELOG.md` 7・`crates/` 211・`README.md` と `AGENTS.md` は 0）。`docs/` と `CHANGELOG.md` は当たりの行を読んだ（長い行は先頭だけのものがある）。`crates/` は `AttemptGate` だけに当たるコードの行を除き、残る語に当たる行を重ねを除いて読んだ。口があることを前段の制限がある・要求を満たすと読める文は見つからなかった（語の grep の範囲で、漏れが無いことの証明ではない）。
- `crates/db-tests` の `HOST-26`・`AttemptGate` は 0 件（合格の項目として数えていない）。
- `minimal-host` の試験用の口 2 つ（`tests/ports.rs`・`tests/flow/mod.rs`）は「前段の試行の制限そのものではない」と書いている。

### 検証の結果

- `cargo test -p fandhe-auth-core --test attempt_gate_scan --locked`: 終了コード 0（35 passed・0 failed・0 ignored）。`-- --ignored --list` は 0 件。
- `cargo test -p fandhe-auth-core --locked`: 終了コード 0（4092 passed・0 failed・1 ignored）。
- `cargo test -p fandhe-auth-minimal-host --locked`: 終了コード 0（351 passed・0 failed・5 ignored）。
- `make lint`・`make check`・`make secret-scan`: 終了コード 0。
- `make test`: 590 秒の制限内に終わらず（終了コード 124。打ち切りまでの 0 failed）、手元では未検証。
- セキュリティの確認は実装の担当の自己確認だけで、この段の `security-auditor` の監査は未実施。

### 残り

- 判定待ちの関数 35・公開の型 2・値 1（`AttemptDecision::Allow`）は利用者の答え待ち（#6475・#7982）。

## 2026-12-27 の追記（#8051）

`client` の `RefreshRevocationPort::revoke_refresh` が G1 の候補に当たり、`request_refresh` と同じ判定待ちで表に足した。表は 189 行、判定待ちは 36（上の件数は記録した時点のもの）。対象外への分類はしていない。

## 2026-12-27 の追記（#8122）

契約テストの口 `RecoveryFlowInterleavedStart` の `start_recovery_with_interleaved_change` と `start_recovery_held_before_consume` を、試験の部品（`Kind::Contract`）として表に各 1 行足した。表は `main` の取り込みの後で 194 行で、判定待ちの件数は変えない。

## 2026-12-28 の追記（#8132）

契約テストの口 `RecoveryFlowReissueControl` の `start_recovery_held_before_commit` を、試験の部品（`Kind::Contract`）として表に 1 行足した。表は 195 行で、判定待ちの件数は変えない。

## 追記（2026-12-28。#8151）

上の件数は記録した時点のもので、書き換えない。`db-tests` の保存の口の契約ケースの公開の型は、G7 の固定の表に `StoredRecord` の 1 行（読み戻しの結果。#8112 が入った `main` を取り込んだ版で 22 行から 23 行。#7906 が入った `main`〔`92bb3f42`〕を取り込んだ版で 21 行から 22 行）を足した。環境の `new_records`・`login_again` は組（`RenewedTokens`）を受け、秘密値の型を直接受けないので G1 の候補にならず、表の行は持たない（取り込んだ版の表は `main` と同じ 199 行。#7906 の後は 197 行）。走査の規則と判定待ちの行は変えていない。区分は Claude の読みで、人の確認待ち。

## 2026-12-30 の追記（#8097）

上の件数は記録した時点のもので、書き換えない。`client` の公開の型のうち秘密値の型を持つ 3 つを G7 の固定の表に足した。表は 22 行から 25 行（`D-2026-12-30-10` の (3)(c)。緩める向き）。

- `client/src/pending_port.rs` の `PendingStartKey`・`SealedPending`。理由は「発行した値か、受け取って保存する値」（Claude の案で、人の確認待ち）。
- 同じファイルの `PendingContext`。理由は「本体が公開の設定と保存の鍵から組み立て、暗号の口に渡す値（保存しない）」（Claude の案で、人の確認待ち）。

G1 の固定の表の 7 行は [attempt-gate-scan-task-815.md](attempt-gate-scan-task-815.md) の同じ日の追記。
