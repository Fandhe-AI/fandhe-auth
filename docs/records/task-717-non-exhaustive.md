# TASK-717 (6/8) non_exhaustive の検査の記録

文中の「1/8 の N 章」等は `task-717-versioning.md` の章を指す。context 予算のため 6/8 の節を別ファイルにした（#5218）。

## 6/8 `non_exhaustive` の検査（#5218）

事実と ID だけを書く。判定・「確定」への変更・結線・例外の承認は人が行う（`ACPT-7`）。`LIB-22` の検査。規則 ID（`NE1`）はこの記録の中だけの呼び名で、書き手の提案。

### 1. 目的と範囲

- 本体の公開の列挙型・構造体に `#[non_exhaustive]` が付いているかを見る。付けない型は、付けない理由が API の文書にあることを見る（`LIB-22` の読みは書き手のもの）。
- 入口は `make non-exhaustive`（名前は暫定。`scripts/check-non-exhaustive.sh`）。`make check`・`make lint`・CI には結線していない（`make deprecation`・`make lib-api` と同じ扱い。結線は未決）。`Cargo.toml` の lint 設定・ソースの `#![deny]` は触っていない。
- どの型に付けるか・付けない理由の中身は人が決める。この段は既存の型に属性も目印も足していない（付けるのは破壊的変更で、`api-diff`・版・移行の手順が絡む）。

### 2. 基準

- origin/main の commit は `bfd37b72`（2026-12-17）。spec の pin は `git ls-tree origin/main docs/spec` の `287e549`。
- clippy 0.1.100（MSRV の toolchain）。新しい依存・道具は入れていない（python3 は `api-diff` で既に前提）。

### 3. 規則（書き手の提案）

| ID | 内容 | 違反 |
|---|---|---|
| `NE1` | clippy の `exhaustive_enums`・`exhaustive_structs` が検出した型の直前（doc コメントと 1 行の外側属性だけが続く範囲）に `/// non_exhaustive を付けない理由: <空でない文>` の行が無い | 1 |

- 検出は `--force-warn` で流すので、ソースの `#[allow]`・`#[expect]`・`#![allow(warnings)]` では抑止されない。`-A warnings` は渡さない（検出が 0 件になる）。
- 抑止の属性の有無は判定に使わない。目印だけで「理由が文書にある」とみなす。目印の中身（理由として妥当か）は見ない。
- 空行・複数行の属性・`#[doc = ...]`・ブロックコメント・別の項目に当たったらたどるのをやめる（目印が無ければ違反。安全側）。目印の文言と置き方は書き手の提案。

### 4. 使い方と終了コード

- `make non-exhaustive`。引数は取らない。検査を外す引数・環境変数は無い（`DPOL-30`〜`32` の向き）。一時物は `mktemp -d` の下だけに置く。
- 0 違反も検査不能も無い / 1 違反（自己試験の異常を含む）/ 2 検査不能（cargo・python3 が無い、clippy の失敗、JSON が読めない、lib の artifact の欠け、パスの異常）。

### 5. 自己試験（毎回、実 repo の前に流す）

見本 crate（依存なし）を一時の場所に作り、同じ経路に掛ける。

| ケース | 中身 | 期待 |
|---|---|---|
| S1 | `#[non_exhaustive]` でない公開の enum | 違反 |
| S2 | 全フィールドが公開の構造体 | 違反 |
| S3 | `#[non_exhaustive]` 付きの enum・構造体 | 検出なし |
| S4 | 非公開のフィールドを持つ構造体 | 検出なし（lint の対象外の確認） |
| S5 | 目印あり＋`#[expect(clippy::exhaustive_enums)]` | 除外 |
| S6 | `#[allow(clippy::exhaustive_enums)]` だけで目印なし | 違反（`--force-warn` が効くことの確認） |

期待と食い違えば 1。負の試験の総まとめと追加は 7/8（#5219）が受ける。

### 6. 実 repo の実測（2026-12-17）

- `make non-exhaustive`: 自己試験は期待どおり。実 repo は終了コード 1。core 8 件・secret 0 件・db-tests 44 件・client 0 件（計 52 件）。
- core の場所: `db_contract/device_request.rs` 2 件・`external_assertion.rs`・`host_authorizer.rs`・`invitation.rs`・`rp_config.rs`・`screen_access.rs`・`signing_alg.rs`。db-tests は `contract/**`・`runner.rs` の公開の型。
- 字面の `pub enum`・`pub struct` の数と合わないのは、clippy が crate の外へ出る型だけを見て、非公開のフィールドを持つ構造体を対象にしないため。
- 手元の確かめ（一時の変更。戻した）: (a) core の 1 型に目印を足すと違反が 1 件減る（8 → 7）。(b) secret に `#![allow(warnings)]` と `#[allow(clippy::exhaustive_structs)]` つきの全公開フィールドの構造体を足すと違反が 1 件増える（0 → 1）。(c) PATH から cargo を外すと終了コード 2。

### 7. `LIB-22` との対応

| `LIB-22` の操作 | 対応 | 備考 |
|---|---|---|
| 公開の型に `#[non_exhaustive]` か理由の文書 | この検査（`NE1`） | 判定の欄は人が記入 |
| 足す変更を cargo-semver-checks に掛ける | 新しい検査は作らず、`api-diff` の自己試験 A3（`non_exhaustive` の enum への列挙子の追加は 0）と B4（そうでない enum への追加は 1）が対応する | 構造体のフィールドの追加のケースは `api-diff` の自己試験に無い。受け先の候補は 7/8（#5219）。`check-api-diff.sh` はこの段で変えていない |

### 8. 限界

- clippy が見るのは crate の外へ出る型だけ。非公開のフィールドを持つ構造体は `LIB-22` の「公開の構造体」に含めるかを含め対象外。
- 列挙子単位の `#[non_exhaustive]`・既定でない feature の下の型・マクロが生成する型は見ない場合がある。`plugin-oidc` は合否に入れない。
- 目印の判定は字面による。人のレビュー（`TASK-83`）の代わりにならず、`LIB-22` を確定にしない（`ACPT-7`・`CG-2`）。

### 9. 未決・人が決めること

- 実 repo の 52 件の扱い（付ける＝破壊的変更で版・`!`・移行・Plugin の契約の版の表が絡む／付けない理由を書く。理由の中身も人）。
- 目印の文言と置き方（`NE1`）、ターゲット名、`make check`・`make lint`・CI への結線と required への登録。
- `LIB-22` の「公開の構造体」に、非公開のフィールドを持つ構造体を含めるか。`plugin-oidc` を合否に入れるか。
- 構造体のフィールドの追加の semver のケースを `api-diff` の自己試験に足すか。

### 10. 判定

（人が記入）

## 7/8 負の試験（#5219）

事実と ID だけを書く。判定・「確定」への変更・結線・例外の承認は人が行う（`ACPT-7`）。

### 1. 目的と範囲

- 6/8 の自己試験（S1〜S6）は見本 crate を判定器に通すだけで、実 repo の経路（`TARGET_PKGS` の 4 crate・real モードのパスの規則・`--locked`・crate ごとの計数・最後の終了コード）は通らない。part 21 は本物の `scripts/check-non-exhaustive.sh` を使い捨ての workspace で通しで流し、この経路を外から確かめる。
- `check-non-exhaustive.sh` と実 repo の型は変えていない。

### 2. 置き場と前提

- `scripts/hooks/test-hooks-21.sh`（part 21。`test-hooks.sh` の `parts` に足した）。cargo・clippy・python3 が要る。無ければ CI では失敗、ローカルでは `# SKIP`（合格に数えない）。引数の拒否（X0）は cargo なしで流す。
- 作業場所は repo の `target/` の下。fixture は edition 2021・依存なしの 4 crate（`fandhe-auth-core`・`-secret`・`-db-tests`・`-client`）で、lockfile は `cargo generate-lockfile --offline`。
- 終了コード 1 は違反と自己試験の異常の両方なので、終了コードに加えて `NE1 <パス>:<行> <lint>` の行を行全体の一致で照合し、`NE1 ` で始まる行の数と crate ごとの `violations=N marked=M` も照合する（余分な検出も失敗）。

### 3. ケースと結果（`bash scripts/hooks/test-hooks-21.sh`。10 件 ok・失敗 0）

| ID | 中身 | 期待 |
|---|---|---|
| X0 | 引数を渡す | 2 |
| P0 | 対照（違反なし。db-tests だけ目印つき 1 件） | 0。4 crate とも `violations=0` |
| N1 | secret に目印も属性も無い `pub enum` | 1。NE1 がちょうど 1 行（`crates/secret/src/lib.rs:1`） |
| N2 | client で `#![allow(warnings)]` と型の `#[allow(clippy::exhaustive_structs)]` を付けた全フィールド公開の構造体 | 1。NE1 が 1 行（抑止の属性で素通りしない） |
| N3 | db-tests で目印と型の間に空行 | 1。NE1 が 1 行 |
| N4 | core で理由が空の目印の型と、doc でない `//` の目印の型 | 1。NE1 が 2 行 |
| N5 | client で目印を持つ型の直後の目印の無い型 | 1。NE1 が後の型の 1 行、`marked=1` |
| E1 | client の crate が無い | 2（自己試験は通り、実 repo の段で止まる） |
| E2 | core にコンパイルの誤り | 2（同上） |
| P1 | 戻した後の対照 | 0 |

- 違反を入れると失敗する試験は N1〜N5 の 5 件。4 crate それぞれで違反を 1 回以上検出させる。
- 所要は手元で約 2.4 秒（cargo のキャッシュあり）。

### 4. 変異の確かめ（手元で一時的に `check-non-exhaustive.sh` を変え、確かめた後に戻した）

| 変更 | part 21 の結果 |
|---|---|
| `TARGET_PKGS` から `fandhe-auth-secret` を外す | P0・N1 が落ちた |
| 違反時の `exit 1` を `exit 0` にする | N1〜N5 が落ちた |
| 判定器の `MARK` から `\S` を外す | N4 が落ちた |

### 5. TASK-717 の負の試験の置き場（その場で数えられたものだけ）

| 検査 | 置き場 |
|---|---|
| `non_exhaustive`（`LIB-22`） | 自己試験 S1〜S6（6/8）と part 21（この段。ケース 10 件） |
| `api-diff` | `check-api-diff.sh` の自己試験 |
| `deprecation` | part 20（4/8） |
| `lib-api`・`method-add` | part 17・part 18 |
| Plugin の契約の版（`LIB-10`） | `crates/core/tests/plugin_contract_version_table.rs` |

件数は 8/8 で数える。cargo-semver-checks・cargo-public-api・nightly が要る経路はこの段では流していない（未実行）。

### 6. 実 repo の測り直し

- `make non-exhaustive` は終了コード 1（core 8・secret 0・db-tests 44・client 0 の計 52 件。6/8 と同じ）。この段では変えていない。

### 7. 限界と未決（人が決める）

- 発見的な検査の試験で、人のレビュー（`TASK-83`）の代わりにならず、`LIB-22` を確定にしない（`ACPT-7`・`CG-2`）。
- 構造体のフィールドの追加の semver のケースを `api-diff` の自己試験に足すか（`check-api-diff.sh` は CI に結線済みで、この段では変えていない。8/8 か人の決定）。
- `make check`・`make lint`・CI への結線、実 repo の 52 件の扱い。
- CI の `test-hooks` ジョブで clippy が使えるかは未検証（PR の CI で確かめる。無ければ `ci.yml` の変更が要り、利用者の判断）。
- 判定の欄: （人が記入）
