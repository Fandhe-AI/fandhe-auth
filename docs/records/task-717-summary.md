# TASK-717 (8/8) 検査全体の結果と方針の索引（#5220）

事実と ID だけを書く。判定・「確定」への変更・結線・required の登録・例外の承認は人が行う（`ACPT-7`）。新しい判断・推奨は足さず、案は各段の記録のものを引く。spec の本文は写さず ID で引く。

## 1. 目的と範囲

- 親 `TASK-717`（#5212）の最終段。対象は `LIB-8`・`LIB-9`・`LIB-10`・`LIB-22`、追記で `LIB-1`・`LIB-3`（`D-2026-11-21-12`）。
- spec の成果物 2 つとの対応: 公開 API の差分検査（CI）は 3/8（`api-diff` ジョブ）、版と互換の方針の記録は 1/8 とこの文書の 2 章（索引）。
- この段で `crates/`・`scripts/`・`Makefile`・`.github/` は変えていない。検査の期待も緩めていない（`AUDB-6`）。

## 2. 方針の索引

新しく決めず、既にある置き場を引く。

| 主題 | 置き場 |
|---|---|
| 版付け・互換の分類表（破壊的変更の定義） | `task-717-versioning.md` の 1/8 の 3・4 章 |
| コミットの印（`!`・`BREAKING CHANGE:`）との関係 | 同 1/8 の 6 章、`.claude/rules/conventional-commits.md` の「破壊的変更」（2026-12-12 追記。#6214）、`HOST-23`（`D-2026-11-21-8`） |
| 差分検査の比較の相手と版の比較による切り替え | 同 3/8 の 6 章（`D-2026-12-17-2`・`D-2026-12-17-3`）。lint の水準の書き換えを検査不能にする扱いは `D-2026-12-17-4`。同決定の (3)(b) で、版を上げる変更は人のリリース PR に限り、公開前は `0.0.0` を維持すると決まっている （→ 2026-12-21: 版を上げる変更は人のリリース PR に限るという (3)(b) の扱いに対し、`TASK-504` 4/8 の PR（#7295）で利用者が `0.0.1` に上げると決めた。`CHANGELOG.md` の Unreleased を参照。(3)(b) の扱いを今後どうするかは人が決める） （→ 2026-12-25: 最初の公開までの意図した破壊的変更の PR は、`D-2026-12-25-4` の (3)(j) で改められた。`task-717-versioning.md` の「追記: 版を上げる手順」） |
| deprecated の規則 `DP0`〜`DP3`（書き手の提案） | `task-717-deprecation.md` |
| Plugin の契約の版の対応表と `PV*` | `task-717-plugin-contract.md`、`crates/core/plugin-contract-versions.md` |
| `#[non_exhaustive]` の `NE1` | `task-717-non-exhaustive.md` |
| 方式の追加 M0〜M4 | `task-717-addenda.md` の #6331 |
| `LIB-1`・`LIB-3` の区分と走査 | `task-717-addenda.md` の #6330、`scripts/lib-api-classes.txt` |
| 別名の include・マクロ引数の path | `task-717-addenda.md` の #6992 |

## 3. 検査の一覧

ターゲット名は暫定（人が確定する）。

| ターゲット | script | 規則・対象 | 終了コード | 結線 |
|---|---|---|---|---|
| `make api-diff` | `scripts/check-api-diff.sh` | `LIB-8`・`HOST-23` | 0 / 1 破壊的 / 2 検査不能 / 3 署名の変化（ローカルのみ） | CI の `api-diff` ジョブ（`API_DIFF_SEMVER_ONLY=1`。cargo-semver-checks だけ） |
| `make deprecation` | `scripts/check-deprecation.sh` | `LIB-9`・`DP0`〜`DP3` | 0 / 1 違反 / 2 検査不能 | 未結線 |
| `cargo test -p fandhe-auth-core --test plugin_contract_version_table` | 試験 | `LIB-10`・`PV0`〜`PV6` | 試験の合否 | `make test` に含まれる |
| `make non-exhaustive` | `scripts/check-non-exhaustive.sh` | `LIB-22`・`NE1` | 0 / 1 違反 / 2 検査不能 | 未結線 |
| `make lib-api` | `scripts/check-lib-api.sh` | `LIB-1`・`LIB-3` | 0 / 1 違反 | 未結線 |
| `make method-add` | `scripts/check-method-addition.sh` | M0〜M4（`D-2026-11-21-9`） | 0 / 1 違反 / 2 検査不能 | 未結線 |

- 未結線の 4 つの `make check`・CI への結線と、新しい check 名の required への登録（ruleset）は未決で、実施していない。
- `make` はレシピが失敗すると、script の終了コードによらず自身の終了コード 2 を返す。表の script の終了コードは、make の出力の `Error N`（N が script の終了コード）で読んだ。

## 4. 実行の結果（2026-12-17）

- 基準 rev: origin/main `cc774c95`（変更が文書だけなので、HEAD との差は公開 API に無い）。OS は Linux。
- 道具: cargo-semver-checks 0.52.0（`scripts/install-api-diff-tools.sh` が `ci.yml` と同じ版・SHA256 を検証して一時の場所へ入れた）、cargo-public-api 0.53.0（`--locked`、一時の root）、rustc 1.100.0（MSRV）、nightly は 1.102.0-nightly（2026-11-20）。共有の環境・`Cargo.toml`・`Cargo.lock` には入れていない。
- どの検査も新規に実行した。出力は要約だけ書く。

| # | コマンド | script の終了コード | 区分 | 要約 |
|---|---|---|---|---|
| R1 | `GITHUB_ACTIONS=true API_DIFF_SEMVER_ONLY=1 API_BASELINE_REV=<基準> make api-diff` | 0 | 通過 | 自己試験が期待どおり。4 crate（core・secret・db-tests・client）を比較、各 208 検査で破壊的変更 0 |
| R2 | `API_BASELINE_REV=<基準> make api-diff`（補完あり） | 0 | 通過 | 4 crate を比較、署名の変化 0、未解決なし |
| R3 | `API_BASELINE_REV=<基準> make deprecation` | 2 | 検査不能 | 自己試験は通る。4 crate を比較し違反 0・削除された項目 0。`fandhe-auth-core` の 5 ファイルが検査不能（cannot-inspect=5）: `crates/core/src/dpop/` の 4 ファイルと `crates/core/src/invitation/tests/binding_tests.rs` |
| R4 | `cargo test -p fandhe-auth-core --test plugin_contract_version_table --locked` | 0 | 通過 | 9 件合格・失敗 0 |
| R5 | `make non-exhaustive` | 1 | 違反 | 自己試験は通る。`NE1` 52 件: core 8・secret 0・db-tests 44・client 0。目印（付けない理由の行）は 0 件 |
| R6 | `make lib-api` | 0 | 通過 | 区分の無い項目 0・`LIB-3` の違反 0。数えた項目は core 884・secret 5・db-tests 445（種別の内訳は出力のとおり）。client は mod 1 のみ |
| R7 | `make method-add` | 2 | 検査不能 | M1（検査表の目印が無い）・M2（契約テストの組の目印が無い）。違反 0・追加 0 |
| R8 | `make test-hooks` | 0 | 通過 | `# passed: 2382, failed: 0` |
| R9 | `make check` | 0 | 通過 | 末尾は `check-audit-ids.sh` の ok |
| R10 | `make lint`・`make build`・`make test` | 0・0・0 | 通過 | lint は `check-lib-deps.sh` の ok で終了。test は 275 バイナリで 3219 件合格・失敗 0・無視 177 |

- R3 の検査不能の 5 ファイルのうち `crates/core/src/invitation/tests/binding_tests.rs` は、#6992 の記録（4 ファイル）に無い。理由は未確認。
- R5・R3・R7 は、script が自己試験を通したうえで実 repo の木で 0 以外を返した。

（→ 2026-12-25: #7956 を直した。直す前の `check-api-diff.sh` の補完は、基準の木と今の側で `cargo public-api` の target を共有し、今の側が基準の木の依存の成果物を使い回した。依存先の定数だけを変えると署名の変化が 0 になり、依存先に足した型を署名で使うと道具が失敗することを、2 crate の見本で再現した。このため、直す前の「署名の変化 0」（上の R2、`task-717-versioning.md` の手元の実測を含む）は根拠が弱い。過去の範囲は流し直していない。直した後は、両側の target と `build.build-dir` を分け、`${XDG_CACHE_HOME:-$HOME/.cache}/fandhe-auth-target/` の下に作って終了時に消す。自己試験 W1・W2 が使い回しを見る。`cargo-semver-checks` 0.52.0 の側は変えていない。基準と今は同じ target（`CARGO_TARGET_DIR`）と同じ `target/doc` を使う。それでも依存の成果物が使い回されないのは、両側の依存が道具の仮の workspace の外の別の絶対パスにあり、cargo の unit のハッシュが変わるため（script と同じ条件の 2 crate の見本で確かめた範囲は、依存先だけの変更による auto trait の消失の検知〔同じ target での 2 回目を含む〕、依存先に足した型を使う側のビルドの成功、依存のハッシュが両側で別であること）。空でない target を別の内容で使い回すと、この見本でも古い成果物が使われた。script は実行ごとに新しい target を作るが、1 回の実行の中では自己試験の各ケースと本番の比較が同じ target を使う。本番の比較は見本と別のパスの木を見て、その間に両側の木の内容は変わらない。別に、依存先の項目の再輸出は rustdoc の JSON に `use` としてだけ現れ、再輸出する側の検査では中身の変更が見えない（依存先の crate 自体の検査が見る）。上の文は記録した時点のもので、書き換えない）

## 5. 受け入れ条件との対応

- (1) 検査を全部流す: 4 章のとおり流した。6 検査のうち 3（`api-diff`・`lib-api`・Plugin の版の試験）は通過、`non-exhaustive` は違反、`deprecation`・`method-add` は検査不能。全検査が 0 で終わる状態ではない。
- 0 以外の理由と、緑にする道が待っている人の決定:
  - `non-exhaustive` の 52 件: 付ける（破壊的変更）か、付けない理由を書くか（`task-717-non-exhaustive.md` の 9 章）。
  - `deprecation` の検査不能: 過検出を許すか・規則を替えるか・`crates/` の変数名を変えるか（`task-717-addenda.md` の #6992 の 6 章）。
  - `method-add` の検査不能: 検査表と契約テストの組の目印の形と置き場（`TASK-743`・`TASK-718`。`task-717-addenda.md` の #6331 の 7 章）。
- (2) 結果の記録: 4 章。
- (3) 方針の文書: 2 章（索引）と各段の記録。

## 6. `LIB-*` との対応

| ID | 検査・試験 | 結果（4 章） | 判定 |
|---|---|---|---|
| `LIB-8` | `make api-diff` | R1・R2 通過 | （人が記入） |
| `LIB-9` | `make deprecation` | R3 検査不能 | （人が記入） |
| `LIB-10` | `plugin_contract_version_table` | R4 通過 | （人が記入） |
| `LIB-22` | `make non-exhaustive` | R5 違反 52 件 | （人が記入） |
| `LIB-1`・`LIB-3` | `make lib-api` | R6 通過 | （人が記入） |
| 方式の追加（`D-2026-11-21-9`） | `make method-add` | R7 検査不能 | （人が記入） |

## 7. 未決・人が決めること（集約）

各段の未決の章から重複を除いて集めた。元の記録の文は書き換えていない。

- 公開版ができた後の比較の相手と、版を上げた PR を人が見るか（`D-2026-12-17-2` の (5)。未決なのはこの点で、版を上げる変更は人のリリース PR に限ることと公開前の `0.0.0` の維持は `D-2026-12-17-4` の (3)(b) で決定済み。1/8 の 7 章・3/8 の 4 章）。 （→ 2026-12-25: 最初の公開までの意図した破壊的変更の PR は、`D-2026-12-25-4` の (3)(j) で改められた。同じ追記を参照）
- 最初の公開の版番号、1.0 より前の版の扱い、crates.io へ公開するか、最初のリリースのメンバー（1/8 の 7 章）。
- 移行期間の長さ（`Q-2026-10-30-19`）、変更記録の置き場と形（1/8 の 7 章、4/8 の 10 章）。
- 新しい check 名の required への登録（3/8 の 4 章。ruleset。実施していない）。
- `deprecation`・`non-exhaustive`・`lib-api`・`method-add` の `make check`・CI への結線と、ターゲット名の確定。
- `non-exhaustive` の 52 件の扱いと、目印の文言・置き方、`plugin-oidc` を合否に入れるか、非公開のフィールドを持つ構造体を「公開の構造体」に含めるか（6/8 の 9 章）。構造体のフィールド追加の semver のケースを `api-diff` の自己試験に足すか（7/8 の 7 章。8/8 か人の決定とされていたもの。この段では足していない）。
- `deprecation` の検査不能 5 ファイルの扱い、公開前に `LIB-9` を当てるか、`DP0` の `since`・`note` の必須化の採否（4/8 の 10 章、#6992 の 6 章）。
- Plugin の契約の版の表の「公開」の形、初期値 `1.0` と `0.0.0` の対応、`PV5`・`PV6` の採否と 1.0 より前の扱い（5/8 の 8 章）。
- `lib-api` の対応表の「要確認」の行、`LIB-3` の許可の集合、nightly の固定（#6330 の 8 章）。
- 道具の許可リスト・advisory の確定（2/8 の 4 章・3/8 の 4 章）。
- `.claude/rules/verification.md`・`makefile.md` の表への索引の追記（常時ロードが増えるため、この段では足していない）。
- `task-717-versioning.md` は 30 KB に近く、追記は別ファイルに置く運用が続く（#6992 の 6 章）。
- CI の `test-hooks` ジョブで clippy が使えるかは PR 上の実行で確かめる（7/8 の 7 章。未検証）。

## 8. 限界

- どの検査も発見的で、合格は「このコマンドがこの範囲で通った」という証拠にとどまる。`LIB-*` を確定にせず、人のセキュリティレビュー（`TASK-83`）の代わりにならない（`ACPT-7`・`CG-2`）。
- 基準は公開版ではなく origin/main の commit で、公開版の tag は 0 件。比較の結果は「直前の main との差」の意味に限る。
- CI 上の実行（`api-diff` ジョブ）の結果は、この記録に含めない。

## 9. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）
