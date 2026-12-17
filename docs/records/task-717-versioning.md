# TASK-717 公開 API の版と互換の検査の記録

`TASK-717`（親 Issue #5212）の記録の置き場。根拠は `LIB-8`〜`LIB-10`・`LIB-22`（`LIB-1`・`LIB-3` を併せて引く）。
1/8（Issue #5213）の節を埋め、2/8〜8/8 は見出しだけ置く。

この文書は事実と ID の対応だけを書く。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
spec の本文は転記せず ID で引く。「確定」「準拠」「検証済み」とは書かない。判定の欄は空けてある。
推奨値は置かず、未決は未決のまま書く。

## 1/8 版付けの方針と semver の運用（#5213）

### 1. 目的と範囲

- 本体の crate の版付けと後方互換の方針を記録し、後続の段（道具の選定・CI・deprecated・Plugin の契約の版・`non_exhaustive`）の参照先にする（根拠 `LIB-8`）。
- 対象の crate は書き手の読みで、人が確かめる。
  - 対象: `core`・`secret`・`db-tests`・`client`（`LIB-1`・`LIB-14`。段階は〔提案〕）。
    契約テストの crate である `db-tests` の公開 API も `LIB-8` の対象になる（`LIB-12`）。
  - 参考: `plugin-oidc`（同梱の Plugin）。
  - 試験専用の crate と `backend`（暫定の置き場）の扱い、最初のリリースのメンバーは未決（`Q-2026-11-20-1`。`task-714-crate-stages.md` を参照）。

### 2. 基準

- 実行時の base: `origin/main` の `ff52f99`。
- spec の pin: `5f97f38cddf6e3d4e813ec2a416243968e53294c`（`docs/spec`。base の tree が指す値）。
- `Cargo.toml`（workspace）の実測: `[workspace.package]` の `version = "0.0.0"`・`publish = false`。公開版はまだ無い。
  `publish = false` の理由は「crates.io へ公開するかは別に決める」（`D-2026-10-27-8`）。

### 3. 版付けの方針

- 版は semver で付ける。追加は minor、破壊的変更は major とし、変更記録に移行手順を書く（`LIB-8`）。
- 比較の相手は直前の公開版（初回は初期のリリース）。現状は公開版が無いため、比較の相手は未決（7 章）。
- Cargo の互換の読み（0.x では左端の非 0 の桁が互換の境目になる）は Cargo Book の SemVer Compatibility の一般的な事実で、この repo の値ではない。
  1.0 より前の版をどう扱うかは 7 章の未決。
- 削除は deprecated の版を 1 版以上公開した後の major でだけ行う（`LIB-9`）。移行期間の長さは未決（`Q-2026-10-30-19`）。

### 4. 互換の分類表（破壊的変更の定義）

書き手の分類で、spec の ID に結び付く行だけを載せる。分類の確定は人が行う。

| 変更の種類 | 版上げ | 伴うもの | 根拠 |
|---|---|---|---|
| 新しい型・関数・モジュールの追加 | minor | 変更記録 | `LIB-8` |
| trait への既定の実装つきメソッドの追加（既定の実装は安全側に限る） | minor | 変更記録 | `LIB-8`・`HOST-23`・`D-2026-11-21-8` |
| `#[non_exhaustive]` の公開の列挙への列挙子の追加 | minor | 変更記録 | `LIB-8`・`LIB-22` |
| `#[non_exhaustive]` でない公開の列挙・構造体への列挙子・公開フィールドの追加 | major | 変更記録・移行手順。付けない型は理由を文書に書く | `LIB-8`・`LIB-22` |
| trait への必須メソッドの追加、既存の型・シグネチャの変更 | major | 変更記録・移行手順 | `LIB-8`・`HOST-23` |
| 公開 API の削除 | deprecated の版を 1 版以上公開した後の major | 変更記録・移行手順 | `LIB-9` |
| 契約テストの追加（組込み先にとって厳しくなる変更） | minor 扱いにしない | 組込み先に影響する変更として変更記録に書く | `LIB-12` |
| 認証方式の追加 | minor | 検査表の行と契約テストの組を同時に足す | `D-2026-11-21-9` |
| Plugin の契約の版（`(major, minor)`）の変更 | 本体は major 一致かつ minor が自分以下を受ける | 検査は 5/8 | `LIB-10`・`D-2026-11-21-9` の (4)(c) |

（→ 2026-12-14: 「認証方式の追加」の行の検査は、後述の「追記: 方式の追加の検査（#6331）」に足した。）

### 5. `LIB-8` との対応

| `LIB-8` の要素 | この記録の節・後続の段 | 判定 |
|---|---|---|
| semver で版を付ける | 3 章 | （人が記入） |
| 直前の公開版との比較 | 3 章・7 章（相手は未決）。道具は 2/8、CI は 3/8 | （人が記入） |
| 追加は minor、破壊的変更は major | 4 章 | （人が記入） |
| 変更記録と移行手順 | 4 章・7 章（置き場と形は未決） | （人が記入） |
| deprecated の扱い | 3 章（`LIB-9`）。検査は 4/8 | （人が記入） |
| Plugin の契約の版 | 4 章（`LIB-10`）。検査は 5/8 | （人が記入） |
| 公開の列挙・構造体の `non_exhaustive` | 4 章（`LIB-22`）。検査は 6/8 | （人が記入） |

### 6. コミットの印との関係

Conventional Commits の `!`・`BREAKING CHANGE:`（`.claude/rules/conventional-commits.md`）は semver の版上げと関係するが別の規則である。
互換を保つ公開 API の追加を印の対象外とするかは #6214 で利用者が決める（未決）。この段では規約を変えない。

（→ 2026-12-12: 上の「未決」は、#6214 で利用者が答え、`.claude/rules/conventional-commits.md` の「破壊的変更」に記録した（答えは一括の答え。範囲は同ファイルの追記のとおり）。5 章の「（人が記入）」の欄は書いていない。上の文は記録した時点のもので、書き換えない）

### 7. 未決・人が決めること

- 最初の公開の版番号と、1.0 より前の版の扱い（spec に規定が見当たらない）。
- crates.io へ公開するか（`D-2026-10-27-8`）。
- 最初のリリースのメンバー（`Q-2026-11-20-1`）。
- 移行期間の長さ（`Q-2026-10-30-19`）。
- 公開版が無い間の「直前の公開版」の比較の相手（2/8・3/8 の道具の選定と合わせて決める）。
- 変更記録の置き場と形（spec は「変更記録」と書くが、ファイルの形の規定は見当たらない）。

### 8. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）

## 2/8 検査の道具の選定（#5214）

事実と ID だけを書く。判定・「確定」への変更は人が行う（`ACPT-7`）。道具の使い方の入口は `make api-diff`（名前は暫定。`scripts/check-api-diff.sh`）。

### 1. 目的と範囲

`LIB-8` の「直前の公開版との API 差分の検査」の道具を選んで置く。前提は `D-2026-11-21-8` の (4)(d)。公開 API の一覧の共有は `D-2026-11-21-12`。
CI への結線は 3/8（#5215）で、この段では `make check`・`make lint`・CI に入れない。

### 2. 基準

- repo の基準: origin/main `7951e4a`。実測日 2026-12-13。
- 道具は `cargo install --locked --root <一時の場所>` で入れた（共有の `~/.cargo/bin` と `Cargo.toml`・`Cargo.lock` には入れない）。
- `cargo-semver-checks` 0.52.0（ライセンス `Apache-2.0 OR MIT`・`rust-version` 1.93）。`cargo-public-api` 0.53.0（ライセンス `MIT`・`rust-version` は crates.io の表示で不明）。
- nightly: `cargo public-api` が内部で使う。実測は rustc 1.102.0-nightly（2026-11-20）。

### 3. 候補と選定の理由

| 道具 | 役割 | 理由 |
| --- | --- | --- |
| `cargo-semver-checks` | 主 | `LIB-8` が例に挙げる。trait の必須メソッドの追加・列挙子の追加・関数の削除などを規則（lint）で拾う。 |
| `cargo-public-api` | 補完 | 公開 API の一覧で、同じ経路の公開関数の署名の文字列が変わったものを数える。互換か破壊的かは判定しない（互換の規則を文字列で足さない）ので、数が 1 以上なら終了コード 3（人が互換かどうかを確かめる）。行の消失（経路ごと無い項目）は数えず主の担当。`async` の付け外し・引数名の変更・境界の増減・`'static` やライフタイムの変更も数える。表記の正規化は `const`・`unsafe` の修飾子の除去だけ。経路はジェネリクスの `<...>` を除いて照合する。`PoC-15` の手順 8 で主だけでは見逃した b2（引数の型の変更）を、主を持たない版でもここで拾う。 |

他の候補との比較は行っていない（未実施）。

### 4. 許可リスト・advisory・K11 の 4 点（参考結果）

- ライセンスは上の 2 つとも `.claude/rules/dependency-policy.md` の許可の種類に収まる見込みだが、許可リストとの照合は未実施。DPOL-18・20〜25・33・34 は未評価。
- 既知の advisory 0 件の確認（cargo-audit）は未検証（導入時の lock を残していない。取得の手順は dependency-policy に従う）。
- `rust-version`: `cargo-semver-checks` 1.93 は MSRV 1.100 以下。`cargo-public-api` は不明。
- feature は既定のまま入れた（最小化は未検討）。

### 5. 使い方と終了コード

`API_BASELINE_REV=<rev> make api-diff`。基準は必須で既定値は無い。対象は本体の 4 crate（`core`・`secret`・`db-tests`・`client`）。
`cargo semver-checks` は `--release-type minor` 固定（major を許す口は無い）。基準の木に無い crate は外し、比べた数が足りなければ 2。
終了コード: 0 破壊的変更も未判定の署名の変化も無い / 1 `cargo-semver-checks` が破壊的と判定、または自己試験の異常（3 と重なれば 1）/ 2 検査不能（基準の rev・道具・nightly が無い、比べた数の不足など）/ 3 主は検出しないが公開関数の署名が変わっていて、互換かどうかを人が確かめる（非 0 なので `make` は止まる。変わった経路と旧新の署名を出す）。実行のたびに自己試験を先に流す。

### 6. 自己試験の結果（見本 crate・version 1.0.0）

| ケース | 変更 | 期待 | semver-checks | public-api |
| --- | --- | --- | --- | --- |
| A1 | 公開の関数の追加 | 0 | 通過 | 通過 |
| A2 | trait への既定の実装つきメソッドの追加 | 0 | 通過 | 通過 |
| A3 | `non_exhaustive` の列挙への列挙子の追加 | 0 | 通過 | 通過 |
| B1 | trait への必須メソッドの追加 | 1 | 検知 | 対象外 |
| B2 | 引数の型の変更 | 3（semver-checks が検知する版では 1。補完が署名の変化を数えることも確かめる） | 版により検知せず | 署名の変化として数える |
| B3 | 公開の関数の削除 | 1 | 検知 | 対象外（経路ごと無い） |
| B4 | `non_exhaustive` でない列挙への列挙子の追加 | 1 | 検知 | 対象外 |
| B5 | B2 と B3 が重なる（引数の型の変更と関数の削除） | 1 | 検知 | 署名の変化として数える（1 と 3 が重なれば 1。補完の検出も確かめる） |
| C1 | 関数の `const` 化 | 0 | 通過 | 通過（修飾子の除去で同じとみなす） |
| C2 | 関数から `unsafe` を外す | 0 | 通過 | 通過（修飾子の除去で同じとみなす） |

実 repo での確かめ: `API_BASELINE_REV=HEAD` で 4 crate とも比べて 0。一時の worktree で core の公開関数の名前を変えると 1（lint は `function_missing`）。基準なし・存在しない rev・`-` で始まる値・道具が無い場合は 2。

### 7. 実測の結果

- `publish = false`・版 0.0.0 の crate でも、`-p` で明示して `--release-type minor` を渡すと比べる（4 crate とも比べたと数えられた）。
- `cargo public-api` は nightly を要し、既定の nightly（上の日付）で動いた。nightly の固定は未決。
- 簡略表示（`-sss`）で blanket impl の行を除いて比べる。

### 8. 一覧の共有（`D-2026-11-21-7`・`D-2026-11-21-12` の S2）

`cargo public-api` の一覧は 1 行 1 項目の文字列で出る。S2 の入力に使えるかは、項目の数え方が合うかを `LIB-1`・`LIB-3` の実装（#6330）で確かめる（この段では未確認）。

（→ 2026-12-14: #6330 で確かめた。`make lib-api` が同じ呼び方（`cargo public-api -sss -p <pkg>`、既定の feature）の一覧を入力にし、数え方は下の「追記」の節のとおり #5214 の選定と食い違わない。上の文は記録した時点のもので、書き換えない）

### 9. 未決・人が決めること

- 比較の相手（直前の公開版が無い間の基準。7 章）。
- 1.0 より前の版の扱いと、版を上げたときの `--release-type` の扱い。
  - 2026-12-17 の追記（上の文は記録した時点のもので、書き換えない）: 比較の相手と `--release-type` の扱いは、spec の `D-2026-12-17-2` と、その (3)(a) を訂正した `D-2026-12-17-3` で利用者が決めた（比較の相手は base、base と版が同じ crate は `--release-type minor`、版を上げた crate だけ上げ幅から判定）。1.0 より前の版で版を上げたときは cargo の semver の読み方に従う上げ幅になる（`D-2026-12-17-3` の (4)(b)。記録者の読み）。最初の公開の版番号などの 1/8 の 7 章の残りは未決のまま。
- nightly の固定の要否と日付。
- 道具の版の確定と CI での入れ方（#5215）。advisory の確認。
- `plugin-oidc` を合否に入れるか（今は対象外）。
- `.claude/rules/verification.md`・`makefile.md` の表への `api-diff` の追記（`dotclaude-via-temp.md` の手順で配置する要対応）。
  - 2026-12-17 の追記（上の文は記録した時点のもので、書き換えない）: #6667 で、`.claude/rules/verification.md` の表に索引の行を、`.claude/rules/makefile.md` の「ターゲットの契約」の表に `api-diff` の行を足した（`_/dotclaude/` を経て配置）。この項は済み。

### 10. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）

## 3/8 CI への結線（#5215）

事実と ID だけを書く。判定・「確定」への変更・required の登録・例外の承認は人が行う（`ACPT-7`）。`LIB-8`・`LIB-18` の (2)。

### 1. 結線の内容

- 利用者の決定（2026-12-14）: CI には検証済みのバイナリで入れた `cargo-semver-checks` だけを載せる。`cargo-public-api` はローカルで人が確かめる補助のまま残し、CI に載せない。新しい例外は作らない。
- ジョブ ID `api-diff`、check 名 `make api-diff (cargo-semver-checks)`。`ci.yml` に足し、`ci-complete` の `needs` に入れた。
- ジョブ単位の `permissions:` は置かず、最上位の `contents: read` を継承する（`check`・`build-test`・`lint` と同じ。`make ci-needs` はジョブ単位の値を `{}` だけ許す）。ジョブは `persist-credentials: false`・`timeout-minutes: 30`。ステップは checkout（`fetch-depth: 2`）・`scripts/install-msrv.sh`・`scripts/install-api-diff-tools.sh`・`make api-diff` の 4 つ。`continue-on-error`・ステップの `if:` は無い。
- 検査は `API_DIFF_SEMVER_ONLY=1 API_BASELINE_REV="$(git rev-parse --verify HEAD^1)" make api-diff`。`API_DIFF_SEMVER_ONLY=1` は `cargo-semver-checks` だけを流す（値は 1 だけ受け付け、ほかは 2。`GITHUB_ACTIONS=true` のときだけ有効で、ローカルでは 2）。CI での終了コードは 0・1（破壊的）・2（検査不能）で、`cargo-public-api` の補完を流さないため 3 は出ない。署名の変化は CI では検査されない（0 は「semver-checks が破壊的変更を検出しなかった」だけを指す。ローカルの `make api-diff`〔`API_DIFF_SEMVER_ONLY` なし〕で人が確かめる）。
- 道具: `cargo-semver-checks` 0.52.0 だけ（ビルド済みの資産。版と SHA256 を `ci.yml` の `env` に宣言し検証。`check`・`deps-audit` ジョブと同じ手順 9 の既存の方式）。SHA256 は 2026-12-14 に資産を実測し、リリース API の digest と一致を確認。`cargo install`・nightly の導入は CI に無い。
- `scripts/install-api-diff-tools.sh` は 0 以外の失敗を全て終了コード 2 に揃える（`set -E` と ERR trap。取得・SHA256 検証・展開の失敗も 2）。
- キャッシュは入れていない（`check-api-diff.sh` は target を一時の場所に置く）。

### 2. 基準（暫定・未決）

- 基準は checkout の merge commit の第 1 親（PR では base の先端、main への push では直前の main）。直前の公開版の代わりに置いた暫定で、決定ではない。公開版の tag は 0 件（2026-12-14 に `git tag -l` で確認）。
- 直近の main の first-parent 12 commit に、`HEAD^1` を基準として今の `check-api-diff.sh` を当てた手元の実測（2026-12-14、origin/main `daa5f1a` まで）: 11 件は破壊的変更も署名の変化も無し。1 件（`075cf9b`、`feat(db-tests)!`）は `cargo-semver-checks` が破壊的と判定（`function_missing`）、署名の変化 2 件で終了コード 1。
- この基準のままだと、公開関数の署名を変える・消す PR は赤になる。`--release-type` は minor 固定で major を許す口が無い。major に上げた破壊的変更を通す道（LIB-8 の期待）は未実装で、比較の相手と合わせて 9 章（2/8）の未決のまま。

### 3. 手元の確認（2026-12-14）

- 道具を一時の場所へ入れ、`API_BASELINE_REV=HEAD^1 make api-diff` が 4 crate とも比べて通ることと、自己試験 11 ケースが期待どおりなことを確かめた。
- `cargo public-api` は `rustup run nightly` を使い、MSRV の toolchain だけでは動かない。そのため CI に載せない（上の 1）。CI 上での導入・所要時間・`GITHUB_PATH` の効きは PR 上の実行で確かめる（未検証）。

### 4. 未決・人が決めること

- 比較の相手と、版を上げたときの `--release-type`（major を通す道）。
  - 2026-12-17 の追記（上の文は記録した時点のもので、書き換えない）: spec の `D-2026-12-17-2`・`D-2026-12-17-3` で決まった。実装は `scripts/check-api-diff.sh` の版の比較による切り替え（下の 6 章）。公開版ができた後の比較の相手と、版を上げた PR を人が見るかは未決（`D-2026-12-17-2` の (5)）。
- （解消）手順 9 の例外の拡大は、`cargo-public-api` と nightly を CI から外したため不要（利用者の決定 2026-12-14）。
- 新しい check 名の required への登録（ruleset の変更。実施していない）。
- 道具の許可リスト・advisory の確認（2/8 の 4 章から引き継ぎ）: `cargo-semver-checks` 0.52.0 は 2026-12-14 に GitHub のリリース API で最新の版で、GitHub Advisory Database（rust）に該当 0 件、ライセンスは 2 章のとおり（`Apache-2.0 OR MIT`）。cargo-deny・cargo-audit の対象は workspace の依存で、CI のバイナリは対象外。許可リストの扱いの確定は人。
- `.github/workflows/` の編集の保留（2026-12-02 の運用）が解除済みかの確認。

### 5. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）

### 6. 版の比較による切り替え（2026-12-17。`D-2026-12-17-2`・`D-2026-12-17-3`）

上の 1〜5 章の「`--release-type` は minor 固定」は記録した時点の文で、書き換えない。

- `scripts/check-api-diff.sh` は crate ごとに、まず `--release-type minor` で流し、`cargo-semver-checks` が表示した版（base -> 今）が同じならその結果を使う。版を上げていれば `--release-type` を付けずに流し直し、上げ幅から判定させる。
- 走った検査の数（`Checked ... N checks`）を読み、0 件を合格にするのは、版を上げて道具の表示が `major change` のときだけにした。ほかの 0 件と、数を読めないときは 2（検査不能）。`Checking` の行を数えるだけでは空振りを見分けられなかったため（`D-2026-12-17-3` の (1)・(4)(a)）。
- 版が違っても、両方が `X.Y.Z`（数字だけ）で今の版が base より大きいときだけ「上げた」とする。下げた・pre-release・build metadata を含む・読めない形は 2（`cargo-semver-checks` は成分が違うだけで major と表示するため。監査の指摘）。
- 自己試験に版のケースを足した: V1（0.0.0 のまま公開関数を消すと 1）・V2（0.0.0 のまま追加は 0）・V3（1.0.0 -> 2.0.0 で消すと 0）・V4（1.0.0 -> 1.1.0 で消すと 1）・V5（0.0.0 -> 0.0.1 で消すと 0。0.0.x の上げは cargo の読みで major）・V6（1.0.0 -> 0.9.0 で消すと 2）・V7（0.0.0 -> 0.0.1-alpha で消すと 2）。0 件の扱いと版の比較は単体の試験（`semver_class`・`ver_raised`）で確かめる。
- 残る点: PR が `Cargo.toml` の `[package.metadata.cargo-semver-checks.lints]`・`[workspace.metadata.cargo-semver-checks.lints]` で lint の水準を書き換えると、検査が緩みうる（道具の機能。この PR の前からある。追跡は別に決める）。
  - 2026-12-17 の追記（上の文は記録した時点のもので、書き換えない）: この点は `scripts/check-api-diff.sh` が検査不能（2）で止める形にした（利用者の 2026-12-17 の選択。spec の記録は `D-2026-12-17-4`）。HEAD 側（作業ツリー）と基準の木（一時の worktree へ取り出す）の、workspace のメンバーとルートの `Cargo.toml`（`cargo metadata --no-deps` の `workspace_members` と `workspace_root`。members・exclude の glob と path 依存の暗黙のメンバーは cargo が決める。メンバー外は数えない）を `tomllib` で構造として読み、`cargo-semver-checks` の設定のキー（`package.metadata`・`workspace.metadata` のほか `[lints]`・`[workspace.lints]` 系の同名のキー。ドット付きキー・インラインの表・引用キー・エスケープしたキーを含む）が 1 つでもあれば 2（基準側にあっても 2。緩めは人の例外の承認が要るため）。cargo が workspace を読めない・TOML として不正・シンボリックリンク・側ごとに 1 件も読めなかったときも 2（`cargo metadata` は `--offline`。log へ出すパスは英数字と `._/-` に絞る）。`[lints] workspace = true` は水準を変えないので数えず、継承の元の `workspace.metadata` で覆う。自己試験は単体の試験（陽性 16・陰性 7・不正 3）と V8〜V27（V11b・V14b を含む。メンバー外・exclude・path 依存の暗黙のメンバーを含む）。実行には `python3` 3.11 以上（`tomllib`。`make doctor` が確かめる）が要る。手元の実測（2026-12-17、`GITHUB_ACTIONS=true API_DIFF_SEMVER_ONLY=1 API_BASELINE_REV=HEAD^1 scripts/check-api-diff.sh`、`cargo-semver-checks` 0.52.0）: 自己試験は全件期待どおりで、本体の workspace のメンバーとルートの 30 manifest（HEAD 側 15・基準側 15）に設定は 0 件、本体の 4 crate は各 208 件を比べて終了コード 0。HEAD 側に設定を足すと終了コード 2、メンバー外（`.agents/skills/` の見本・`crates/trial-deps/fuzz`）に足しても 0。`make check`・`make ci-needs`・`make test-hooks`（`# passed: 2045, failed: 0`）は終了コード 0。
- 手元の実測（2026-12-17、`GITHUB_ACTIONS=true API_DIFF_SEMVER_ONLY=1`、基準は origin/main）: 自己試験は全件期待どおり。本体の 4 crate は v0.0.0 -> v0.0.0 で minor の判定、走った検査は各 208 件、終了コード 0。
- 合格は「この範囲で通った」証拠で、`LIB-8` を確定にしない。版を上げた PR の変更記録・移行の手順は確かめない。

## 4/8 deprecated の検査（#5216）

#5216 で記入する。

## 5/8 Plugin の契約の版の検査（#5217）

#5217 で記入する。

## 6/8 `non_exhaustive` の検査（#5218）

#5218 で記入する。

## 7/8 負の試験（#5219）

#5219 で記入する。

## 8/8 まとめ（#5220）

#5220 で記入する。

## 追記: 方式の追加の検査（#6331）

2026-12-14 の追記。上の 4 章の「認証方式の追加」の行（検査表の行と契約テストの組を同時に足す）を機械で確かめる検査を足した。記録した時点の文は書き換えない。

### 1. 目的と範囲

- 根拠: `PLG-37`・`PLG-41`〜`PLG-43`・`LIB-8`・`LIB-22`・`D-2026-11-21-9` の (4)(e)(f)(i)(j)。方式の追加は minor で、追加の変更に検査表の行と契約テストの組を同時に要求する。
- 道具: `scripts/check-method-addition.sh`（`make method-add`。名前は暫定）。実行のたびに自己試験（S0〜S19）を先に流し、失敗は 1 で本走査をしない。
- 検査表（`TASK-743`）と契約テストの組の割り当て（`TASK-718`）は repo にまだ無い。この変更は検査の道具・自己試験・記録だけで、表・行・組は作らない。
- `make check`・CI には結線しない（表と組が無い間は 2 で落ちるため）。

### 2. 規則

| 規則 | 内容 | 結果 |
| --- | --- | --- |
| M0 | `ExternalAuthMethod` の enum が 1 件で、`{}` が対応し、列挙子が単純な識別子で、基準の 3 方式が残っている | 満たさなければ 2 |
| M0c | 表・組の目印が各 0〜1 件で、直後が項目（fn・const・static） | 満たさなければ 2 |
| M1 | 足した方式ごとに、表の match の腕のパターン（`=>` の左、`|` の継続行を含む）に方式の名前がある。右辺・本体は数えない | 欠ければ 1 |
| M2 | 足した方式ごとに、組の範囲に方式の名前がある | 欠ければ 1 |
| M3 | 表の範囲に `_ =>` の腕が無い | あれば 1 |
| M4 | enum に `#[non_exhaustive]` が付いている | 無ければ 1 |

- 足した方式は、script に固定した基準の集合（`Oidc`・`OAuth`・`Saml`）との差で決める。git の履歴も spec も読まない（CI で取得できない。`D-2026-11-21-9` の (4)(j)）。
- 足した方式が無いとき、表か組の目印が無ければ 2（検査不能。0 は「通った」と読まれるため）。

### 3. 目印（書き手の提案）

検査表の直前に `// method-check: table`、組の割り当ての直前に `// method-check: suite` を置く想定。形と置き場は `TASK-743`・`TASK-718` が決め、そのとき目印と走査の範囲を合わせて直す（script に `TODO` を付けた）。

### 4. 実測

- 実 repo（方式 3・表 0・組 0）で `make method-add` は 2（検査不能。M1・M2）。
- 自己試験 S0〜S19 は期待どおり。part 18（`make test-hooks`）が使い捨ての木で同じ向きを確かめる。

### 5. 受け入れ条件 3（minor との関係）

契約の版の引き上げ・破壊的変更の印・既存の方式の行の変更・`crates/plugin-*` の変更は要求しない。M4 は `non_exhaustive` が外れると追加が major になるため（`PLG-37`・`LIB-22`）。`make api-diff` の「`non_exhaustive` の列挙への列挙子の追加は互換」と結論は逆にならない。

### 6. 限界

行ごとの発見的な走査。ブロックコメント・文字列・マクロ・別名は見ない。悪意のある変更からの保護ではない（`PLG-22`）。人のレビュー（`TASK-83`）の代わりにならず、`PLG-41` 等を確定にする根拠にもならない（`CG-2`・`ACPT-7`）。

### 7. 未決・人が決めること

- 検査表・組の目印の形と置き場（`TASK-743`・`TASK-718`）。
- `make check`・CI への結線の時期（上の 2 件の後）。
- 基準の集合と `make method-add` の名前の確定。
- `.claude/rules/verification.md`・`makefile.md` の表への追記（`dotclaude-via-temp.md` の手順で配置する要対応）。

### 8. 判定

## 追記: `LIB-1`・`LIB-3` の分類と走査（#6330）

事実と ID だけを書く。分類の確定・許可の集合・判定は人が行う（`ACPT-7`）。入口は `make lib-api`（名前は暫定。`scripts/check-lib-api.sh`）。判定の関数は `scripts/lib-api-lib.sh`、対応表は `scripts/lib-api-classes.txt`。

### 1. 目的と範囲

`D-2026-11-21-12` の (4)(a) で `TASK-717` が受けた S6（`LIB-1`・`LIB-3` の分類と走査）と S2（一覧の共有）を実装する。分類の形は `D-2026-11-21-7` の (4)(b)(c)(d)(l)（`library-boundary.md` の「2026-11-21 追記」の区分表と規則 1〜6）。対象は本体の 4 crate。`make check`・`make lint`・CI には入れない（結線は #5215 以降で人が決める）。

### 2. 基準

- repo の基準: origin/main `daa5f1a`。実測日 2026-12-14。道具は `cargo-public-api` 0.53.0（2/8 と同じ版。一時の場所へ入れた）と nightly。
- 呼び方は `check-api-diff.sh` と同じ（`cargo public-api -sss -p <pkg>`、既定の feature、`LC_ALL=C` で sort）。

### 3. 項目の数え方（#5214 の呼び方との一致）

| 一覧の行 | `D-2026-11-21-7` の (4)(d) | 分類で数える | `LIB-3` の走査 |
| --- | --- | --- | --- |
| `pub struct`・`enum`・`union`・`type` | 型 | 数える | 見る |
| `pub trait`（`unsafe`・`auto` を含む） | trait | 数える | 見る |
| `pub fn`（`const`・`async`・`unsafe`・`extern` を含む）。型・trait の下のものはメソッド | 関数・メソッド | 数える | 見る |
| `pub const <path>:` | 定数 | 数える | 見る |
| `pub use` | 再エクスポート | 数える（下の注） | 見る |
| `pub macro`・`pub static` | 名指しが無い | 数える（下の「人が決めること」） | 見る |
| `pub mod` | 数えない（module の集合を得るのに使う） | 数えない | 見る |
| フィールド・列挙子の行（`pub <path>::name: T`） | 数えない | 数えない | 見る |
| `impl ... for ...` の行 | 数えない | 数えない | 見る |

- 再エクスポートは、見本 crate の実測で `pub use` の行としては出ず、新しい経路の項目（`pub struct <新しい経路>`）として一覧に出た。この経路の module で分類する。`pub use` の行が出る場合に備えた規則も置いてある。
- `-sss` は自動の derive・blanket impl・auto trait の impl を省く。手で書いた trait の impl のメソッド（`pub fn <型>::method`）は一覧に残り、型の module のメソッドとして数える（見本 crate で確認）。
- 一覧の行の種類が上のどれにも当たらないときは検査不能（2）で止める。

### 4. 対応表

形式は `<crate>|<module>|<区分のキー>|<LIB-1 の要素>|<根拠の ID>`。区分のキーは区分表の 10 行（`type-judgment`・`self-issued`・`state`・`secret`・`outbound`・`event-audit`・`screen`・`operation`・`extension`・`contract-test`）で、「その他」は作らない（規則 4）。キーと要素の組が区分表と合わない行、未知のキー、行の重複、4 crate の外の crate、空の表は 2。crate 直下の行は直下の項目だけに当たり、module の行は下の module に最長一致で当たる。どの項目にも当たらない行は警告だけ。全ての行は書き手の分類〔提案〕。

### 5. `LIB-3` の走査

一覧の全ての行の型の経路の根（`::` が前に付かない識別子の `<root>::`）が、許可の集合（`std`・`core`・`alloc` と本体の 4 crate）の外なら違反として数える。名前（組織・課金など）では判定しない。4 crate は今は外部の依存が 0 件なので、集合に外部の crate は入れない。外部の型を公開 API に出す変更は、人が集合を見直すまで落ちる。既知の枠組み・ドライバーの根には区分名（`http`・`db`・`host`・`runtime`）を添えて出す（分かりやすさのためで、合否は集合で決まる）。

### 6. 実測の結果（`make lib-api`。自己試験は 5 ケースとも期待どおり）

| crate | 型 | trait | 関数・メソッド | 定数 | macro | 区分の無い項目 | `LIB-3` の違反 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| core | 99 | 21 | 208 | 15 | 1 | 0 | 0 |
| secret | 1 | 0 | 4 | 0 | 0 | 0 | 0 |
| db-tests | 4 | 0 | 18 | 0 | 0 | 0 | 0 |
| client | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

2026-11-20 の試しの当てはめ（grep の概数 12 件。`secret` 3・`db-tests` 9）との差は、その後の実装で `core` に公開項目が入ったことによる（値として判定しない）。分類の結果 0 件は、対応表が実際の module に合わせて作られていることによるもので、分類が正しいことの証拠ではない。

### 7. 限界

- `LIB-1` の期待の後半（HTTP サーバー・DB 接続などを実装する公開項目が 0 件）は、この走査が全部は持たない。依存の面は `LIB-2`（`make lib-deps`）、残りは人のレビュー。
- 責務表の「Plugin」列・「組込み先」列から禁止の型の一覧を導く案（規則 3）は、型の名前では判定しない形で置き換えている。
- 許可リスト・advisory の照合は 2/8 と同じく未実施。`cargo-public-api` の nightly は固定していない。

### 8. 未決・人が決めること

- 対応表の全行の確定。とくに「要確認」と付けた行: `host_authorizer`・`ports`（依存の契約 (g) を持つ区分が通信・イベント監査の行だけ）、`security_headers`・`html_literal`（画面の行か）、`auth_event_sink`、`db-tests`（契約テスト・互換性の行か運用の行か。区分表の注）。
- 試行制限の判定（(i)）は 2026-12-03 の線引きで外へ出る予定だが、受け先の記録までは今の表のまま扱う（`library-boundary.md` の規則 1）。
- `pub macro`・`pub static` を数えるか（`D-2026-11-21-7` の (4)(d) に名指しが無い。今は数える側に倒している）。列挙子・フィールドの扱い。
- `LIB-3` の許可の集合、組織・課金の型の名前の手がかりを参考の警告として足すか。
- CI・`make check` への結線。nightly の固定。
- `.claude/rules/verification.md`・`makefile.md` の表への `lib-api` の追記（`dotclaude-via-temp.md` の手順で配置する要対応）。

### 9. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）
