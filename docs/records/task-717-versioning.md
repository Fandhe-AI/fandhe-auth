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

事実と ID だけを書く。判定・「確定」への変更・結線・例外の承認は人が行う（`ACPT-7`）。`LIB-9` の検査。規則 ID（`DP0`〜`DP3`）はこの記録の中だけの呼び名で、書き手の提案。

### 1. 目的と範囲

- `make api-diff` は版を上げずに削除すると 1 だが、major に上げると `#[deprecated]` を経ていない削除でも 0 で通る（`D-2026-12-17-2`・`D-2026-12-17-3` の決定どおりの動き）。この段は「削除の前に deprecated の版があったか」を見る。`api-diff` の判定と CI の `api-diff` ジョブは変えていない。
- 入口は `make deprecation`（名前は暫定。`scripts/check-deprecation.sh`、判定の関数は `scripts/deprecation-lib.sh`）。`make check`・CI には結線していない（`make lib-api`・`make method-add` と同じ扱い。結線は未決）。

### 2. 基準

- origin/main の commit は `52824419`（2026-12-17）。spec の pin は `git ls-tree origin/main docs/spec` の `287e549`。
- 道具は cargo-semver-checks 0.52.0（CI と同じ版・SHA256 を検証して一時の場所へ入れた）。

### 3. 規則（書き手の提案）

| ID | 内容 | 違反 |
|---|---|---|
| `DP0` | 今の木の本体 4 crate の `#[deprecated]` は `since = "X.Y.Z"` と空でない `note` を持つ。裸の形・`= "..."` の形は違反。`cfg_attr` の中の deprecated は検査不能 | 1 |
| `DP1` | 削除された公開項目（`--release-type minor` の `*_missing` の lint の項目）は、基準の木で `#[deprecated]` が付いていた | 1 |
| `DP2` | その `since` が基準の版以下 | 1 |
| `DP3` | 削除が 1 件以上なら、版が cargo の読みで major に上がっている | 1 |

`since`・`note` を必須にするのは書き手の提案（`since` は「1 版以上」を判定するため）。

### 4. 使い方と終了コード

- `API_BASELINE_REV=<rev> make deprecation`（既定値なし。無ければ 2）。cargo-semver-checks が要る。自己試験（見本 crate の 10 ケース）を先に流す。
- 0 違反も検査不能も無い / 1 違反（自己試験の異常を含む）/ 2 検査不能（道具の欠け・比較が読めない・版の形の誤り・項目の場所が読めない等）。検査を外す引数・環境変数は無い（`DPOL-30`〜`32` の向き）。

### 5. 道具の出力の実測

- 削除の lint は `--release-type minor` で版を上げた crate でも 208 件の検査が走る（`api-diff` の bump の経路と違い、0 件にならない）。
- `*_missing` の lint の項目は `<種類> <経路>, previously in file <絶対パス>:<行>` の形で、行は項目の宣言の行（属性の行ではない）。パスは基準の clone の下で、階層の深さは版や環境で違うので、最初の `/crates/` から後ろを相対パスにし、基準の木の `git show` で同じ内容を読む（道具の clone の場所は読まない）。
- 採った方式: 道具の項目の行から上へ、属性・コメント・複数行の属性の続きだけをたどる。項目の行に属性が同居する形（列挙子・trait のメソッド）はその行も読む。

（→ 2026-12-17: 上の方式は、ファイル全体を 1 回写して前から読む形に替えた（#6989 の ai-review の指摘による）。コメントは入れ子の深さを数え、文字列・raw 文字列・文字リテラルの中の `/*`・`//` はコメントと読まない。項目の直前の属性群（間は空白・コメントだけ）だけをその項目の属性とし、別の項目の宣言が先に出たらそこで切る（直前の宣言と同じ行の属性を次の項目へ継がない）。確実に言えない形は合格にも違反にもせず、検査不能（終了コード 2）にする。上の文は記録した時点のもので、書き換えない）

（→ 2026-12-17（セキュリティ監査の指摘への追随）: 削除に当たる lint の数え方を、名前が `_missing` で終わるものだけから、lint の表（`scripts/deprecation-lints.txt`）に替えた。出典は cargo-semver-checks の v0.52.0 のタグ（CI が固定する版。タグの commit は `7b38a16f0c5d5b51d2bf1f8b0e84d57359bd78f5`）の `src/lints/*.ron` の 279 件で、`R`（削除。項目を読む。`_missing` の 21 件と `trait_removed_associated_constant`・`trait_removed_associated_type`・`macro_no_longer_exported`）と `O`（それ以外。数えない）に分けた。表は書き手の提案で、確定は人。`*_now_doc_hidden`・`trait_removed_supertrait` は `O`（`api-diff` の担当）。表に無い lint が失敗に出る・表の版が道具の版と違うときは検査不能（終了コード 2）。項目の行の形は lint ごとに違う（`, previously in file `・` previously at `・` in file `・` in `）ので、基準の clone の下の絶対パスの始まりで項目と場所に分ける。上の文は記録した時点のもので、書き換えない）

（→ 2026-12-17（同上）: 外部コマンド・関数の終了コード（`find`・`sort`・`dep_scan_static`・`dep_judge`）はプロセス置換で捨てず、一時ファイルへ受けて確かめ、0 以外は検査不能に足す。`find` のエラーは隠さない。lint 設定の検出は `check-api-diff.sh` と同じ `lintcfg_guard`（基準の木・今の木・`cargo metadata` のメンバー・シンボリックリンクの拒否。`lintcfg-lib.sh` へ移して共有）に替えた。フィールドの削除の lint（`*_field_missing`）では、容器の 1 行の形（タプル構造体・タプル型や波括弧の variant の行）は検査不能にする。複数行のマクロ呼び出し・`macro_rules!` の括弧の中の行は検査不能にする。ASCII 以外の文字リテラルは 1 つの文字リテラルとして潰す。版の各桁は 9 桁まで（超えれば検査不能）。括弧が閉じないまま EOF の属性は検査不能にし、`#![deprecated]` も DP0 で読む。上の文は記録した時点のもので、書き換えない）

（→ 2026-12-17（再監査への追随）: (1) `'\u{0_0_0_0_0_41}'` のように `_` で長くなる unicode エスケープの文字リテラルは、閉じ括弧まで長さで切らずに読む。閉じ括弧・閉じの引用符が無い形は検査不能にする。(2) cargo-semver-checks の出力の見出しは `--- failure` だけでなく `--- warning`（v0.52.0 の `src/check_release.rs` の出力）も同じ分類にかける。表の `R` の 24 件は、同じ版のタグの lint 定義で全て `required_update: Major`・`lint_level: Deny`（既定で失敗として出る。水準を下げる設定は `lintcfg_guard` が検査不能にする）。(3) `#` や `#!` の直後で改行してから `[deprecated]` が続く inner 属性も、DP0 の属性の開始として読む。(4) log に出す場所は英数字と `._/:-` に絞り、`find` の診断は行数だけ出す（検査不能は変えない）。(5) 基準の木の `git show` が失敗したら空ファイルを残さず、その項目は検査不能にする。
(6) DP0 の走査は、行ごとの連結をやめ、ファイル全体の写しの上で属性（`#` の後の空白・改行・空行・コメントを挟んでよい `[` … `]`、inner の `#!` を含む）を 1 つずつ読む。同じ行の 2 つ目以降の属性も別々に判定し、閉じないまま EOF の属性は検査不能にする（ai-review の指摘による）。
(7) `since`・`note` の値は、キーと `=` の間・`=` と値の間にコメントがあっても、写しで値の開始位置を求め、元の文字列から値だけを取る（ai-review の指摘による）。
(8) 属性の字句の取りこぼしを個別に直す方式をやめ、「厳格な形の許可リスト」と「数の照合」に替えた（ai-review の指摘が 3 巡続いたため。続行は main の判断）。認める deprecated 属性は 1 行の `#[deprecated]`・`#[deprecated = "<文字列>"]`・`#[deprecated(since = "<文字列>", note = "<文字列>")]`（キーは `since`・`note` の順不同・片方でも可。空白・タブの揺れだけ許す。inner の `#!` も同じ）だけで、コメント・raw 識別子（`r#`）・raw 文字列・`cfg_attr`・行をまたぐ形・末尾のカンマ・重複や未知のキー・空の括弧は許可リストの外。照合は、コメントと文字列（raw を含む）を除いた写しの上で識別子トークン `deprecated`（`r#deprecated` を含む。前後が識別子の文字でないもの）を数え、許可リストどおりに読めた属性の数と合わなければ、そのファイルを検査不能にする（DP0 は U、DP1 の判定は `unknown` で終了コード 2）。DP0 は今の木の全ファイル、DP1 は削除された項目の基準の木のファイルに当てる（削除が無いファイルの基準側は読まない）。結果として、`#[r#deprecated]`・`since` の前のコメント・属性の途中の空行の差し込みなど、これまで個別に直した形も将来の未知の形も、許可リストの外なら 2 になる。
限界（過検出。安全側）: (a) `let deprecated = 1;` のような変数名や、`#[allow(deprecated)]`・`#[expect(deprecated)]`・`#[warn(deprecated)]` も数えるので、そのファイルは検査不能になる。(b) 長い `note` を rustfmt が複数行に割った属性も許可リストの外で、検査不能になる（1 行に直せば通る）。(c) 許可リストの形の属性の中身（`since` の書式・`note` の空）は従来どおり DP0・DP1 で判定する。(d) 今の木（`crates/` の全 `*.rs`）に単語 `deprecated` は 0 件で、照合の不一致は 0 件（`macro_rules!` の中の `deprecated` も無い）。自己試験は part 20 に 25 形（1 件 1 ファイル。許可リストの形の合格と違反、外の形の検査不能）、通しの見本に `N11`〜`N14`（raw 識別子・変数名・複数行の基準側と、今の木の変数名）を足した。個別の字句の試験（空行・コメント・同じ行の複数の属性など）は、許可リストの外は検査不能という期待に直した。上の文は記録した時点のもので、書き換えない）
境界の lint（`O` に入れた `*_now_doc_hidden`・`*_export_name_changed`・`feature_not_enabled_by_default`・`derive_helper_attr_removed`・`auto_trait_impl_removed`・`derive_trait_impl_removed`・`sized_impl_removed`・`trait_removed_supertrait`）を LIB-9 の「削除」に含めるかは人が決める。今は `check-api-diff.sh` 側で拾う。上の文は記録した時点のもので、書き換えない）
（→ 2026-12-17（3 回目の監査への追随）: (9) DP0 の走査の対象の外にある形は、そのファイル（または crate）を検査不能（終了コード 2）にする。(i) NUL・制御バイト（タブ・改行・CR を除く）を含む `.rs` は、awk に渡す前に検査不能にする（awk は NUL の扱いが処理系で違うため）。(ii) `include!`（`core::include!`・OUT_DIR の生成物の取り込みを含む。`include_str!`・`include_bytes!`・コメント・文字列の中・`fn include_all` のような別の識別子は対象外）を含むファイルは、取り込み先を読まないので検査不能にする。(iii) `#[path = "…"]`（`cfg_attr` の中を含む）は、値が素の文字列でない・`..` か絶対パス（`/`）か `\` を含むとき検査不能にする（`sub/x.rs` のような src の中の相対は通常どおり読む）。(iv) `src` の下に symlink が 1 つでもある crate は検査不能にする（`find -type f` は辿らないため）。見本 crate は `N15`（symlink）・`N16`（`include!`）・`N17`（src の外を指す path）で、どれも 2。part 20 には各形の陽性・陰性の対照を足し、許可リストの `al_case` は `scan` の結果に加えて `attr_at` の値も完全一致で確かめる形にした。DP0 の U のログの文言は、許可リストの外・数の不一致・`include!`／`path`・制御バイトも含む言い方にした。
（→ 2026-12-17（ai-review 4 巡目への追随）: (10) `#[path]` の判定は、`r#path`・`cfg_attr` の中・先頭以外の位置も含め、識別子 `path` の直後に `=` が来る属性を全て対象にする（素の `#[path = "文字列"]` 以外は検査不能。`#[serde(path = …)]` のような別の属性も過検出で検査不能になりうる）。(11) `Cargo.toml` の `[lib] path` が `src/` で始まる素の相対パスでない（`..`・絶対パス・`\\`・文字列でない・TOML が読めない）crate は、公開項目のソースが走査の対象外になりうるので検査不能にする（`dep_lib_entry_ok`。tomllib を使う）。見本 crate は `N18`。(12) どちらの path も、`.rs` で終わらない値（`src/x.txt` 等。DP0 は `*.rs` だけを走査するため）は検査不能にする（ai-review 5 巡目への追随）。(13) `path` 属性は、属性全体が素の `#[path = "文字列"]` のときだけ値を読み、`cfg_attr` の中・他の引数・式の形は値を探さず全て検査不能にする（先頭の 1 件だけを見て、後ろの `path = "../b.rs"` を取りこぼす形を閉じた。ai-review 6 巡目への追随）。上の文は記録した時点のもので、書き換えない）
限界（数え方の外）: proc-macro や `paste!` の類が属性を生成する場合は、ソースの字面に `deprecated` が現れないので数えられず、検出できない。本体の依存に proc-macro を入れないことは、`lib-deps` の検査（禁止の crate の 0 件）で保つ向きで、この検査には新しい検査を足さない（`lib-deps` の表がその語を明示で禁じているかは確かめていない）。上の文は記録した時点のもので、書き換えない）

### 6. 自己試験と part 20 の結果

- 見本 crate: `P1`（1.0.0 で deprecated → 2.0.0 で削除）`P2`（0.1.0 → 0.2.0）`P3`（列挙子・trait のメソッド・複数行の属性）は 0、`N1`（deprecated なし）`N2`（minor の上げ）`N3`（列挙子）`N4`（裸の属性）`N5`（since が新しい）`N6`（隣の項目の deprecated が漏れない）は 1、`V1`（版を下げた）は 2。削除の件数が 1 件以上と数えられたことも確かめる。
- `make test-hooks` の part 20: 判定の関数の違反の例と陽性対照（道具なし）。

（→ 2026-12-17: part 20 の自己試験は 125 件になった（入れ子のコメント・同じ行の属性と宣言・文字列と文字リテラルの中の `/*`・検査不能の形を足した）。`1 行の enum の variant の属性` を `ok` と読む期待 1 件は、検査不能（`unreadable`）へ変えた（合格から厳しくする向き）。見本 crate の 10 ケースは変えていない。上の文は記録した時点のもので、書き換えない。cargo-semver-checks を使う通しの自己試験は、この変更では未実行）

（→ 2026-12-17: 通しの自己試験は cargo-semver-checks 0.52.0（CI と同じ版・SHA256 を検証して一時の場所へ入れた）で流した。見本 crate は 16 ケース（`P4`・`P5`・`N7`〜`N10` を足した。`N8` は 1 行の enum の variant で、検査不能の 2 が期待）と、途中の失敗（`find`・`sort`・`dep_scan_static`・`dep_judge`）・表に無い lint・表の版の違いの見本 6 件が、期待どおり。`API_BASELINE_REV=HEAD` の実 repo は 4 crate とも比較・違反 0・検査不能 0・終了コード 0。part 20 は 149 件。上の文は記録した時点のもので、書き換えない）

### 7. 実 repo の実測（2026-12-17）

- `API_BASELINE_REV=origin/main make deprecation`: 4 crate とも比較（208 検査）・削除 0 件・違反 0 件・終了コード 0。今の `crates/` に `deprecated` は 0 件。
- 一時の worktree で core の公開関数 1 つを `pub(crate)` にした: 版が同じなら `DP3` と `DP1`・終了コード 1。版を `0.0.1` に上げても `DP1` で終了コード 1。cargo-semver-checks を PATH から外すと終了コード 2。

### 8. 人の確認の手順（機械で見ない部分）

- (i) 削除を含む major の PR で、`since` の版が公開されたことを公開記録・tag で確かめる（今は tag も公開版も無い）。
- (ii) 変更記録に置き換え先と移行の手順があるかを確かめる（置き場と形は 1/8 の 7 章で未決）。
- (iii) 移行期間の長さは `Q-2026-10-30-19` が決まるまで確かめない（値を作らない）。

### 9. 限界

- 行単位の発見的な走査。マクロが作る項目・`pub use` の再公開を消したもの・`#[doc(hidden)]` 化は見ない（後の 2 つは `api-diff` の担当）。同じ行に複数の項目がある形は、行に属性があれば付いているとみなす。

（→ 2026-12-17: 上の 1 項目目は今の挙動と違う。今は発見的な走査で、ファイル全体を 1 回写して入れ子のコメントを数えて読み、次の形は検査不能（終了コード 2）にする。同じ行に属性があれば付いているとみなす扱いはやめた。
- 閉じないブロックコメント・文字列・raw 文字列、属性の括弧の不一致。
- マクロ呼び出しの行・`$` を含む行、空行の指定。
- 同じ行に複数の項目がある形（1 行の enum・struct の中身、2 つ目以降のメンバー、項目の終わりの後にトークンが続く行、行内の別の `#[`、行頭の閉じ括弧）。
- DP0 の走査も、読めないソースは検査不能にする。
限界: (1) 1 行にメンバーを持つ struct・enum の削除は検査不能になる。(2) 複数行のマクロ呼び出しの中の行は、検査不能にせず通常の項目として読む（→ 2026-12-17: 直した。`ident!` の後の括弧の範囲の中の行は検査不能にする）。(3) 対象行がコメントだけ（doc コメント等）のときは次の項目の属性を返す（空行の指定は検査不能）。(4) 行内の属性（`fn f(#[attr] x)` 等）は安全側で検査不能になる。上の文は記録した時点のもので、書き換えない）
- base を公開版の代わりにしている（`D-2026-12-17-2`。deprecated の検査にも当てるのは書き手の読み）。公開の事実・移行期間の長さ・変更記録は見ない。
- 人のレビュー（`TASK-83`）の代わりにならず、`LIB-9` を確定にしない（`ACPT-7`・`CG-2`）。

### 10. 未決・人が決めること

- `make deprecation` を `make check`・CI へ結線するか（required の登録を含む）。
- 公開前（0.0.0・公開版なし）に `LIB-9` を当てるか。
- 移行期間の長さ（`Q-2026-10-30-19`）・変更記録の置き場と形。
- `DP0` の `since`・`note` の必須化の採否。
- `.claude/rules/verification.md` の表へ索引の行を足すか（常時ロードが増えるため、この PR では足していない）。
- ターゲット名の確定。

### 11. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）

## 5/8 Plugin の契約の版の検査（#5217）

#5217 で記入する。

## 6/8 `non_exhaustive` の検査（#5218）

#5218 で記入する。

## 7/8 負の試験（#5219）

#5219 で記入する。

## 8/8 まとめ（#5220）

#5220 で記入する。

## 追記: 方式の追加の検査（#6331）

→ `task-717-addenda.md` に原文のまま移した（context 予算。#5216）。

## 追記: `LIB-1`・`LIB-3` の分類と走査（#6330）

→ `task-717-addenda.md` に原文のまま移した（context 予算。#5216）。
