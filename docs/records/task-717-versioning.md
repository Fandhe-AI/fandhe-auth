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

### 9. 未決・人が決めること

- 比較の相手（直前の公開版が無い間の基準。7 章）。
- 1.0 より前の版の扱いと、版を上げたときの `--release-type` の扱い。
- nightly の固定の要否と日付。
- 道具の版の確定と CI での入れ方（#5215）。advisory の確認。
- `plugin-oidc` を合否に入れるか（今は対象外）。
- `.claude/rules/verification.md`・`makefile.md` の表への `api-diff` の追記（`dotclaude-via-temp.md` の手順で配置する要対応）。

### 10. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）

## 3/8 CI への結線（#5215）

事実と ID だけを書く。判定・「確定」への変更・required の登録・例外の承認は人が行う（`ACPT-7`）。`LIB-8`・`LIB-18` の (2)。

### 1. 結線の内容

- 利用者の決定（2026-12-14）: CI には検証済みのバイナリで入れた `cargo-semver-checks` だけを載せる。`cargo-public-api` はローカルで人が確かめる補助のまま残し、CI に載せない。新しい例外は作らない。
- ジョブ ID `api-diff`、check 名 `make api-diff (cargo-semver-checks)`。`ci.yml` に足し、`ci-complete` の `needs` に入れた。
- ジョブは `contents: read` のみ・`persist-credentials: false`・`timeout-minutes: 30`。ステップは checkout（`fetch-depth: 2`）・`scripts/install-msrv.sh`・`scripts/install-api-diff-tools.sh`・`make api-diff` の 4 つ。`continue-on-error`・ステップの `if:` は無い。
- 検査は `API_DIFF_SEMVER_ONLY=1 API_BASELINE_REV="$(git rev-parse --verify HEAD^1)" make api-diff`。`API_DIFF_SEMVER_ONLY=1` は `cargo-semver-checks` だけを流す（値は 1 だけ受け付け、ほかは 2）。CI での終了コードは 0・1（破壊的）・2（検査不能）で、`cargo-public-api` の補完を流さないため 3 は出ない。署名の変化は CI では検査されない（0 は「semver-checks が破壊的変更を検出しなかった」だけを指す。ローカルの `make api-diff`〔`API_DIFF_SEMVER_ONLY` なし〕で人が確かめる）。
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
- （解消）手順 9 の例外の拡大は、`cargo-public-api` と nightly を CI から外したため不要（利用者の決定 2026-12-14）。
- 新しい check 名の required への登録（ruleset の変更。実施していない）。
- 道具の許可リスト・advisory の確認（2/8 の 4 章から引き継ぎ）: `cargo-semver-checks` 0.52.0 は 2026-12-14 に GitHub のリリース API で最新の版で、GitHub Advisory Database（rust）に該当 0 件、ライセンスは 2 章のとおり（`Apache-2.0 OR MIT`）。cargo-deny・cargo-audit の対象は workspace の依存で、CI のバイナリは対象外。許可リストの扱いの確定は人。
- `.github/workflows/` の編集の保留（2026-12-02 の運用）が解除済みかの確認。

### 5. 判定

（人が記入する。AI・自動処理は記入しない。`ACPT-7`）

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
