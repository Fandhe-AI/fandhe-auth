# TASK-686 (4/6) RP 向け crate の切り出しの判断の材料（#1068）

この文書は時点の記録で、規則の正本ではない。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。`LIB-15` の判定の記録にも、置き場の移し替えの確認（`D-2026-12-03-20` の (4)(c)(i)）の記録にも当たらない。`DPOL-41`・`LIB-14`・`LIB-16` のステータスは変えない。spec の本文は転記せず ID で引く。推奨は付けず、切り出しの判断も実施もしない。1/6〜3/6 の記録は `task-686-crate-names.md` にある。

## 1. 目的・範囲・基準

- 目的: RP 向け crate `fandhe-auth-client` を別の repo または公開の単位へ切り出すかを利用者が判断するときの材料を並べる。判断の記録は #1069。
- 範囲外: repo の作成、crate の移動・改名、`publish` の変更、crates.io への照会・公開、spec の修正。「使い始める時点」が来ているかの判定。
- 基準: base は `origin/main` の `fefd5cb8`、spec の pin は `e28b49f`、`cargo 1.100.0`。

## 2. 伺う時期と相手

- `fandhe-auth-client` の切り出し（別の repo または公開の単位）は、**各サービスが使い始める時点で利用者に伺う。決めるのは利用者**（`D-2026-10-17-35` の (1)、`DPOL-41`、`05-tasks.md` の `TASK-686`）。
- 切り出すときに公開の名前を変えるかも、同時に伺う（`D-2026-10-17-60`・`DPOL-41`）。
- それまでは今の置き場（この workspace の `crates/client`）のままとする。
- 未決: 「使い始める時点」を何で見分けるか（依存を足す前か、最初の版を出すときか等）と、誰が気付いて伺うか。pin の spec の Markdown を「使い始め」の語で走査した範囲では、定義を見つけていない。

## 3. 測り方と結果

| 測ったもの | コマンド・参照先（`git`・`cargo` のコマンドの終了コードは全て 0） | 結果 |
|---|---|---|
| `client` の本番の依存 | `cargo tree -p fandhe-auth-client -e normal,build --locked` | `fandhe-auth-secret` の 1 辺だけ |
| 依存の書き方 | `crates/client/Cargo.toml` | `path` と `version = "=0.0.1"` の併記。版は workspace で共通 |
| repo 内で `client` に依存する crate | `cargo metadata --no-deps --format-version 1 --locked` の dependencies | 0 件 |
| `client` のファイルを読む他 crate の試験（パスを直書き） | `git grep -nE '\.\./client/' -- crates ':!crates/client'` | `crates/core/tests/` の 8 ファイル。6 つは `../client/src` の走査、2 つは共有の表の同期（`cross_verifier_table_sync.rs`・`url_syntax_table_sync.rs`） |
| 同上（crate 名の一覧からパスを組む） | `git grep -lE '^const (BODY_CRATES\|PROD_CRATES\|PROD_DIRS)\b.*=' -- crates ':!crates/client'` | 5 ファイル。`crates/core/tests/` の 4 つ（`no_config_reload_scan.rs`・`no_idp_branch_scan.rs`・`security_headers_scan/main.rs`・`csrf_gate_switch_scan/main.rs`）と `crates/trial-deps/tests/dpol14_pem_form.rs` |
| 同上（`crates/` の直下を辿る） | `crates/core/tests/deprovision_call_site_scan.rs` の `scan` | 1 ファイル。名前を挙げずに `client` の `src/` も読む |
| 上の 3 行の突き合わせ | ビルドした `client` 以外の試験のバイナリを 1 本ずつ `strace -f -e trace=openat,open` で実行し、`client` 配下を開いたものを見る | 上の 14 ファイル（`core` 13・`trial-deps` 1）を確かめた。ほかに開いたのは `e2e-harness` の 2 ファイル（`cargo` 経由。下の crate 名の行）と、`it-harness` の 3 ファイル・`load-harness` の 1 ファイル（`git` が作業ツリー全体を辿る）で、14 に数えない。`e2e-harness` の lib の試験 1 本は非 0 で終了した |
| `client` が crate の外を読む箇所 | `git grep -nE '\.\./' -- crates/client` と、`include_str!`・`CARGO_MANIFEST_DIR` の走査 | ファイルの読み取りは crate の中だけ。外を指すのは `Cargo.toml` の `../secret` だけ |
| crate 名を持つ他 crate のファイル | `git grep -l 'fandhe-auth-client' -- crates ':!crates/client'` | `crates/e2e-harness/tests/` の 2 ファイル（本番の構成の走査の対象の一覧）と、`crates/plugin-oidc/src/lib.rs` の doc コメント |
| crate 名・パスを持つ検査 | `git grep -lE 'fandhe-auth-client\|crates/client' -- scripts` | 17 件。`scripts/` 直下 11 件（`secret-expose-list.txt` を含む）、`scripts/hooks/` 6 件 |
| ディレクトリ名などで `client` を持つ検査（上の行に無いもの） | `git grep -lwE 'client\|fandhe_auth_client' -- scripts` から、上の行のファイルと、別の意味の語・説明文だけの一致を除く | 11 件。`scripts/` 直下 9 件（`check-crypto-primitives.sh`・`check-audit-ids.sh`・`check-set-cookie.sh`・`check-test-paths.sh`・`check-console-iso.sh`・`check-core-calls.sh`・`check-method-addition.sh`・`lib-api-lib.sh`・`lib-api-classes.txt`）、`scripts/hooks/` 2 件（`test-hooks-23.sh`・`test-hooks-35.sh`）。同じ形の一覧を持つ `check-safe-html.sh` は上の行の 17 件に含む |
| 公開 API | `client` の `src/` の `pub` 項目と `lib.rs` の `mod` 宣言 | 公開の module は `refresh_coalesce` と子の `shared` だけ。検証部・認可の開始・ポリシーの値は非公開 |
| 公開の状態 | `cargo metadata` の `publish`、`git tag -l`、`CHANGELOG.md` の冒頭 | `client`・`secret` とも `publish` は空（公開不可）。tag は 0 件。公開した版は無い |
| この repo の取得元の制限 | `deny.toml` の `[sources]` | crates.io 以外の registry と git は deny、`allow-git` は空 |

## 4. 切り出しの形（優劣は付けない）

根拠は `Q-2026-10-16-1` の選択肢と `D-2026-10-17-35` の (1)。記号はこの記録のもので、`Q-2026-10-16-1` の記号とは対応しない。

| 形 | 各サービスの依存先 | 版の揃え方 | 公開の順番 | この repo で直すもの |
|---|---|---|---|---|
| (a) 今のまま、同じ repo の別 crate（公開しない） | この repo の取得元（crates.io には無い） | workspace の版で共通 | 無し | 無し |
| (b) 同じ repo のまま crates.io へ公開 | crates.io の版 | workspace の版と `=` の指定 | `secret` の版が registry にあることが `client` の公開の前提 | `publish` の設定。公開の条件は S2 |
| (c1) 別の repo に移し、crates.io へ公開 | crates.io の版 | repo の間で版を揃える手順が要る | `secret`（この repo）が先、次に `client` | 検査と試験の結合（S8）、`path` の依存の置き換え（S3） |
| (c2) 別の repo に移し、公開しない | 移した先の repo | 同上 | 無し | 同上。`client` から `secret` をどう引くかが別に要る（S3） |

(a) の「公開しない」は今の状態で、公開については `D-2026-12-03-19` の (3)(j) が、条件を満たした後に公開すると決めている（S1）。(c2) の「公開しない」も同じで、同項には crates.io に出さず git の依存などで配る選択肢が、選ばれなかったものとして記録されている。

## 5. 論点

答えの欄は利用者が記入する。

| # | 論点 | 事実 | 根拠の ID | 答え |
|---|---|---|---|---|
| S1 | 「公開の単位」と crates.io 公開の決定の関係 | 利用者は公開すると決め、時期は初回公開の条件を満たした後とした。`DPOL-41` に 2026-12-03 の追記がある。これで「公開の単位への切り出し」は済むと読むか、別の repo の判断だけが残ると読むか、両方を別に伺うかで読みが分かれる。後の決定にも、公開の判断が別にあると読める記載がある（`D-2026-12-17-2` の (4)(b) は記録者の読みで、同決定が公開の有無に答えていないとする。`D-2026-12-22-11` の (3)(b)・(5)(f) は `fandhe-auth-totp` についての記載） | `D-2026-12-03-19` の (3)(j)・`D-2026-12-17-2`・`D-2026-12-22-11` | |
| S2 | 初回公開の条件の今の状態 | 条件は 4 つ。(1) `LIB-8` の差分検査を CI に入れる: `api-diff` ジョブは `cargo-semver-checks` を流し、`cargo-public-api` の補完は CI で流していない（`ci.yml` のコメント）。(2) `LIB-22`: `make non-exhaustive` があり（`task-717-non-exhaustive.md`）、`ci.yml`・`lint.sh`・`check.sh` に呼び出しは見当たらない。(3) `LIB-9` の手順の文書化: `task-717-deprecation.md` と `CHANGELOG.md` の冒頭。`make deprecation` の結線と当て始めは `D-2026-12-18-4` の (3)(a)(b)。(4) 名前の空き: `fandhe-auth-client` は 2026-10-27 に未登録と確かめた記載があり、後の照会の記録は見当たらない。満たしたかは書かない | `D-2026-12-03-19` の (3)(j)・`D-2026-10-27-8` | |
| S3 | `fandhe-auth-secret` の扱い | 別の repo にすると `path` の依存が使えない。取得元の制限を移した先でも保つなら、`secret` の公開が `client` より先に要る。`=` の固定は版を上げるたびに両方の repo に及ぶ。秘密値の型の実装を 1 つに保つ条件は形によらず残る。今の `check-secret-deps.sh` は `client` を参照元として固定で持ち、workspace のメンバーに無いと終了コード 2、registry 由来の `secret` の宣言は違反にする | `SECR-15`・`SECR-31`・`DPOL-41`・`DPOL-25` | |
| S4 | Provider の別 crate との向き | 共有の型と検証部は `client` に置き、Provider の別 crate が `client` に依存する向き。`client` だけを別の repo にすると、`client` はこの repo の `secret` に、この repo の Provider の crate は別の repo の `client` に依存し、公開の順番が repo の間を往復する。Provider の crate は未作成で、名前・段階は未決 | `D-2026-12-03-20` の (3)(b)(vii)・(5)(d) | |
| S5 | `client` の依存がこれから増えるか | 暗号の crate の採否と `REQ-16` への依存は未決（`task-672-thin-verifier.md` の 1/6 の 6 章）。`LIB-2` との関係は、検証部を足す最初の TASK の計画の前か `LIB-15` の判定のときの早い方に伺う | `D-2026-12-09-2` の (3)(P-16) | |
| S6 | 共有型との関係 | `task-685-shared-types.md` の P3 に、`client` と共有型の向きの読みが分かれる点がある | `DPOL-39`・`LIB-16` | |
| S7 | 公開 API の成熟 | 今の公開項目は更新の束ねだけ。名前を仮称とする扱いと、変える前に伺う規則がある。最初の公開の版番号は未決（`task-717-versioning.md`） | `D-2026-12-11-1` の (3)(問3)・`LIB-8` | |
| S8 | この repo の検査と試験との結合 | 3 章の件数。別の repo に移すと、`core`・`trial-deps` の試験の走査と表の同期の対象がこの repo から無くなり、`api-diff`・`lib-deps`・`crate-deps`・`secret-deps`・`crypto-scan` などの対象の指定も合わなくなる。移した先で同じ強さで持つ手段が要る。移すことを理由に要求値は緩めない | `LIB-2`・`LIB-16`・`LIB-21`・`DPOL-4`・`DPOL-47` | |
| S9 | 切り出しの基準の当てはめ | `LIB-15` の 4 基準を、既にある crate の別の repo への移動にも当てるかで読みが分かれる。基準ごとの判定は書かない | `LIB-15` | |
| S10 | 公開の名前 | 名前は `fandhe-auth-client` に決まっている。後の決定は今ある crate の名前を最終とする（記録者の読みは、前に決まった値の記録し直し）。一方、切り出しのときに改めて伺う定めがある。後の決定がこの伺いも閉じたと読むかは決めない | `D-2026-10-27-8`・`D-2026-12-22-7` の (3)(m)・(4)(l)・`D-2026-10-17-60` | |
| S11 | コールバックの担当（どの形でも変わらない前提） | OIDC のコールバックは各サービスの RP 向け crate が担い、発行者は処理しない | `D-2026-10-17-44` の (3)・`LIB-16` | |
| S12 | 段階 1 のメンバーの期待との関係 | `DPOL-41` と `LIB-14` の期待は、`client` をこの workspace の段階 1 の crate に挙げる。別の repo に移す場合に、この期待をどう扱うかの記載は見当たらない | `DPOL-41`・`LIB-14` | |

`client` の公開名を変える場合に直す箇所は、3 章の「crate 名を持つ他 crate のファイル」「crate 名・パスを持つ検査」のほか、ルートの `Cargo.lock`・`crates/client` の中・文書である（文書の件数は数えていない）。ほかに、`scripts/lib-api-lib.sh` の 40 行目は lib 名 `fandhe_auth_client` を許可の root に持ち、同じファイルの `rustname()` はディレクトリ名から lib 名を、`scripts/check-lib-api.sh` の 95 行目はパッケージ名を組み立てる。公開名だけを変えてディレクトリ名を残すと、この組み立ても合わなくなる。これ以外の組み立てによる参照は網羅していない（9 章）。

## 6. 記載の食い違い（直していない。どちらが正かは決めない）

| 対象 | 一方の記載 | 他方の記載 |
|---|---|---|
| `client` の置き場が未決か | `crates/client/src/lib.rs` の doc と `LIB-16` は未決（`Q-2026-10-30-7`） | `Q-2026-10-30-7` には、`D-2026-10-30-3` が推奨どおりに決めたとする 2026-12-09 の印がある（印は包括の答えで、個々の中身の突き合わせではないと書く） |
| crates.io へ公開するか | ルート `Cargo.toml` の `publish` の注記と `task-717-versioning.md` は別に決めると書く。`.claude/rules/coding-rust.md`・`.claude/rules/library-boundary.md`・`.claude/agents/implement/core-builder.md`・`crates/plugin-oidc` には、`plugin-oidc` について同じ記載がある | `D-2026-12-03-19` の (3)(j) と `DPOL-41` の 2026-12-03 の追記は、公開すると決めたと書く（後の記載との関係は S1） |

## 7. 利用者に伺う項目（#1069 への申し送り）

- 切り出すか。切り出すならどの形（4 章）で、いつか。
- 公開の名前を変えるか（S10）。
- S1・S9・S10 の読み。
- 「使い始める時点」の見分け方と、気付いて伺う担当（2 章）。
- S3・S4・S8・S12 の扱い（切り出す形を選ぶ場合）。

## 8. 判定の欄（人が記入）

| 項目 | 判定・回答 | 記入者 | 日付 |
|---|---|---|---|
| 切り出すか・形・時期 | | | |
| 公開の名前を変えるか | | | |
| 「使い始める時点」の見分け方 | | | |

## 9. 限界

- 件数は base の時点のもの。`scripts/`・`crates/` の語の走査で、試験のファイル以外は、語を組み立てて参照する箇所を網羅していない。試験の `strace` の突き合わせは、実行されなかった試験（`ignore` や前提の無いもの）の読み取りを見ない。文書・規約の記載は網羅していない。
- pin より新しい spec の commit は対象外。決定は関係する ID を引いて読んだ範囲で、全ての決定は走査していない。
- 組込み先の repo は見ていない。各サービスがいつ使い始めるかは調べていない。
- crates.io は照会していない。
