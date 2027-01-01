# TASK-727（追記）: 欠けた構成のコンパイル失敗を確かめる道具の比較（#6357）

## 1. 目的と範囲

`HOST-21` の追記（`D-2026-11-21-8`）は、依存をまとめて渡す口（仮称 `HostDeps`）を全ての依存を引数に取る 1 つの `new` とし、欠けた構成をコンパイルの失敗にする。
確かめる試験の道具は `D-2026-11-21-12`（G3）が `TASK-727` に送った。ここは比較の材料と Claude の案だけである。
採用は #6358 で人が決める（`ACPT-7`）。試験の実装は #6359 が持つ。`Cargo.toml`・`Cargo.lock`・`deny.toml`・`crates/` は変えていない。

## 2. 測り方

- 対象: origin/main の `a25735217`。2026-12-31 に測った（時点の記録）。rustc／cargo 1.100.0、cargo-deny 0.19.8、cargo-audit 0.22.2。
- 今の使用: `crates/` に `trybuild`・`ui_test`・`compiletest_rs` の使用は無い。rustdoc の `compile_fail` の語は `crates/` の 85 ファイル・387 行にある（doctest の件数ではない）。
- 依存の確認: `git archive origin/main` の写しを一時の場所に作り、候補ごとに `third-party-host` の dev-dependencies へ版を `=` で固定して仮に足した（写しはビルドしていない）。

```bash
cargo metadata --format-version 1              # 写しで lock を解決（--locked なし）
cargo deny --locked check --disable-fetch advisories   # bans・licenses・sources も同じ形
cargo tree --locked --target all -e normal,build,dev -i <crate>   # rsa・native-tls・openssl・web-sys・reqwest
```

- advisory の確認は、最初の測定では `make audit-fetch` が終了コード 2 で止まり（共有の cargo-audit の DB に未追跡のファイルが 3 件）、「実行失敗」だった。
  2026-12-31 23:37 UTC に流し直し、`make audit-fetch` は終了コード 0（DB の commit は `2c08579b19db877c22036ec4984dbabc8351daa2`）。同じ版を固定した写しを作り直して 4 章の検査を流した（増える package は 4 章の一覧と一致）。
  cargo-audit は `make audit-cfg-nofetch` の後に `cargo-audit audit --no-fetch --file Cargo.lock` で流した。
- 全て参考結果で、`DPOL-18`・`DPOL-20`〜`DPOL-22`・`DPOL-24`・`DPOL-25`・`DPOL-33`・`DPOL-34` は未評価。
- 動きの確認: `HostDeps` の代わりの見本（trait `Clock`・`Store`・`Sink`、`#[non_exhaustive]` の struct、3 つを引数に取る `new`）を別の crate に置き、候補ごとに独立した `[workspace]` の試しの crate から 5 章の 6 件を流した。
  試しのビルド出力は `~/.cache` の下の専用の場所に置いた（例外は 6 章の compiletest_rs の `/tmp`）。試しの crate の lock の版は、上の写しの lock に含まれる版だけだった。

## 3. 候補

| 記号 | 候補 | 版（公開日） | `rust-version` | ライセンス | 測った feature |
|---|---|---|---|---|---|
| A | rustdoc の `compile_fail` と、通る形の陽性対照の doctest | toolchain に含まれる | — | — | — |
| B | 自前の試験（見本を `cargo check --message-format=json` に掛け、エラーコードと行を照合） | `serde_json` 1.0.157（workspace に既にある版） | — | 下の検査に含む | 既定 |
| C | `trybuild` | 1.0.128（2026-12-16） | 1.88 | MIT OR Apache-2.0 | 既定（`diff` なし） |
| D | `ui_test` | 0.31.1（2026-12-31） | 1.96 | MIT OR Apache-2.0 | 既定（`gha`・`indicatif`・`rustc`） |
| E | `compiletest_rs` | 0.11.2（2024-12-10） | 記載なし | MIT OR Apache-2.0 | 既定（なし） |

注意: D の版は測った日に公開された。更新は公開から 7 日待つ決まり（`D-2026-12-24-1` の (3)(h)）があり、新しい crate にも当てるかは未確認。旧版は選んでいない。
D の `default-features = false` の構成は未確認。

## 4. 許可リスト・advisory の確認結果と依存の増え方

| 検査 | 変更前 | B | C | D | E |
|---|---|---|---|---|---|
| deny advisories | 0・0 | 0・0 | 0・0 | 0・0 | 0・0 |
| deny bans | 0・0（警告 4） | 0・0（警告 4） | 0・0（警告 4） | 0・0（警告 4） | 0・0（警告 4） |
| deny licenses（許可リスト） | 0・0（警告 3） | 0・0（警告 3） | 0・0（警告 3） | 0・0（警告 3） | 0・0（警告 3） |
| deny licenses（写しに `include-dev = true`） | 0・0（警告 3） | 0・0（警告 3） | 0・0（警告 3） | 0・0（警告 2） | 0・0（警告 3） |
| deny sources | 0・0 | 0・0 | 0・0 | 0・0 | 0・0 |
| cargo-audit | 0（検出・警告なし） | 0（検出・警告なし） | 0（検出・警告なし） | 0（検出・警告なし） | 0（検出・警告なし） |
| lock の crate 数 | 223 | 223 | 234 | 265 | 246 |
| 増える package | — | 0 | 11 | 42 | 23 |

- A は依存を足さないので、変更前の列がそのまま当たる。
- `include-dev` の無い licenses の行は、候補の crate を見ていない。`deny.toml` は `include-dev` を置いておらず、cargo-deny 0.19.8 は dev の依存だけで届く crate を licenses の検査から外す（`TASK-673` の licenses・sources の記録の 2/6 の 6 章）。候補の許可リストの確認結果は `include-dev = true` の行で読む（写しだけを変えた）。D の写しで `MPL-2.0` を許可リストから外すと、`include-dev = true` では `colored` が拒否され、無しでは通ることも確かめた。
- bans の重複の警告も、既定（`multiple-versions-include-dev` なし）では dev だけで届く版を数えない。写しに `multiple-versions-include-dev = true` を足すと、重複の警告は変更前・B・C が 6 件、D が 9 件、E が 8 件だった（終了コードは 0）。
- 表の bans の警告 4 件は重複の版（`getrandom`・`hashbrown`・`syn`・`windows-sys`）で、件数は B〜E を足しても変わらない。件数は依存の重複の増え方を表さない。lock の重複（同じ名前の版が 2 つ以上）は次のとおり変わる。
  - C: 変更前と同じ。
  - D: `thiserror`・`thiserror-impl`（1.0.69 と 2.0.21）と `windows-link`（0.2.1 と 0.101.0）が新しく重複する。この 3 件は警告に出ない。
  - E: `thiserror`・`thiserror-impl`（1.0.69 と 2.0.21）が新しく重複し、警告に出ない。`windows-sys` は 0.59.0 が加わって 3 版になる（警告の一覧は 3 版だが、見出しは「found 2」のまま）。
- `rsa`・`native-tls`・`openssl`・`reqwest` は C・D・E を足した木で「did not match any packages」、`web-sys` は「nothing to print」。B では引いていない（package が増えない）。
- C・D・E は本番の木（`-e normal,build`）に現れなかった。
- 増える package（C）: `glob` 0.3.4・`serde_spanned` 1.1.3・`target-tuple` 1.0.2・`termcolor` 1.4.1・`toml` 1.2.3+spec-1.1.0・`toml_datetime` 1.1.3+spec-1.1.0・`toml_parser` 1.1.7+spec-1.1.0・`toml_writer` 1.2.0+spec-1.1.0・`trybuild` 1.0.128・`winapi-util` 0.1.11・`winnow` 1.0.5。
- 増える package（D）: `addr2line` 0.27.1・`adler2` 2.0.1・`annotate-snippets` 0.11.5・`anstyle` 1.0.15・`anyhow` 1.0.105・`backtrace` 0.3.77・`bstr` 1.14.0・`camino` 1.2.6・`cargo-platform` 0.3.1・`cargo_metadata` 0.23.1・`color-eyre` 0.6.5・`color-spantrace` 0.3.0・`colored` 3.1.1・`comma` 1.0.0・`console` 0.16.8・`crossbeam-channel` 0.5.17・`encode_unicode` 1.0.0・`eyre` 0.6.14・`gimli` 0.34.1・`indenter` 0.3.4・`indicatif` 0.18.6・`levenshtein` 1.0.5・`miniz_oxide` 0.9.1・`object` 0.40.0・`owo-colors` 4.4.2・`prettydiff` 0.9.0・`regex` 1.13.2・`regex-automata` 0.4.19・`rustc-demangle` 0.1.28・`rustc_version` 0.4.1・`rustfix` 0.8.7・`semver` 1.0.28・`spanned` 0.4.1・`thiserror` 1.0.69・`thiserror-impl` 1.0.69・`tracing-error` 0.2.1・`ui_test` 0.31.1・`unicode-width` 0.2.3・`unit-prefix` 0.5.2・`valuable` 0.1.1・`web-time` 1.1.0・`windows-link` 0.101.0。
- 増える package（E）: `aho-corasick` 1.1.5・`compiletest_rs` 0.11.2・`diff` 0.1.13・`dirs-next` 2.0.0・`dirs-sys-next` 0.1.2・`filetime` 0.2.30・`getopts` 0.2.24・`hermit-abi` 0.5.3・`miow` 0.6.1・`num_cpus` 1.17.0・`redox_users` 0.4.6・`regex` 1.13.2・`regex-automata` 0.4.19・`rustfix` 0.8.7・`term` 0.7.0・`tester` 0.9.1・`thiserror` 1.0.69・`thiserror-impl` 1.0.69・`unicode-width` 0.2.3・`winapi` 0.3.9・`winapi-i686-pc-windows-gnu` 0.4.0・`winapi-x86_64-pc-windows-gnu` 0.4.0・`windows-sys` 0.59.0。
- ビルド時に動くコード（増える package のうち、build script を持つもの。対象の OS を問わず数えた）: C は 1（`target-tuple`）、D は 6（`anyhow`・`camino`・`color-spantrace`・`eyre`・`thiserror`・`valuable`）、E は 6（`compiletest_rs`・`filetime`・`thiserror`・`winapi` と `winapi-*` の 2 つ）。手続きマクロは D・E の `thiserror-impl`。A・B は増えない。本番の木に入らなくても、開発者の端末と CI の試験で動く。

依存の常設の承認（`D-2026-12-14-1` の (3)(c)）の読み:

- A は依存なし。
- B は `third-party-host` の dev の辺が 1 本増えるだけ（既にある版、本番に入らない）で、承認の範囲と読む（Claude の読み）。道具の採用の承認（#6358）とは別である。この承認は 2027-06-14 で失効する（同 (3)(d)(e)）。足す PR に対象・理由・範囲を記録し、依存の監査は省かない（同 (3)(c)。`dependency-policy.md`）。
- C・D・E は workspace に無い新しい crate なので対象外で、個別の承認が要る。

## 5. 動きの結果（rustc 1.100.0）

「合格」「不合格」は試験の結果。1〜4 は合格、5・6 は不合格が望む結果である。

| # | 見本（望む結果） | A | B | C | D | E（回り道あり） |
|---|---|---|---|---|---|---|
| 1 | 全部渡す（通る） | 合格 | 合格 | 合格 | 合格 | 合格 |
| 2 | 1 つ欠く。E0061（合格） | 合格 | 合格 | 合格 | 合格 | 合格 |
| 3 | 構造体の式で作る。E0639（合格） | 合格 | 合格 | 合格 | 合格 | 合格 |
| 4 | ポートでない型を渡す。E0277（合格） | 合格 | 合格 | 合格 | 合格 | 合格 |
| 5 | import の綴りの誤り（E0432）を 2 の期待で流す（不合格） | **合格（見分けない）** | 不合格 | 不合格 | 不合格 | 不合格 |
| 6 | 欠けても作れる lib に変えて 2 を流す（不合格） | 不合格 | 不合格 | 不合格 | 不合格 | 不合格 |

- A: 安定版では `compile_fail,E0061` の番号は照合されなかった。[rustdoc の文書](https://doc.rust-lang.org/rustdoc/unstable-features.html)は番号の指定を安定版の機能にしていない。同じ文書は、安定版で番号を使うと例が plain text として扱われると書く。今回の書き方（`compile_fail` が先）では doctest が流れた。番号を先に書いた `E0061,compile_fail` の例は流れなかった（rustdoc 1.100.0 で 2 例を測定。流れた試験は 1 件だけ）。A を使うなら番号を後ろに書き、doctest の件数も見る。失敗の例だけにある誤りを陽性対照が捕まえないことは、未測定の読みである。
- C・D: 期待の写し（`.stderr`）が無い状態では不合格になった（C は `CI=true` でも同じ）。
- E: 既定の `link_deps()` のままでは、2〜4 が E0432 で不合格になった。`extern crate` を足すと 1.98.1 では合格し、1.100.0 では E0463 で不合格だった（1.100.0 の build ディレクトリの形で rlib が見つからないと読む）。
  表の E は、試験側で rlib を探して `--extern` を渡す回り道（約 10 行）を足した結果である。

期待を上書きする指定で 5・6 を流した結果:

| 道具 | 5 | 6 |
|---|---|---|
| C（`TRYBUILD=overwrite`） | **合格**（`.stderr` が E0432 に書き換わる） | 不合格 |
| D（`--bless`） | 不合格（`//~ E0061` の注記が残る。`.stderr` は書き換わる） | 不合格 |

- E: `Config` の `bless` は `ui` の形で `.stderr` を書き換える（ソースの読み）。今回は `//~` 注記の形で流したので測っていない。
- C は `.stderr` が無いとき、crate の直下に `wip/` を作り、その中に `.gitignore` を置く。D の既定の出力先は、`CARGO_TARGET_DIR` が無ければ今のディレクトリの `target/ui` で、workspace の member では `crates/<名前>/target/ui` になりうる。ルートの `.gitignore` が除くのは `/target` だけである（ソースの読み。未測定）。

## 6. 運用の軸

| 軸 | A | B | C | D | E |
|---|---|---|---|---|---|
| 試験の形 | doctest | 統合試験 | 統合試験 | 統合試験（`harness = false`） | 統合試験 |
| 期待の置き場 | 見本の属性 | 見本の `//~` 注記 | `.stderr` | `//~` 注記と `.stderr` | `//~` 注記 |
| 試しに書いた試験の行数 | 0 | 65 | 6 | 10 | 31 |
| 初回／2 回目の秒（各 1 回） | 0.5／0.3 | 4.1／0.6 | 14.7／0.5 | 11.0／0.3 | 6.6／0.4 |
| 1.98.1（見本の `rust-version` を下げて測定） | 合格 | 合格 | 4 の `.stderr` が不一致 | 4 の `.stderr` が不一致 | 回り道が panic（素の形＋`extern crate` は合格） |
| 1.100.0-beta.4（測定に使った 1.100.0 の先行版） | 合格 | 合格 | 合格 | 合格 | 合格 |
| ビルド出力の場所 | 未確認（rustdoc の一時の置き場） | `CARGO_TARGET_TMPDIR` | target の下の `tests/trybuild` | target の下の `ui` | **既定は `/tmp`**（`build_base` は設定で変えられる。設定した形は未確認） |

- 全候補: `CARGO_NET_OFFLINE=true` で通り、`Cargo.lock` は書き換わらなかった。時間は見本 4 件の小さな crate の値で、本体に依存する形は未確認（試験ジョブの制限は 25 分）。
- `scripts/ci-test-group.sh`: 写しの `GROUP2_TESTS` を試し用の 1 件に替えて組 1 を流し、全候補で終了コード 0（対象の 1 対 1 の照合を通った）。E は内側の試験が `test result:` の行を追加で出すが通った。
- B の注意: 見本は一時の crate で別に解決する。試しは path の依存だけだった。core を使う形ではリポジトリの `Cargo.lock` の写しが要ると見込むが、未確認。
- D の注意: 既定の edition は 2021。`cargo build` で依存を作るため、dev-dependencies だけの crate は見本から見えなかった。注記の無い通る見本には `//@check-pass` が要る。
- E の注意: 既定の `/tmp` への出力は、ビルド出力を `/tmp` に置かない決まり（`rust-build-profile.md`）に反する。測定で出たファイルは消した。
- `make check`: C・D の `.stderr` を写しの `crates/third-party-host/tests/ui/` に置くと、`editorconfig-checker` が字下げで失敗した（`.editorconfig` か除外の変更が要る）。
- fmt・clippy: モジュールでない場所の見本は対象にならなかった（試しの crate で測定）。`make lint` の走査が見本に当たるかは未確認。
- 置き場の候補（#6359）: A は core の doctest。B〜E は `third-party-host` か `minimal-host`。どちらでの実行も未確認。
- 外す手間: A は doctest を消す。B は試験と見本と dev の辺。C〜E はさらに `.stderr`（C・D）と 4 章の package。

## 7. 推奨案（Claude の案。決定ではない）

**B（自前の小さな試験）を推奨する。**

根拠:

- 5・6 の両方を不合格にした。期待は見本の注記だけで、環境変数や引数で上書きする経路を持たない。
- 新しい package が増えない。
- 照合するのはエラーコードと行だけで、1.98.1 でも同じ期待で通った。

B の結果は試しのコードの性質で、コードはこの記録に残していない。#6359 の試験は次を満たし、5・6 を流し直して確かめる（Claude の案）: 見本が 0 件なら不合格にする。期待に無いエラーが 1 件でもあれば不合格にする。`cargo check` が診断を出さずに失敗したら不合格にする。期待を環境変数・引数で書き換える口を足さない。

代償: 試験の本体（試しで 65 行）を自分で保つ。診断の文面の変化は見ない。`Cargo.lock` の写しの扱いが未確認。

A だけでは足りない（5 を見分けない）。既にある `compile_fail` の扱いは変えない。

次点は C に替える。条件は、B の自前のコードを保ちたくないと人が判断するとき、または B が core を使う形で成り立たないとき。
C を採る場合は、CI で `TRYBUILD` を設定させないこと、`.stderr` の `editorconfig` の扱い、新しい crate の承認と、採用の時点での advisory の確認が要る。`.stderr` は 1.98.1 と 1.100.0 で 4 の見本が一致しなかった。

## 8. 判定の欄（人が記入）

未記入（#6358）。

## 9. 限界

- 見本は `HostDeps` の代わりである。測った時点で core に `HostDeps` は無く、実物の形が決まると結果が変わりうる。`minimal-host` の `HostPorts` はその代わりではない。
- 版・公開日・advisory は時点の値である。
- #8343 で契約テストの入口の形が変わりうる。
- 各時間は 1 回の測定である。
- C・D・E の試しの crate のビルドは、advisory の確認が「実行失敗」の間に行った（4 章の結果は後で流し直した分）。
- beta は 1.100.0-beta.4 で、MSRV（1.100.0）より新しい版は測っていない。
- この比較は `HOST-21`・`HOST-24` を満たしたことを示さない。AI の監査の合格を安全の確定として扱わない（`CG-2`）。
