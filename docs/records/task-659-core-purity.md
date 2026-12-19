# TASK-659 認証コアの依存の純度の記録

`TASK-659`（親 Issue #1668）の記録の置き場。根拠は `DPOL-1`（認証コアの依存を `cargo tree -e normal` で列挙し、非同期ランタイム・DB ドライバ・
HTTP サーバー・`fandhe-backend`・`fandhe-frontend`・`web-sys` への依存が 0 件）。1/8（Issue #1669）の節を埋め、2/8 以降は各 Issue で追記する。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。

## 1/8 列挙の手順と禁止する依存の一覧（#1669）

### 1. 目的と範囲

- 対象は `fandhe-auth-core`（推移の依存を含む。`fandhe-auth-secret` は `core` の依存として木に入る）。
- 後続の検査（2/8 #1670 の依存の検査、3/8 #1671 のソース走査）の土台として、列挙の手順と禁止する依存の一覧を定める。
- 範囲外: 検査スクリプト（#1670）、ソースの走査（#1671）、make・CI（#1672・#1673）、property test（#1674・#1675）、期限の根拠（#1676）。
- `DPOL-1` の合否は `TASK-659` が主に持つ。`TASK-714`（`make lib-deps`）の結果は材料で、合否を重ねて判定しない（`D-2026-12-19-2` の (3)(c)(i)・(4)(f)。この決定は spec の pin より後で、pin には入っていない）。

### 2. 基準

- 実行時の base: `origin/main` の `28be1ad5`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`）。
- `cargo 1.100.0`・`rustc 1.100.0`。
- `scripts/check-lib-deps.sh` の最終変更 commit: `077057b6`。

### 3. 列挙の手順

全て `--locked` を付け、`Cargo.lock` の外を解決しない。`--target all` は実行した OS で有効な依存だけを見て見落とすのを防ぐために付ける。

| 記号 | コマンド（`cargo tree --locked -p fandhe-auth-core` に続く引数） | 役割 | 終了コード・件数 |
| --- | --- | --- | --- |
| A | `-e normal` | `DPOL-1` の操作の字句どおりの形 | 0・5 行 |
| B | `-e normal --target all --prefix none --format '{p}'` | 一覧を取る基準の形 | 0・5 件 |
| C | `-e features,normal,build --target all --prefix none` | `check-lib-deps.sh` と同じ厳しい側 | 0・B と同じ 5 件（feature の行 2 を除く） |
| D | `-e normal,build --all-features --target all --prefix none --format '{p}'` | 参考（合否の案に入れない） | 0・B と同じ 5 件 |
| E | `-e normal,build,dev --target all --prefix none --format '{p}'` | 参考（試験の依存） | 0・`ring` とその推移が加わる |
| F | `-e normal,build --target all -i <名前>` | 1 つの名前の逆引き | `web-sys` は 101・`did not match any packages` |

- B の 5 件: `fandhe-auth-core`・`fandhe-auth-secret`・`psl`・`psl-types`・`subtle`。直接の依存は `fandhe-auth-secret`・`psl`・`subtle`。
- 読み方: path 依存の行はローカルの絶対パスを含むので、先頭の名前と版だけを使う。根の行（`fandhe-auth-core v…`）が無い出力、終了コードが 0 以外の A〜E は「0 件」と読まず検査不能とする。F の 101 は、診断が `did not match any packages` のときだけ「一致なし」と読む。
- stdout と stderr は分けて取り、パイプの後ろの終了コードを使わない。

### 4. 禁止する依存の一覧（`DPOL-1`）

名前の正は `scripts/check-lib-deps.sh` の `FORBIDDEN` の表とする（〔提案〕・暫定）。ここには分類の対応・行数・代表名だけを書き、名前を二重に持たない。

| `DPOL-1` の分類 | 表の区分 | 行数 | 当たった代表名 |
| --- | --- | --- | --- |
| 非同期ランタイム | `runtime` | 8 | `tokio`・`async-std` |
| DB ドライバ | `db` | 14 | `sqlx`・`tokio-postgres` |
| HTTP サーバー | `http` | 13（`fandhe-backend` の 2 行を含む） | `axum`・`hyper` |
| `fandhe-backend` | `http`（完全一致と前方一致 `fandhe-backend-`） | 上に含む | `fandhe-backend` |
| `fandhe-frontend` | `host` の `family` の行 `fandhe-` | `host` 7 のうち 1 | `fandhe-frontend` |
| `web-sys` | `browser` | 1 | `web-sys` |

- `fandhe-frontend` に専用の行は無く、末尾の `host|family|fandhe-` の行だけで当たる。この行を消す・狭めると `DPOL-1` の分類が 1 つ抜ける。
- 同じ表の `plugin`（4）・`sdk`（9）・`http-client`（4）と `host` の残りは `LIB-2`・`HOST-7` 由来で、`DPOL-1` の 6 分類の外。`core` には今も `make lib-deps` で効いており、緩めない。
- 表の採用と `web-sys` の追加の出どころは `D-2026-12-12-1` の (3)(c)、`DPOL-1` を `TASK-714` の対象に足したのは `D-2026-12-12-3`。
- 時刻・乱数を直接読む呼び出しの 0 件は依存の表に入らず、#1671 のソース走査が受け持つ。

### 5. 今の結果

- B の 5 件を表に照合した結果: 当たり 0 件（`match_forbidden` を各名前に呼んだ。表の読み込みは `source scripts/check-lib-deps.sh` で、本体は走らない）。
- 6 分類の代表名（上の表の列）は全て表に当たることを同じ方法で確かめた。当たらない名前の例: `mio`・`h2`・`tiny_http`・`tonic`（足すかは人が決める。表の候補は `TASK-668` の一覧を作るとき等に見直す扱い。`D-2026-12-12-4`）。
- `make lib-deps`: 終了コード 0（`ok: no forbidden dependency in body crates`）。

この範囲でこのコマンドが 0 件だった、という事実のみを記録する。

### 6. #1670 への引き継ぎ（Claude の案。決定ではない）

- 表を二重に持たず、`check-db-deps.sh` と同じく `check-lib-deps.sh` を `source` して `DPOL-1` の分類の行を導く。導いた分類に行が 0 件なら検査不能（2）にする。
- `fandhe-frontend` が `family` の行で当たることを自己試験に入れる。
- 既存の `lib-deps` が `core` を同じ表で見ているので、新しいスクリプトにするか既存の検査に分類の確かめを足すかは、重なりを見て #1670 の計画で決める。

### 7. 未決（人が決める）

- dev の依存（E）と `--all-features`（D）を合否に入れるか（今は見ない。`DPOL-1` の字句は normal）。
- `build` を含める厳しい側（C）の範囲の確認。
- 表に当たらない名前を足すか。
- 判定: （人が記入）
