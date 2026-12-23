# TASK-371 下流を接続する前の受け入れ試験の記録

`SIGN-48`・`SIGN-51` を扱う `TASK-371`（親 #1234）の記録の置き場。段ごとの節を各 issue が追記する。関連は `SIGN-5`・`SIGN-10`・`SIGN-11`・`SIGN-12`・`SIGN-17`・`ACPT-45`・`TASK-125`。
判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。この記録や試験があることを `SIGN-48`・`SIGN-51` を満たしたことと読まない（`CG-2`）。
spec の本文は写さず ID で引く。基準: spec の pin は `e28b49f`、実装の base は origin/main の `386c3c78`。

## 1/8 負の入力の一覧（#1235）

一覧の正は `crates/client/src/thin_verifier/tests/downstream_negative_cases.txt`。形と網羅は同じ場所の `downstream_negative_cases.rs` が確かめる。
この段は一覧を置くだけで、どの検証部にも流していない。

| 区分 | case id |
| --- | --- |
| `none`・HS256・`alg` の書き換え・許可リスト外の方式（`SIGN-5`） | `alg_none`・`alg_hs256`・`alg_rewritten`・`alg_outside_allowlist` |
| 鍵と `alg` の不一致・`kid` 不明・別の鍵（`SIGN-5`） | `key_alg_mismatch`・`unknown_kid`・`foreign_signature` |
| `iss`・`aud` の不一致・期限切れ（`SIGN-5`） | `iss_mismatch`・`aud_mismatch`・`expired_past` |
| 期限の境界 `exp == now`（`SIGN-17`） | `exp_equal_now` |
| `typ` の取り違え 6 通り（`SIGN-10`） | `typ_<from>_to_<to>` |
| クレームの形の取り違え（`SIGN-11`・`SIGN-12`） | `shape_<from>_to_<to>` |

`exp == now` は `TASK-371` の列挙に無いが、`SIGN-17`（検討中）が下流を接続する前の受け入れ条件で流すとしているので入れた。同じディレクトリの `cross_verifier_cases.txt` の `exp_equal_now` は薄い検証部の対照表で、下流の検証部には流れない。

### spec に合わせた点

- issue の列挙に無い「期限切れ」と「ヘッダの `alg` の書き換え」も入れた。クレームの形の取り違えは除かない（`SIGN-48` の 2026-12-12 の追記。`D-2026-12-12-13`・`D-2026-12-12-14`）。

### 件数

- 1 区画（区分 × 検証側の種別 × 方式）100 件は、PoC-5 の水準を初期値にしたもので、要件の値ではない。`TASK-125`（`ACPT-45`）が流し直す。
- 区画は `SIGN-5` が 10 × 3 × 2、`exp == now` が 1 × 3 × 2、`typ` と形が各 6 × 2 で、計 90。総数は 9,000 件になる。
- PoC-5 は 7,800 件（6,000・1,200・600）。差の 1,200 件のうち 600 件はクレームの形（PoC は検証側の種別ごとに 1 つの形を流し、この一覧は 6 向きのそれぞれに 100 件を置く）、600 件は `exp == now`（`SIGN-17` に件数の定めは無い）。
- 次の 3 点は Claude の案で、採否は人が決める。
  - 形の取り違えを 6 向きにすること（件数は 600 件増える）。
  - `exp == now` も 1 区画 100 件で数えること（件数は 600 件増える。上の 2 つを合わせて総数は 9,000 件になる）。
  - 検証側が ID・Logout の 4 行に `SIGN-12` を当てること。`SIGN-11` はアクセストークンの検証部の行で、`SIGN-12` は検討中。

### 2/8（#1236）への引き継ぎ

- 合否は受理 0 件で数える。理由の列は区分を見分けるためのもので、綴りは検証部によって違いうる。
- `alg_none` は署名部が空の形と残した形の 2 つを流す。空の形は、client の `check_shape` では `malformed`、`REQ-16` でも形式の不正になる（`task-370-req16-run.md` の 5 章）。期待は緩めず、差として記録する（`AUDB-6`）。2 つの形の件数の数え方（1 区画の 100 件を分けるか、形ごとに 100 件にするか。後者は総数が 9,000 件から変わる）は 2/8 で決める。
- `exp_equal_now` は、`SIGN-17` に従い下流の検証部へ流す。検証時刻を `exp` と同じ値に固定する。
- `alg_rewritten` は、PoC-5 では「もう一方の方式・`none`・HS256」の 3 通りを順に混ぜていた。
- client の検証部には本番の解析と署名の口が無い（`TODO(TASK-685)`・`TODO(TASK-672)`）。`REQ-16` の版で流した記録はアクセストークンの種別だけである（`task-370-req16-run.md` の 4・8 章）。
- `SIGN-11` は追加クレームの型を渡して補う。拒否の理由の区別・型の渡し忘れを防ぐ方法・型の置き場・使う版は未決（`D-2026-12-22-4` の (5)(a)）。型を渡す形の結果は `SIGN-11` の合格に数えない（`SIGN-11` の 2026-12-22 追記の記録者の読み）。どの検証部へ流すかは 2/8 で確かめる。

判定者・日付・結果: （空。人が記入する）

## 2/8 負の入力を薄い検証部に流した結果（#1236）

基準は origin/main の `8fd1da8f`、spec の pin は `e28b49f`。流したのは client の薄い検証部（`thin_verifier`）で、解析と署名の口は試験用の偽物〔モック〕。本物の暗号も base64url・JSON の解析も通らない。
試験は `crates/client/src/thin_verifier/tests/downstream_negative_run.rs`。段は形・解析・ヘッダ・鍵の選び・署名・クレームを通しで流す。
下流の実物では未検証で、この結果を `SIGN-48` を満たしたことにしない（`ACPT-7`・`CG-2`）。人のセキュリティレビュー（`TASK-83`）の代わりにもならない。

実行: `cargo test -p fandhe-auth-client --locked --lib downstream_ -- --nocapture`（終了コード 0、9 passed・0 failed）。

| case id | 件数 | 受理 | 拒否の理由（件数） |
| --- | --- | --- | --- |
| `alg_none`（署名部を残した形）・`alg_hs256`・`alg_rewritten`・`alg_outside_allowlist` | 各 600 | 0 | `alg_not_allowed` |
| `key_alg_mismatch` | 600 | 0 | `key_alg_mismatch` |
| `unknown_kid` | 600 | 0 | `unknown_kid` |
| `foreign_signature` | 600 | 0 | `bad_signature` |
| `iss_mismatch` | 600 | 0 | `iss_mismatch` |
| `aud_mismatch` | 600 | 0 | `aud_mismatch` |
| `expired_past`・`exp_equal_now` | 各 600 | 0 | `expired` |
| `typ_<from>_to_<to>`（6 行） | 各 200 | 0 | `typ_mismatch` |
| `shape_id_to_access`・`shape_id_to_logout` | 各 200 | 0 | `forbidden_claim` 100・`missing_claim` 100 |
| `shape_` の残り 4 行 | 各 200 | 0 | `forbidden_claim` |
| 合計（90 区画） | 9,000 | 0 | |

- 別枠: 署名部が空の `alg_none` は 600 件で受理 0、理由は全て `malformed`（解析と署名の口の呼び出しは 0 回）。上の 9,000 件に含めない。一覧の理由の `alg_not_allowed` との差はそのまま残す（`AUDB-6`）。
- 対照: 変更前の正しい入力 600 件は全て受理した。正常系の受け入れ試験（#1237・#1238）の代わりではない。
- 試験が効くことの確認: 署名の口を常に受理にする、`expired_past` の `exp` を未来にする、一覧に未知の case id を足す、の 3 つを一時的に 1 つずつ入れ、どれも失敗することを見てから戻した。

次の 3 点は Claude の案で、採否は人が決める。

- 流す検証部は薄い検証部だけにする。`REQ-16` への依存と、実署名のための暗号 crate は足さない。
- この段の合格は「薄い検証部〔モック〕で受理 0 件」の範囲だけにする。アクセストークンの形の違いを薄い検証部で後から確かめる形は採らない決定（`D-2026-12-22-4` の (3)(b)）があるので、この結果で下流の検証部の `SIGN-11` の欠けを埋めたと読まない。
- `alg_none` は、署名部を残した形を一覧の区画の 100 件として数え、空の形は別枠の 600 件で数える。

検証部ごとの状況:

| 検証部 | 状況 |
| --- | --- |
| client の薄い検証部 | この段で流した〔モック〕 |
| 本体（core） | `crates/core/src/jws_verify/` の `*_tests.rs` に既存の試験がある。この段では一覧を流していない |
| `REQ-16` | この段では流していない。`task-370-req16-run.md` の 4・5・8・9 章が記録で、受理した区分がある |

残り:

- `REQ-16` に追加クレームの型を渡した形で全区分を流すこと、ID・Logout の種別、使う版・型の置き場・拒否の理由の区別（未決。`D-2026-12-22-4` の (5)(a)、`TASK-372`）。
- 本物の解析と署名での確認（`TASK-685`・`TASK-672`）と、流し直し（`TASK-125`・`ACPT-45`）。

判定者・日付・結果: （空。人が記入する）
