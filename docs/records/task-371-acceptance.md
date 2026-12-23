# TASK-371 下流を接続する前の受け入れ試験の記録

`SIGN-48`・`SIGN-51` を扱う `TASK-371`（親 #1234）の記録の置き場。段ごとの節を各 issue が追記する。関連は `SIGN-5`・`SIGN-10`・`SIGN-11`・`SIGN-12`・`ACPT-45`・`TASK-125`。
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
| `typ` の取り違え 6 通り（`SIGN-10`） | `typ_<from>_to_<to>` |
| クレームの形の取り違え（`SIGN-11`・`SIGN-12`） | `shape_<from>_to_<to>` |

`exp == now`（`SIGN-17`）は `TASK-371` の列挙に無いので入れていない。同じディレクトリの `cross_verifier_cases.txt` の `exp_equal_now` が持つ。

### spec に合わせた点

- issue の列挙に無い「期限切れ」と「ヘッダの `alg` の書き換え」も入れた。クレームの形の取り違えは除かない（`SIGN-48` の 2026-12-12 の追記。`D-2026-12-12-13`・`D-2026-12-12-14`）。

### 件数

- 1 区画（区分 × 検証側の種別 × 方式）100 件は、PoC-5 の水準を初期値にしたもので、要件の値ではない。`TASK-125`（`ACPT-45`）が流し直す。
- 区画は `SIGN-5` が 10 × 3 × 2、`typ` と形が各 6 × 2 で、計 84。総数は 8,400 件になる。
- PoC-5 は 7,800 件（6,000・1,200・600）。差の 600 件はクレームの形で、PoC は検証側の種別ごとに 1 つの形を流し、この一覧は 6 向きのそれぞれに 100 件を置く。
- 次の 2 点は Claude の案で、採否は人が決める。
  - 形の取り違えを 6 向きにし、総数を 8,400 件にすること。
  - 検証側が ID・Logout の 4 行に `SIGN-12` を当てること。`SIGN-11` はアクセストークンの検証部の行で、`SIGN-12` は検討中。

### 2/8（#1236）への引き継ぎ

- 合否は受理 0 件で数える。理由の列は区分を見分けるためのもので、綴りは検証部によって違いうる。
- `alg_none` は署名部が空の形と残した形の 2 つを流す。空の形は、client の `check_shape` では `malformed`、`REQ-16` でも形式の不正になる（`task-370-req16-run.md` の 5 章）。期待は緩めず、差として記録する（`AUDB-6`）。
- `alg_rewritten` は、PoC-5 では「もう一方の方式・`none`・HS256」の 3 通りを順に混ぜていた。
- client の検証部には本番の解析と署名の口が無い（`TODO(TASK-685)`・`TODO(TASK-672)`）。`REQ-16` の版で流した記録はアクセストークンの種別だけである（`task-370-req16-run.md` の 4・8 章）。
- `SIGN-11` は追加クレームの型を渡して補う。拒否の理由の区別・型の置き場・使う版は未決（`D-2026-12-22-4` の (5)(a)）。どの検証部へ流すかは 2/8 で確かめる。

判定者・日付・結果: （空。人が記入する）
