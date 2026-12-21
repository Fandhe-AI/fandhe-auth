# TASK-355 6/6: JWS の負の入力の結果の一覧と継続の fuzz との境界（#1217）

対象: `SIGN-16`・`SIGN-60`。spec の本文は写さず ID で引く。合格しても `SIGN-16`・`SIGN-60` は検討中のままで、確定にしない（`ACPT-7`）。
人のセキュリティレビュー（`TASK-83`）の代わりにならない（`CG-2`）。親 #1211 の「成果物が spec と揃っている」の判定は人が行い、この記録は揃ったと主張しない。

## 結果の一覧（1/6〜5/6）

| 段（Issue） | 試験の場所 | 数える内容と件数の出どころ | 新規の実行結果 | 印 |
| --- | --- | --- | --- | --- |
| 1/6（#1212） | core `jws_verify::forbidden_header_tests` | `crit`・`jku`・`x5u`・`jwk` の 4 項目 × 種別 3 × 方式 2 × `PER_CELL` 100。`x5c` は安全側に足した提案として別に数える | 8 passed, 0 failed | 〔モック〕 |
| 2/6（#1213） | core `jws_verify::encoding_negative_tests` | パディング・未来の `nbf`・署名長の異常。`PER_CELL` 100 のセル | 7 passed, 0 failed | 〔モック〕 |
| 3/6（#1214） | core `jws_verify::non_utf8_encoding_tests` | UTF-16・UTF-32・不正な UTF-8 が `invalid_encoding`。`PER_CELL` 100 のセル | 8 passed, 0 failed | 〔モック〕 |
| 4/6（#1215） | core `jws_verify::parse_panic_tests` | panic 0 件。種を固定した変異は `MUTATIONS_PER_CELL` 200、正常側は `VALID_PER_CELL` 100 | 9 passed, 0 failed | 〔モック〕 |
| 5/6（#1216） | core `jws_verify::logout_token_length_tests` | 最悪の形の N_max（217）件の組を載せた Logout Token が通る。対照の既定の上限は 8192 | 2 passed, 0 failed | 〔モック〕 |
| 5/6（#1216） | client `thin_verifier::tests::logout_token_length` | 長さの段が最悪の形（RS256 で 65,393 文字）を通し、上限を下回ると拒む | 2 passed, 0 failed | 〔モック〕 |
| 5/6（#1216） | rp-stub `tests/logout.rs` の `n_max_worst_case_grouped_logout_token_is_accepted` | ES256 の最悪の形の組を載せた通知が通る | 1 passed, 0 failed | 〔モック〕 |

- 件数は各試験のソースの定数から読んだもので、`cargo test` が示すのは test fn ごとの合否（右の列）だけである。二つを混ぜない。
- 実行日は 2026-12-21。各行は `cargo test -p <crate> --locked` に module か test fn の絞り込みを付けて新規に流し、終了コードは全て 0、ignored 0。出力の全文は貼らない。
- 印は各試験ファイル冒頭の印に従う。署名は試験専用の実装か合成で、実機の確認ではない。

## 継続の fuzz との境界

- `TASK-355` が持つのは、件数を固定した決定的な負の入力と、種を固定した変異（4/6）までで、`cargo test` のたびに同じ入力を流す。
- 継続して流す fuzz（時間・周期・成果物の確認）は `TASK-117`（#3801）が持つ。JWS の解析は F-1（#3803）、`logout_token` は F-6（#3808）、UTF-8 の扱いの種は #3809、CI ジョブ化は #3810。
- 4/6 の種つき変異は fuzz の代わりにならない。
- 今ある fuzz は `crates/trial-deps/fuzz`（`TASK-732`。`docs/records/task-732-fuzz.md`）だけで、JWS の対象は無い。
- 引き継ぎの事実: 入口の `verify_compact`・`check_compact` は、非公開の module `jws_verify` の中の `pub(crate)` である。fuzz の対象の取り方は `TASK-117` で決め、この段では公開の範囲を変えない。
- `SIGN-60` の実測の集計は `TASK-119` が受け持ち、合否の判定と記録は人が行う。

## 範囲外の既知の差・残り

- `kid` が無い・空のときの綴り: 本体は `unknown_kid`、client は `missing_kid`。統一は人の確認待ちで、この段では直さない（`TASK-353` 8/8 の記録。`docs/records/` 配下）。
- client には解析部が無い（`TODO(TASK-685)`）。このため 3/6・4/6 は core だけが対象で、client の 5/6 は長さの段だけを見る。
- rp-stub の 5/6 は ES256 だけで、組のクレーム名は仮置き（`TODO(#1264)`）。
- 1/6 の `no_network_path_in_verifier_sources` はソースの発見的な走査で、実行時の通信の不在を証明しない。
- 1/6 の `x5c` の拒否は安全側に足した提案で、決めるのは人。

## 未検証

- 下流の検証部との照合はしていない（`TASK-371`・`ACPT-45`）。
- fuzz の実行はしていない（`TASK-117`）。
