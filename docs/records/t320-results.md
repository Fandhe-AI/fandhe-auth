# TASK-320 コールバックの試験の結果の整理（8/8・#1173）

同じディレクトリの「TASK-320 認可コードフローの開始とコールバックの照合の記録」の続き。ファイルの予算のため本文をここに置く。
前段の結果の整理で、新しい判定・決定ではない。整理と読みは Claude の読み。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。
`OCL-47`・`OCL-48`・`OCL-55`・`OCL-59` のどれも満たしたとは言わない。
`OCL-47`・`OCL-48` は確定（範囲は PoC の模擬）、`OCL-55`・`OCL-59` は検討中で、この記録は範囲も状態も変えない。spec の本文は写さず ID で引く。

## 8/8 試験の結果の整理（#1173）

### この段で流し直した結果

2026-12-25。base は `9c3ec7bb`、spec の pin は `282746f`。コードと試験は変えていない。

| コマンド | 終了コード | 結果（passed / failed / ignored） |
|---|---|---|
| `cargo test -p fandhe-auth-client --locked`（lib） | 0 | 237 / 0 / 0 |
| 同じ実行の `refresh_compare` | 0 | 45 / 0 / 0 |
| 同じ実行の doc test | 0 | 0 / 0 / 0 |
| `cargo test -p fandhe-auth-client --locked --lib -- ocl47_ ocl48_ ocl50_ ocl54_ ocl55_ ocl59_` | 0 | 47 / 0 / 0（絞り込みで 190 件は対象外） |

### 件数の一覧

口は全て偽〔モック〕で、検証部だけが本物の `IdTokenVerifier`。署名の検証も偽の口。
試験は件数を表示せず、下の数を `assert` で固定している（数は試験の定数と表から読み、その試験が通った）。

| 区分 | 件数 | 期待 | 固定している試験 |
|---|---|---|---|
| 正常（3 クライアント） | 各 100（計 300） | 成立 100・拒否 0 | `ocl47_three_clients_each_complete_100_of_100_callbacks` |
| `at_hash` が一致（1 クライアント） | 100 | 成立 100・拒否 0 | `ocl48_100_callbacks_with_matching_at_hash_succeed` |
| 不一致 6 種（下の表） | 各 10 × 3 クライアント（計 180） | 拒否 10・成立 0 | `ocl55_each_of_six_mismatches_fails_10_of_10_for_three_clients` |
| 陽性対照（同じ組み立てで不一致なし） | 10 × 3 クライアント（計 30） | 成立 10・拒否 0 | `ocl55_the_same_harness_without_a_defect_succeeds` |

| 不一致 | 期待する区分（`CallbackRejected`） | 交換の口を呼ぶ回数（1 件） |
|---|---|---|
| `state` | `StateMismatch` | 0 |
| `iss` パラメータの不一致 | `IssParamMismatch` | 0 |
| `iss` パラメータの欠落 | `IssParamMissing` | 0 |
| `code_verifier` | `CodeExchangeRejected` | 1 |
| `nonce` | `NonceMismatch` | 1 |
| `at_hash` | `AtHashMismatch` | 1 |

- 記録用の綴りは列挙し直さない。元の記録の「7/8 拒否の理由の記録用の綴り（#1172）」の節を見る。
- `code_verifier` の不一致を見つけるのは Provider（ここでは偽物）で、crate について見たのは拒否を成功にしないことまで。
- 「セッションが発行されない」は、照合の成立 0 件で数えた読みである。組込み先の動作は確かめていない。

### `OCL-59` の期待との対応

走査と行数の話は、試験を除いた本番の行についてのもの。

| 期待の区分 | 示せたこと | 示せていないこと | 根拠の置き場 | 判定（人が記入） |
|---|---|---|---|---|
| (a) 照合が全て crate の中にある | 下の「(a) の内訳」 | 下の「(a) の内訳」 | `callback.rs`、走査 D7・D8 | |
| (b) 許可する署名方式・`typ` が未設定のまま作る経路が無い | 方針を作る関数は `VerifierPolicy::new` で、値は全て必須の引数。空の許可リストと長さ 0 は拒否。呼ぶのは `IdTokenVerifier::new`（種別は ID トークン）と `PolicyValues::into_verifier_policy`（種別はアクセストークン）。外から作る実装 0 件 | 公開の「client を作る口」がまだ無い。「client を作る経路」を `VerifierPolicy::new` と読むのは記録者の読み | `settings_required.rs` の `ocl59_*`、`policy_values_wiring.rs` の `ocl59_wired_policy_requires_a_nonzero_length_limit`、`policy_values/tests.rs` の `ocl59_empty_allowlist_is_rejected`・`ocl59_unset_registration_is_rejected_without_a_default`、走査 D3、記録「TASK-322 許可する署名方式と typ の設定の必須の記録」 | |
| discovery から許可リストを導く経路が無い | 走査 D1・D2・D6・D11・D12 と `ocl54_sign6_*` の試験が通った | 発見的な走査で、語や形を変えた経路は見つけない | `derivation_scan.rs`、`policy_values_wiring.rs`、`allowed_alg_source.rs`、`authorization_start/tests.rs`、`policy_values/tests.rs` | |

(a) の内訳。照合は `PendingAuthorization::complete` に下の順で並ぶ。

| 照合 | `complete` での位置と方法 | 対応する試験 |
|---|---|---|
| `state` | 最初。開始時の値と比べる（`.state.matches(`） | `state_mismatch_stops_before_any_port`、件数の試験の `state` |
| `iss` パラメータ | `state` の次、`code` を読む前。開始時の発行者と比べる | `iss_parameter_missing_or_mismatch_stops_before_any_port`、件数の試験の 2 種 |
| `code_verifier` | 開始時の値だけを交換の要求に載せる。比較は Provider | `code_verifier_of_another_request_is_rejected_by_the_provider`、件数の試験の `code_verifier` |
| `nonce` | ID トークンの検証の後。開始時の値と比べる（`.nonce.matches(`） | `nonce_mismatch_is_rejected`、件数の試験の `nonce` |
| `at_hash` | `nonce` の後。アクセストークンから期待値を作って比べる | `at_hash_missing_or_mismatch_is_rejected`、件数の試験の `at_hash` |

- 示せたこと: 走査 D8 の 6 つの呼び出しの形（`state`・`nonce` の比較、発行者の取り出し、`at_hash` の期待値の計算、交換と検証の口）は、
  本番の行では `callback.rs` の各 1 件（`ocl59_d8_matching_call_sites_match_the_expected_table`）。照合の型・口は公開の口に出ない
  （`ocl59_d7_callback_matching_is_not_exposed`。crate の公開の口は `refresh_coalesce` だけ）。
- 示せていないこと:
  - コールバックの公開 API がまだ無いので、「公開する口を調べる」は出ていないことを見ただけ。結線した後に調べ直しが要る。D7 の公開の口の表も、そのとき人のレビューで直す。
  - `IdTokenVerifyPort`・`CodeExchangePort`・`Sha256Port` は crate 内の差し替え口。`IdTokenVerifyPort` は、公開するとき外から差し替えられない形にする必要がある。
  - `code_verifier` の比較は Provider が行う。`at_hash` の判定は `Sha256Port` の実装の正しさに頼る。
  - D7・D8 は語と形の走査で、別の書き方は見つけない。
- 前提の `openidconnect` を使わない読み替えは、`OCL-59` の 2026-12-12 の追記と `D-2026-12-12-14` を参照する。

### ほかの行との対応

| 行 | 示せたこと | 示せていないこと |
|---|---|---|
| `OCL-47` | 3 クライアント各 100 件の照合が成立した（偽の口） | 本物の Provider・署名・ブラウザとの相互運用。セッションの発行 |
| `OCL-48` | `at_hash` が一致する 100 件が成立した（偽の口） | 本物の SHA-256 での確認 |
| `OCL-55` | 6 種の不一致は各クライアント 10 件とも拒否し、区分と綴りが分かれた | **拒否の理由が「記録される」ことは満たしていない**（綴りを返すだけで、呼び出し元と記録の口が無い） |

### 残りと追跡先

#### (i) 記録へ渡す口と公開 API への結線

2026-12-25 に open の issue（下の表と、件名・本文の検索）と `05-tasks.md` を見た範囲では、結線を受け入れ条件に持つものは見つからなかった。

| 候補 | 合わない理由 |
|---|---|
| #1165（`TASK-320` の親） | `lib.rs` の未使用の理由の文は `TASK-320` を指すが、受け入れ条件は子の完了と成果物の突き合わせで、8/8 が終わると子が全て閉じる |
| #1174（`TASK-321`）・#1980（`TASK-538`） | `state` と Cookie の結び付け |
| #3400（`TASK-323`） | assertion の生成 |
| #379（`TASK-685`） | 共有型の crate。口の本番の実装は `TODO` で指すが、受け入れ条件に結線は無い |
| #5096（`TASK-122` 6/8） | 再検証の実施で、実装ではない |
| #6353（`TASK-551` の追記） | `temporarily_unavailable` の応答の扱い。記録の口と公開 API は条件に無い |

**追跡先は未決。決める人は利用者。** #1173 の「結線を追う issue か TASK を決めて、記録に書く」は未達。

Claude の案（決定ではない）: #1165 の子に issue を 1 件起票し、決まるまで親を閉じない。起票の案の受け入れ条件:

- 拒否ごとに、理由の綴りが記録の受け手に渡る。
- 理由の区別が応答・画面へ出ない。
- 綴りに秘密値・入力の値が入らない。
- 検証の口を crate の外から差し替えられない。
- D7 の公開の口の表を直し、`OCL-59` の (a) を公開 API に対して調べ直す。

この段では起票もコメントもしていない（起票の前に利用者へ伺う）。

#### (ii) 理由の区別を外へ出さない条件

結線するときの受け入れ条件として、追跡先が決まる前から有効な申し送り: **拒否の理由の区別は、応答・画面へ出さない。記録にだけ使う。**
現状は `CallbackRejected` に `Display` が無く、綴りを返す `record_label` は `pub(crate)`。型を公開するときに見直す。

#### (iii) ほかの残り（#1165 が閉じると追跡先が無くなりうる）

- `thin_verifier.rs` の `TODO(TASK-320)` 2 件: 未来の `iat` の拒否（許容幅が未決。専用の issue は無い）と、開発の入口の `cfg(test)`
  （外すのは `DPOL-32` の人の記録の後。記録の側は #3570・`TASK-273` が指されているが、結線の追跡先ではない）。
  （→ 2026-12-26: 未来の `iat` の拒否は #7878 で実装。下の節）
- `lib.rs` の未使用の理由の文が `TASK-320` を指す。
- 口の本番の実装（`TASK-685`・`TASK-672`）、`state` の一度だけの使用（`TASK-321`）。
- 重複したパラメータと `error` 応答の扱い。#6353 は `temporarily_unavailable` だけを扱う。
- 専用の監査（`security-auditor`）を実行していないと記録にある段: 2/8・3/8・4/8・6/8 と #7501。
- 前段の各節の「人が確かめる点」は残っている（元の記録と `t320-authz-start.md`）。

### 限界

- 本物の SHA-256・署名・JWKS の取得・Provider・ブラウザでは確かめていない。`PartiallyMatched` はセッションの発行の根拠にしない。
- この段は文書だけの変更。専用の監査エージェント（`security-auditor`）による監査は実行していない。行ったのは実装者の
  OWASP Top 10 の観点の自己点検（秘密値の混入と、満たしたと読める書き方の有無）だけで、人のセキュリティレビュー（`TASK-83`）の代わりにならない。

判定者:
判定日:
結果:

## 2026-12-26: 未来の `iat` の ID トークンの拒否（#7878）

上の節は記録した時点のもので、書き換えない。根拠は `CLM-20`・`OCL-55`・`OCL-59`・`D-2026-12-25-3` の (3)(e)・
`D-2026-12-25-4` の (3)(h) と #7878 の決定事項。計画の段が読んだ spec の版は `cdce86e`（実装の段では読み直していない。pin は動かさない）。

### 入れた形（名前は仮称）

- `IatFutureTolerance`: 必須で既定値なし。5 秒未満と 300 秒超は `IatFutureToleranceOutOfRange`。秒未満は切り捨てる。
- `PolicyKind::Id` が許容幅を持つので、許容幅の無い ID トークンの方針は作れない。
- `iat - now` が許容幅を越えたら `issued_in_future`（記録用は `id_token:issued_in_future`。綴りは〔提案〕）。ちょうどは通す。
- アクセストークン・`logout_token`・`exp`・`nbf` の扱いは変えていない。
- 下限は 5 秒の固定で、発行側の T_skew との食い違いは起動時に見つからない（doc に書いた。正しいトークンを拒む側に倒れる）。

### 確かめたこと

- 偽の口〔モック〕だけで確かめた（`thin_verifier/tests/iat_future.rs`・`callback/tests/id_token_wiring.rs`）。
  許容ちょうどの受理 100 件、許容を 1 秒越える拒否 100 件。
- 変異の確認（一時的に入れて戻した）。どれも次の試験が落ちた（`a_future_iat_fails_the_callback_with_its_own_label` は
  `id_token_wiring.rs`、ほかは `iat_future.rs`）。
  - `>` を `>=` にする・許容幅を足さない: `a_fraction_of_a_second_is_truncated`・
    `an_iat_at_the_tolerance_is_accepted_and_one_second_beyond_is_rejected`・`the_time_comes_from_the_clock_port`
  - 判定を外す: 上の 3 件と `extreme_and_past_values_do_not_overflow`・`the_tolerance_does_not_apply_to_exp_or_nbf`・
    `a_future_iat_fails_the_callback_with_its_own_label`
  - 設定の上限の検査を外す・下限の検査を外す: `a_tolerance_outside_the_range_is_refused`

- `make lint`・`make build`・`make test`（6878 件合格・0 件不合格）・`make check`・
  `API_BASELINE_REV=b13a9dfa make api-diff`（破壊的変更と署名の変化 0 件。版は `0.0.3` のまま）が終了コード 0。

### 限界と人が確かめる点

- 専用の監査（`security-auditor`）は実行していない（実装の段にサブエージェントを起動する手段が無かった）。
  行ったのは実装者の OWASP Top 10 の観点の自己点検だけ。
- 公開 API への結線は無い（#7877）。本物の解析・署名・時計では確かめていない。
- アクセストークンにも当てるか（`CLM-20` の「本人トークンの `iat`」と、追記が種別を明示していないこと）。
- 型の名前、綴り、設定の誤りを 1 変種にまとめること。
- `CLM-20`・`OCL-55`・`OCL-59` を満たしたとは言わない（`ACPT-7`・`CG-2`）。人のセキュリティレビューは `TASK-83`。

判定者:
判定日:
結果:
