# TASK-743 (9/10): 検査表と照合の負の試験（#5439）

TASK-743 の `-registration-check` の記録（同じディレクトリ）から分けた節。

## 9/10（#5439）: 検査表と照合の負の試験

追加は試験と本節だけ（本番コード・公開 API・依存は不変）。件数の 100 は spec の操作の件数に合わせた試験の量で、要件の値ではない。合格は〔モック〕の範囲で、`PLG-41`〜`PLG-43` を満たした・確定したとは書かない（`ACPT-7`・`CG-2`）。

置き場は照合と登録の入口の試験ファイル末尾の `mod negative_tests`（別ファイルは `start_tests.rs` の階層の走査か `jws_issue` の `typ` の走査が失敗）。

操作ごとの件数と、期待する拒否の分類（完全一致）。「通り」の行は同じ組を ID だけ変えて繰り返す:

| 操作 | 件数 | 期待 |
|---|---|---|
| `PLG-43` (1) 根拠の欠け | 133 | `nonce` の欠けは `PluginRejected`、ほかは `EvidenceMissing` |
| `PLG-43` (2) OIDC の 1 項目の不一致 | `iss` 769・`assertion.issuer()` 769・`aud` 248・`azp` 248・`alg` 159 | `EvidenceMismatch` |
| `PLG-43` (2) `nonce` の不一致 | 931（別の流れで発行した値 3・1 か所変えた値 928） | `PluginRejected` |
| `PLG-43` (2) OAuth 2.0 の 1 項目の不一致 | 名前空間 769・発行先 248・識別子 222 | `EvidenceMismatch` |
| `PLG-43` (3) 方式の取り違え | 120（20 通り） | `MethodConfused`（1 通りは `EvidenceMissing`） |
| `PLG-43` (4) 記述子と接続の不一致・記述子なし | 144（48 通り） | `DescriptorMethodMismatch` |
| `PLG-43` (5) 申告だけ | 120（2 通り） | `EvidenceMissing` |
| `PLG-42` (2) S256 なし | 222 | `PkceS256Support` |
| `PLG-42` (2) 署名方式の未指定・候補外 | 157・184 | `AllowedSigningAlgorithms` |
| `PLG-42` (2) 自社の発行者と一致 | OIDC 128・OAuth 2.0 128 | `SelfIssuerCollision` |
| `PLG-42` (2) 許可リスト外 | 120 | `DestinationAllowlist` |
| `PLG-42` (3) SAML の 1 項目の欠け | 160（1 項目あたり 32） | 行だけの口でその項目の `Unset`。入口は `PluginId` |
| `PLG-42` (4) 記述子と設定の方式の違い | 120（4 通り） | `DescriptorMethodConsistency` |

陽性対照と限界:

- 照合の試験は、正しい組で `verify_evidence` が印を出すことを見る（OAuth 2.0 は同じ流れの交換の印を渡す）。
- SAML は登録できないので、項目ごとの欠けは固有の行の口で見る。署名方式の行は候補が空のため、その欠けを見るとき以外は外している。入口で示せるのは登録簿が変わらないことだけ。
- 代替の乱数は周期を持つので、実際に始めた別の流れの `nonce` は 3 件で、残りは自分の値を 1 か所変えた値。
- 検査表そのもの（`PLG-41`）の壊れた表・照合の無い行・行の下限の試験は既にあり、足していない。

変異（`negative_tests::` に絞った実行が終了コード 101 になり、戻して一致を確かめた）: 照合の `iss`・`assertion.issuer()`・`aud`・`azp`・`alg`・`nonce`、OAuth 2.0 の名前空間・発行先・識別子、中身なしの分類、種別の確かめ、`nonce` を持つ流れの OAuth での拒否、記述子の方式（照合・登録）、S256 の完全一致、署名方式の有無と候補、自社の発行者（OAuth 2.0 の名前空間の比較を含む）、OIDC・OAuth の許可リスト、SAML の 5 項目（#7788 の取り込み後に全部流し直した）。

残り:

- SAML の接続に OIDC の根拠を渡す組と、`InResponseTo`・Audience・ACS の URL の不一致（SAML は登録できず照合も無い。`D-2026-12-19-12`）。SAML の署名方式の行の陽性対照と、SAML の登録が通る期待は、候補が未決。
- 完了の入口を通した同じ試験と通し（#7844）、拒否の分類が監査に残ることの確認（#5524）。
- `PLG-43` (3) の OAuth の根拠を OIDC の強度の経路へ渡す例は、経路の件数分は未実施（照合の拒否と、単発の `plg_13_method_swap_does_not_raise` だけ）。
- `PLG-41` の操作 (2)（不変条件 6 件を 3 方式の模擬 Plugin で各 100 件）は満たしていない。
- 記述子が SAML で、設定・接続が OIDC か OAuth 2.0 の組（`PLG-42` (4)・`PLG-43` (4)。SAML の Plugin は登録簿に入らず、入口では作れない）。SAML のエンティティ ID と自社の発行者の一致（`PLG-29`）は、既存の試験の数件だけで、件数をそろえていない。外部の `iss` が自社の許可リストに入る経路の走査（`PLG-29`）は、この段の範囲の外。
- 使い方の文書と全体の確認（#5440）、人のセキュリティレビュー（`TASK-83`。未実施）。

実装を専門の subagent へ委譲する手段が無く、実装者が行った。セキュリティの確認は自己確認だけで、`security-auditor` の監査は未実施（→ 2026-12-28: PR #8193 で独立の監査〔AI〕を流し、この段の分は高 0・中 0・低 2。低は下の「移した後の直し」で直した）。

9/10 の実行結果（基準は `origin/main` の `4577a44fe`）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 4294・failed 0） |
| `make lint`・`make build`・`make check`・`make secret-scan`・`make secret-expose` | 終了コード 0 |
| `make test` | 終了コード 0（passed 7769・failed 0・ignored 399） |

## 移した後の直し（2026-12-28）

- 件数の表の `nonce` の行を、別の流れで発行した値と 1 か所変えた値に分けた。根拠は `PLG-7` の操作 (2)（不一致）と (4)（別の流れ）。
- 「残り」に、試していない組 3 つを足した。
- 監査の未実施の文に、PR #8193 で流した監査の結果を足した。

## 追記（2026-12-29・#8203。上の文は記録した時点のもので、書き換えない）

追加は試験と記録だけ（本番コード・公開 API・`ExternalAssertion` の欄・CI・依存は不変。`external_login.rs` は試験の `mod` の 1 行）。100 は行の操作の件数に合わせた試験の量で、要件の値ではない。合格は〔モック〕の範囲で、`PLG-41`・`PLG-43` を満たした・確定したとは書かない（`ACPT-7`・`CG-2`）。

### `PLG-41` の操作 (2)

試験は完了の入口を通し、内部の理由の完全一致と呼ばれた段を見る。試験名は `common_invariant_tests` の `plg41_2_N_*`。件数の「違う入力 149 通り」は接続 ID を 1 か所ずつ変えた互いに違う値で、「同じ形 100 回」は同じ組を値だけ変えて繰り返したもの（違う入力の数ではない）。

| 不変条件 | OIDC・OAuth 2.0（方式ごとの件数） | SAML 型 |
|---|---|---|
| (1) 接続の固定 | 違う入力 149 通り（コールバック）・違う入力 149 通り（Plugin の結果） | 入口で流せない |
| (2) 開始と完了の結び付け | 同じ形 100 回ずつ（別の流れの結び付けの値・先の流れの結果・別の流れの `nonce`〔OIDC だけ〕） | 同上 |
| (3) 一度だけ | 同じ形 100 回ずつ（受理の後の再提示・拒否の後の再提示） | 同上 |
| (4) 安定した識別子 | core に拒否の試験を足していない（下） | 同上 |
| (5) 秘密を出さない | 同じ形 100 回の流れの結果の表示を走査（完了 1 回と再提示 1 回。完了が Plugin まで進むのは 5 件に 2 件〔受理 1・Plugin の失敗 1〕で、受けた認可コード・client secret・`code_verifier` が登録した値と同じことを確かめる。対照は登録した全種類〔OIDC 6・OAuth 2.0 5〕で回す） | 同上 |
| (6) 無効な接続 | 同じ形 100 回（開始の後の無効化）・違う入力 149 通り（状態の口が別の ID を返す） | 同上 |

- (4): `ExternalSubject` は不透明な値で、本体はメールかどうかを見分けない。件数の試験は無い。近い既存の試験は `SubjectSource` の `compile_fail` の例、`plg15_every_method_source_pair_has_explicit_outcome`、`plg43_2_each_oauth_item_mismatch_is_never_accepted`、`db-tests` の `PLG-15/identity`。この件数は #8232 が追う。
- SAML 型: Plugin も接続も登録できず照合も無い（`D-2026-12-19-12`）。正しい組が通る対照を作れないので、入口の件数の試験は置かない。流せるのは契約テストの共通の組だけで、`broken_saml_mocks_fail_the_common_cases` が 5 通りの壊し方で落ちることを見る（行の件数には数えない）。この 5 通り（壊す確かめ・ケース・理由）は、#8228 で入った `crates/db-tests/tests/plugin_contract/spec_mutants.rs` の `common_mutants_of_the_saml_mock_fail`（SAML 型の共通の組の変異 72 件）にも含まれる。入口の件数は #5741 が追う（#6381 は SAML の登録の拒否の issue で、この件数は含まない）。
- OAuth 2.0 の既知の限界（Plugin が 1 回の呼び出しの中で交換し、別の流れの値を今の呼び出しの印で作り直す形は通る。`evidence_match.rs` の限界の節）は、拒否を期待する試験を書いていない。この限界は #8229 が追う。→ 2026-12-31: #8229 で公開の説明（README・rustdoc）に書いた。本体では防げない（`PLG-22`）。
- 完了の途中の限界: 接続の状態の確認は Plugin を呼ぶ前の 1 回だけである。確かめた後、Plugin が外部と通信している間に接続が無効化されると、ログインは成功しうる。(6) の試験が見るのは確認より前の無効化だけ。この競合は #5527 が追う（公開の前の条件は #8217）。

### `PLG-43` の操作 (3)

経路の数え方は Claude の読み（`PLG-13` の操作の文から）。

| 経路 | 試験 | 件数 |
|---|---|---|
| 照合 | `plg43_3_method_confusion_is_never_accepted` | 20 通り × 100 |
| 認証強度の主張（`decide_oidc_strength`） | `plg_43_3_oauth_evidence_never_gets_an_oidc_strength` | 100 の外部値 ×（`amr` だけ・`acr` だけ） |
| step-up の充足（`from_matched`・`check_step_up_result`） | `plg43_3_oauth_evidence_never_satisfies_step_up` | 100 |

自社の `acr`・`amr` の判定は根拠の種別を受け取らないので経路に数えない（`plg_17_mapped_strong_external_login_gets_no_own_acr_or_amr`）。強度の判定（#8018）と step-up（#7171）は完了の入口に結線されておらず、入口を通した件数ではない。

### 変異

1 か所ずつ壊し、対象の試験が失敗し（終了コード 101。コンパイルは通る）、戻すことを確かめた。(1) 接続 ID の比較（`completion_target`・`evidence_match`）、(2) 結び付け・呼び出しの印・`nonce`、(3) 消費（試験専用の `memory_flow_store` の側）、(6) 無効の腕・状態の ID の比較、照合の種別の確かめ、`oidc_strength`・`reauth_check` の OAuth の腕、(5) 完了の誤りの `Debug` が認可コードを出す形（仮の static を足した）。呼び出しの印の照合を外すと、方式ごとに分けた 2 つの試験が両方落ちた。OAuth 2.0 は先の流れの結果が受理になり、OIDC は後の `nonce` の照合で `PluginRejected` になって期待する `FlowMismatch` と合わずに落ちた。監査の指摘の直しの後に流し直した変異は呼び出しの印だけで、ほかは直す前に流した結果。

### 「不明」を表す欄（`PLG-11`。`external_assertion.rs` の `TODO(TASK-743)`）

| 確かめられないもの | 今の扱い |
|---|---|
| `iss`・`aud`・`alg`・`nonce`、OAuth 2.0 の発行先・識別子 | `None`（`aud` は空の一覧）で持ち、照合で拒否する |
| 認証の時刻 | `EvidenceAuthTime::Unknown` で通り、step-up は満たさない |
| 認証強度（`amr`・`acr`・`AuthnContext`） | 判定の結果に `ExternalStrength::Unknown` はあるが、結果の型は値を運ばない（#8018） |

形の案（どれも必須の項目の欠けは今までどおり拒否する。実装していない。案の選択は #8018 が追う）:

- (A) 欄を 1 つ足さず、#8018 の結線のときに項目ごとの読み取り結果（`ClaimReading` の形）を根拠に載せる（Claude の推奨。必須の項目の欠けを「不明」として通す余地を作らない）
- (B) `AuthEvidence` に「不明」の項目の一覧を持たせる
- (C) 今のまま

利用者の判定: （空欄）。`TODO(TASK-743)` は残した。

### 残りと実行結果

満たしていないもの: SAML の全ての件数（入口の件数は #5741）、(4) の件数（#8232）、`PLG-41` の共通の不変条件 (5) のうちログ・監査・イベントの出力（足した試験が走査するのは完了の結果の `Debug`・`Display`・`source()` だけで、この 3 つは未確認。#8232）、入口に結線した強度の経路、拒否の分類の監査への記録（#5524）、OAuth 2.0 の限界（#8229）、完了の途中の無効化との競合（#5527・#8217）、人のセキュリティレビュー（未実施。`TASK-83`）。#8232・#5741・#8229・#8018・#5527・#8217 の追跡は 2026-12-29 に起票・追記したもの。独立の監査（AI による一次監査。安全の確定ではない）で高 0・中 1・低 5。中は追跡先の起票、低はこの直しで対応した。

次の表の基準は、main の取り込みの前の `origin/main` の `dd22a0f28`。`make test` は 10 分に収まらないので、分けて流した。

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 4400・failed 0） |
| `cargo test -p fandhe-auth-db-tests --locked` | 終了コード 0（passed 1153・failed 0） |
| `cargo test --workspace --locked --exclude fandhe-auth-db-tests` | 終了コード 101。`minimal-host` の `retrying_after_a_failure_without_the_check_is_detected` が 1 件失敗（この変更が触れないファイル） |
| `cargo test -p fandhe-auth-minimal-host --locked`（再実行） | 終了コード 0（passed 387・failed 0） |
| 上の失敗で流れなかった `plugin-oidc`・`rp-stub`・`secret`・`third-party-host`・`trial-deps` と文書の試験 | 終了コード 0 |
| `make build`・`make lint`・`make check`・`make secret-scan` | 終了コード 0 |

監査の指摘の直しの後は、`5bad465b` に今回の直しを足した作業ツリーで次を流した。

| コマンド | 結果 |
|---|---|
| `cargo fmt --check` | 終了コード 0 |
| `cargo clippy --locked -p fandhe-auth-core --all-targets -- -D warnings` | 終了コード 0 |
| `cargo test --locked -p fandhe-auth-core` | 終了コード 0（passed 4410・failed 0・ignored 1） |
| `make secret-scan`（`git add` の後） | 終了コード 0 |
