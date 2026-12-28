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
