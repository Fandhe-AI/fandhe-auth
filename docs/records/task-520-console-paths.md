# TASK-520 console へ渡るデータの経路と回答検索のコーパスへの経路の走査の記録

`TASK-520`（親 Issue #1410）の記録の置き場。対象のビヘイビアは `SECR-27`。関連は `SECR-26`（stub の範囲。`TASK-518`）・`ADLG-20`（console のトークンの保持）・`ACPT-15`（実物との照合。`TASK-88`）・`TASK-500`（走査の道具）。
各段は節を追記する: 1/4 渡る経路（#1411。下の節）・2/4 コーパスへの投入の経路（#1412）・3/4 走査の手順の下書き（#1413）・4/4 人が結果を確認して記録する（#1414）。

この文書は設計の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。「〔提案〕」は Claude の案で、決定ではない。判定欄は（人）のままにしてある。
この節は経路を洗い出しただけで、`SECR-27` を満たしたことにも、一致 0 件・経路 0 件にも当たらない。spec の本文・組込み先の名前・ID・値は写さず、ID で引く。

- 基準: `origin/main` は `b1b29386`、`docs/spec` の pin は `503b0ee`（この worktree では submodule を取得しておらず、spec の原文は Plan 時点の読みに拠る）。
- 前提の `TASK-8`（#71）・`TASK-518`（#1403）は閉じている。

## 契約は仮定である（明記）

- console は未作成で、口の形・項目は console の文書ができるまでの仮定・契約候補である（`A-2026-10-28-12`。根拠は `D-2026-10-17-5`・`D-2026-10-17-49` の (3)）。`SECR-27` の根拠も同じ仮定に立つ。
- 決定の印が付くのは 2 項目（`D-2026-11-05-2`・`D-2026-11-05-5`）だけで、それも実物の console との接続は未検証。印の一覧の正は `crates/console-stub/src/contract.rs` の `contract::contract_record()` で、ここには写さない（`docs/stubs/console-stub.md` §3.6）。
- 下の一覧は stub・仮定の範囲の読みである。実物ができたら `TASK-88` で照合し直す。stub の範囲の結果で実物の結果を代えない。

## 1/4 渡る経路の一覧（#1411）

### 1. 向きの定義〔提案〕

「渡る」は、本体が console（console 側のエージェントを含む）へ返す答えと、本体から console へ押し出す通知・配送を指す（`SECR-26` の通知・配送・応答に揃える）。stub は console 側が本体を呼ぶ形の模擬なので、要求に載る値は console 側から来る。それらは 3 節に分ける。

### 2. 渡る経路の表

「設計上の秘密値」は、設計が資格情報そのものを渡すか（渡す）、秘密値を持たないはずか（持たない）の区分で、「0 件」の意味ではない。「本体側」は `origin/main` で `git grep` した読み。

| # | 経路 | 向き | 渡る欄の種類 | 設計上の秘密値 | 本体側の型・口 | stub の相手 | 根拠 ID | 判定 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | introspection の応答 | 本体 → console | `active`・scope・`cnf.jkt`・`client_id`・`token_type`・`exp`（登録 ID は `TASK-808`） | 持たない | 応答を作る処理は未実装。登録の項目名の検査は `crates/core/src/client_registry.rs` | `CallKind::Introspection` | `ADLG-15`・`OPRV-54`・`AGCR-32`・`AGCR-57` | （人） |
| 2 | 決めた本人・委任の記録の有効性の照会の答え | 本体 → console | 有効か無効か | 持たない | 未実装 | `CallKind::DeciderValidity` | `ADLG-29`・`TASK-65` | （人） |
| 3 | Device Authorization の開始の答え | 本体 → console 側のエージェント | `device_code`・`user_code`・`verification_uri`・`expires_in`・`interval` | 渡す（`device_code` は bearer の秘密） | `crates/core/src/device_authorization/success.rs`（`StartSuccess`。文字列化は組込み先） | `CallKind::DeviceAuthorization`（`StartAnswer`） | `DGRT-1`・`DGRT-2`・`DGRT-22`・`AGCR-8` | （人） |
| 4 | `device_code` grant の交換の答え | 本体 → console 側のエージェント | アクセストークン・refresh・`token_type`・`expires_in`・scope・`cnf.jkt` | 渡す | 未実装 | `CallKind::DeviceToken`（`IssuedCredential`） | `DGRT-7`・`DGRT-8`・`AGCR-1` | （人） |
| 5 | RFC 7009 の失効の答え | 本体 → console | 状態コード・誤りの種別 | 持たない | 未実装 | `CallKind::TokenRevocation` | `AGCR-43`・`OPRV-53` | （人） |
| 6 | エージェントの登録の失効の答え | 本体 → console | 状態コード・誤りの種別 | 持たない | 未実装 | `CallKind::RegistrationRevocation` | `AGCR-35`・`AGCR-36`（経路名は最終でない。`D-2026-10-17-84`） | （人） |
| 7 | 誤りの応答（拒否の一様化） | 本体 → console | OAuth の誤りの種別・状態コード | 持たない | 失敗の一様化は `crates/core/src/uniform_failure.rs` | 各口の `Rejected` | `DGRT-39`・`OPRV-54` | （人） |
| 8 | 配送の取り消し・訂正の通知（契約の候補 4。採否は未決） | 本体 → console（押し出し） | 取り消し・訂正の対象の識別 | 持たない | 未実装 | 相手なし | `ADLG-27`・`A-2026-10-28-13`・`TASK-64` | （人） |
| 9 | 失効の通知・outbox からの配送（console が受け手になるかは仮定）〔提案〕 | 本体 → 組込み先 → console の可能性 | 失効の通知の項目 | 持たない | `crates/core/src/db_contract/revocation.rs`・`crates/core/src/audit_writer/notice_delivery.rs` | 相手なし | `RVPG-55`・`TASK-503` | （人） |
| 10 | console 用の自社クライアントが受ける ID トークン等〔提案〕 | 本体 → console | 渡すかを含めて仮定 | 未定 | `crates/plugin-oidc`（console の sector 入りは保留） | 相手なし | `OCL-58`・`CLM-5`・`D-2026-10-16-24` の (2) | （人） |

- 行 3・4 は、stub の型（`StartAnswer`・`IssuedCredential`）が `device_code`・`user_code`・トークンの文字列を欄に持たない。実物の答えは資格情報そのものを運ぶので、これは stub と実物の差として残る。console 側での永続化の禁止は `ADLG-20`・`ACPT-15` の範囲で、走査での扱いは 3/4 に回す。
- 行 8〜10 は、候補として足したもので採否は人が決める。

### 3. 除外した経路（理由つき）〔提案〕

| 経路 | 除外の理由 |
| --- | --- |
| console 側から要求に載って来る値（借りた agent token・`device_code`・DPoP の proof・失効させる token・`client_id`・URL） | 向きが逆で、本体が渡すデータではない。`TASK-518` の 5/6 で登録簿に入れ、残らないことの確認を扱っている |
| 組込み先への有効性の問い合わせ（`CallKind::HostValidity`。`ADLG-31`） | 答えるのは組込み先で、本体が渡す経路ではない。本体に残るのは拒否の理由の値の扱いだけ |
| 監査・イベントの送出（`AuthEventSink`。`crates/core/src/auth_event_sink.rs`。`HOST-10`・`HOST-12`） | 受け手は組込み先。console へ渡るかは組込み先の側の事項。監査の面は `TASK-518` が扱う |
| 承認画面の要約（`ApprovalSummary`） | 描画は組込み先で、渡す先は人。console は受けない |

### 4. 後段への引き継ぎ

- 2/4: コーパスへの投入の経路と、秘密情報をコーパスへ出す経路の有無。
- 3/4: 行 3・4 の資格情報の走査での扱いと、実物の答えの形との差。
- 4/4: 行 8〜10 の要否と除外の妥当性を人が確かめ、結果を記録する。

### 5. 受け入れ条件との対応

| 受け入れ条件 | 当たる節 | 判定 |
| --- | --- | --- |
| 渡る経路の一覧がある | 2 節 | （人） |
| 契約は仮定である旨を明記する | 「契約は仮定である」 | （人） |

### 6. 人の確認が要る点

1. 置き場とファイル名（`docs/records/task-520-console-paths.md`）〔提案〕。
2. 1 節の向きの定義。
3. 3 節の除外とその理由。
4. 行 8〜10 を候補に入れたこと。
5. 「設計上の秘密値」の区分（渡す・持たない・未定）。
