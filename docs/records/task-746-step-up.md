# TASK-746 再認証の要求と接続の無効化の記録

`TASK-746`（親 Issue #5496）の記録の置き場。対象のビヘイビアは `PLG-39`（Should・検討中）・`PLG-40`（Must・検討中）。
1/6（Issue #5497）〜6/6（Issue #5502）の節を埋めた。

この文書は設計の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`PLG-39`・`PLG-40` のステータスは検討中のまま変えない。文書があることを両行を満たしたことと読まない（CG-2）。
spec の本文・PoC のコードは逐語で写さず、ID と仮称で引く。

- 基準: `docs/spec` の pin は `9d9f12c`。
- 名前（`complete_external_login`・`PinnedConnection` ほか）は全て仮称。最終の名前は実装の TASK で付ける。
- 置き場: `PLG-40` は core。`PLG-39` は `split` の予定で、core に残るのは「step-up を満たす条件（再認証の確認と時刻が窓の内）と、
  満たさないものを『不明』にする規則」、外へ移るのは「外部 IdP へ再認証を要求する具体の方法」（Plugin 側。方式ごと）。
  OIDC の部分は `crates/plugin-oidc`、OAuth・SAML の部分は、その方式の Plugin の crate の名前を決めるときに当てる
  （`D-2026-12-09-2` の (3)(P-09)。段階 2。`LIB-15` の判定の後）。
  受け先が同じ強さで持つことを人が確かめて記録するまで、`PLG-39` の要求値は今のまま有効（`D-2026-12-03-20` の (4)(c)(i)）。
- PoC-16（`03-poc/external-login-plugin/`）の結果は〔モック〕で、材料に留める。確定の根拠にしない。

## 1/6 再認証の要求の仕様と要件の整理（#5497）

### 1. 要件の一覧

| 番号 | 要件（要約） | 出所 | 置き場 | 受け持つ段 |
| --- | --- | --- | --- | --- |
| R1 | 目的が step-up の流れでは、外部 IdP に再認証を要求する。手段は方式ごと | `PLG-39` の前提 | Plugin 側 | 2/6 |
| R2 | 再認証の時刻は署名で守られた値からだけ取る（OIDC は ID トークンの `auth_time`、SAML は署名された Assertion の `AuthnInstant`。OAuth 型は署名で守られた時刻が無く、常に時刻なし）。守られない所にだけある値は無いものと扱う | `PLG-39`・`PLG-16` の考え方 | core | 3/6 |
| R3 | 4 つの場合を方式ごとに分ける。(1) 再認証して時刻を返す場合だけ満たす。(2) 時刻なし、(3) 古い値、(4) 要求に非対応、はどれも満たさず「不明」 | `PLG-39`・`A-2026-10-30-7` | core | 3/6 |
| R4 | 窓の値は既存の再認証の規則のまま使い、新しい値を作らない | `PLG-39`・`IDLK-5`・`SESS-13`〜`SESS-15` | core | 3/6 |
| R5 | 「不明」を満たしたものとして扱う経路を 0 件にする。信頼の既定は「しない」 | `A-2026-10-30-7`・`PLG-16` | core | 3/6 |
| R6 | 接続の状態は、完了の時点で組込み先の接続の設定から読み直す。開始時に固定した値は使わない | `PLG-40` の前提・`IDLK-10` | core | 4/6 |
| R7 | 開始の後・コールバックの前に接続が無効化されたら、完了を拒否する。本人・セッション・連結の作成は 0 件 | `PLG-40` の (1) | core | 4/6 |
| R8 | 外向きの応答は他の拒否と同じ 1 種類。無効の分類は内部の理由（`CompleteRejectReason::ConnectionDisabled`。既にある）にだけ残す | `PLG-40`・`PLG-32`・`THRT-25` | core | 4/6 |
| R9 | 無効化と完了を同時に出す（100 回）。無効化が確定した後に始まった完了の成功は 0 件。判定は完了の時点の状態による | `PLG-40` の (2) | core | 5/6 |
| R10 | 拒否された完了の後に同じ `state` を出し直しても成功は 0 件 | `PLG-40` の (3) | core | 4/6・5/6 |
| R11 | 範囲外の確認: 接続の無効化そのもの、無効化での既存セッションの失効は組込み先の操作と `Q-2026-10-30-11`（未決）で、`TASK-746` は扱わない | `IDLK-10` | - | - |

補足:

- R3 の (1) だけが満たす。再認証の窓に入っているか（SESS 側の規則）と合わせて読む。この repo には窓の判定も値もまだ無く、
  ここでは値を書かない。ID で引くだけにする（`api-session.md` の PoC のパラメータは要件の値ではない）。
- R10 は、既存の状態の消費が「消費が先・後段で失敗しても戻さない」形であれば、接続の検査を消費の後に置くことで満たせる見込み。
  材料であり、決めるのは 4/6 の計画。
- `IDLK-10` の台帳への記録の追記は、規約に反映しない点の一群（`D-2026-12-12-13`〜`D-2026-12-12-17`）に関わるため、ここでは根拠にしない。

### 2. 接続ごとの対応の違い

方式ごと:

| 方式 | 再認証の要求の手段 | 時刻の出所と守り | 満たせるか | 要求の手段の受け先 |
| --- | --- | --- | --- | --- |
| OIDC | `prompt=login`・`max_age` 相当 | 署名された ID トークンの `auth_time` | (1) なら満たせる | `crates/plugin-oidc` |
| OAuth 型 | OIDC に準じる（行の文言による） | 署名で守られた認証の時刻が無く確かめられない | 常に「不明」で満たさない（PoC-16 の〔モック〕の材料でも満たさないと数えた） | 段階 2 の crate（名前未決） |
| SAML | 強制再認証の要求に相当するもの | 署名された Assertion の `AuthnInstant` | (1) なら満たせる | 段階 2 の crate（名前未決。この repo では作らない） |

接続ごと（同じ方式でも接続の設定で変わる点）:

- IdP が再認証の要求に対応しない、または無視する（場合 (4)）: 時刻が無いか古いので「不明」になる。
- 認証強度（`amr`・`acr`・`AuthnContext`）を信頼する設定の有無と対応表（`PLG-16`）: 既定は信頼しない。step-up の時刻の判定とは別の軸。
- 接続の有効・無効（`PLG-40`）: 完了の時点で読む。

### 3. 現状の前提（2/6 以降のための事実）

- 完了の入口と Plugin の trait はこの repo にまだ無い（`TASK-724`・`TASK-738`・`TASK-743`）。
- 開始の側は、目的が step-up・連結の開始を未対応として拒否している（`TODO(TASK-752)`）。通しで試せるのは `TASK-752` の後。
  2/6・3/6 は判定を純粋な関数として切り出して単体で試す形になる見込み（決めるのは各段の計画）。
- 外部の検証結果の型には、認証の時刻・認証強度の欄がまだ無い（`TODO(TASK-743)`）。
- 進行中の状態は step-up を要求した時刻を持たない。
- 接続の引き当ては有効・無効の状態を持たない。状態を読む口の形は 4/6 が決める。
- 内部の拒否理由 `ConnectionDisabled` は既にある（`TASK-741` 2/6）。

### 4. 人が決める点・未決

- 論点 A: 3/6 の「`auth_time` が更新される」と 2/6 の「要求した強度が結果に反映される」の読み方。
  `SESS-13` はセッションの `auth_time` を更新するのを passkey の UV を伴う assertion に限り、`IDLK-5`・`IDLK-17` は外部ログインによる再認証だけでは
  重要な操作の再認証を満たさないとする。外部の step-up の結果がセッションの `auth_time` を更新するとは読めない。
  「外部の検証結果に時刻が載る」と読む案を書き手の案として置く。何に効かせるかは人が決める。
- 論点 B: 場合 (3) の「古い」の基準点（要求した時刻か、完了の時刻からの窓か）と時計のずれの許容。新しい値は作らない。
- 論点 C: `prompt=login` と `max_age` のどちらか、または両方を送るか。
- 論点 D: OAuth 型・SAML の受け先の crate は名前が未決（`D-2026-12-03-20` の (5)(d)）で、この repo では足さない。
  2/6 の範囲は OIDC の部分と、core の方式に依らない「再認証を要求する」印までになる見込み。
- 論点 E: `PLG-39` は `D-2026-11-21-7` の担当表に載らない行で、足し先は未決。
- 論点 F: `TASK-752` より前に step-up の判定を入れると、本番の経路から呼ばれない形になる。後続の TODO の追跡先は `TASK-752`・`TASK-724`。

## 2/6 再認証の要求（#5498）

実装したこと（名前は全て仮称）:

- core: 方式に依らない印 `ReauthRequirement` と `FlowPurpose::reauth_requirement`（`crates/core/src/external_login/reauth.rs`）。
  `StepUp` だけが要求あり。`match` は全ての場合を書き、目的が足されたらコンパイルで止まる。
- `plugin-oidc`: `reauth_params`（`crates/plugin-oidc/src/reauth.rs`）。要求ありのとき `prompt=login` を必ず付け、
  `max_age` は呼び出し元が渡した値だけを秒に切り捨てて載せる（厳しい側）。要求なしなら何も付けない。
  `plugin-oidc` から core への辺は許可表の範囲（`PLG-26`）。

読み・提案（決めるのは人）:

- 受け入れ条件の「要求した強度が結果に反映される」は、要求を作る関数の出力が渡された中身を反映することと狭く読む（論点 A に結び付く〔提案〕）。
  セッションの `auth_time`・検証結果の欄・`acr_values` は触らない。
- 論点 C は〔提案〕として「`prompt=login` は必ず付け、`max_age` は値を渡されたときだけ付ける」を置いた。未決。
  `max_age` を送ると ID トークンの `auth_time` が必須になり、3/6 の材料が増える。
- `max_age` の値は置かない。既存の再認証の規則（`SESS-13`〜`SESS-15`）から組込み先が設定で渡す（R4）。

範囲外と受け先:

- 開始での `StepUp` の拒否を外す: `TASK-752`。URL の組み立て: `TASK-730`・`TASK-739`。
- `auth_time` の検査と「不明」（IdP が要求を無視した場合を含む）: 3/6（#5499）。
- OAuth 型・SAML の要求: 名前が未決の段階 2 の crate（`D-2026-12-03-20` の (5)(d)）。この repo では作らない。

`PLG-39` は検討中のままで、この段の試験の合格を満たしたことと読まない（〔仮想〕。`ACPT-7`）。

## 3/6 再認証の結果の検査（#5499）

`crates/core/src/external_login/reauth_check.rs`（試験は `reauth_check_tests.rs`）に、検査の純粋な関数を足した。名前は全て仮称で、`pub(crate)`。
完了の入口（`TASK-724`）が無いので公開 API は増やしていない。

実装したこと:

- `VerifiedAuthTime`: 署名で守られた値から取った時刻（UTC ミリ秒）。作れるのは `VerificationScope` を持つ側だけ。
- `StepUpSatisfied`: 満たした結果。確かめた新しい時刻を運ぶ。`Default`・`bool` 変換なし。
- `StepUpNotSatisfied`: 「不明」の内部の理由。値を持たず、外向きは 1 種類に畳む（`PLG-32`・`THRT-25`。結線は `TASK-724`）。
- `check_step_up_result`: 次の順で判定する。全て fail-closed。

| 順 | 条件 | 結果 | `PLG-39` の場合 |
| --- | --- | --- | --- |
| 1 | 目的が step-up でない | `NotStepUp` | - |
| 2 | OAuth 型（署名で守られた時刻が無い） | `MethodWithoutSignedTime` | (4) |
| 3 | 窓が未設定・0・表せない | `WindowUnset`・`WindowInvalid` | - |
| 4 | 時刻なし | `AuthTimeMissing` | (2)(4) |
| 5 | 時刻が現在より先 | `InFuture` | - |
| 6 | 時刻が要求の時刻より前 | `BeforeRequest` | (3)(4) |
| 7 | 経過が窓以上、または桁あふれ | `OutsideWindow`・`Overflow` | (3) |
| 8 | 上のどれにも当たらない | `Ok` | (1) |

読みと提案（人が決める。`ACPT-7`）:

- 論点 A: 受け入れ条件の「`auth_time` が更新される」は狭く読んだ。満たした結果が今回の IdP の新しい時刻を値として運ぶ。
  セッションの `auth_time`・重要な操作の再認証には書かず、そこへ進む口も作らない（`SESS-13`・`IDLK-5`・`IDLK-17`）。
  この読みは受け入れ条件と食い違いうる。広い意味で満たしたとは報告しない。
- 論点 B: 「古い」は要求の時刻と窓の両方で判定する（`prompt=login` を無視した IdP の古い時刻を窓だけでは弾けないため）。
  時計のずれの許容は 0、窓の端と窓 0 は満たさない側。OIDC の秒単位の時刻とミリ秒の要求の時刻の比べで、同じ秒の中の再認証を取りこぼしうる（安全側の偽陰性）。
- 窓の値は新しく作らず、組込み先が既存の再認証の規則から渡す（`HOST-17`・R4）。

範囲外と受け先:

- 検証済みの根拠への時刻の欄と「不明」の欄: `TASK-743`。ID トークンからの取り出し: `TASK-739`・`TASK-743`。
- 要求の時刻の保存と開始の結線: `TASK-752`。完了の入口からの呼び出しと `CompleteError` への畳み込み: `TASK-724`。
- OAuth 型・SAML の crate: 名前が未決の段階 2（`D-2026-12-03-20` の (5)(d)）。

`PLG-39` は検討中のままで、この段の試験の合格を満たしたことと読まない（〔仮想〕。`ACPT-7`）。

## 4/6 接続の無効化で流れを止める（#5500）

実装した（名前は全て仮称で〔提案〕、人の確認待ち）:

- `crates/core/src/external_login/connection_status.rs`（crate 内。公開 API は増やさない）。
  接続の状態を読む口 `ConnectionStatusLookup`（既定の実装なし。`HOST-23`）、状態の列挙 `ConnectionStatus`、検査 `verify_connection_active`、
  通ったときだけ作れる印 `ConnectionActiveVerified`。
- 公開の `ConnectionLookup` には足さない。必須メソッドの追加は破壊的変更になるため、別の口にした。（→ 2026-12-29: `ConnectionLookup` は削除した）
- 開始の側は変えない。無効化された接続での新規の作成は完了でしか起きず、完了の検査で止める（`IDLK-10`）。開始の側の早い拒否は `TASK-743`。

判定（完了の時点で口を引く。引く ID は固定した接続だけ。`PLG-1`）。全て fail-closed で、外向きは `CompleteError` の 1 種類（`PLG-32`・`THRT-25`）:

| 口の結果 | 内部の理由 |
| --- | --- |
| 引けない | `ConnectionUnknown` |
| 返った接続 ID がバイト列で一致しない | `ConnectionUnknown` |
| 無効 | `ConnectionDisabled` |
| 口の失敗 | `DependencyUnavailable` |
| 有効で ID が一致 | 通る |

置く順は 消費 → 結び付け → 接続・目的 → 接続の状態。検査は消費の後なので、拒否された完了の後の同じ `state` の再提示は `StateConsumed` になる（R10）。
試験は `connection_status_tests.rs`。作成の数え役は〔仮想〕で、本物の作成の処理ではない（未検証の範囲）。

読みと〔提案〕（人が決める。`ACPT-7`）:

- 口は同期。`ConnectionLookup` に揃えた。（→ 2026-12-29: `ConnectionLookup` は削除した。口の形は変えない）
- 返った ID の不一致は新しい理由を足さず `ConnectionUnknown` に畳む。
- 印は `TASK-724` が Plugin の検証・本人や連結の作成へ進む前に要求させる想定。結線は `TODO(TASK-724)`。
- `IDLK-10` の 2026-12-12 の追記は根拠にしない（規約に反映しない点の一群）。

範囲外と受け先:

- 無効化と完了の競合（`PLG-40` の (2)。複数インスタンスでの「無効化の確定」の見方を含む）: 5/6（#5501）。試験の代替の口 `SwitchLookup` は 5/6 が使い回せる。
- 完了の入口からの結線と、本人・セッション・連結の作成 0 件の通しの確認: `TASK-724`・`TASK-752`。
- 接続の無効化の操作、既存セッションの失効: 組込み先と `Q-2026-10-30-11`（未決）。

`PLG-40` は検討中のままで、この段の試験の合格を満たしたことと読まない（〔仮想〕。`ACPT-7`）。

## 5/6 無効化との競合の試験（#5501）

試験は `crates/core/src/external_login/connection_race_tests.rs`。前後は時刻やスリープでなく、錠の中で進める論理時計で判定する
（無効化の確定の印と、各完了が口を読んだ印・開始の印を比べる）。繰り返しは 100 回で、`PLG-40` の (2) の操作の回数。

| 試験 | 確かめる点 |
| --- | --- |
| `plg40_2_completion_started_after_disable_confirmed_never_succeeds` | 確定の後に始まった完了は必ず `ConnectionDisabled`、作成 0（R9） |
| `plg40_2_outcome_follows_status_read_at_completion` | 8 本の完了。成功か拒否かは、完了の時点で読んだ状態と読みの印だけで決まる。口の呼び出しは 1 回（R6） |
| `plg40_2_concurrent_presentations_of_one_state_win_at_most_once` | 同じ `state` の同時の提示。成功は高々 1、作成の数は成功の数と一致 |
| `plg40_2_deterministic_interleavings` | (a) 読む前に確定なら必ず拒否。(b) 有効を読んだ後・作成の前に確定なら成功しうる（窓の記録） |
| `plg40_2_3_replay_after_race_never_succeeds` | 競合の後の出し直しは `StateConsumed`、再有効化しても作成は増えない（R10） |
| `plg40_2_flapping_status_each_outcome_matches_what_was_read` | 状態が揺れても、結果は完了の時点で読んだ状態とだけ一致する |
| `plg32_race_rejections_look_the_same_and_leak_nothing` | 競合での拒否の外向きの面が 1 種類で、`state`・接続 ID を含まない |

壊して確かめた: 口が常に有効を返す形（キャッシュの再現）に一時的に差し替えると、7 件中 5 件が落ちた（戻してある）。

限界（隠さない）:

- 本体が確かめるのは「口が、呼ばれた時点の無効化の確定を反映して答える」前提の判定。複数インスタンスでの見え方や、古い値を返す口は本体から検出できず、組込み先の口の契約に属する。`ConnectionStatusLookup` の doc への追記の採否は人が決める。
- 検査と作成の間の窓は残る（上の (b)）。結線と通しの確認は `TASK-724`・`TASK-752`。
- 合格は〔仮想〕で、作成の数え役は本物の作成ではない。`PLG-40` は検討中のまま（`ACPT-7`）。

## 6/6 使い方と全体の確かめ（#5502）

### 段ごとの対応

| 段 | Issue | PR | 置き場（`crates/` 下） | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/6 要件の整理 | #5497 | #6675 | 本文書 | - |
| 2/6 要求 | #5498 | #6685 | `core/src/external_login/reauth.rs`・`plugin-oidc/src/reauth.rs` | `reauth_tests`・`plugin-oidc/tests/reauth_request.rs` |
| 3/6 結果の検査 | #5499 | #6690 | `core/src/external_login/reauth_check.rs` | `reauth_check_tests` |
| 4/6 無効化で止める | #5500 | #6693 | `core/src/external_login/connection_status.rs` | `connection_status_tests` |
| 5/6 競合の試験 | #5501 | #6704 | 試験のみ | `connection_race_tests` |

親の成果物（`TASK-746`。05 の欄を ID で引く）との対応: step-up の試験は `reauth_tests`・`reauth_check_tests`・`reauth_request`、
無効化との競合の試験は `connection_status_tests`・`connection_race_tests`。

### 使い方

今呼べるものと、結線されたときの役割分担を分ける。組込み先が今すぐ呼べる手順ではない。

1. 今の公開の範囲
    - `pub` は core の `ReauthRequirement`（`#[non_exhaustive]`。crate の外は `is_required()` で判断）と `FlowPurpose::reauth_requirement`、
      `plugin-oidc` の `reauth_params`・`OidcReauthParams`（`prompt()`・`max_age_secs()`・`query_pairs()`）だけ。
    - `check_step_up_result`・`VerifiedAuthTime`・`StepUpSatisfied`・`StepUpNotSatisfied`・`ConnectionStatusLookup`・`verify_connection_active`・
      `ConnectionActiveVerified` は `pub(crate)` で、本番の経路からは呼ばれない。結線は各ファイルの `TODO(TASK-724)`・`TODO(TASK-743)`・
      `TODO(TASK-752)`・`TODO(TASK-739)` が追う。名前は全て仮称で〔提案〕。
2. 結線されたときの役割分担
    - 組込み先が持つもの: 再認証の窓と `max_age` の値（既存の再認証の規則 `SESS-13`〜`SESS-15` から設定で渡す。`HOST-17`。ここに値は書かない）、
      接続の状態を読む口の実装（呼ばれた時点の無効化の確定を反映して答える。5/6 の限界）、接続の無効化の操作と既存セッションの失効
      （`Q-2026-10-30-11`。未決）、応答の実行。
    - 本体が持つもの: 判定と型（`DPOL-1`）。
3. 呼び出しの順（結線されたときの想定。決めるのは `TASK-724`・`TASK-752`）
    1. 開始: 目的から `reauth_requirement()` を読み、OIDC では `reauth_params` の結果を認可要求に載せる。`prompt=login` は外せず、`max_age` は渡したときだけ載る。
    2. 完了: 消費 → 結び付け → 接続・目的 → `verify_connection_active`（完了の時点で口を引く）。
    3. 目的が step-up なら `check_step_up_result`（3/6 の表の順で fail-closed）。
    4. 外向きの失敗は `CompleteError` の 1 種類に畳む（`PLG-32`・`THRT-25`）。
4. 試験の流し方
    - `cargo test -p fandhe-auth-core --lib --locked external_login`
    - `cargo test -p fandhe-auth-plugin-oidc --locked`
    - どちらも `make test` に入る。
5. 変えるときの手順
    - 目的・方式を足すと網羅の `match` がコンパイルで止まる。そこで判定と試験を合わせる。
    - 口の実装を足すときは `connection_status_tests`・`connection_race_tests` の前提を満たす。
    - 落ちた試験を通すために期待を緩めない（`AUDB-6`）。緩める変更は人に伺う。

### 結果（2026-12-14 に新しく実行した値）

基準は origin/main の `fbcc141`。`cargo 1.100.0`・`rustc 1.100.0`。

| 順 | コマンド | 終了コード | 要点 |
| --- | --- | --- | --- |
| 1 | `cargo test -p fandhe-auth-core --lib --locked external_login` | 0 | 155 passed・0 failed。`reauth_tests`・`reauth_check_tests`・`connection_status_tests`・`connection_race_tests` の試験名が計 26 行出る |
| 2 | `cargo test -p fandhe-auth-plugin-oidc --locked` | 0 | 全 test result が ok・failed 0。`tests/reauth_request.rs` は 5 passed |
| 3 | `make build` | 0 | 成功 |
| 4 | `make test` | 101 | 失敗。`crates/core/tests/db_contract_credential.rs`（#6706）が型の不一致 5 件でコンパイルできない |
| 5 | 4 の対象を除いた全試験（workspace の core 以外・core の `--lib`・`db_contract_credential` 以外の統合試験・doc） | 0 | 合計 1824 passed・0 failed |
| 6 | `make lint` | 2 | 失敗。clippy が 4 と同じ `db_contract_credential` のコンパイル失敗で止まる |

- 4・6 の失敗は `TASK-746` の変更の外にあり、この Issue では直さない。受け先は #6706 の側（outOfScope に記録）。
  このため「`make test` が通る」は未達で、5 は代替の確かめである。
- `make check`（終了コード 0）・`make secret-scan`（0 件。終了コード 0）は、この文書を `git add` した後に流した。
- 5/6 の「壊して確かめた」（7 件中 5 件が落ちた）は、この段では流し直していない。

### 受け入れ条件との対応

| 条件 | 状態 |
| --- | --- |
| 使い方の文書 | この節の「使い方」 |
| `cargo test` が通る | 1・2・5 は通った。`make test` 全体は上の 4 の理由で未達 |
| 結果の出力の記録 | 上の「結果」 |

### 限界・残り

- 結線: 開始での `StepUp` の拒否を外す・要求の時刻の保存は `TASK-752`。完了の入口・`CompleteError` への畳み込み・印の要求は `TASK-724`。
  検証済みの根拠への時刻と「不明」の欄・開始の側の早い拒否は `TASK-743`。URL の組み立てと ID トークンからの取り出しは `TASK-730`・`TASK-739`。
- OAuth 型・SAML の受け先の crate は名前が未決（`D-2026-12-03-20` の (5)(d)）で、この repo では作らない。
- 論点 A〜F（1/6 の 4 章）は未決。とくに A（`auth_time` の読み）と C（`prompt`・`max_age` の送り方）は〔提案〕のまま。
- 検査と作成の間の窓（5/6 の限界）と、複数インスタンスでの見え方（口の契約）が残る。
- 合格は〔仮想〕で、作成の数え役は本物の作成ではない。AI の監査・試験の合格を安全の確定と読まない（CG-2）。
- `PLG-39` は `split` の予定で、受け先が同じ強さで持つことを人が記録するまで今の要求値が有効（`D-2026-12-03-20` の (4)(c)(i)）。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5496。

### 判定（人が記入。AI は埋めない）

- 使い方の文書の扱い: 未記入
- 結果の扱い（`make test` の失敗を含む）: 未記入
- 残りの扱い: 未記入

## 追記: 検証済みの根拠の認証の時刻（#7170）

2026-12-28。上の 3/6 と 6/6 の「残り」は記録した時点の文で、書き換えない。対象は `PLG-39`（検討中のまま）。名前は仮称で人の確認待ち。公開 API は増やしていない。

- core: 根拠の型に `EvidenceAuthTime`（`Unknown`・`AtUnixMs`）を足した。`OidcEvidence::new` は ID トークンの `auth_time`（秒）を受ける。欠落・負・ミリ秒で表せない値は不明で、丸めない。OAuth 2.0 と SAML の根拠は欄を持たず不明。
- core: `VerifiedAuthTime` は、本番では照合の印（`EvidenceMatched`）から `from_matched` で取る形だけにした。`VerificationScope` と任意の数値を受ける `new` はなくし、試験だけの `for_test` にした。印が出るのは今は OIDC だけ。
- core: 時刻を持つ型の `Debug` は値を出さない。
- plugin-oidc: `iat`・`nbf` の段で、署名を検証したペイロードの `auth_time` を読み、`IssuedAtVerified` に持たせる。無ければ不明。あるのに整数でない値（文字列・小数・指数・真偽値・`null` など）・負・ミリ秒で表せない値は、ID トークンごと `Claim` で拒否する（〔提案〕）。
  - 理由: 任意の claim の `nbf` の扱いに揃えた。壊れた claim を黙って不明にするより受理が狭い。どちらでも再認証は通らない。
  - 影響: 小数の `auth_time` を返す IdP は、再認証でないログインも通らない。扱いは人の確認待ち。
- 足していないもの: 時刻の許容・丸め・期限・未来の判定（#7171。`D-2026-12-19-15` の (3)(a)）。

受け渡しは未結線: plugin-oidc の読んだ値を core の `OidcEvidence` に載せる trait はまだ無い（#7788 の受け入れ条件に足した）。このため「根拠に載せる」は、型と読み取りがそろった所までで、実行時の経路は無い。

わざと誤らせた実装（一時的。戻して `cmp` で一致を確認）:

| 誤り | 結果 |
| --- | --- |
| 欠落を 0 にする（core・plugin-oidc） | 試験が落ちた |
| 秒をミリ秒にしない・あふれを丸める（core） | 試験が落ちた |
| 範囲の検査を外す・型の誤りを 0 にする（plugin-oidc） | 試験が落ちた |
| 照合の外で `VerifiedAuthTime` を作る（構造体リテラル・`for_test`）、検証の段の外で `IssuedAtVerified` を作る | コンパイルできない |

上の型は crate の外に出ないので、`compile_fail` の doc テストは足していない（外からは理由を問わず失敗し、確かめにならない）。合格は〔モック〕の範囲で、`PLG-39` の充足や確定を意味しない（`ACPT-7`・CG-2）。

検査: `make lint`・`make check` の中身 16 種・`make secret-scan`・`make secret-expose` は終了コード 0。`cargo test`（core・plugin-oidc・minimal-host）は成功 4811・失敗 0。この後に足したのは、走査の語の一覧（`external_strength_scan.rs`）の 1 語とこの行だけで、その走査の試験は流し直して通った。
