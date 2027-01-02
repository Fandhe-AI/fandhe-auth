# TASK-429 DPoP の nonce の記録

Issue の各段がこの文書に節を足す。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`AGCR-25`・`AGCR-56`・`SECR-9` を満たしたとは扱わない。proof の受理を返す経路は 0 件のまま。

## 1/8 HMAC の構成（#1300）

根拠: `AGCR-25`・`AGCR-56`、利用者の決定 `D-2026-12-31-3` の (3)(c)(e)。

### 構成の選び（Claude の案で、利用者の決定ではない）

| 項目 | 選び |
| --- | --- |
| 口 | `NonceMacPort::mac_sha256`（非同期。失敗は `Missing`・`Unavailable`）。鍵の材料は本体に入れない |
| MAC の入力 | 用途の語 `fandhe-auth/dpop-nonce/v1`・`client_id`・区切りの番号（`i64` の big-endian）を、各々 `u32` の big-endian の長さを前に付けて連結 |
| 区切り | `now_ms` を区切りの長さで割った商（切り下げ）。長さは検査済みの型 `NonceStep`（`dpop/limits.rs`。仮称）で受け、0 以下と 60 秒超を拒否する（`DPOL-32`・設定の一覧の G5。上限の向きは未決で、厳しい側）。初期値 60 秒は利用者の決定 `D-2026-10-17-49` の (1) で、試験の中だけに置く。発行と検証に同じ長さを渡すのは呼ぶ側の義務（`DpopLimits` が 1 つだけ持つ） |
| 値の形 | MAC の 32 バイトのパディングなし base64url（43 文字） |
| 受け付ける区切り | 今と 1 つ前。未来は拒否。比較は `subtle` の定数時間 |
| 値の型 | `IssuedDpopNonce`。値は `SecretString` で持つ（`SECR-10`・`SECR-16`）。`Debug` は固定の文字列。秘密値の扱いから外すかは人の判断で、判断が無い間は厳しい側に倒す。出力で `expose()` を呼ぶ段（#1302）は、取り出しの一覧の行と本人の承認が要る |
| 不一致の返し方 | `verify_nonce` は一致だけを `Ok` にし、不一致は `NonceError::Mismatch`、計算できなければ `Unavailable` |
| 名前・置き場 | `dpop/nonce_mac.rs`・`dpop/nonce.rs`。仮称 |

検証の段（`verifier`）は 1 要求につき口を 1 回呼び、作れなければ拒否する。提示された値との比較は結線していない（#1302）。

### issue #1300 の受け入れ条件と試験（代替の口。〔モック〕の範囲）

| 条件 | 試験（`dpop/nonce_tests.rs`） |
| --- | --- |
| `client_id` と 60 秒の区切りの HMAC で、状態を持たない | `agcr_25_mac_input_is_length_prefixed`・`agcr_25_is_stateless_across_instances`・`agcr_25_rejects_other_client_key_and_altered_value` |
| 今と 1 つ前の区切りを受け付ける | `agcr_25_accepts_current_and_previous_step`・`agcr_25_rejects_other_steps`・`agcr_25_rejects_value_of_another_step_length` |
| 区切りの長さの検査（`DPOL-32`） | `agcr_25_step_out_of_range_is_rejected`・`agcr_25_smallest_step_at_the_minimum_time_fails_closed` |

### 走査の表

`crates/core/tests/free_text_judgement_scan.rs`（`HAPR-9`）の表に 2 行足した。外の型の表に `NonceMacPort`、
生の文字列の引数の表に `verify_nonce` の `presented`（`OPAQUE`）。分類は Claude の案で、検査の規則は変えていない。
追加の範囲は、この trait の名前と、この関数のこの引数の 2 行だけ。理由は、走査が未分類の型・引数を失敗にするため。
`presented` を専用の型で受ける形は、手元で試すと走査が型の表の行を求めた（R2c）。行は減らず、許可の単位が関数の引数から型に広がると読み、採っていない（Claude の読み）。

この 2 行を足すことは、利用者が 2027-01-01 に認めた（番号 320。緩める向き。
所在は https://github.com/Fandhe-AI/fandhe-auth/issues/1300#issuecomment-8272969982 ）。判断したのは利用者で、書いたのは Claude。
安全を確かめた、満たした、確定にするという記録ではない（`ACPT-7`）。

- 理由: この走査は、新しい型や引数が表に無いと必ず止まる検査で、2 行とも自由な文章で判定するものではない
- 代償: 同じ名前が別の場所にできると、見逃しうる
- 範囲: この 2 行だけ。検査の規則は変えない
- 見直しの契機（Claude の案）: 口か引数の名前・用途が変わったとき、nonce を本番へつなぐとき、2027-06-12 のどれか早いとき

### 鍵を使う口の表

`crates/core/tests/key_port_scan/table.rs`（`TASK-509` 5/8）は、表と実物が過不足なく一致することを求める。
無くなった `NonceKeyProvider` の行を外し、`NonceMacPort` の行を「計算を頼む」の群に置いた（1 行ずつの入れ替えで、行の数は変わらない。区分は案で人の確認待ち）。
DPoP の nonce の HMAC の鍵は口の実装の中にあり、本体へは出ない。本体は MAC の入力を渡し、32 バイトの結果を受ける。

### 残り

- 口の契約テストの拡充・保存面・`AVLB-28` の鍵との分離（#1301）
- 鍵が本体に入らないため（`D-2026-12-31-3`）、本体は鍵が空・未設定であることを確かめられない。拒否は口の実装の義務で、今の契約テストが見るのは
  欠けの返し方・同じ鍵・入力を読むことまで。空の鍵や鍵なしのハッシュで `Ok` を返す実装は見つからない（#1301）→ 2027-01-02 追記（#1301）: 空の鍵と鍵なしの SHA-256 は N4 で見つかる。見つからない形は 2/8 の「限界」
- proof の `nonce` の取り出し・`use_dpop_nonce`・`DPoP-Nonce`・D10（#1302）、負の試験（#1303）、要求し直しと開始の要求（#1304）
- 複数インスタンス・再起動（#1305）。インスタンスの時計のずれで、進んだ側の発行した値が遅れた側で拒否されうる
- DB への書き込み 0 件（#1306）、同じ `jti` の再使用（#1307）
- 区切りの長さを組込み先の設定（`AuthConfig`）から受ける結線と、設定の一覧の G5 の検査の向き（#1299）
- 本物の保管先での確かめは後になる（`D-2026-12-31-3`）

### 人の判定

| 項目 | 判定 | 判定した人 | 日付 |
| --- | --- | --- | --- |
| 構成の選び | | | |
| `IssuedDpopNonce` を秘密値として扱うか（今は型で包む） | | | |
| 走査の表の `presented` の分類（`OPAQUE`） | | | |

## 2/8 鍵の置き場と分離（#1301）

根拠: `SECR-9`・`AGCR-25`・`AVLB-28`、利用者の決定 `D-2026-12-31-3` の (3)(c)。
「鍵を保管先に置く」を「鍵を使う口の契約と契約テスト」に読み替えるのは Claude の案である（#1301 の追記）。`SECR-9` の要求は有効のままである。
足したのは口の doc の条件と試験だけで、本番の型・関数・依存は変えていない。

### issue #1301 の受け入れ条件と証拠（代替の口。〔モック〕の範囲）

| 条件 | 証拠 |
| --- | --- |
| 鍵が認証 DB と同じ保存面に置かれない | `NonceMacPort` の doc の義務。鍵の材料が本体に入らない口の形。保存面の走査（`crates/adapter-pg/tests/` の `key_separation_scan.rs`・`key_separation_pg.rs` の `sep-dpop-nonce`） |
| `AVLB-28` の 3 つの鍵と別に扱う | 専用の口（`key_port_scan` の表の行）と doc の義務。兼用の検知（N5）: `avlb_28_nonce_key_is_separate_from_other_uses`・`avlb_28_shared_nonce_key_is_detected`。N5 が比べるのは (a) の `sub`・`sid` の口と、(b) のユーザーコードを HMAC にする口（`LowEntropyMacPort`。保存の型 `UserCodeHmac` への結線は未決）だけ。(b) のデバイスの状態の鍵と (c) は口が無く未検査 |

鍵なしの計算の検知（N4）は `secr_9_unkeyed_nonce_mac_is_detected`（鍵なしの SHA-256・空の鍵・0 で埋めた鍵）と
`agcr_25_nonce_mac_port_passes_contract`。空の鍵と 0 で埋めた鍵は HMAC では同じ値なので、検知としては 1 つである。
別の鍵の口が別の MAC を返すことの検査（N6）も同じ 2 つの試験が持つ（固定の鍵の代役は N4 を通り、N6 で見つかる）。

### 実行した版・コマンド・結果（2027-01-02）

版は commit `d5cc601fd`。

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib dpop::port_contract_tests` | 11 件合格（終了コード 0） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test key_separation_scan` | 7 件合格（終了コード 0） |
| `make lint`・`make check`（コミット前の同じ内容の作業ツリー） | いずれも終了コード 0 |

N4・N5・N6 の比較を 1 つずつ一時的に無効にして 1 行目のコマンドを流すと、いずれも 10 件合格・1 件失敗（終了コード 101）だった。失敗した試験は
N4 と N6 が `secr_9_unkeyed_nonce_mac_is_detected`、N5 が `avlb_28_shared_nonce_key_is_detected` である（確かめの変更は戻し、コミットしていない）。

保存面の走査のうち `key_separation_pg`（PostgreSQL を使う試験）はこの段では流していない。その結果は `task-509-secret-store.md` の 8.2（commit `5238e00ac`）による。

### 限界

- 保存面の走査の nonce の鍵は DB に渡していない代役で、0 件は当然の結果である
- N4〜N6 は出力の比較による発見的な検査である。推測しやすい鍵、鍵つきだが HMAC でない計算、用途ごとに入力を変えて同じ鍵を使う実装は見つからない
- 鍵の一部だけを使う実装は見つからない
- `LowEntropyMacPort` の実装が用途ごとに鍵を分ける場合、一部の用途だけの兼用は見つからない（N5 は用途の語を渡さない）
- 合格は〔モック〕の範囲で、`AGCR-25`・`SECR-9`・`AVLB-28` を満たした証拠ではない（`ACPT-7`）

### 残り

- デバイスの状態の鍵と偽の credential ID の鍵には口が無く、N5 に含めていない。口ができた段（`TASK-415`・`TASK-553`）で足す
- 口は crate 内なので、組込み先はこの契約テストを流せない（`task-777-dpop-ports.md` の P14 と同じ論点。決めるのは人）
- 本物の保管先での確かめは後になる（#1301 の 2026-12-31 の追記。保管先の製品・取り出し方・入れ替えの実行は組込み先の担当）

### 人の判定

| 項目 | 判定 | 判定した人 | 日付 |
| --- | --- | --- | --- |
| 条件の読み替え（口の契約と契約テスト） | | | |
| N4〜N6 の検査の範囲 | | | |

## 3/8 nonce の無い proof の拒否（#1302）

根拠: `AGCR-25`（検査 D10）・`AGCR-27`・`AGCR-23`・`AGCR-56`、RFC 9449 の 8 章。

### 受け入れ条件と試験（代替の口。〔モック〕の範囲）

「誤りと `DPoP-Nonce` ヘッダが返る」は、本体が HTTP の応答を作らないため（`LIB-1`）、`error` の値・ヘッダ名・載せる値を型で返すことと読んだ（Claude の案）。

| 条件 | 試験（`dpop/d10_tests.rs` ほか） |
| --- | --- |
| nonce の無い proof は `use_dpop_nonce` | `agcr_25_proofs_without_nonce_are_rejected_100_times` |
| 次の nonce が組で返る | `agcr_25_returned_nonce_is_the_current_step_value` |
| 合わない値も同じ誤り | `agcr_25_wrong_nonce_is_rejected_with_a_new_one` |
| 今と 1 つ前の区切りは通る | `agcr_25_current_and_previous_step_nonce_pass_the_check` |
| 拒否で `jti` を消費しない | `agcr_23_nonce_rejection_does_not_consume_jti` |
| 口の失敗は拒否で nonce を返さない | `agcr_25_mac_failure_rejects_without_nonce_or_record` |
| 失敗応答の記録と文字集合（`AGCR-27`） | `failure_record`（D10 の 2 件）・`agcr_27_charset_check_flags_a_broken_nonce_header` |

- 掛ける場所はトークンエンドポイントだけ。順は D8・D9・D11（資源は D12・D13）→ D10 → D14。外す設定は無い
- 「無い」だけでなく「合わない」も拒否する（でたらめな値を受理しないため）
- 提示された `nonce` は `ProofClaims` が `SecretString` で持つ（`SECR-10`・`SECR-30`）。D10 の比較の直前に本番の `expose()` を 1 件足した（`dpop/verifier.rs` の `check_with_ports`。一覧の行も追加）。この行は**未承認**（下の表）
- 発行する側は本体が `IssuedDpopNonce` を返し、値の取り出しは組込み先が行う。口の呼び出しは 1 要求で最大 3 回（合わない nonce のとき）。通信を伴う実装は、試行の制限と打ち切り時間を前提にする

### 実行した版・コマンド・結果（2027-01-02）

版は commit `812994ac4`。

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib dpop::` | 325 件合格（終了コード 0） |
| `make lint`・`make check`・`make build` | いずれも終了コード 0（版は 1 つ前の commit `f5f684706`） |

commit `5ade1875d`（D10 の比較を検証の段の中へ移した。振る舞いは変えていない）で流し直した結果: `cargo test -p fandhe-auth-core --locked` は 4902 件合格、`cargo clippy`（core・全 target・全 feature・`-D warnings`）と `cargo fmt --check` は終了コード 0。
`make test` は 1 回の実行では完走していない（commit `f5f684706` で 1700 秒の時間切れ。残りの crate は分けて流して合格）。

確かめの変更（戻し、コミットしていない）はいずれも `d10_tests` が失敗した（終了コード 101）: (a) D10 の分岐を外す、(b) 不一致を一致として扱う、(c) D14 の記録を D10 の前に置く。

提示された `nonce` と試験の記録の値を `SecretString` に改めた後（この追記を含む commit の内容）の結果: `cargo test -p fandhe-auth-core --locked` は 4902 件合格、`cargo clippy`（core・全 target・全 feature・`-D warnings`）・`make lint`・`make check`・`make build` は終了コード 0。`make test` は流していない。

### 組込み先への申し送り（RFC 9449 の 8 章・8.2）

`/token` は HTTP 400 で返し、`DPoP-Nonce` は 1 個だけ付け、応答をキャッシュさせない（例: `no-store`）。ブラウザの client には `Access-Control-Expose-Headers` に `DPoP-Nonce` が要る。

### 残り

- 負の試験（#1303）、要求し直しと開始の要求（#1304）、複数インスタンス（#1305）、DB への書き込み（#1306）、`jti` の再使用（#1307）
- 成功の応答で次の nonce を渡すこと（未着手。要否は未定）
- 走査の表の `verify_nonce` の行の見直しの契機「nonce を本番へつなぐとき」は、`mod dpop` が本番の入口に未接続のため当たらないと読む（Claude の読み）

### 取り出しの一覧の変更（承認は未取得）

様式は `task-515-expose-paths.md` の 4/4。承認の欄は人だけが書く。

| 欄 | 内容 |
|---|---|
| 基準と対象のコミット | 基準は `81d62b991`。対象は `e81787747`（一覧の行と `expose()` を足したコミット）。main の取り込みで一覧の行が変わったら取り直す |
| 変わる行 | `crates/core/src/dpop/verifier.rs`・`impl<C, R, N, P> DpopPorts<C, R, N, P> / fn check_with_ports`・`expose`・0 → 1 |
| 区分 | 追加 |
| 用途 | 照合 |
| 取り出しが要る理由 | 照合の口 `verify_nonce` が `&str` を受け、この引数は走査の表（`HAPR-9`）で認められた行（番号 320）のまま変えないため |
| 取り出した値の行き先 | 比較だけ。拒否の型は値を運ばない（`failure_record`・`agcr_25_claim_extraction_of_nonce`） |
| `make secret-expose` の結果 | 終了コード 0・呼び出しの総数 232 |

| 欄 | 記入 |
|---|---|
| 判定 | |
| 承認した人の役割 | |
| 指名の根拠 | |
| 承認日（UTC） | |
| 承認したコミット | |
| 記録の参照 | |
| AI・自動処理による承認 | |

### 人の判定

| 項目 | 判定 | 判定した人 | 日付 |
| --- | --- | --- | --- |
| 「返る」の読み | | | |
| Figure 2 の扱い | | | |
| D10 の固定の語と型の名前 | | | |
| 資源で nonce を求めるか（P11） | | | |
