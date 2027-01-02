# TASK-509 秘密の保管: 本体が求める条件と、鍵を使う口の一覧

`TASK-509`（#2536。`SECR-9`）の記録。1/8（#2537）で作った。以降の段は、このファイルに節を足す（30 KB を超えるなら主題で分ける）。

## 1. 位置づけ

- 整理であって、決定でも、確かめた結果でもない。`SECR-9` は検討中のままで、要求は有効である。この記録は `SECR-9` を満たした・確定にした記録でも、規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）でもない（`ACPT-7`）。
- 読んだ spec は commit `53444cc`。repo の pin は `4f27db3` で、`D-2026-12-31-3` を含まない。`04-behavior/secret-handling.md` は両者で差が無い。pin はこの段では上げない。spec の本文は写さず ID で引く。
- 口と issue の状態は 2026-12-31、base の commit `55e78ac6f` の時点。
- 利用者の決定は `D-2026-12-31-3` の (3)(c)（`TASK-509` を本体が求める条件と検査だけに絞る。緩める向き）。この段を「条件の整理」と読むのは同 (4)(c) の記録者の読みで、口の一覧もこの段で整理するのは #2537 の追記（Claude の案）である。

## 2. 決まっていること・いないこと

| 項目 | 状態 | 根拠 |
| --- | --- | --- |
| 秘密の保管庫に置く方針 | 決定 | `D-2026-10-17-46` の (3) |
| 配備先と監視の道具 | 決定。保管先の製品と構成は含まない | `D-2026-12-22-10` の (3)(e) |
| 鍵そのものを返す汎用の口は作らず、用途ごとに処理を頼む口に分ける | 決定 | `D-2026-12-19-6` の (3)(a) |
| `sub`・`sid` は保存した値を使い、鍵は新しい組の導出にだけ使う | 決定 | `D-2026-10-23-5`・`AUDB-72` |
| 製品選び・取得・入れ替えの実行は組込み先の担当 | 決定 | `D-2026-12-31-3` の (3)(c) |
| DPoP の nonce の口を「計算を頼む」形に変える | 決定（コードは未変更。#1300）。返すのは HMAC の結果だけとするのは、同 (4)(e) の案 | `D-2026-12-31-3` の (3)(e) |
| 保管先の製品・取得の経路・更新の手順の具体 | 本体の側の決定は無い。#159・#160・#162 は not planned で閉じた。#2538・#2539（この TASK の 2/8・3/8）も同じ | #157 の追記 |

代償は、本物の保管先での確かめが後になることである（`D-2026-12-31-3` の (3)(c)）。

## 3. 組込み先に求める条件

`SECR-9` の 2026-10-30 の追記が挙げる 3 条件。本体の検査が通っても、右の列は確かめたことにならない。

| 条件 | 本体で確かめられる範囲（予定） | 組込み先に残る範囲 | 段 |
| --- | --- | --- | --- |
| C-1 KEK・HMAC 鍵（K1〜K5。DPoP の nonce の鍵を含む）が認証 DB と同じ保存面に入らない | 参照実装のダンプの走査、同じ面に置く変異の検知、口の契約の文 | 本物の保管先と DB の分離 | #2540 |
| C-2 合成の試行の passkey の鍵を読める主体は試行の仕組みだけ | 本体に読む口が無いことの検査、走査の登録簿への追加 | 本物の主体・権限の確認 | #2541 |
| C-3 `sub`・`sid` を導く鍵の回転で既存の組が変わらない（変化 0 件、導出し直した件数 0 件。鍵は新しい組の導出にだけ使う。喪失も同じ。`D-2026-10-23-5`・`CLM-41`） | `PairwiseIdStore` と導出の部品を使う試験。`obtain_*` は候補を受けて保存済みの値を返すので、値の一致だけでは導出し直しを見つけられない。導出の口の呼び出しも数える | 鍵の入れ替えの実行。通しの試験は `TASK-709` | #2542 |

左の列の合格も、分離の証明ではない。今の KEK・HMAC 鍵は代役で DB に渡す経路が無く、走査の 0 件は当然の結果になる（`t510-db-backup-scan-stages.md`）。示せるのは、漏れれば検知できることまで。K7 は口も鍵を作る経路も無いので、「読む口が無い」検査は今は必ず通る。

3 条件は `SECR-9` の期待の全部ではない。分けて書くことは期待を狭めない（2026-12-03 の追記）。合成の試行の鍵が認証 DB・ログ・監査・バックアップに入らないこと（走査の対象）、`OCL-44` の受け入れ試験の本人の分離、人が行う試験なども `SECR-9` にある（`task-18-secret-store.md` の 1/6-2 の D4・D5、1/6-5）。

ほかの行が鍵に別に求める条件（3 条件には含めない）: 全インスタンスで共有（`AVLB-28`・`AGCR-25`）、鍵が無いときは拒否（`CLM-11`・`CLM-15`・`AGCR-56`）、値を出さない（`SECR-23`）。

## 4. 本体が鍵を使う口の一覧

K 番号は `task-18-secret-store.md` の 1/6-1。場所は `crates/` から。「公開」でない口（`pub(crate)`）は、組込み先がまだ実装できない。

### 4.1 `SECR-9` の対象（K1〜K7）

| 対象 | 口（場所） | 形・公開 | 契約のコメントにある条件 | 契約のコメントに無い点 |
| --- | --- | --- | --- | --- |
| K1 KEK | 見当たらない | — | — | 口と条件（`SECR-5`・`SECR-6`） |
| K2 `sub` の導出 | `SubMacPort`（`core/src/access_claims/sub.rs`） | 計算を頼む・非公開 | 全インスタンスで共有、鍵が無ければ `Err`、ログに出さない | 認証 DB と同じ保存面に置かないこと |
| K2 `sid` の導出 | `SidMacPort`（`core/src/access_claims/sid.rs`） | 計算を頼む・非公開 | 同上。鍵の材料は口の中 | 同上 |
| K3 デバイスの照合 | 見当たらない | — | — | 口と条件（`AVLB-28` (b)） |
| K4 ユーザーコード・確認コード | `LowEntropyMacPort`（`core/src/low_entropy_hmac.rs`。用途の `UserCode`・`Confirmation`） | 計算を頼む・非公開 | 保管先から得る、同じ保存面に置かない、共有、鍵が無ければ `Err`（代わりの鍵・鍵なしのハッシュは不可）、ログに出さない | — |
| K5 DPoP の nonce | `NonceKeyProvider`（`core/src/dpop/nonce_key.rs`） | **鍵を渡す**・非公開 | 全インスタンスで同じ鍵、鍵が無ければ `Err`、ログに出さない | 同じ保存面に置かないこと（module の doc は `SECR-9` の保管先にあるとだけ書く） |
| K6 DB のパスワード | 見当たらない（`SecretProvider` は接続の秘密の口） | — | — | 口と条件（`SECR-6`・`SECR-24`） |
| K7 合成の試行の passkey の鍵 | 見当たらない | — | — | 口と、読める主体の条件 |

K4 には、計算の結果だけを受ける公開の口もある（`UserCodeHmac`・`DeviceRequestStore::insert_unique_user_code`。`core/src/db_contract/device_request.rs`）。組込み先は `LowEntropyMacPort` を通さずに計算した値を保存でき、この口のコメントに鍵の置き場の条件は無い。#2540 の「口の契約の文」の対象に含める。

### 4.2 分母の外（保管先が関係する口）

| 対象 | 口（場所） | 形・公開 | 契約のコメントの要点 |
| --- | --- | --- | --- |
| メール・SMS のログイン用コード、復旧の確認コード（`AMTH-9`・`LIFE-63`） | `LowEntropyMacPort`（用途の `DeliveredLoginCode`・`RecoveryConfirmationCode`） | 計算を頼む・非公開 | K4 の行と同じ |
| 外部ログインの進行中の状態（`AUDB-73`） | `FlowCipherPort`（`core/src/external_login/flow_seal.rs`） | 計算を頼む・非公開 | 用途専用、DB・バックアップに置かない、入れ替えの順と猶予、ログに出さない |
| RP の開始した値 | `PendingSealPort`（`client/src/pending_port.rs`） | 計算を頼む・公開 | 同種の義務 |
| 署名鍵（`SECR-5`） | `Es256SignPort`（`core/src/es256_sign.rs`）・`Rs256SignPort`（`core/src/rs256_sign.rs`） | 計算を頼む・非公開 | 鍵の材料は実装が持ち core に渡さない |
| 接続の client secret（`HOST-3`） | `SecretProvider`（`core/src/secret_provider.rs`） | **秘密の値を渡す**・公開 | 当該の接続の秘密だけを返す。鍵の材料の口ではない |

偽の credential ID を作る鍵（`AVLB-28` (c)）、TOTP の秘密を暗号化する鍵（`AMTH-6`）、台帳・監査の保存先の資格情報（`ORST-2`）の口は見当たらない。

### 4.3 除いた口（秘密の鍵を持つ契約が無い）

- `StateKeyPort`・`BrowserBindingPort`・`NonceDigestPort`: 不可逆な保存形を作る口。契約に秘密の鍵は書かれていない（`NonceDigestPort` は鍵なしの SHA-256）。
- `SigningKeyStore`: DB の契約。引数は kid と方式で、鍵の材料を扱わない。
- `SigningKeyRingPort`（`core/src/signing_key_management/store.rs`。非公開。#1185 で追加）: 署名鍵の保存の口。受け渡すのは公開鍵・`kid`・状態とその時刻・鍵の参照で、秘密の材料は通らない。

## 5. 一覧の作り方

```bash
git grep -nE '^\s*(pub(\([a-z ]+\))? )?trait [A-Za-z0-9_]+' -- crates/core/src crates/client/src crates/plugin-oidc/src crates/secret/src
git grep -lE 'SECR-9([^0-9]|$)|AVLB-28' -- 'crates/*/src/*.rs'
```

- 1 本目は 125 件（試験の中の trait を含む）。名前と契約のコメントから、鍵・秘密に関わるものを選んだ。試験の道具・stub・`db-tests`・参照のアダプタの crate は除いた。
- 2 本目は 5 ファイル（`access_claims/sid.rs`・`access_claims/sub.rs`・`delivered_code.rs`・`dpop/nonce_key.rs`・`low_entropy_hmac.rs`）。
- 名前と語で探した結果で、「見当たらない」は口が無いことの証明ではない。
- trait だけを探し、秘密値を引数に取る関数は探していない。見つけた例は `exchange_code`（`plugin-oidc/src/token_exchange.rs`。公開。接続の client secret を受け、`OutboundHttp` の要求に載せる）。
- RP がクライアント認証に使う鍵・secret（方式は `OCL-18`）を受ける口も見当たらない（`client` の `RefreshRequestPort`・`RefreshRevocationPort` は引数が refresh だけで、契約に鍵・secret の置き場の記載が無い）。

## 6. 後の段への引き継ぎ（Claude の案）

- #2540: `SubMacPort`・`SidMacPort`・`NonceKeyProvider` の契約に、保存面の条件が無い。`NonceKeyProvider` は形が変わる予定（#1300）なので、検査を今の形に依存させない。
- #2541: 走査の登録簿（`it-harness/src/scan_registry.rs`）に `SyntheticPasskeyKey` の種類はあるが、運用の流れでは登録していない（`t510-db-backup-scan-stages.md`）。

## 7. 利用者が確認すること（未決）

| # | 内容 | 関係する ID | 影響する段 |
| --- | --- | --- | --- |
| Q1 | 分母の外の秘密（4.2 と、口が無い 3 つ）に同じ条件を掛けるか | `SECR-9`・`AVLB-28` (c)・`AMTH-6`・`ORST-2` | #2540・#2541 |
| Q2 | K2 の鍵は 1 本か 2 本か。K3 と `AVLB-28` (b) の鍵の対応。`LowEntropyMacPort` の用途ごとに鍵を分けるか | `AVLB-28`・`CLM-41` | #2540・#2542 |
| Q3 | `AVLB-28` の前提（鍵を DB か共有の秘密に置く）と `SECR-9`（認証 DB と同じ保存面に置かない）の読み合わせ | `AVLB-28`・`SECR-9` | #2540 |
| Q4 | 鍵の材料の口の名前・引数・用途の一覧（nonce の口の形には答えが出た） | `D-2026-12-19-6` の (5)(a) | #1300 ほか |
| Q5 | K1・K3・K6・K7 の口を本体に置くか、文書の条件だけにするか | `SECR-9` | #2540・#2541 |
| Q6 | C-2 の主体の確認を、本体の検査でどこまで行うか | `SECR-9`・`OCL-44` | #2541 |
| Q7 | #2541・#2543・#2544 には 2026-12-31 の追記が無い。今の文のまま読むか | `D-2026-12-31-3` の (3)(c) | #2541・#2543・#2544 |
| Q8 | `SECR-9` の受け先の行を人が確かめた記録が無い（今の行の要求が有効） | `D-2026-12-03-20` の (4)(c)(i) | TASK の完了 |
| Q9 | #161（`TASK-18` の 4/6。open）も「条件と口の一覧の文書」に読み替えられている。この記録の参照で足りるか | `D-2026-12-31-3` の (4)(c) | #161・#157 |

決めるのは利用者である。

2026-12-31 追記（#1183）: 署名鍵の生成の口 `SigningKeyGeneratePort`（crate 内・仮称。公開鍵の成分と鍵の参照だけを返す）を足した。4.2 の表は書き換えていない。

## 8. 保存面の分離の検査（4/8。#2540）

`SECR-9` は検討中のままで、要求は有効である。この節は `SECR-9` を満たした・確定にした記録でも、規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）でもない（`ACPT-7`）。

### 8.1 対象と合格の条件

| 用途 | 段の名前 | 値 |
| --- | --- | --- |
| KEK | `sep-kek` | 代役 |
| `sub` の導出 | `sep-sub-mac` | 代役 |
| `sid` の導出 | `sep-sid-mac` | 代役 |
| デバイスの照合 | `sep-device-match` | 代役 |
| ユーザーコード | `sep-user-code` | 発行の流れ（`run_all`）で MAC の計算に使った鍵 |
| 確認コード | `sep-confirmation-code` | 代役 |
| 届けるログイン用コード | `sep-delivered-login-code` | 代役 |
| 復旧の確認コード | `sep-recovery-confirmation` | 代役 |
| DPoP の nonce | `sep-dpop-nonce` | 代役 |

- 代役は 32 バイトの乱数で、DB に渡していない。
- 確かめた面: 参照実装の認証 DB（8.3 の範囲の schema を入れたもの）のダンプ、論理バックアップのテキスト、復元後の DB のダンプ。
- 走査は 2 通り: テキスト全体と、`COPY` の列の値（`bytea` は復号する）。
- 合格: 両方で対照が通り、全バイトを読み、検査不能 0、どの形でも一致 0 件。用途の段が 1 つでも欠ければ検査不能になる。
- 変異（試験の中に常設）: 同じ DB の表 `key_separation_mutant` に、9 用途の鍵を `bytea`（生）と `text`（base64）で入れる。3 つの出力の全てで、テキスト全体は `Hex`・`Base64`、列の値は `Raw`・`Base64` の形で、用途ごとに検知されることを求める。

### 8.2 流した結果（2026-12-31。commit `a35f850f9` の時点）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --locked --test key_separation_scan` | 7 件合格 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test key_separation_pg -- --ignored --nocapture`（debug） | 1 件合格。変異の前は 3 つの出力とも分離、変異の後は 3 つとも 9 用途を検知 |
| `cargo test -p fandhe-auth-adapter-pg --locked --release --test ops_registry_pg -- --ignored`（移した部品の確認） | 2 件合格 |
| `make lint`・`make build`・`make test`・`make ops-impl`・`make secret-scan`（`secret-scan` は記録を足す前） | いずれも終了コード 0 |
| `make check`（core の doc と記録を足した後） | 終了コード 0 |

検出力の確認として、手元で次の 2 つを一時的に入れて失敗することを確かめ、戻した（コミット前の作業ツリーで行った）。

- 走査の期待する段から用途を 1 つ外すと、`a_missing_key_use_is_never_a_pass` が落ちる。
- 変異の表を 1 回目の走査の前に入れると、`key_separation_pg` が「分離していない」で落ちる。

2027-01-01 に、試験のコードの直しと main の取り込みを含む commit `5238e00ac` で流し直した（上の表は書き換えない）。

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --locked --test key_separation_pg -- --ignored --nocapture`（debug） | 1 件合格（終了コード 0） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test key_separation_scan` | 7 件合格（終了コード 0） |

### 8.3 限界

- 代役は DB に渡していないので、0 件は当然の結果である。示せるのは、置けば検知できることまで。
- ユーザーコードの鍵も、store に渡るのは HMAC の結果だけで鍵が DB に届く経路が無いので、この鍵の 0 件も当然の結果である。
- 走査した DB に入れた schema は、`storage_dump::install_schemas` の 6 つ（session・token〔revocation を含む〕・auth_code・invitation〔credentials・principals などの表を含む〕・device_request・recovery_code）と signing_key・audit・pairwise_id だけである。principal_handles・issuance・pending_authz・recovery_flow・webauthn_state・flow_state・tombstone_ledger の表と、ledger_application の表の大半（ledger_applied_records・connection_ledger_states・signing_key_ledger_states）は含まない。signing_key・audit・pairwise_id は表だけで、行は 0 件である（それらの store の書き込みは走査していない）。
- KEK で包んだ形・ハッシュ・暗号化・圧縮の形は見つけない。「包んだ形でも置かない」は契約の文だけで、試験では確かめていない。
- 鍵を複数の列・行に分けた形、一部だけの形、`text` の列の二重の符号化、区切り入りの 16 進は見つけない。
- DB 単位の設定とロールの DB 別設定、DB 自体のコメント、WAL・死んだ行などの物理的な残りも見ない（`t510-db-backup-scan-stages.md` の 1/8 の「含まれないもの」と同じ）。
- custom 形式のバックアップの本体、クラスタ共通の情報、途中で取ったバックアップは対象外である。
- Docker の試験は CI で流れない（`TASK-6`）。
- 本物の保管先と、鍵を読める主体は確かめていない（組込み先の担当と #2541）。
- `sub`・`sid`・nonce などの本体の口を通した確認ではない。
- 用途の一覧は手で保つ。`LowEntropyKind` などに用途が増えても、この試験は欠けを検知しない。足すときは `KeyUse::ALL` と 8.1 の表も直す。
- この節の内容は、人の確認を受けていない。

### 8.4 仮に置いた読み

根拠は #2540 の 2026-12-31 の追記（推奨で進めた分。最後に利用者が確認する）。

| 7 章の問い | この段で仮に置いた読み |
| --- | --- |
| Q1 | 対象は 8.1 の 9 用途。4.2 のうち `LowEntropyMacPort` の 2 用途（届けるログイン用コード・復旧の確認コード）は足す。4.2 のほかと、口が見当たらない 3 つ（`AVLB-28` (c)・`AMTH-6`・`ORST-2`）は足さない。署名鍵は扱わない |
| 同じ保存面 | 本体の検査では、認証 DB 1 つの全体・その論理バックアップ・復元後の DB とする。`sub`・`sid` の口の doc の括弧書きもこの読みで、ほかの面に置いてよいという意味ではない（`SECR-9` の行の文ではない） |
| Q2 | 登録は用途ごとに分ける。`sub` と `sid` の鍵は 1 本でも 2 本でもよい（試験は 2 本） |
| Q3 | 認証 DB と別の場所に置き、全インスタンスで共有する。場所は組込み先が選ぶ |
| Q5 | KEK・デバイスの照合の鍵の口は作らず、試験用の値を登録簿に入れて走査する |
| Q3（包んだ形） | 鍵は KEK で包んだ形でも認証 DB と同じ保存面に置かない（契約の文だけ。`SECR-9` の行の文ではない） |
| Q2（兼用） | 鍵をほかの用途の鍵と兼ねない（`sub` と `sid` の間は同じでもよい。`sub`・`sid` の口の doc。`SECR-9` の行の文ではない） |

4.1 の表の「契約のコメントに無い点」のうち、`sub`・`sid` の口と、K4 の公開の口（`UserCodeHmac`・`insert_unique_user_code`）の置き場の条件は、この段で doc に書いた。nonce の口の文は #1300・#1301 に残る。

2027-01-02 追記（#1301）: nonce の口の置き場の条件も doc に書いた。

## 9. 読める主体と走査の検査（5/8。#2541）

`SECR-9` は検討中のままで、要求は有効である。この節は `SECR-9` を満たした・確定にした記録でも、規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）でもない（`ACPT-7`）。区分・規則の ID・語の一覧は Claude の案で、人の確認を受けていない。

**本物の主体と権限の確認は未実施である**（組込み先の担当）。#2541 の受け入れ条件 1（鍵を読める主体が試行の仕組みだけ）は、本体に読む口が無いことまでしか確かめていない。印を付けるか・issue を閉じるかは利用者が決める。

### 9.1 鍵の口の表（`crates/core/tests/key_port_scan/`。Docker 不要）

- 範囲: `core`・`client`・`db-tests`・`plugin-oidc`・`secret`・`backend` の `src`（`#[cfg(test)]` を除く）。K1 だけは `db-tests` を除く（契約テストの部品で、試験環境の trait が当たるため）。
- K1: 名前・メソッド名・戻り値の型に鍵の語がある trait は、`table.rs` の表（20 件。#1185 の `SigningKeyRingPort` を足す前は 19 件）と過不足なく一致する。語は `main.rs` の `KEY_WORDS`。
- K2: 本番の関数・型・trait・定数の宣言名で、passkey(s) か authenticator(s) の語と、key(s)・private・secret(s) の語の両方を持つものは 0 件。
- 表の区分は、計算を頼む・秘密の値を渡す・DB の契約と語だけが当たる口。**K7 を読む・作る・使う行は無い。**
- 4.1・4.2 の表との差: 4.3 で除いた `SigningKeyStore`・`SigningKeyRingPort`・`StateKeyPort` と、`ApiKeyStore`・`CredentialStore`・`EnrollmentStore`・`IdentityLinkStore`・`PluginBeginPort`・`SessionLogoutStore` は、語に当たるので表に載る。K7 の有無の判定は変わらない。

### 9.2 K7 の走査（`crates/adapter-pg`）

| 対象 | 内容 |
| --- | --- |
| 値 | 実行時に作る P-256 の鍵 1 本。PKCS#8 の全文（段 `syn-passkey-pkcs8`）と秘密のスカラー（段 `syn-passkey-scalar`）。種類は `SyntheticPasskeyKey` |
| 面 | 認証 DB のダンプ・論理バックアップのテキスト・復元後のダンプ（テキスト全体と列の値）、DB コンテナのログ、監査の表の行 |
| 合格 | 対照が通り、全バイトを読み、検査不能 0、どの形でも一致 0 件。段が 1 つでも欠けるか面が空なら合格にしない |
| 変異（常設） | DB の表に `bytea` と base64 の文字列で置く。監査のクライアント ID の欄に鍵のバイト列を入れて追記する。型の変換が失敗する固定の文に base64 と 16 進をバインドで渡し、DB の誤りのログに出す。それぞれ検知を求める |

- `TASK-510` の運用の流れの登録簿（`run_operations`）には K7 を足していない。走査はこの専用の試験にある。
- ログの面を DB コンテナのログにしたのは、本体の本番の `src` にログの出力の口の呼び出しが見つからなかったため。

### 9.3 流した結果（2027-01-01。commit `6e38704ab` の時点）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --test key_port_scan` | 6 件合格（走査 302 ファイル・trait 84 件・表 18 件） |
| `cargo test -p fandhe-auth-core --locked --test attempt_gate_scan` | 36 件合格（部品の移動の前後で同じ件数） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test synthetic_passkey_scan` | 3 件合格 |
| 同 `--test synthetic_passkey_pg -- --ignored --nocapture`（debug） | 1 件合格。変異の前は 5 つの面とも一致 0、変異の後は 5 つとも検知 |
| 同 `--test key_separation_pg --test audit_scan_pg --test secret_scan_surfaces_pg --test session_own_revoke_pg -- --ignored`（移した部品の確認） | 11 件合格 |
| 同 `--release --test ops_registry_pg -- --ignored` | 2 件合格 |
| `make lint`・`make build`・`make check`・`make secret-scan`・`make ops-impl`（`check`・`secret-scan` はこの節を足した後にも流した） | 終了コード 0 |
| `make test-ci-1`・`make test-ci-2`（`make test` は 10 分の上限に掛かったので 2 組に分けた） | 終了コード 0（組 1 は 8105 件、組 2 は 371 件。失敗 0） |

2027-01-01 追記（Review の指摘の修正後。この追記と変更は commit `2499a6202`。上の表は記録した時点のもの）: K2 の語に `secrets`・`authenticators` を足し、K2 の対象に `db-tests` を含めた。`key_port_scan` は 8 件合格（K1 は 302 ファイル・trait 84 件・表 18 件、K2 は 477 ファイル）。

2027-01-01 追記（Review の指摘の修正後。この追記と変更は commit `bb2a7fc6a`）: K1 の語（`KEY_WORDS`）に `passkeys`・`authenticator`・`authenticators` を足した。`key_port_scan` は 8 件合格で、件数は上の追記と同じ（足した語で表に載る口は増えていない）。

2027-01-01 追記（PR の指摘の修正後）: K1 の語（`KEY_WORDS`）に `private`・`pkcs8`・`pem` を足し、対照に `fn load_private` を 1 つ足した。`key_port_scan` は 8 件合格（K1 は 303 ファイル・trait 84 件・表 18 件、K2 は 478 ファイル。`main` を取り込んだ後のコードで流した）。

検出力の確認（手元で一時的に入れて失敗を確かめ、戻した）:

- `core` の本番のソースに鍵の語を持つ trait を 1 つ足すと、`key_port_scan` が K1 で落ちる。
- `synthetic_passkey_pg` で、鍵を置いた表を 1 回目の走査の前に作ると「db dump: not separated」、鍵を入れた監査の行を前に足すと「log or audit: not separated」で落ちる。

### 9.4 限界と仮に置いた読み

- 本体に K7 の口も作る経路も無く、鍵は DB にも渡していないので、口 0 件と一致 0 件は今は当然の結果である。示せるのは、足されれば・漏れれば分かることまで。
- 口の走査で見えないもの: 鍵の語を含まない名前で `Vec<u8>` などを返す口、引数の型だけに鍵が出る口、固有の関数（K2 に当たらないもの）、trait でない口（関数ポインタ・クロージャ）、マクロが作る項目、`db-tests` の trait（K1 だけ。K2 は見る）・試験専用の crate。
- 表が固定するのは、ファイル・trait の名前・メソッド名だけである。表に載っている口の引数・戻り値の型が変わっても落ちない（例: DB の契約の戻り値に鍵の材料が加わる形）。署名の変更はレビューで見る。
- K2 は構造体の欄と列挙子の名前を見ない（例: `passkey_private_key` という欄は検出しない）。
- 走査で見つけないもの: 包んだ形・ハッシュ・暗号化・圧縮の形、鍵を分けた形・一部だけの形。
- ログは使い捨ての DB コンテナのログだけで、組込み先のアプリのログ・前段のログは見ない。束縛値は開発の構成の `log_parameter_max_length=0` で出ないため、変異は誤りの文言で出している。
- DB に入れた schema の組と、物理的な残りの限界は 8.3 と同じ。行数は 8.3 と違い、監査の表にはこの章の試験が行を追記して走査している（変異の前は確認用の 1 行、変異では鍵を入れた行。9.2）。`signing_key`・`pairwise_id` は表だけで、行は 0 件である。
- Docker の試験は CI で流れない（`TASK-6`）。`key_port_scan`・`synthetic_passkey_scan` は `make test` で流れる。
- 仮に置いた読みの根拠は、#2541 の 2026-12-31 の追記（推奨で進めた分。番号 327〜329。個別の答えではなく、最後に利用者が確認する）である。利用者の決定は `D-2026-12-31-3` の (3)(c)（本体が求める条件と検査だけに絞る。緩める向き）だけで、#2541 をその範囲で読むのは #2536 の追記の Claude の案である。7 章の Q7 は記録した時点の文で、追記はその後に付いた。
- 7 章の Q5（K7）は「本体に口を置かず、試験用の鍵を登録簿に入れて走査する」、Q6 は「本体に読む口が無いことまで」と仮に読んだ。決めるのは利用者である。

2027-01-01 追記（#1300）: 4.1 の K5 の口は、計算を頼む形の `NonceMacPort`（`core/src/dpop/nonce_mac.rs`。非公開）に替わった。5 章・6 章の `nonce_key.rs`・`NonceKeyProvider` も同じ。上の文は記録した時点のもので、書き換えない（`docs/records/task-429-dpop-nonce.md`）。

## 10. 鍵の入れ替えと喪失（6/8。#2542）

3 章の C-3 の部品の段の試験を置いた。条件・試験・結果・限界は `task-509-key-rotation.md`。`SECR-9` は検討中のままで、満たしたとは書かない（`ACPT-7`）。

## 11. 人が行う試験の手順の下書き（7/8。#2543）

表は `task-509-human-steps.md`。`SECR-9` は検討中のままで、満たしたとは書かない（`ACPT-7`）。実施は未実施。

## 12. 利用者による確認の欄（8/8。#2544）

欄は `task-509-confirmation.md`。判定は未記入。`SECR-9` は検討中のままで、満たしたとは書かない（`ACPT-7`）。
