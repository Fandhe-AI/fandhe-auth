# TASK-370 下流の検証部（REQ-16 の固定した版）の記録

`SIGN-49`・`SIGN-50` を扱う `TASK-370`（親 #1218）の記録の置き場。段ごとの節を各 issue が追記する。関連は `SIGN-48`・`OCL-54`・`DPOL-18`・`DPOL-21`。
この文書は設計の整理で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。文書があることを `SIGN-48`・`SIGN-49`・`SIGN-50` を満たしたことと読まない（未評価。`CG-2`）。
規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）にも、`LIB-15` の判定の記録にも当たらない。
spec の本文・他所有者（`fandhe-backend`）の値と本文は写さず、ID・版・tag で引く。
基準: spec の pin は `503b0ee`（読んだ checkout は `9d9f12c` で、`TASK-370` の節と `SIGN-48`〜`SIGN-50` の行は同一）、実装の base は origin/main の `cbda6d1c`。

## 1/8 REQ-16 0.5.0 を試験する前提と差分調査の手順（#1219）

### 1. 目的と範囲

- `SIGN-49` の 2026-10-27 の追記（`D-2026-10-27-2`）の (1)(3) を引く。検証部は `REQ-16`（`fandhe-backend-plugin-jwt`）0.5.0 の固定した版を使う形が第一の候補で、自前の薄い検証部は `SIGN-48` の試験が 0.5.0 に通らない区分を包む・補う場合に限る。0.5.0 が `iss`・`aud`・`typ` の取り違えなどを拒否するかは未確認で、確かめ済みなのは `exp == now` の拒否だけ（`SIGN-17`・`TASK-353`）。
- `SIGN-49` の 2026-12-12 の追記（`D-2026-12-12-13`）により、関数を直接呼ぶ経路のほかに、固定した版のゲートを通す経路と検証済みトークンのキャッシュを通す経路にも `SIGN-48` の全区分を流す。
- この段は、0.5.0 に `SIGN-48` の試験を流して薄い検証部との区分ごとの差を調べる「前提」と「手順」の記録だけを作る。試験は実行せず、依存（`Cargo.toml`・`Cargo.lock`）・コードも変えない。
- 差分の調査の結果は、薄い検証部が包む・補う区分を人が決める材料になる。差し替えの手順（`docs/records/task-672-thin-verifier.md` の 6/6）はこの調査の後に置かれるもので、写さず引くだけにする。
- 後続の段: 2/8〜4/8 は骨組み・検査、5/8 は取り直し（`SIGN-46`・`jwks-refresh`）、6/8 は `DPOL-18` と `rsa` の bans、7/8 はポリシーの値の契約、8/8（#1226）は overlay の波及の確かめ。

### 2. 前提（揃うまで 3 章以降を流さない）

- (P1) 固定する版。0.5.0 が候補（`A-2026-10-16-5`・`D-2026-10-27-2`）。`cargo info` で 2026-12-21 に確かめた事実は、0.5.0 が公開済みで license は `MIT OR Apache-2.0`、最新は 0.7.3。どの版を流すか、0.7.x も流すかは人が決める。
- (P2) 試験を置く場所。どれも既定にしない。
  - (P2-a) repo の外の一時の cargo の構成。`task-672-thin-verifier.md` の 5/6 と同じく `git archive` か `mktemp -d` の独立の構成で作る。repo の `Cargo.toml`・`Cargo.lock` を変えないので `LIB-15` の判定の前でも流せる（書き手の読みで、決定ではない）。
  - (P2-b) repo の試験専用の crate。`fandhe-backend` への依存を足すので、`LIB-15` の判定の記録（`D-2026-11-20-3`）・`scripts/check-crate-deps.sh` の許可表・本体の新しい依存の記録・人の記録が要る。
- (P3) 本物の署名の付いたトークンを作る手段。試験用の鍵は実行のたびにその場で作って捨て、鍵・トークンを repo・記録・ログに残さない（`SECR-23`・`SECR-24`・`SECR-26`・`SECR-27`）。署名の作り方の候補は `crates/trial-deps` の dev 依存の形で、採用の決定ではない（`TASK-667`・`docs/records/task-715-crypto-deps.md`）。`rsa` の crate は試験の構成にも入れない。
- (P4) `REQ-16` 0.5.0 の公開 API（ポリシーの型・ゲート・検証済みトークンのキャッシュ）の名前と形。版の文書とそのソース（tag `v0.5.0`）で確かめる。確かめるまでは「未確認」と書き、記憶や別の版の資料で書かない。
- (P5) 渡すポリシーの値は試験用の値にする。`SIGN-50` の形（`iss` は https の発行者の URL、`typ` は `at+jwt`、方式は ES256・RS256、`aud` はサービスごと）で作り、本番の値を推測で置かない（`A-2026-10-28-1`〜`14` の方針）。値は `fandhe-auth` の側で定め、`REQ-16` の仕様には写さない。
- (P6) 件数の水準は `SIGN-48` の PoC の水準（正常系は ES256・RS256 の各 3 種類 × 1,000 件）で、要件の値ではない。流し直しは `ACPT-45` が受ける。

### 3. 手順

段 0 依存の検査（試験の前に）

- 一時の構成で `fandhe-backend-plugin-jwt` を `=` で固定する。
- `cargo tree -i rsa`（`-e normal,build`）と、repo の `deny.toml` を `--config` で明示した `cargo deny ... check bans`（既定と `--exclude-dev` の 2 通り）を流す。判定は JSON の code 別の件数で読む。
- `rsa` が 1 件でも出たらその版では先へ進まず、記録して人に渡す（`DPOL-18`・`DPOL-21`）。
- `Cargo.lock` の該当 package の版・checksum を記録する。

段 1 区分の表を作る

- `SIGN-5` の 10 区分すべて（期限切れとヘッダの `alg` の書き換えを含む。`SIGN-48` の 2026-12-12 の注）、`SIGN-10` の `typ` の取り違え 6 通り、`SIGN-11` のクレームの形の取り違え、`SIGN-17`（`exp == now` の拒否と `exp = now + 1` の受理）、正常系の ES256・RS256（`org*` を持たない本人トークン）。`none`・HS256 は負の区分として必ず含める（`OCL-54`・`SIGN-50`）。
- 対照には `crates/client/src/thin_verifier/tests/rejection_matrix.rs` と `crates/client/src/thin_verifier/tests/cross_verifier_cases.txt`（core 側の `crates/core/src/jws_verify/cross_verifier_cases.txt` ではない）の区分名を使い、表の対応を記録に書く。

段 2 関数の経路

- 0.5.0 の検証の関数に段 1 の全区分を流し、区分ごとの受理・拒否の件数を数える。拒否の理由の区分が取れる場合は記録する。

段 3 ゲートとキャッシュの経路（`SIGN-49` の 2026-12-12 の追記）

- 固定した版のゲートと検証済みトークンのキャッシュを通した経路で、同じ全区分を流す。正常なトークンを 1 回検証してキャッシュに入れた後に負の区分を流す形を含める。
- ゲート・キャッシュが 0.5.0 に無い、または形が違う場合は「未確認」とし、その旨を記録する。overlay の波及は 8/8（#1226）で確かめる。

段 4 薄い検証部との対照

- 同じ区分の表に薄い検証部の振る舞いを並べる。薄い検証部は今は偽の口だけで、本物の署名・JWS の解析が無い（`TODO(TASK-685)`・`TODO(TASK-672)`）ため、本物のトークンでは対照できない。今は `task-672-thin-verifier.md` の 3/6 の表の期待で対照する（限界）。

段 5 記録

- 5 章の表に、区分ごとの受理・拒否の件数を経路別（関数／ゲート／キャッシュ）に書く。「0.5.0 が通らない区分」を事実として列挙し、どちらの主体にするか（`task-672-thin-verifier.md` の 6/6 の 4 章）は書かない。
- 負の区分の受理は 0 件を期待し、期待は緩めない（`AUDB-6`）。

### 4. 人の判定

判定するのは人で、次の 2 点を決める（`SIGN-49` の 2026-10-27 の追記の (1)）。判定の後は `task-672-thin-verifier.md` の 6/6 と `TASK-372` につながる。この段では決めない。

- 通らない区分を薄い検証部で包む・補うか、全区分で通るので重複を外すか。
- 版を固定するか。

### 5. 記録欄（空。人が記入する）

版・環境

| 項目 | 値 |
| --- | --- |
| 流した版（tag・commit・checksum） | |
| base・cargo・cargo-deny の版 | |
| 試験の置き場（P2-a／P2-b） | |
| 段 0 の結果（`rsa` の件数・bans の code 別の件数） | |

区分ごとの受理／拒否の件数

| 区分 | 関数 | ゲート | キャッシュ | 薄い検証部 |
| --- | --- | --- | --- | --- |
| （段 1 の区分を転記） | | | | |

判定者・日付・結果: （空。人が記入する）

（2026-12-22 追記: この表は埋めていない。Claude が流した結果は下の「追記（2026-12-22）」の節と `task-370-req16-run.md`。判定の欄は人が記入する。）

### 6. 未決・限界

- P1〜P4 は未決または未確認。実行していないので、`SIGN-48`・`SIGN-49`・`SIGN-50` を満たしたとは言わない（`ACPT-7`・`CG-2`）。
- `OCL-54` の字句と 2026-12-12 の追記の読みの食い違いは、`task-672-thin-verifier.md` の 1/6 の 4 章と 6/6 の前提 (b) を引くだけにし、ここでは直さない。
- 取り直し（`SIGN-46`・`jwks-refresh`）は 5/8・`TASK-372` の範囲で、この手順に含めない。
- 受け入れ試験の件数つきの実行は `TASK-371`、流し直しは `ACPT-45`・`TASK-89`。

## 2/8 RP 向け crate の中の薄い検証部の骨組み（#1220）

基準: 読んだ spec の checkout（`9d9f12c`）と、実装の base（`52548a30`）。

### 1. 骨組みの所在

- `crates/client/src/thin_verifier.rs`（`TASK-672` 2/6）を `TASK-370` の骨組みとして使う。2 つ目の module は作らない（重複を避ける。`D-2026-12-12-14` の (3)(d)）。詳細は `task-672-thin-verifier.md` の 1/6 の 3 章・2/6 を引く。
- 段の鎖は `check_shape` → `check_header` → `select_key` → `verify_signature` → `check_claims`。前の段の成功だけが次の入力型を作る（`DPOL-28`）。

### 2. 受け入れ条件との対応

- 署名の検証を既存の crate に任せる形（AC1）: 署名は口 `ThinJwsVerifyPort` に任せる。実装の義務（方式の固定・鍵の形の拒否・常に成功しないこと）は trait の doc にある。`none`・HS 系は `AllowedAlg` で表せない（`OCL-52`・`SIGN-50`）。
- 署名の検証を自前で実装した箇所がない（AC2）: 次を確かめた（結果は着手時の実行）。
  - `make crypto-scan` が C1〜C5 とも 0 件。
  - `cargo tree -p fandhe-auth-client -e normal,build` の直接の依存が `fandhe-auth-secret` だけ。
  - `impl ThinJwsVerifyPort for` は `cfg(test)` の配下（`thin_verifier/tests*`）にしか無い。
  - 限界: `crypto-scan` は発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

### 3. まだ無いもの

- 口の本番の実装と暗号 crate の採否（`TODO(TASK-672)`。人の記録待ち）。JWS の解析（`TODO(TASK-685)`）。そのため今は本物のトークンを検証できない。
- `REQ-16` との関係は 1/8 の 4 章で人が判定する。

### 4. 後続の段との境界

- 3/8: `iss`・`typ`・方式の検査と `org_id` を要求しないこと。4/8: `aud` のサービスごとの値。5/8: 取り直し。6/8: `DPOL-18` と `rsa` の bans。7/8: ポリシーの値の契約の文書。8/8: overlay の波及。

`SIGN-49`・`SIGN-50` を満たしたとは言わない（未評価。`ACPT-7`・`CG-2`）。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）と `LIB-15` の判定には当たらない。

判定者・日付・結果: （空。人が記入する）

## 3/8 iss・typ・方式の検査と org_id を要求しないこと（#1221）

基準: 実装の base（`973e1329`）。この段では本番コードを変えず、試験で固定する。

### 1. 所在

- 検査の本体は `TASK-672` 2/6・3/6 の既存のコード（`thin_verifier.rs`）。対応する型と関数は `ExpectedIssuer::new`・`TokenKind::typ`・`check_header`・`AllowedAlg`・`check_claims`。
- 許可リストの組み立ての経路は `TASK-324`、値の契約の文書は 7/8 が持つ。

### 2. 受け入れ条件と試験の対応

| 条件 | 試験（`thin_verifier/tests/sign50_policy_values.rs`） |
| --- | --- |
| `iss` は https（AC1） | `sign50_issuer_production_entry_accepts_https_only`・`sign50_access_token_with_http_iss_is_rejected` |
| `typ` は `at+jwt`（AC1） | `sign50_access_typ_is_exactly_at_jwt` |
| 方式は ES256 と RS256（AC1） | `sign50_es256_and_rs256_are_both_accepted_on_access_path`・`sign50_none_hs_and_other_algs_never_reach_the_port` |
| `org_id` を要求しない（AC2。`SIGN-13` の (イ)） | `sign50_sign13_access_does_not_require_org_claims` |

既存の `stages.rs`・`rejection_matrix.rs`・`settings_required.rs`・`issuer_production.rs` の試験も同じ値を別の角度で確かめる。

### 3. 未決・限界

- `org_id` を持つ本人トークンを受理するか拒否するかは未決で、人が決める。試験は固定していない。
- `SIGN-13` の (ア)（`org_id` 必須の経路）はこの crate の範囲外。
- 本物の署名と解析が無く、偽の口による確認にとどまる（`TODO(TASK-685)`・`TODO(TASK-672)`）。
- `REQ-16` 0.5.0 との対照は 1/8 の手順による。
- 開発用の発行者の入口を足す別の変更が入ったら、本番の入口 `new` が https だけのままであることを読み直す。

`SIGN-49`・`SIGN-50` を満たしたとは言わない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）と `LIB-15` の判定には当たらない。

判定者・日付・結果: （空。人が記入する）

## 4/8 aud をサービスごとの値で受ける形（#1222）

基準: 実装の base（`ebdfbd92`）。この段では本番コードを変えず、試験で固定する。

### 1. 所在

- `aud` は `ExpectedAudience`（空を拒む。`Default` なし）を `VerifierPolicy::new` の必須の引数で受け、`check_claims` が文字列の完全一致または配列のどれかとの完全一致で照合する（`thin_verifier.rs`）。
- 組み立ての経路は `TODO(TASK-324)`、値の契約の文書は 7/8 が持つ。

### 2. 受け入れ条件と試験の対応

| 条件 | 試験（`thin_verifier/tests/sign50_audience_per_service.rs`） |
| --- | --- |
| `aud` は検証するサービスごとの値（AC1） | `sign50_aud_each_service_accepts_only_its_own_audience`・`sign50_aud_per_service_holds_for_every_kind`・`sign50_aud_array_with_only_other_services_is_rejected`・`sign50_aud_near_miss_of_own_value_is_rejected` |
| 他所有者の値を写さない（AC2） | 試験の値は架空（`svc-a`・`svc-b`）。`REQ-16` の名前・欄・本文を写していない。本番の `ExpectedAudience::new` の呼び出しは 0 件（`git grep -n 'ExpectedAudience::new(' -- crates` で、試験以外の行が 0 件） |

既存の `stages.rs` の `audience_must_be_non_empty`・`aud_shapes` も引く（重ねない）。

### 3. 未決・限界

- 値の出どころの読みが 2 つある（`D-2026-10-17-61` の (3) は discovery から、`free_text_judgement_scan.rs` の表は登録の設定）。どちらにするかは人が決め、試験にはどちらも入れていない。
- 空白だけの `aud` の拒否・`aud` の書式の要求・1 つの方針に複数の `aud` を持たせることは値の決定で、人が決める。固定していない。
- 本物の署名と解析が無く、偽の口による確認にとどまる（`TODO(TASK-685)`・`TODO(TASK-672)`）。`azp` の検査は `TODO(TASK-672)`。
- `AGCR-52` は本体の範囲外の行で、満たしたとは言わない。

`SIGN-49`・`SIGN-50` を満たしたとは言わない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）と `LIB-15` の判定には当たらない。

判定者・日付・結果: （空。人が記入する）

## 5/8 JWKS の取り直しの暫定版（#1223）

基準: 実装の base（`1f5a0ca0`）。名前は全て仮称。

### 1. 所在

- `crates/client/src/thin_verifier/jwks_refresh.rs`。要求側の `JwksKeys`（取得を待たない）と、背景の `JwksRefreshDriver::run`（終わらない future）に分ける。
- 取得（`JwksSource`）と時刻・待ち（`RefreshTimer`）は trait で受ける。依存は足していない。周期・下限・保持の上限は必須の引数で、既定値は無い。
- 差し替え先は `TASK-372`（`jwks-refresh`）で、箇所は `TODO(TASK-372)`。feature・環境変数・設定の切替は置かない。

### 2. 受け入れ条件と試験の対応

| 条件 | 試験（`thin_verifier/tests/jwks_refresh.rs`） |
| --- | --- |
| 定期の取得（AC1） | `fetches_at_start_then_every_period`・`max_age_shortens_the_wait_but_not_below_the_floor` |
| 知らない `kid` を契機にした背景の取り直し（AC1） | `unknown_kid_is_rejected_at_once_and_refetched_after_the_floor`・`other_rejections_do_not_trigger_a_refetch`・`unknown_kid_flood_is_bounded_by_the_floor`・`notification_during_a_fetch_is_not_lost` |
| 差し替え箇所の印（AC2） | 試験なし。`git grep -n 'TODO(TASK-372)' -- crates/client` で確かめる |

ほかに、取得の失敗・壊れた集合・保持の上限・中断・0 の設定値・`Debug` の秘匿を同じファイルで固定した。

### 3. 未決・限界

- 本番の取得関数・HTTP・CA の限定は `TASK-372`、JSON の解析は `TASK-685`。それまで本物の JWKS は取れない。
- 指針の値・関係式・受け入れの場面の試験は `TASK-369`。試験の秒の値は仮で、洪水の試験は偽の口によるため `SIGN-45` の再試験ではない。
- 背景で流すのは組込み先（client はランタイムを持たない）とした。書き手の読みで、決定ではない。
- 0 本・`kid` の重複を失敗扱いにするのは、`OCL-35` を下流に当てた書き手の案。
- 鍵は `JwkEntry` の解析済みの欄だけで、署名の鍵材料の扱いは本番の口に残る。
- `Instant` は OS の休止中に進まない環境があり、その分は保持の上限が延びうる。応答の `Age` は扱わない。

`SIGN-45`・`SIGN-46`・`SIGN-47`・`SIGN-49` を満たしたとは言わない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録と `LIB-15` の判定には当たらない。

判定者・日付・結果: （空。人が記入する）

## 6/8 RP 向け crate の bans の違反と `rsa` の混入の常設の検査（#1224）

基準: 実装の base（`1604a545`。`deny.toml` の blob は `b2da6e62`）。cargo-deny 0.19.8、実行日 2026-12-22。名前は全て仮称。

### 1. 所在

| 仕組み | 所在 |
| --- | --- |
| `rsa` の deny（`wrappers`・例外なし） | `deny.toml` の `[bans]`（TASK-668） |
| workspace の `banned`（B1）・本番の木の逆引き（T1）・`deny.toml` の形（C1） | `scripts/check-rsa-absent.sh`（TASK-669 2/4） |
| RP 向け crate が走査の根から外れたら終了コード 2 | `scripts/check-openssl-vendored.sh` の `check_rp_scope`（TASK-669 3/4） |
| CI の実行 | `lint` ジョブの step `make rsa-absent`（TASK-669 4/4） |
| この段で足した規則 RB: RP 向け crate を根にした bans の error（全 code）0 件 | `scripts/check-rsa-absent.sh` |

RB は crate の場所を `cargo metadata --no-deps` で解決し、そのディレクトリを根にして同じ `deny.toml` で bans を流す（dev を含む辺）。
自己試験 RB1〜RB6 を毎回流す（範囲が RP だけであること、直接・推移・optional の `rsa`、`rsa` 以外の error、解決の失敗）。規則の形は書き手の案〔提案〕で、決定ではない。

### 2. 受け入れ条件と結果

| 条件 | 結果（この段の 1 回の実行） |
| --- | --- |
| bans で `rsa` の混入が止まる | 一時の写しで client に偽の path の `rsa` を足すと終了コード 1（B1・RB・T1 の違反）。実物の `rsa` での対照は `task-672-thin-verifier.md` の 5/6 |
| RP 向け crate の `DPOL-21` の検査 | `make rsa-absent` が終了コード 0（`RB fandhe-auth-client bans errors: 0`）。逆引きは T1 の範囲に client が入る |
| `rsa` 以外の違反も止まる | 一時の写しで client の path 依存の `version` を外すと終了コード 1（`wildcard`）。判定を `banned` だけにした写しは自己試験 RB5 で落ちる |

### 3. 限界

- client の本番の依存は `fandhe-auth-secret` だけで、暗号 crate は未採用（`TODO(TASK-672)`）。採用するときに結果が変わり得る。
- 名前で当てる検査で、名前を変えた fork は見えない。組込み先の最終のバイナリは範囲外。発見的な検査で、人のレビュー（`TASK-83`）の代わりにならない。
- workspace 全体の bans には `wildcard` の error が 1 件残る（試験専用の crate の path 依存）。残る間は `DPOL-18` を満たしたと言わない。

`DPOL-18`・`DPOL-21` を満たしたとは言わない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録と `LIB-15` の判定には当たらない。

判定者・日付・結果: （空。人が記入する）

## 7/8 REQ-16 のポリシーへ渡す値の契約（#1225）

基準: 実装の base（`2855f796`）と spec の pin（`503b0ee`）。文書だけで、コードと試験は変えない。

### 1. 位置づけ

- `fandhe-auth` の側で定めて渡す値の形だけを持つ（`SIGN-50`・`D-2026-10-17-61` の (3)）。経路は本人トークン（アクセストークン）の検証。
- 受け取る側は `fandhe-backend-spec` の `REQ-16` と引く。受け取る側の名前と形は未確認で（1/8 の P4）、ここに書かない。
- 誰が `REQ-16` を呼ぶかは `task-672-thin-verifier.md` の 6/6 の前提 (b) を引くだけにし、決めない。

### 2. 渡す値（型名は仮称）

| 値 | 渡す形と出どころ | 今の型と固定している試験（`thin_verifier/tests/`） | 根拠 |
| --- | --- | --- | --- |
| `iss` | https の発行者の URL 1 つ。完全一致。出どころは discovery（一致の確かめは 5 章） | `ExpectedIssuer`（本番の入口は `new`）。`sign50_issuer_production_entry_accepts_https_only`・`sign50_access_token_with_http_iss_is_rejected` | `SIGN-50`・`D-2026-10-17-61` の (3) |
| `typ` | `at+jwt` の完全一致。出どころの読みは 5 章 | `TokenKind::Access`（自由な文字列では受けない）。`sign50_access_typ_is_exactly_at_jwt` | `SIGN-9`・`SIGN-50` |
| 署名方式 | ES256 と RS256 の範囲。空は不可。出どころは RP の登録の設定で、discovery・JWKS・ヘッダから導く経路は 0 件。`none`・HS 系は渡せない | `AllowedAlg` の列。`sign50_es256_and_rs256_are_both_accepted_on_access_path`・`sign50_none_hs_and_other_algs_never_reach_the_port`。導出の走査は `derivation_scan.rs` | `SIGN-50`・`SIGN-6`・`OCL-54` |
| `aud` | 検証するサービスごとの値。空は不可、既定値なし、他のサービスの値を混ぜない。トークンが配列なら、どれかとの完全一致。出どころの読みは 5 章 | `ExpectedAudience`。4/8 の 2 章の試験 | `SIGN-50` |

`http` の localhost の発行者は開発の構成だけの別の扱い（`OCL-53`・`OPRV-73`）で、この契約に含めない。

### 3. 渡すときの規則

- 4 つを設定として固定して渡す（`SIGN-48` の前提）。欠けたら検証を始めず、既定値で埋めない（`typ`・署名方式は `SIGN-7`・`OCL-59`。今は 4 つとも `VerifierPolicy::new` の必須の引数から決まる）。
- `org_id` は要求しない（`SIGN-13` の (イ)）。`org_id` 必須の経路の方針と混ぜない。
- 検証を外す・緩める値や切替は渡さない（`DPOL-28`・`DPOL-30`〜`DPOL-32`）。
- 発行者の URL と `aud` の実値は、この文書に書かない。
- トークンの長さの上限（`max_token_len`）は 4 つの値の外で、ここでは扱わない。

### 4. この契約だけでは足りないもの

- 種別ごとの必須・禁止クレーム（`SIGN-11`）は 4 つの値で表せず、下流の検証部に別に要る（`SIGN-48` の 2026-12-12 の追記）。
- `exp` の境界（`SIGN-17`）、鍵の取り直し（`SIGN-46`。5/8・`TASK-372`）、ゲートとキャッシュ（8/8・#1226）は別に扱う。

受け入れ条件の AC1（4 つの値の渡し方）は 2・3 章が持つ。AC2（`REQ-16` の仕様を写さない）は、`REQ-16` の型・関数・欄の名前、シグネチャ、既定値、本文を書かないことで扱う。

### 5. 未決・限界（人が決める）

- `typ` の出どころ: `D-2026-10-17-61` の (3) は discovery からと読めるが、今のコードは種別で固定する（`SIGN-9`・`SIGN-10` とは固定が揃う）。
- `aud` の出どころ: 4/8 の 3 章の 2 つの読みが残る。
- `iss` を discovery から取るとき、設定した発行者との一致をどこで確かめるか（組み立ての経路は `TASK-324`）。
- 許可リストの本数: `SIGN-5`・`SIGN-6` は登録の方式 1 つ、`SIGN-50` は ES256 と RS256 を挙げる。「範囲が 2 つで、渡すのは登録の方式」とも「2 つとも渡す」とも読める。アクセストークンの方式は発行先のクライアントの登録で決まる（`OCL-14`）ため、複数のクライアントのトークンを受けるサービスで差が出る。方式の 2 値の試験（`sign50_policy_values.rs`）は 2 つを渡す形で、本番で渡す本数は固定していない。
- `REQ-16` 0.5.0 がこの 4 つの値で取り違えを拒否するかは未確認（1/8 の手順は未実行）。
- 今の確かめは偽の口によるもので、本物の署名と解析は無い（`TODO(TASK-685)`・`TODO(TASK-672)`）。

`SIGN-49`・`SIGN-50`・`OCL-54` を満たしたとは言わない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）と `LIB-15` の判定には当たらない。

判定者・日付・結果: （空。人が記入する）

## 8/8 overlay の形の波及の確かめ（#1226）

基準: 実装の base（`4e9076bf`）と spec の pin（`503b0ee`）。ソースの読み取りだけで、詳細は `task-370-overlay-ripple.md`。

- AC1（ゲートとキャッシュへの波及の記録）: overlay を元の版に当てると、ゲートとキャッシュに方針を持たせる変更が要る。キャッシュのヒットの条件に方針が無い。
- AC1: 0.5.0 は方針を認証器に固定する形。種別ごとのクレームの検査（`SIGN-11`）は持たず、`typ` の受理の幅は 7/8 の完全一致と差がある。
- AC2（未確認の明記）: `SIGN-48` の全区分の 3 経路の試験は流していない。ほかの未確認は詳細の 6 章。

`SIGN-48`・`SIGN-49`・`SIGN-50` を満たしたとは言わない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）と `LIB-15` の判定には当たらない。

判定者・日付・結果: （空。人が記入する）

## 追記（2026-12-22）0.5.0・0.8.0 に試験を流した結果（#1218）

利用者の決定（2026-12-22。issuecomment-7944130023）により両版を repo の外で、公開 crate の実物・実プロセス・自作のトークンで流した（`fandhe-auth` の実装・HTTP サーバ・DB は通していない。印は人が付ける）。詳細は `task-370-req16-run.md`。
上の各節の「未実行」「流していない」は、記録した時点の文である（書き換えない）。

- 0.5.0 と 0.8.0（既定の feature）で、件数と理由の差は 0。検証の関数・ゲート・キャッシュの 3 経路。
- `SIGN-48` の区分のうち、クレームの形の取り違え（`SIGN-11`。ID の形・Logout の形）を 3 経路とも受理した（各 200 件中 200 件を受理）。流したほかの区分（アクセストークンの検証だけ。`SIGN-10` は 2 通り）の受理は 0 件。
- 区分の外の追加の形では、必須 `sub`・`iat`・`jti`・`client_id`・`scope`・`sid` の欠けと、禁止 `events`・`nonce`・`at_hash` の追加も受理した（3 経路。各 200 件中 200 件を受理）。
- 上の受理は追加クレームの型・任意の設定を指定しない条件。必須・禁止を拒む型を付けると、流した区分（`SIGN-11` の形・必須・禁止・正常系だけ）で両版 3 経路の受理 0 件・正常系の拒否 0 件（`SIGN-11` の 2 つの形の理由は「追加クレームの不正」で、期待の `forbidden_claim`・`missing_claim` のどちらでもない。詳細の 9 章）。
- 流した正常なアクセストークン（ES256・RS256 の各 1,000 件）の拒否は 0 件。
- ID・Logout の検証は版の方針の型で表せず、流していない。
- 薄い検証部は偽の口の既存の試験との対照だけ〔モック〕。

`SIGN-48`・`SIGN-49`・`SIGN-50` を満たしたとは言わない（`ACPT-7`・`CG-2`）。

判定者・日付・結果: （空。人が記入する）
