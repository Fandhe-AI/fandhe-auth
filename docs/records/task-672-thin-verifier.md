# TASK-672 RP 向け crate の自前の薄い検証部の記録

`DPOL-21` を扱う `TASK-672`（親 #338）の記録の置き場。段ごとの節を各 issue が追記する。関連は `OCL-49`・`OCL-54`・`OCL-55`。
この文書は設計の整理で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。`DPOL-21` は検討中のままで未評価。文書があることを満たしたことと読まない（`CG-2`）。
規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）にも、`LIB-15` の判定の記録にも当たらない。
spec の本文は写さず ID で引く。型・module・関数の名前はどれも仮称・〔提案〕で、公開 API ではない。
基準: spec は pin `2598f1f`、実装の base は origin/main の `35898981`。原文の照合は計画の段で pin の原文に対して行った。実装の段の環境には spec が無く、再照合はしていない。

## 1/6 自前の薄い検証部の設計（#339）

### 1. 目的と範囲

- RP 向け crate（`fandhe-auth-client`）の JWT・ID トークンの検証部を、`openidconnect` を使わず自前の薄い検証部で作る（`DPOL-21`・`D-2026-10-17-3` の (1)〜(4)）。この段は形・責務・境界・未決を記録するだけで、コード・依存・`deny.toml` は変えない。
- 後続の段: 骨格は 2/6（#340）、試験は 3/6（#341）、bans の違反 0 は 4/6（#342）、`rsa` の混入を bans が止めることの確認は 5/6（#343）、`REQ-16` 提供後の差し替えの手順は 6/6（#344）。

### 2. `openidconnect` を使わない理由

- `DPOL-21`: `openidconnect` 4.0.1 は `rsa` 0.9.10 を引く。`rsa` を外した構成は確かめていない。
- `D-2026-12-19-4`（`DPOL-21` の追記）: RUSTSEC-2023-0071 の修正版は `rsa` 0.10.0 以上。`openidconnect` 4.1.0 も 0.9 系を必須で引くので、上げても解消しない〔資料〕。
- `D-2026-10-17-3` の (1)(2): 自前の薄い検証部にし、RP 向け crate を `DPOL-18` の範囲に含めて `rsa` を bans で止める。`.claude/rules/dependency-policy.md` の bans の表の `rsa` の行と同じ。
- `D-2026-12-12-14` の (3)(d): RP 向け crate の検証部を薄い検証部に揃えた。`OCL-59` の 2026-12-12 の追記は、前提の「`openidconnect` を使う」を PoC の模擬の形と読む。
- `OCL-50`・`OCL-52` は試作・`openidconnect` を使う RP の記録として残り、この crate の依存には足さない。

### 3. 検証部の形

PoC-5 の検証部の形（〔実機〕）に沿う。ソースは写さない。

- (a) ポリシーは設定として固定する。`iss`・`aud`・`typ`・許可する署名方式を値で受け、未設定では作れない（`OCL-59`）。許可する方式は RP の登録の設定から組み立て、discovery・JWKS・ヘッダから導かない（`SIGN-6`・`OCL-54`・`SIGN-50`）。`none`・HS 系は許可リストに入れられない形にする（`OCL-52`）。
- (b) 鍵の選び方。JWKS の各鍵に `kid`・`alg` を求め、`kid` の完全一致 1 件で選ぶ。鍵の `alg`・ヘッダの `alg`・許可リストの三者が一致しなければ拒否する。ヘッダの `jku`・`jwk`・`x5u`・`x5c` は読まない。`use` が `sig` 以外の鍵、`kty` と `alg` が合わない鍵は採らない。RSA の鍵長には下限を置く（値は人が決める）。
- (c) 種別ごとの検査。`typ` を種別（ID・アクセス・Logout）で固定し、種別ごとに必須・禁止のクレームを持つ（`SIGN-11`）。`SIGN-48` の追記のとおり、overlay の形だけでは足りない。
- (d) `iss`・`aud`・`exp` などの照合（`SIGN-5`・`SIGN-10`・`SIGN-17`）。
- (e) 入力の長さの上限と、形の異常の拒否。
- (f) 拒否の理由は区分ごとの crate 内の型にする（区別できる形の受け先は `TASK-320`。`OCL-55`）。トークンは秘密値の型（`fandhe-auth-secret`）で受け、値と鍵を `Debug`・ログに出さない（`SECR-11`・`SECR-12`）。
- (g) 署名の計算は既存の crate に任せ、crate の中では書かない（`DPOL-4`・`DPOL-47`・`LIB-21`）。形は repo の先例（`plugin-oidc` の `JwsVerifyPort`・`core` の `Es256VerifyPort`）に揃えた crate 内の口（仮称）を〔提案〕とする。口の実装の義務は、方式の固定・鍵の形の拒否・常に成功しないこと・既存の crate だけで計算すること。PoC-5 は `jsonwebtoken`（`aws_lc_rs`）を直接呼んだ。この設計は口を挟む点で異なる。
- (h) 依存の向き。`client` の依存は `secret` だけのままにし、`plugin-oidc` の型・module は共有しない（`LIB-16`・`LIB-19`・`PLG-28`）。

### 4. `OCL-54` の読みの二重書き

- 字句: crate は JWT の検証器を持たず、`REQ-16` のポリシーの値を組み立てるだけ。
- 2026-12-12 の追記（`D-2026-12-12-13` の (3)(b)）の読み: 「検証器を持たない」は署名の検証（暗号の処理）を crate の中で自作しないことと読む。第一は固定した版の `REQ-16` で、`SIGN-48` に通らない部分だけを薄い検証部で包む・補う。
- 根拠: `D-2026-12-13-1` の (3)(a)・(4)(a) の ④。規約の文は変えない。許可する方式を discovery から導く経路が 0 件、`iss`・`aud`・`typ` が `SIGN-50` に従うことは変わらない。

### 5. 他のタスクとの境界

- コールバックの照合（`state`・`nonce`・PKCE・`iss`・`at_hash`。`OCL-49`・`OCL-55`・`OCL-59`）は `TASK-320`。`state` の Cookie は `TASK-538`。
- ポリシーの組み立ての経路（`OCL-54`）は `TASK-324`。
- `SIGN-48` の契約テストは `TASK-371`、`SIGN-49`・`SIGN-50` は `TASK-370`、`SIGN-11` は `TASK-352`。
- JWKS の取り直し（`SIGN-46`）と版の固定は `TASK-372`・`TASK-527`。
- 決まった形での bans の流し直し（`ACPT-23`）は `TASK-101`。

### 6. 未決・人が決めること

- (i) 署名の検証を任せる既存の crate（`aws-lc-rs`・`ring`・`jsonwebtoken` の `aws_lc_rs` のどれか。`DPOL-10`・`DPOL-11`・`DPOL-17`）と、`client` の本番の依存に足すこと。本体の新しい依存なので人の記録が要る。記録が無い間、2/6 は本番の依存を足さず口だけで骨格を作る〔提案〕。
- (ii) `REQ-16` との関係。`TASK-672` の字句（提供までの間は自前）がある一方、`SIGN-49` の 2026-10-27 の追記・`OCL-54` の 2026-12-12 の追記は、公開済みの `REQ-16` を第一とする。どちらで進めるかは決めない。`client` への `REQ-16` の依存は、crate の依存の許可表・`LIB-15`・人の記録に関わる。版の固定と再試験は組込み先の担当（`DPOL-9`）。
- (iii) RSA の鍵長の下限・トークンの長さの上限の値（PoC のパラメータは要件の値ではない）。
- (iv) 口・型の名前と置き場。
- (v) base64url・JSON の読み取りの置き場（`client` の中か、共有型の crate〔`TASK-685`〕か）。

### 7. 限界

- 文書だけで、`DPOL-21` を満たしたとは言わない（未評価）。AI のレビューの合格を安全の確定にしない（`CG-2`）。人のレビューの扱いは今の規約のまま。

## 2/6 検証部の骨格（#340）

`crates/client/src/thin_verifier.rs`（非公開 module。全て `pub(crate)`。名前は仮称・〔提案〕）に、署名の検証以外の検査の骨格を置いた。

- 方針: `VerifierPolicy`（`iss`・`aud`・種別・許可する方式・長さの上限を必須の引数で受け、`Default` なし。`OCL-59`・`SIGN-50`）。許可する方式 `AllowedAlg` は ES256・RS256 だけで、`none`・HS 系は表せず、discovery・ヘッダから導く経路は無い（`OCL-54`・`OCL-52`）。
- 段の鎖: `check_shape`（長さと形）→ `check_header`（`alg`・`typ`・`kid`。`SIGN-9`・`SIGN-10`）→ `select_key`（`kid` の完全一致 1 件。`SIGN-5`）→ `verify_signature`（口 `ThinJwsVerifyPort` を呼ぶ）→ `check_claims`（`iss`・`aud`・`exp`・種別ごとの必須と禁止。`SIGN-11`・`SIGN-17`）。前の段の成功だけが次の入力型を作る。
- 拒否の理由は `Rejection`（区分の名前だけを運ぶ。`OCL-55`）。トークン・クレームは `Debug` に値を出さない（`SECR-11`）。
- 種別ごとの必須・禁止のクレーム: アクセスは `SIGN-11` の値。ID・Logout は PoC-5 の形の〔提案〕で、要件の値ではなく人の確認待ち。
- 依存: `client` → `secret` の 1 辺だけ（許可表の内）。外部の crate は増えていない。

持たないもの（追跡先）: JWS の解析 `TODO(TASK-685)`、口の本番の実装・暗号 crate の採否・RSA の鍵長の下限 `TODO(TASK-672)`（6 章 (i)(iii)(v) は未決のまま）、コールバックの照合 `TODO(TASK-320)`、`REQ-16` のポリシーの組み立て `TODO(TASK-324)`。試験の網羅は 3/6。

読んだ spec の版は `9d9f12c`（この記録の pin `2598f1f` と違う）。`DPOL-21`・`OCL-54`・`OCL-55` を満たしたとは言わない（未評価。`ACPT-7`・`CG-2`）。規則 1 の確認の記録・`LIB-15` の判定に当たらない。

判定者・日付・結果: （空。人が記入する）

## 3/6 検証部の試験（#341）

`crates/client/src/thin_verifier/tests.rs` と子 module（`tests/rejection_matrix.rs`・`stages.rs`・`redaction.rs`。いずれも `cfg(test)` の配下）に、骨格の正常系と拒否系の試験を足した。本番のコードは変えていない。

- 表の網羅（`rejection_matrix.rs`）: `SIGN-5` の 10 区分 × 種別 3 × 方式 2 を、許可を 1 方式に絞った方針で流す（受理 6・拒否 60 の組）。両方式を許可した方針では、方式の書き換えと許可リスト外の 2 区分を除く拒否 8 区分（正常系を足して 9 区分。受理 6・拒否 48 の組）。`SIGN-10` の種別の取り違え 6 通り × 方式 2、`SIGN-11` のクレームの形の取り違え 6 通り × 方式 2。`none`・HS 系が口に届かないこと（呼び出し 0 回）。
- 段ごとの境界と順序（`stages.rs`）: 長さ（バイト数・上限ちょうど）、ヘッダの `alg` → `typ` → `kid` の順、`kid` の完全一致と 1 件の選択、口を呼ぶ回数、種別ごとの必須・禁止クレームの全件、`exp` の境界（`SIGN-17`）、`iss`・`aud`・`iat`・文字列クレーム・Logout の `events` の形。
- 値の秘匿（`redaction.rs`）: 全ての段の型の `Debug` に入れた目印の値が出ないこと（`SECR-11`・`SECR-12`）、拒否の綴りの一意性。
- 相手は `for_test` と偽の口で、JWS の解析も本物の署名も無い。`SIGN-5` の件数つきの契約テストは `TASK-371`・`TASK-370`・`TASK-352` が持ち、ここでは写さない。

未決（人が決める）:

- `alg=none` で署名が空の形（`a.b.`）は段 1 の `malformed` で止まり、`SIGN-5` の表の `alg_not_allowed` と理由が違う。どちらに揃えるかは決めていない（試験は今の振る舞いだけを固定した）。
- `azp` の検査と未来の `iat` の拒否は未実装のまま（`TODO(TASK-672)`。`iat` の許容幅は人が決める値）。
  （→ 2026-12-26: 未来の `iat` の拒否は #7878 で実装。`t320-results.md`）

読んだ spec の版は `9d9f12c`。`DPOL-21`・`SIGN-5`・`SIGN-10`・`SIGN-11`・`OCL-55` を満たしたとは言わない（未評価。`ACPT-7`・`CG-2`）。規則 1 の確認の記録・`LIB-15` の判定に当たらない。

判定者・日付・結果: （空。人が記入する）

## 4/6 RP 向け crate の bans の違反 0 件（#342）

目的は `DPOL-21`（`DPOL-18` の RP 向け crate の部分）。`fandhe-auth-client` を根にした依存解決で、厳格版 `deny.toml` の bans の違反を 0 件にして記録に残す。

- 基準: base は `f21da216`、cargo-deny 0.19.8（CI の版と同じ）、spec の版は `9d9f12c`。
- 実行: `cargo deny --manifest-path crates/client/Cargo.toml --locked check --config deny.toml bans`。dev の辺を含む既定と `--exclude-dev` の 2 通り。`--config` を明示し、既定の設定で黙って通る形を除いた。
- 変更前（計画の段の実測）: どちらも `wildcard` の error が 2 件、`banned` は 0 件で bans FAILED。出どころは client → secret の path 依存と、secret の dev-dependencies の自己参照で、どちらも `version` が無かった。
- 変更後: どちらも終了コード 0。`cargo tree -p fandhe-auth-client -e normal,build -i rsa` は一致なし。`make rsa-absent` は T1 が NONE で合格。`Cargo.lock` は変わらない。
- 直し方（〔提案〕。承認は得ていない）: 2 つの path 依存に `version = "=0.0.0"` を足した。`deny.toml` の `allow-wildcard-paths`・`skip` などの例外は使っていない（`DPOL-20`）。`=` を付けたのは版の取り違えを確実に落とすためで、workspace の版を上げるときは 2 行も直す結合がある。secret の自己参照の wildcard は cargo-deny の版で出方が違い（668 の 6/6）、CI の版では出るため直した。

限界:

- 記録した 1 回の実行で、常設の検査ではない。対照は 5/6（#343）、決まった形での流し直しは `TASK-101`、CI への結線は `TASK-680`。
- workspace 全体の bans は、残り 9 crate の path 依存の wildcard（`make rsa-absent` の参考の件数で 9）で FAILED のまま。`DPOL-18` は満たさない。直し方と追跡先は未起票。
- client の本番の依存は secret だけで、検証部の暗号 crate は未採用（1/6 の 6 章 (i)）。採用時に流し直しが要る。

未決（人が決める）: wildcard の直し方として `version` を足す形を採るか、`=` を付けるか、残り 9 crate の扱いと追跡先。

`DPOL-21` を満たしたとは言わない（未評価。`ACPT-7`・`CG-2`）。規則 1 の確認の記録・`LIB-15` の判定に当たらない。

判定者・日付・結果: （空。人が記入する）

## 5/6 RP 向け crate への rsa の混入の対照（#343）

目的は `DPOL-21` の「`rsa` が混入したら bans が止める」。668 の 3/6 は repo の外の独立の小さな構成で bans の検出力を見た。本段は 4/6 で bans が 0 件になった実の `fandhe-auth-client` を根にし、未変更の client を陰性、`rsa` を 1 行足した client を陽性として対照を取る。記録だけの段で、常設の検査ではない（`TASK-680`・`TASK-101`）。

- 基準: base は `c0fa67eb`、`deny.toml` の blob は `b0055a81`、cargo 1.100.0、cargo-deny 0.19.8（CI の版と同じ）、取得日 2026-12-21、spec の pin は `2598f1f`。
- 構成: `git archive` で作った repo の外の一時コピー `<tmp>/neg`（未変更）と `<tmp>/pos`（`crates/client/Cargo.toml` の `[dependencies]` に `rsa = { version = "=0.9.10", default-features = false }` を 1 行足す）。版は 668 の 3/6 と同じ。
- lock: 陽性は `--locked` なしの `cargo metadata` を 1 回だけ流して更新した。陰性との差で、既存の package の版は変わらず、追加は 21 package（`rsa` を含む）と `fandhe-auth-client` の依存への `rsa` の追加だけだった。lock の `rsa` は陰性 0 件・陽性 1 件（0.9.10）。compile はしていない。
- 実行: 各構成で `cargo deny --manifest-path <root>/crates/client/Cargo.toml --locked --format json check --config <root>/deny.toml bans`。dev の辺を含む既定と `--exclude-dev` の 2 通り。`--config` を明示した。判定は終了コードだけでなく JSON の diagnostic の code 別の件数で読み、読めない行は 0 件だった。

| 構成 | 実行 | 終了コード | error | warning | `cargo tree -i rsa`（normal,build） |
|---|---|---|---|---|---|
| 陰性（未変更の client） | 既定 | 0 | 0 | 0 | 一致なし |
| 陰性 | `--exclude-dev` | 0 | 0 | 0 | 同上 |
| 陽性（`rsa` を 1 行） | 既定 | 2 | `banned` 1（crate は `rsa`） | 0 | `rsa` から client への木が出る |
| 陽性 | `--exclude-dev` | 2 | `banned` 1（crate は `rsa`） | 0 | 同上 |

判定: （空。人が記入する）

読み（書き手の読み）: 陽性と陰性の差は `rsa` の 1 行だけで、`banned` の 1 件はその差から出た。`wildcard` は両構成で 0 件。4/6 で wildcard を消したので、client を根にした終了コードで `rsa` の有無を区別できる。`deny.toml` に例外は足していない（`DPOL-20`）。

限界:

- 1 回の記録で、常設の検査ではない。
- 直接の依存の 1 形だけを見た。推移・別名・dev だけ・optional の形は `TASK-669` の 2/4 の偽 crate の自己試験の範囲で、本段では流していない。
- client の本番の依存は secret だけで、検証部の暗号 crate は未採用（1/6 の 6 章 (i)）。採用時に流し直しが要る。
- workspace 全体の bans は、残り 9 crate の wildcard で FAILED のまま。`DPOL-18` は満たさない。
- 名前で当たる bans の検出力だけを見た。advisories・licenses・sources は見ていない。cargo-deny は 1 版だけで流し、推移の依存の版はその日の解決による。

`DPOL-21` を満たしたとは言わない（未評価。`ACPT-7`・`CG-2`）。規則 1 の確認の記録・`LIB-15` の判定に当たらない。

判定者・日付・結果: （空。人が記入する）

## 6/6 REQ-16 提供後の差し替えの手順（#344）

目的は `DPOL-21`・`SIGN-49`・`ACPT-16` の、薄い検証部から `fandhe-backend-spec` の `REQ-16` への差し替えの段取りを書くこと。手順の文書だけで、何も実行していない。`REQ-16` は提供済み（`D-2026-10-27-2`・`D-2026-10-28-2`）で、この手順は「差し替えると決めたとき」に流す。各段に担当（本体／組込み先／人）を付ける。

- 基準: 着手時の base は origin/main の `77de43b5`、spec の submodule は `9d9f12c`（冒頭の pin `2598f1f` とは違う）。

### 前提（人の記録が要る。無い間は 1 章以降に進まない）

- (a) 差し替えると決めたことと、固定する `REQ-16` の版（`A-2026-10-16-5`・`D-2026-10-28-2`。固定する版は差し替えのときに決める）。担当は人。
- (b) 着地点。どちらも既定にしない。担当は人。
  - (b1) client が `REQ-16` の crate に依存する。`LIB-16` の読み、`scripts/check-crate-deps.sh` の許可表の変更、本体の新しい依存の記録が要り、`LIB-15` との関係も人が見る。
  - (b2) client は `REQ-16` のポリシーの値を組み立てるだけにし（`OCL-54`・`TASK-324`）、`REQ-16` の呼び出しは利用側に任せる。
  - 置き場の対応表の `OCL-54` の行（client → `REQ-16`）と `LIB-16` の字句は食い違って読める。spec 側の確かめが要る（この repo では直さない）。
- (c) 1/6 の 6 章 (i) の暗号 crate の採否（薄い検証部の残す部分に要る）。担当は人。
- (d) `D-2026-12-03-20` の (5)(d) の置き場（任意の別 crate の名前・`LIB-15`）は未決。それまで今の行の要求が有効（同 (4)(c)(i)）。

### 1 版の固定（担当は組込み先。本体は `Cargo.lock` と版の記録を持つ）

`DPOL-9` により、版の固定と流し直しは組込み先の担当。`=` の完全一致の指定、`Cargo.lock` のコミット、tag・commit・版の記録を下の 7 章の欄に残す。path 依存の `=0.0.0` の結合の注意は 4/6 を引く。

### 2 依存の検査の流し直し（担当は本体。4/6・5/6 と同じ形）

- client を根に `cargo deny --manifest-path crates/client/Cargo.toml --locked --format json check --config deny.toml bans` を、既定と `--exclude-dev` の 2 通りで流し、JSON の code 別の件数で読む。
- `cargo tree -p fandhe-auth-client -e normal,build -i rsa`、`make rsa-absent`、`make lib-deps`、`make crate-deps`。
- `rsa` が 1 件でも出たら差し替えを止める。例外は足さない（`DPOL-20`・`DPOL-21`）。advisories・licenses・sources は `TASK-101`・`TASK-673` の範囲。

### 3 同じ試験を旧新の両方に流す（`ACPT-16`。実の版での実施は組込み先、試験の定義と記録は本体）

- `SIGN-48` の水準で流す。`SIGN-5` の 10 区分全て（期限切れ・ヘッダの `alg` の書き換えを含む）、`SIGN-10` の 6 通り、`SIGN-11` のクレームの形、`SIGN-17`（`exp == now` の拒否）、正常系の ES256・RS256。
- `SIGN-49` の 2026-12-12 の追記により、関数だけでなく、固定した版のゲートと検証済みトークンのキャッシュを通した経路でも流す。正常なトークンを入れた後に負の区分を流す形を含む。
- 3/6 の表（`rejection_matrix.rs` 等）を対照に使う。件数の水準は `ACPT-45` が受ける。
- 条件は、負の区分（拒否区分）の受理が旧・新とも 0 件で、かつ正常系の ES256・RS256 は旧・新の両方で受理されること。区分ごとの旧・新の受理／拒否は 7 章の表に残す。

### 4 人の判定と二つの分かれ道（`SIGN-49` の 2026-10-27 の追記の (1)。最終は試験の結果で人が決める）

- (i) 全区分で `REQ-16` が通る場合: 薄い検証部の重複を外す（`A-2026-10-15-6`）。
- (ii) 通らない区分がある場合: その区分だけを薄い検証部で包む・補う（`OCL-54` の 2026-12-12 の追記）。種別ごとのクレームの検査（`SIGN-11`）は補う側に残りうる（`SIGN-48` の追記）。
- どちらも既定にしない。1/6 の 6 章 (ii) は未決のまま残る。

### 5 差し替えの実施（担当は本体。4 章の判定の後）

- 許可する署名方式は登録の設定から組み立て、discovery・ヘッダから導かない（`OCL-54`・`SIGN-50`。導く経路 0 件）。
- 拒否の区分（`OCL-55`。受け先は `TASK-320`）と秘密値の扱い（`SECR-11`・`SECR-12`）は今の強さのまま。署名の計算は自作しない（`DPOL-4`・`LIB-21`）。
- 外した段の試験は消さず新しい経路へ移す。期待は緩めない（`AUDB-6`）。
- 残る `TODO(TASK-672)`（暗号 crate・RSA の鍵長の下限・`azp`・`iat`）・`TODO(TASK-685)`・`TODO(TASK-324)` の行き先を差し替えの PR で確かめる。追跡先の振り直しは人が決める。
- 公開 API・設定の型を変えたら破壊的変更の印を付け、版の上げ方を伺う（`.claude/rules/conventional-commits.md`）。 （→ 2026-12-25: 最初の公開までの意図した破壊的変更の PR は、`D-2026-12-25-4` の (3)(j) で改められた。`task-717-version-bump.md`）
- JWKS の取り直し（`SIGN-46`）は `TASK-372`・`TASK-527` の範囲で、この手順に含めない。

### 6 流し直しと戻し方

- 差し替えの後に `make lint`・`make test`・`make check` と 2 章の検査を新たに流す。決まった形での bans の流し直しは `TASK-101`、CI への結線は `TASK-680`。
- 版を上げるたびに 1〜3 章をやり直し、再試験の記録を残す（`ACPT-16`）。
- 新しい版が通らなければ、前の固定の版と今の経路を保ち、差し替えない。

### 7 記録欄（空。実施のたびに人が記入する）

| 項目 | 値 |
|---|---|
| 固定した `REQ-16` の版（tag・commit） | （空） |
| base・cargo・cargo-deny の版 | （空） |
| 2 章の検査の結果（`rsa` の件数・終了コード） | （空） |
| 着地点（b1／b2）・分かれ道（i／ii） | （空） |

| 区分（`SIGN-48`） | 旧（薄い検証部） | 新（`REQ-16`） | ゲート・キャッシュ経由 |
|---|---|---|---|
| `SIGN-5` の 10 区分・`SIGN-10`・`SIGN-11`・`SIGN-17`・正常系 | （空） | （空） | （空） |

限界:

- 文書だけで何も実行していない。前提 (a)〜(d) は未決。
- 担当の書き分けは spec の行と対応表の読みで、受け先の確認の記録ではない。
- `rsa` の検査は名前で当たる bans だけで、5/6 と同じ限界を持つ。

`DPOL-21` を満たしたとは言わない（未評価。`ACPT-7`・`CG-2`）。規則 1 の確認の記録・`LIB-15` の判定に当たらない。

判定者・日付・結果: （空。人が記入する）
