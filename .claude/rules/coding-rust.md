---
paths:
  - "crates/**"
  - "**/*.rs"
description: >
  fandhe-auth（組込み先が組み込むライブラリの本体）の Rust コードを書くときの規約。workspace と crate の表（段階 1・段階 2・組込み先の担当・位置が未定、
  2026-12-03 の線引き〔D-2026-12-03-20〕で予定の任意の別 crate。
  crates/<名前>）、crate 間の依存の向き（DPOL-1・3・7・39・40）、時刻・乱数・ID の注入、#![forbid(unsafe_code)] の既定と例外手順、
  MSRV 1.100・edition 2024（D-2026-11-20-12）、ログ・誤り応答の文言は英語（D-2026-11-20-13）、試験用の分岐を feature・環境変数で作らないこと（DPOL-27〜32）、本体の判定が返す誤りの種類と列挙防止
  （THRT-25・27 ほか。応答の出力は組込み先）、本番に持ち込まない PoC 由来物を定める。境界は library-boundary.md、
  秘密値・DB・依存・Web のセキュリティ要求は別 rule を参照する。
---

# Rust コーディング規約（fandhe-auth）

根拠は `docs/spec/04-behavior/` の ID。引く ID の多くは「検討中」（本番の crate が無いため）だが、守る規則として扱う。
spec の読み方は `./spec-reference.md`。この repo は組込み先が組み込むライブラリの本体で、HTTP の受付・DB の実装・配備は組込み先が持つ（`./library-boundary.md`）。

## workspace と crate

本体の crate は repo ルートの 1 つの workspace に置く（DPOL-37・DPOL-41・LIB-14）。crate 名は接頭辞 `fandhe-auth-` 付き、
ディレクトリは接頭辞を除いた `crates/<名前>`（`D-2026-10-27-8`・`D-2026-10-28-1`・`D-2026-10-29-2`）。

名前は利用者の決定で、段階（下の区分）は spec 上〔提案〕である（`LIB-14`・`A-2026-10-30-9`。`LIB-14` は検討中）。
TASK-3・TASK-5 の追随は「推奨で決めた置き方」と書かれている（`05-tasks.md`・`D-2026-11-04-6`）。段階を確定した構成として書かない。
2026-12-03 の線引き（`D-2026-12-03-20`）で core を誰もが使うものに絞り、Provider・passkey・方式の検証を任意の別 crate に置く向きになった。
置き場の語・守る規則・未決は `./library-boundary.md` の「2026-12-03 の線引き」が持ち、下の表には予定だけを注記する。

| 区分 | crate（ディレクトリ） | 役割 | 扱い |
| --- | --- | --- | --- |
| 段階 1 | `fandhe-auth-core`（`crates/core`） | 型・判定・プロトコル処理・ストレージ契約の trait（I/O なし）。プロトコル処理のうち Provider の部分と passkey・方式の検証は、任意の別 crate へ置く向き（F-oidc・F-pkey・F-amth） | 作る前提 |
| 段階 1 | `fandhe-auth-secret`（`crates/secret`） | 秘密値の型（`./secret-values.md`） | 作る前提 |
| 段階 1 | `fandhe-auth-db-tests`（`crates/db-tests`） | 契約テスト（`./db-layer.md`）。`client` にも依存（TASK-325） | 作る前提 |
| 段階 1 | `fandhe-auth-client`（`crates/client`） | RP（ログインを使う側）向け。同じ repo の別 crate とする案（`Q-2026-10-30-7` の推奨）。発行側と検証側が共有する型と検証部を持ち、Provider の crate が依存する向き（B-shared-types。`LIB-2` の文との関係は `D-2026-12-03-20` の (5)(l)） | 作る前提 |
| 段階 1 | `fandhe-auth-plugin-oidc`（`crates/plugin-oidc`） | 外部ログイン Plugin の OIDC 共通部品。同梱の Plugin（本体に含めない。PLG-26） | 作る前提。名前は決定済み（`D-2026-11-20-2`。crates.io の空きは未照会。公開するかは別に決める） |
| 段階 2 | `-backend`（`crates/backend`） | `fandhe-backend` の HTTP の型との接続の部品（任意。`TASK-9` の暫定の置き場。下記）。Cookie の属性の要求値（`SESS-1`・`CSRF-49`・`CSRF-50` と、`SESS-5` の削除の `Set-Cookie` の部分）の仮の置き場（`crate-web`。B-cookie。`LIB-15` の判定まで保留。`SESS-3`（値を返さない設計・`HttpOnly`）は core（`D-2026-12-05-1` の (3)(e)）。`SESS-5` は `split` の予定で、本体の部分（ログアウト前の値での要求の成功 0 件。API 経路は 401、ページ経路は 303）は core、削除の `Set-Cookie` の部分が `crate-web`（`D-2026-12-05-5` の (3)(e)。ブラウザの `__Host-` Cookie が消えることの要求値の置き場は未決（`D-2026-12-06-9` の (5)(g)。受け先のほかの中身（確認の方法・記録の扱いなど）が残るかも、記録者が確かめていないため未決（同）。ブラウザでの確認の受け先は組込み先。`D-2026-12-06-9` の (3)(h)。実行の受け先と読むのは同 (4)(i) の記録者の読み）で行のまま効く。`D-2026-12-05-5` の (5)(e)・`D-2026-12-05-6` の (5)(b)）） | 暫定で workspace に残す（`D-2026-11-20-1`）。`interim` に中身を足す前、または `fandhe-backend` への依存を足す前の早い方で `LIB-15` の判定を記録する（`D-2026-11-20-3`）。最初のリリースには含めない扱い |
| 段階 2 | `-webauthn-wasm`・`-frontend` | ブラウザ側 WebAuthn モジュール・画面部品（任意） | `LIB-15` の基準を満たしたとき。作る前に利用者に確かめる |
| 段階 2 | SAML・ID トークンを使わない SNS の OAuth の Plugin | 外部ログイン Plugin | `LIB-15` の基準を満たしたとき。作る前に利用者に確かめる。名前は未決 |
| 組込み先の担当 | `-db-pg`・`-db-fandhe`・`-db-migrate`・`-server` | DB の実装・migration・認証サーバーの bin | 本体の workspace に含めない。作らない |
| 試験専用 | `fandhe-auth-rp-stub`（`crates/rp-stub`） | 登録済みの自社クライアント（RP）の検証用 stub（仮称・TASK-7。本体・Plugin からは依存しない。試験専用の it-harness と、試験〔dev〕だけの load-harness が依存する。TASK-10 (3/6)・TASK-12 (5/10)。許可表の行は人の確認待ち） | 段階 1 のリリースに含めない |
| 試験専用 | `fandhe-auth-console-stub`（`crates/console-stub`） | console の検証用 stub（仮称・TASK-8。本体・Plugin からは依存しない。試験専用の it-harness だけが依存する。TASK-10 (4/6)。許可表の行は人の確認待ち） | 同上 |
| 試験専用 | `fandhe-auth-it-harness`（`crates/it-harness`） | 結合試験のハーネスの枠（仮称・TASK-10。本体・Plugin からは依存しない。試験専用の load-harness だけが試験〔dev〕で依存する。TASK-12 (5/10)。許可表の行は人の確認待ち。追記〔2026-12-26。#7886〕: 通常の依存に `minimal-host` を足した。利用者の決定 `D-2026-12-25-3` の (3)(h)。緩める向き） | 同上 |
| 試験専用 | `fandhe-auth-e2e-harness`（`crates/e2e-harness`） | passkey の E2E のハーネスの枠（仮称・TASK-11。依存先は secret のみ〔セッション ID を秘密値の型で持つ。利用者の承認 2026-11-20〕。2026-12-21 の追記: dev だけで core にも依存する〔TASK-524 3/8。#627 のコメントの決定で spec に記録なし〕。どの crate からも依存されない） | 同上 |
| 試験専用 | `fandhe-auth-load-harness`（`crates/load-harness`） | 計測・集計・負荷の生成の部品（仮称・TASK-12。どの crate からも依存されない。試験〔dev〕だけ it-harness・rp-stub・secret に依存する。許可表の行は人の確認待ち。追記〔#7891〕: 試験〔dev〕だけ `minimal-host` も足した。`D-2026-12-25-3` の (3)(h)。緩める向き） | 同上 |
| 試験専用 | `fandhe-auth-trial-deps`（`crates/trial-deps`） | TASK-4 の依存選定の試し実装（仮称・#35。`publish = false`。どの crate からも依存しない） | 同上 |
| 試験専用 | `fandhe-auth-adapter-pg`（`crates/adapter-pg`） | credential 登録の PostgreSQL 参照実装（仮称・TASK-587 2/4・#714 のコメントの記録による。`publish = false`。通常の依存は core と sqlx、試験で it-harness。本番の crate からは依存されず、本番の DB 実装・migration ではない〔DPOL-37・DPOL-38〕。許可表の行は人の確認待ち。2026-12-14 の追記: TASK-590 2/4・#733 で復旧コードの参照実装を足し、通常の依存に `ring`、試験の依存に secret が加わった。この 2 つは利用者の承認済み〔2026-12-14。PR #6741 のコメント〕。追記〔2026-12-26。#7888〕: 試験の依存に `minimal-host`〔`D-2026-12-25-3` の (3)(h)〕） | 同上 |
| 試験専用 | `fandhe-auth-minimal-host`（`crates/minimal-host`） | 最小の組込み先・メモリの代替アダプター・模擬 Plugin の置き場（仮称・TASK-716。本番の crate・Plugin からは依存されない〔試験専用の crate からの辺は後続で足しうる〕。依存は本体の公開 API へ一方向で、辺は後続の段で足す。許可表の行は人の確認待ち。追記〔2026-12-23。TASK-716 3/10・#5204〕: `core`・`secret` への辺を足し、依存ポートの代替実装を置いた。TASK-716 6/10・#5207: 契約テストを流すため、試験〔dev〕だけ `db-tests` への辺を足した〔人の確認待ち〕。追記〔2026-12-26。#7886〕: `it-harness` が通常の依存で使う。`D-2026-12-25-3` の (3)(h)。上の「後続で足しうる」の残りは `load-harness`・`adapter-pg` の試験の依存だけ。追記〔#7891・#7888〕: その 2 つも足し、残りは無い） | 同上 |
| 試験専用 | `fandhe-auth-third-party-host`（`crates/third-party-host`） | 第三者の組込み先に見立てて契約テストを流す（仮称・TASK-718。通常の依存は core・secret（secret は TASK-718 3/10 で宣言）、試験で db-tests・client。どの crate からも依存されない。`D-2026-12-24-9` の (3)(a)。client は `D-2026-12-28-1` の (3)(i)） | 同上 |
| 位置が未定 | `-db-contract`・`-types`・`-webauthn`・`-provider`・`-keys` | 契約 trait・共有型・WebAuthn アダプタ・Provider 層・鍵管理 | 独立 crate か `-core` の中かは未定（`PoC-15` の後に `LIB-15` の基準で決める。判定は人。`DPOL-38`・`DPOL-41`。TASK-4 の扱い〔2026-11-20 の追随〕の (4) が挙げる残りの対象〔構文木の走査・property test と fuzz・構造化ログと計測の口〕に無い）。2026-12-03 の線引きでは、Provider 層と鍵管理は Provider の任意の別 crate、WebAuthn は passkey の任意の別 crate に置く向き。core の契約 trait は誰もが使う store だけで、任意の crate の store の契約はその crate が持つ向き（B-store）。名前は下の行と同じく未決 |
| 予定（未作成） | Provider・passkey・方式（TOTP・コード・API Key）の任意の別 crate | 自社発行の Provider（署名と鍵・エージェントの認可を含む）・passkey の検証・方式の検証 | 名前・段階は未決（`D-2026-12-03-20` の (5)(d)。`crate-provider`・`crate-passkey`・`crate-amth` は仮の呼び名）。`LIB-15` の判定を人が記録するまで足さず、今の行の置き場で扱う（同 (4)(c)(ii)）。足す前に利用者に確かめる |

2026-12-21 追記（#6356）: この表は `scripts/check-crate-deps.sh` が読む。workspace の member は 2 列目に `` `crates/<名前>` `` を書き、同じディレクトリを 2 行に書かない。member と表の食い違いは検査が失敗にする。
2026-12-21 追記（#6510。`D-2026-12-09-2` の (3)(P-20)・`LIB-14`）: 同じ検査が `publish` の形も区分と照合する。段階 1 は `publish.workspace = true` の継承、ほかの区分は各 `Cargo.toml` の `publish = false` の直書きだけを合格にし、外れた形は失敗にする。

- 「組込み先の担当」の crate の名前は、将来の切り出し候補として spec に残るだけで、本体の最初のリリースに含まれない（LIB-14）。
- `fandhe-auth-backend`（`crates/backend`）: 名前の採用は `D-2026-10-29-2` で spec に記録済み（`D-2026-11-06-6`）。役割は spec に合わせ、
  段階 2 の任意の接続部品とする（利用者の決定 2026-11-19。この役割の決定は spec に記録が無く、役割は `LIB-14` に合わせる。
  暫定の置き場として残すことの記録は `D-2026-11-20-1`）。`fandhe-auth-server`・outbox の配送・CSRF Gate の登録は組込み先で、この repo では作らない
  （LIB-14・AUDB-22 の行内分割〔配送は組込み先〕・`csrf-ssr.md` の適用範囲）。当初の役割（ハンドラ・outbox を持つ lib）は 2026-10-29 時点の記録で、書き換えない。
- 2026-12-09 の追記（`D-2026-12-09-2`。利用者の一括の答え「全て推奨で」（個々の問いへの答えではない。範囲は選ばれた選択肢の題と説明文まで。同 (4)(a)。記録者の読み）。上の表と文は記録した時点のもので、書き換えない）:
  - 段階 1 以外のメンバー（試験専用の stub・ハーネスと `crates/backend` など）は、各 `Cargo.toml` に `publish = false` を直接書く。段階 1 の 5 crate だけが `publish.workspace = true` を継ぐ（(3)(P-20)。`LIB-14` の「最初のリリースのメンバー」は「publish を workspace から継ぐメンバー」と読み、段階 1 の許可表との照合に足す。反映は別の作業）。
  - 上の `client` の行の `LIB-2` との関係（`D-2026-12-03-20` の (5)(l)）は、検証部を `client` に足す最初の TASK の計画の前に、依存の実数（`cargo tree`）を材料に伺う（(3)(P-16) の選ばれた選択肢）。「または `LIB-15` の判定のときの早い方」は答えの度合い（記録者の読み）で、同 (5)(k) に伺う時期として載る。それまでは `LIB-2` の今の文で検査し（`make lib-deps`）、`client` に暗号・JOSE の依存を足さない。
  - `SESS-5` の Cookie が消える要求値の置き場は、削除の `Set-Cookie` と同じ Web 向けの部品（`crate-web` の予定。`LIB-15` の判定まで仮の置き場）に置く（(3)(P-05)）。規則 1 の記録までは今の `SESS-5` が効く。
  - 上の「未決」と書いた引用への対応（括弧は (3) の項の名前と、記録者の読みによる答えの度合い）: `D-2026-12-03-20` の (5)(l) → (3)(P-16)〔伺う時期を記録〕；`D-2026-12-05-5` の (5)(e) → (3)(P-05)〔答え〕；`D-2026-12-05-6` の (5)(b) → (3)(P-05)〔答え〕；`D-2026-12-06-9` の (5)(g) → (3)(P-05)〔答え〕；`Q-2026-11-20-1` → (3)(P-20)〔答え〕。どの行の要求値も変わらず、規則 1 の確認の記録に当たらない（同 (4)(d)）。
- `crates/backend` の扱い（`D-2026-11-20-1`・`D-2026-11-20-3`。判定は人が行う）:
  - `TASK-9` の暫定の置き場（`interim` module）として workspace に残す。`LIB-14` の最初のリリースには含めない扱い。
    ただし今の `LIB-14` の操作では段階 2 のメンバーとして見つかる。メンバーから除くか・どの仕組みで除くかは未決（`Q-2026-11-20-1`）。
    （→ 2026-12-09: 除く仕組みは、spec の `D-2026-12-09-2` の (3)(P-20) に答えが出た。選ばれた選択肢は「除く。段階 1 以外のメンバーは各 Cargo.toml に publish = false を直接書く」（利用者の一括の答え「全て推奨で」（個々の問いへの答えではない。範囲は選ばれた選択肢の題と説明文まで。同 (4)(a)。記録者の読み））。上の「未決」は記録した時点の文で、書き換えない。この repo の各 `Cargo.toml` への反映は別の作業。どの行の要求値も変わらず、規則 1 の確認の記録に当たらない（同 (4)(d)））
  - `interim` に最初の中身を足す前、または `fandhe-backend` への依存を足す前の早い方で、`LIB-15` の 4 基準の判定を記録する。
    **判定を記録するまで、`crates/backend` のどこにも（`interim` の外の新しい module・ファイルも含めて）中身を足さない（自動の実装を含む）**。記録は人が行う。進めてよいのは、記録欄の (1)〜(4) すべてに「満たす」という人の記入があるときだけで、「未記入」・「満たさない」の欄があれば止めて利用者に報告する。
    今の `crates/backend`（空の枠）は `LIB-15` の期待（記録のない切り出しが 0 件）を満たしておらず、利用者がそれを判定の時点までの外れとして受け入れた（`D-2026-11-20-3` の (ア)）。
  - 作らない枠: `form_limit`（`TASK-534` は移管。実行は組込み先）、`trusted_proxy` の移管分
    （`CSRF-40`〜`42`・`CSRF-44`。`TASK-536` の accept ループと `CSRF-47`。いずれも移管済みで、実行は組込み先）。
    Gate の登録・Cookie の発行も作らない（組込み先が行う）。
  - 本体に残る部分（`LIB-1` で行ごとに判定）:
    - `CSRF-46`（`TASK-536`）の本体の部分は、`trusted_proxy` の枠の外で作る。
      `CSRF-43`・`CSRF-45`・`CSRF-52` は置き場の予定が組込み先である。`CSRF-43` の受け先の行は組込み先にあると記録されたが、同じ強さで持つことを人が確かめた記録は無い（`D-2026-12-05-4`。記録者は確かめていない）。`CSRF-45`・`CSRF-52` は、spec では組込み先の側の行の追加を待つ行のまま（`D-2026-12-05-2` の追記。`D-2026-12-05-4` では扱っていない）。（→ 2026-12-10: `CSRF-43` は `D-2026-12-10-2` で規則 1 の確認が記録された（記録者の読み。同 (4)(a)）が、`D-2026-12-10-3` の (3)(b) で範囲の条件を満たさないと記録され、(3)(a) の受け先の側の対応表の優先度の差も残るので④（表へ移すこと）から外れた。行は auth に残り、今の行のまま有効。この repo で作らず保留する扱いは、同 (5)(c) の答えが出るまで変えない（Claude の読みで、厳しい側。spec の (5)(c) が決めたのは伺う時期まで。下の「受け先の行が同じ強さで持つことを人が確かめて記録するまで保留」の条件は満たされたと読まない）（伺う時期は `TASK-462`・`TASK-535` の着手前。包括の規則の (a)）。上の文は記録した時点のもので、書き換えない）
      受け先の行が同じ強さで持つことを人が確かめて記録するまで、この repo では作らず保留する（追跡は `TASK-535`・`TASK-536`。どちらも implement-issue-tree で飛ばす 16 件に入る〔`./library-boundary.md` の「見直し 1」〕。`crates/backend` に `TODO` の枠は置かない）。
      置き場の予定が組込み先の行も、人が受け先を確かめて記録するまで、今の行の要求が有効なままである（`D-2026-12-03-20` の (4)(c)(i)）。
    - 残り 4 枠（`csrf_gate`・`set_cookie`・`local_redirect`・`no_store`）の要求値の部分。
    - 置き場は未決で、`LIB-1` の判定のときに利用者が決める。置き場が `interim` の中なら、上のとおり先に `LIB-15` の判定が要る。
      2026-12-03 の対応表の予定の置き場は、`CSRF-43`・`CSRF-45`・`CSRF-52` が組込み先（対応表の置き場の語）、`CSRF-46` の本体の部分・`csrf_gate`（Gate の判定）・
      `local_redirect`（`CSRF-33`〜`35`）・`no_store`（`CSRF-24`）が core、`set_cookie` の Cookie の属性の要求値（`SESS-1`・`CSRF-49`・`CSRF-50` と、`SESS-5` の削除の `Set-Cookie` の部分）が `crate-web`（保留）。`SESS-5` は `split` の予定で、本体の部分（ログアウト前の値での要求の成功 0 件）は core（`D-2026-12-05-5` の (3)(e)）。`SESS-3`（値を返さない設計・`HttpOnly`）は core（`D-2026-12-05-1` の (3)(e)）。
      予定であり、上の「利用者が決めるまで止める」扱いは変えない（`./library-boundary.md` の規則 1）。`set_cookie` の置き場は未決（`LIB-15` の判定まで保留）で、
      `crates/backend` への中身の追加は止める。部品を使うかどうかによらず、Cookie の要求値は今の行で効く（同規則 2。`./security.md` の「Cookie とセッション」）。
    - `CSRF-33`〜`35` など本体の契約を最初のリリースから外す決定ではない。
- 利用者の決定 2026-11-13（spec に記録なし）: `#![forbid(unsafe_code)]` を各 crate に置く（下記）。
- 表に無い crate を足すとき、段階 2・組込み先の crate を作るときは、作る前に利用者に確かめる。

## 依存の向き

- `core` は非同期ランタイム・DB ドライバ・HTTP サーバー・`fandhe-backend`・`fandhe-frontend`・`web-sys` に依存しない（DPOL-1）。
- `core` は現在時刻・乱数・ファイル・ネットワークを直接読まない（DPOL-1）。時刻・乱数・ID は引数（または注入する trait）で受け、
  同じ入力で同じ出力にする。property test で確かめる（DPOL-3）。`SystemTime::now()`・`Uuid::new_v4()`・`rand::thread_rng()` を
  `core` に書かない。値を渡すのは組込み先（暗号論的な乱数の供給元の義務も組込み先が持つ）で、受ける側が本体（DPOL-3・HOST-1・HOST-2）。
- `client`・`types`・`frontend` は `fandhe-auth-db*` に依存しない（DPOL-7）。
- `types` は I/O なし・`wasm32` でビルドできる依存だけ（DPOL-39）。
- サーバー側のビルドに `web-sys` を入れない。画面部品と WebAuthn の wasm は別 crate（DPOL-40。段階 2 のブラウザ側モジュールに絞られた。サーバーのビルドの確認は組込み先のビルドにも課される）。
- 本体の範囲は契約 trait・契約テストまで（DPOL-38 の改訂）。運用・検査用の `Ops`・`-db-migrate` は組込み先の担当で、HTTP の経路から `Ops` へ到達できないことの確認も組込み先が行う。
- 本体から Plugin・組込み先への依存を作らない（LIB-2・LIB-4。`./library-boundary.md`）。
- `iss` は設定の型で受け、固定値を置かない（DPOL-48）。
- 判定・承認の経路に LLM・検索のクライアントを入れない（HAPR-1・SECR-28。詳細は `./security.md`）。
- 依存の向きの機械的な検査は TASK-3 で作る（TASK-3 は段階 1 に絞られた）。依存を足す手順は `./dependency-policy.md`。

## unsafe・MSRV・edition・整形

- 各 crate のルート（`lib.rs`・`main.rs`）に `#![forbid(unsafe_code)]` を置く（利用者の決定 2026-11-13。spec に記録なし）。
- 例外が要るときは、外す crate・理由・代替案を書いて利用者の承認を待つ。AI の判断で外さない・`deny` に緩めない。
- MSRV は 1.100、edition は 2024（利用者の決定。`D-2026-11-20-12`）。`rust-version`・`edition` にはこの値を書く。
  組込み先は stable の 1.100 以上が要る（spec の「main の読み」で、規約としては断定しない）。
  `rust-toolchain.toml` を置くか・toolchain の固定の仕方は **未定**（決まるまで推測で足さない）。
- rustfmt・clippy の設定とビルド手順は TASK-3 で決まる。決まるまで独自の lint 設定を足さない。
- Cargo のプロファイルは `./rust-build-profile.md`。

## 試験用の分岐を作らない

- 試験用のログイン・ログインを省く分岐・検証（CSRF・署名・PKCE・redirect URI・TLS）を外す分岐を、cargo feature・`cfg(feature …)`・
  環境変数・設定ファイル・引数・要求ヘッダのどれでも作らない（DPOL-28・DPOL-30・DPOL-32、HAPR-2、CSRF-7）。
  適合性テストは Provider を変更せず、本体に試験用のコードを入れない（DPOL-27。ブラウザの自動操作を伴う実行環境は組込み先）。
- 検証を外す意味の設定・分岐を作らない。`disable`・`skip_`・`bypass`・`no_csrf`・`insecure`・`allow_all`・`without_gate`・
  `no_gate`・`unchecked` の語は CI の走査が数える（DPOL-30）。検証と無関係な用途で使うときも、走査に掛かる前提で名前を選ぶ。
- 本番に現れない例外は、契約テストの変異スイッチ（DPOL-31）とメモリの代替アダプター（LIB-6）の 2 つだけ。条件は `./dependency-policy.md` の feature の節に従う。
- 本体の設定は引数（設定の型）で受け、検査関数で検証する（LIB-1）。`fandhe-auth-core` は環境変数・ファイルを直接読まない（HOST-22）。
  他の crate が環境変数を読むなら、接続先・待ち受け・ログの置き場などの設定値だけで、読む変数の一覧を残す（DPOL-32）。
  環境変数・秘密値の読み込みと待ち受けは組込み先の担当。
- 相手側が未決の値は設定で受け、試験用の仮の値で実装する。本番の値を推測で置かない（`A-2026-10-28-1`〜`14`）。

## 誤り応答と列挙防止

判定の意味・種類は本体、応答（状態コード・本文・ヘッダ）の出力は組込み先が行う（`rate-limit.md`・`csrf-ssr.md` の適用範囲）。
要求値は緩めない（`D-2026-10-30-1`）。本体の契約が要求する応答の形は次のとおり（出力の実行は組込み先）。

| 本体の判定が返す種類 | 組込み先が出す形（本体の要求。実行は組込み先） | 根拠 |
| --- | --- | --- |
| レート制限の発動 | 検証の前に 429・本文 `{"error":"rate_limited"}`。トークンエンドポイントは 429・`Retry-After`・`error` は `invalid_client`。入口ごとの形は rate-limit.md の原文を確かめる。試行の制限は組込み先の前段へ出す向きで、受け先の記録までは有効（`./security.md` の「試行の制限」） | THRT-1・THRT-21 |
| CSRF の拒否 | 403・本文なし（Gate の登録と実行は組込み先） | CSRF-1 |
| 本文の上限超過 | 413（実行は組込み先。旧 CSRF-37・CSRF-39） | 移管済み |
| fail-closed（DB 不達など） | 503・`Cache-Control: no-store`・本文空・`Retry-After`（入口ごとの差は原文を確かめる） | AVLB-22 |

- ログと誤り応答の文言は英語で書く（`D-2026-11-20-13`）。外に返す誤り応答の形は spec（THRT-1 等）に従い、ここで文言を決めない。
- 外に出す失敗理由は 1 種類に統一する（`login_failed`・`recovery_failed`・`invite_invalid`）。登録済み・未登録で本文と状態コードの差 0（THRT-25）。
- 存在しないハンドルにも同形の challenge を返す。偽の credential ID を作る鍵は永続化する（THRT-27）。
- 画面・応答にスタックトレースや DB の状態などの内部の事情を出さない（LGUI-14。画面の安全条件は `ui-safety.md`）。
- 誤り型の `Display`・`Debug` に秘密値や SQLSTATE を載せない（`./secret-values.md`・AUDB-5）。

## ログ

- 構造化ログ・計測は、本体の依存に置くのは出す口（facade）だけで、受ける側（subscriber・exporter・保存先）は組込み先が選ぶ（`D-2026-11-20-5`・`LIB-1`）。
  ログの出す口は `tracing`、計測の出す口は `metrics`（利用者の決定。`D-2026-11-20-8`）。
  試験でログを捕まえる受ける側の `tracing-subscriber` は、`SECR-23` の試験のためだけに dev-dependencies へ置いてよい。本番の依存の木には入れない（`D-2026-11-20-7` の K7）。
  口の feature は、`tracing` は `std` だけ（`#[instrument]` を使わない）、`metrics` は既定（feature が無い）。利用者の決定（`D-2026-11-20-14` の (4)(b)。feature の選び方は `./dependency-policy.md`）。
  `log` crate を経由した記録は、本番の `SECR-23` の試験（`TASK-518`）で捕まえる対象に含める（`D-2026-11-20-14` の (4)(f)）。依存の版の固定の手順は spec に記録が無く **未定**。
  `tracing` と `log` の経路ごとに捕獲を用意し、経路ごとに陽性対照で検出を確かめる（根拠は AAUD-30・AAUD-31〔TASK-500〕）。試し実装の捕獲は `tracing` の経路だけで、`log` の記録は届かない。捕獲の具体の作りは TASK-518 で決める。
  秘密値を出さない要求は変えない（SECR-23・SECR-24・SECR-26・SECR-27）。
- 監査は業務トランザクションの ROLLBACK の後に書く（AUDB-26）。
  本体が他へ渡すデータに秘密値を出さない（SECR-23・SECR-24・SECR-26・SECR-27。前段のログの `SECR-25` は移管済みで、実行は組込み先）。

## 本番に持ち込まない PoC 由来物

- 試験用のログイン、試験用の scope→claim 表（DPOL-28・CLM-25。試験コードの中にだけ置く）。
- PoC の秘密値型 3 実装（`fandhe-auth-secret` の 1 つに統合。SECR-15・SECR-31）。
- PoC の比較用 `alt/`（DPOL-10）と PoC の固定値（60 秒・300 秒など。要件の値ではない。04-behavior/README.md の ID 規約 (a)）。
- PoC のコードを写すときは、値が要件か PoC のパラメータかを原文で確かめる。

## 関連 rule

- 境界・段階: `./library-boundary.md` / spec の読み方: `./spec-reference.md`
- 秘密値: `./secret-values.md` / DB 層: `./db-layer.md`
- 依存: `./dependency-policy.md` / Web のセキュリティ要求: `./security.md`
