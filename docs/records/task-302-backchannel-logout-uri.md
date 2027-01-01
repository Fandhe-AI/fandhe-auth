# TASK-302 `backchannel_logout_uri` の検査の記録

対象の行は `OCL-13`（検討中。この記録は確定にしない。`ACPT-7`）。置き場は今の `crates/core/src/client_registry/backchannel_logout.rs`。
予定の置き場の crate は無く、`LIB-15` の判定が記録されるまで足さない（`D-2026-12-03-20` の (4)(c)(ii)）。

## 1/4（#432）本番の URL 検査

- `load::load_registrations` が必ず呼ぶ。https だけを受け付け、http・他の scheme・解釈できない URL は拒否する（allow-list）。scheme は大文字小文字を区別しない。
- 解析は自前の最小限（`dpop/htu.rs` に倣う）。空白・制御文字・非 ASCII・不正な host・port を拒否する。名前解決も接続もしない（`HOST-7`）。
- userinfo つきは、#433 の専用の理由が入るまで「解釈できない URL」として拒否する（fail-closed）。
- 拒否の理由は値を持たない（`SECR-11`・`SECR-23`）。検査を外す設定は置かない（`DPOL-32`）。
- この段では開発の例外が無く、`http://localhost/...` も拒否される。

### 人の判断の待ち

- fragment の拒否（`OCL-13` に無いため入れていない）。
- 自前の解析の確認（`TASK-83`）。

## 2/4 userinfo の拒否（#433）

- 専用の理由 `UserInfo`（文言は英語の固定文。値は持たない。`SECR-11`・`SECR-23`）を足した。拒否の有無は 1/4 から変わらず、理由が `Malformed` から切り替わるだけである。
- 判定の順序: http など https 以外は `NotHttps` が先（userinfo つきの http も `NotHttps`）。https では authority（`//` の後から最初の `/`・`?`・`#` の手前）に `@` が 1 つでもあれば、host・port の解析より前に `UserInfo` とする。空の userinfo・`@` が複数・host や port が不正な形・IPv6・見かけの host を偽る形を含む。
- authority の外（path・query・fragment）の `@` は userinfo ではなく、受け付けたままにする。host の `%40` は `Malformed` のまま。
- #434 への申し送り: 開発構成で localhost の http を受け付ける例外を足すときも、`has_userinfo` の判定がその例外に飛ばされない位置に置く（`OCL-13`・`DPOL-32`）。この段では例外を足さない。
- `OCL-13` は検討中のまま（`ACPT-7`）。

## 3/4 開発構成（#434）

範囲は `D-2026-12-12-17` の (3)(c) に従い、issue の文（loopback の http）より狭い。受け付けるのは、開発プロファイルを選び、scheme が `http` で、host が `OPRV-73` の localhost の判定（`localhost` か `.localhost` で終わる完全なラベルの名前。ASCII の大文字小文字は区別しない。末尾のドットは拒否）を通る URL だけ。`127.0.0.1`・`[::1]` は開発でも `NotHttps`。

- 判定の順序（開発の http）: `//` が無ければ `Malformed`。authority に `@` があれば host の解析より前に `UserInfo`（1/4 と 2/4 の申し送りのとおり、localhost の判定に飛ばさない）。localhost でなければ `NotHttps`。その後に port・percent の検査（`Malformed`）。https の判定はプロファイルによらず同じ。本番の http は userinfo つきでも `NotHttps` のまま。
- `ProviderProfile`（`provider_profile`。crate 内。`Default`・bool の引数・feature・環境変数なし）を、`DPOL-32` の例外 (i) の候補（http を受け付ける唯一の入口）として新設した。例外 (i) に含める利用者の決定は `D-2026-12-12-17` の (3)(c) にある（`D-2026-12-12-15` の (3)(b)・`D-2026-12-12-16` の (3)(b)）。未了なのは `DPOL-32` の走査の許可リストへの掲載と走査の拡張で、#3570・`TASK-273` で行う（許可リストへ載せるのは利用者の決定の記録の後）。結線までは `development_for_issuer` を `cfg(test)` にとどめ、本番の経路から `Development` を作れない。拒否の理由の列挙・誤りの文言は増減しない。
- `TASK-273` への申し送り: 開発を選べるのを発行者の URL が localhost のときに限る検査と `ValidConfig` への結線（#3570）、`iss`・`redirect_uri` での `is_localhost_host` の再利用、`DPOL-32` の走査の許可リストへの載せ方（承認は人の記録の後）。結線時は `cfg(test)` を外し `ValidConfig` 経由に限る。`*.localhost` の解決先の担保は送出側（`TASK-389`・`TASK-401`）。
- `OCL-13` は検討中のまま（`ACPT-7`）。

## 4/4 1 クライアント 1 件の制約・構成別の試験（#435）

本番のロジックの変更は無い。1 クライアント 1 件は既存の loader が保つ。試験は `crates/core/src/client_registry/load_tests/bcl_one_per_client_tests.rs`。

- 1 つの登録に項目を 2 回入れると、値の組によらず `RepeatedItem`（本番・開発の両方。項目の重なりの判定が URL の判定より前）。一覧の形は 1 件でも `InvalidItem`。同じ `client_id` の再登録は `RepeatedClientId`。拒否の文言に入力の値は出ない（`SECR-11`・`SECR-23`）。
- sector の受け口（`OCL-42`）との分離は、今ある範囲だけ確かめた: 項目の一覧に logout の宛先は 1 つ、判定が `sector_identifier`・`first_party_rp` の有無で変わらない、同じ sector の 2 クライアントが各自の値を持つ。受け口の欄の形と重ね書きの拒否は `TASK-316`（#2152・#2155）へ申し送る。満たしたかの判定は人が行う（`ACPT-7`）。
- 構成別の表（`D-2026-12-12-17` の (3)(c)）: 本番と開発の差は localhost の http（開発のみ受付）、ユーザー情報つきの localhost の http（本番は `NotHttps`、開発は `UserInfo`）、不正な port（本番は `NotHttps`、開発は `Malformed`）。IP リテラルは開発でも `NotHttps`。
- 範囲外: 許すネットワークの CIDR（`TASK-389`）、送出時の検査（`TASK-389`・`TASK-401`）、`DPOL-32` の走査の許可リスト（`TASK-273`・#3570）。
- `OCL-13` は検討中のまま（`ACPT-7`）。

2027-01-01 追記（#8340。上の文は記録した時点のもので、書き換えない）:

- 1/4 の「人の判断の待ち」の fragment の拒否は、利用者の指示「今後の確認は推奨で進めてください」により推奨で進めた（番号 318。厳しくする向き）。個別の答えではなく、最後に利用者が確認する。`OCL-13` に条件が無いことは変わらない。根拠は OpenID Connect Back-Channel Logout 1.0 の 2.2。
- 2/4 の「authority の外の `@` は受け付けたままにする」のうち、fragment の中の `@` は、userinfo ではなく `Fragment` の理由で拒否になった。path と query の `@` は今も受け付ける。
- `OCL-13` は検討中のまま（`ACPT-7`）。詳細は `task-779-reject-list.md` の #8340 の追記。
