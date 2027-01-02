# TASK-781 RP の設定の検査（`RpConfig`）の記録

## 1/8: 型と検査関数の骨組みの確認（#5442）

### 位置づけ

- 行は `PKEY-40`。基準のコミットは `e355bc28c`（`origin/main`）、spec の pin は `30fab29`。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・関数の名前は仮称。
- 型と検査関数の骨組みは `TASK-197` の PR で入っていた。この段は動作を変えず、コメントの追跡先と古い説明だけを直した。

### 受け入れ条件と根拠

| 受け入れ条件 | 根拠 |
|---|---|
| 型と検査関数の骨組みがある | `crates/core/src/rp_config.rs` の `RpProfile`（公開）、`RpConfig`・`new`・`validate`・`RpConfigRejected`（crate 内） |
| `PKEY-40` に沿う | 下の「`PKEY-40` との対応」。組ごとの結果は `task-197-rp-config.md`（1 組は行の期待と合わない） |
| ビルドが通る | `make build` が終了コード 0 |

### `PKEY-40` との対応

| 行の操作 | 試験（`rp_config::tests`） |
|---|---|
| (a)・(b)・対照 | `pkey40_pair_outcomes_by_profile` |
| (c) 公開サフィックスの 10 組 | `production_rejects_ten_public_suffix_pairs` |
| (c) http の origin の 10 組 | `production_rejects_http_origin_pairs` |
| 2026-12-12 の追記: 開発の区分の localhost でない origin の拒否（localhost に限ることは `D-2026-12-12-16` の (3)(b)。試す組は Claude の案） | `development_rejects_non_localhost_origin_hosts` |

### 実行したコマンド（どれも終了コード 0）

- `cargo test -p fandhe-auth-core --lib rp_config`: 39 件が通り、失敗 0（変更の前後で同じ件数）
- `cargo test -p fandhe-auth-core --test rp_profile`: 3 件、失敗 0
- `cargo test -p fandhe-auth-core --test config_item_list_scan`: 14 件、失敗 0
- `cargo test -p fandhe-auth-core --doc rp_config`: 失敗 0
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8259 件が通り、失敗 0）・`make test-ci-2`（371 件が通り、失敗 0）。`make test` は実行の時間の上限で打ち切られたため、2 組に分けて流した

### 残り

- `RpConfig`・`validate`・`RpConfigRejected` を公開するかと置き場（人が決める）。`PKEY-40` は、本体が検査関数を公開し組込み先が起動時に呼ぶ形を前提にする（根拠は〔提案〕の `A-2026-10-30-6`）。今は 3 つとも crate 内にある。2026-12-01 の利用者の決定は `RpConfigRejected` を crate 内にとどめることで、`RpConfig`・`validate` は後の PR（#6562）がそれに合わせた（Claude の読み）。外から呼ぶ使い方の文書（#5449）の前に要る。
- 表示名の欄を持つか（`PKEY-43` の前提に出る。検査の規則を定めた行は見当たらない）。
- `PKEY-17` と `PKEY-18` の食い違い（本番で origin が `localhost` の組。拒否のまま）。
- `webauthn-rs` 側の検査の確かめ（この repo では未検証）。
- 特別用途の TLD の下位の扱い（`task-197-rp-config.md` から引き継ぐ。人が決める）。
- `PKEY-40` は検討中のまま。
- 受ける段（Claude の案）: 公開の範囲と置き場・表示名の欄は、#5449（8/8。使い方の文書）の着手の前に利用者へ伺う。`PKEY-17` と `PKEY-18` の食い違いは #5443・#5444 で伺う。特別用途の TLD の下位の扱いは #5443 で伺う。`webauthn-rs` 側の検査の確かめは、passkey の実装の TASK で行う。

## 2/8: RP ID の検査の確認と負の試験（#5443）

### 位置づけ

- 基準のコミットは `cbd7cbbe4`（`origin/main`）、spec の pin は `30fab29`。
- RP ID の検査は `TASK-197` の PR で入っていた。この段は判定を変えず、試験 4 本を足し、`RpConfigRejected` の説明の 1 文を直した。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。`PKEY-40` は検討中のまま。

### 受け入れ条件と根拠

| 受け入れ条件 | 根拠（`rp_config::tests`） |
|---|---|
| 不正な RP ID の拒否（本番） | `production_rejects_rp_id_that_is_not_a_bare_dns_name`・`production_rp_id_length_boundaries`、既存の `production_rejects_malformed_rp_id`・`production_rejects_hex_ipv4_forms`・`production_rejects_localhost_rp_id`・`production_rejects_localhost_subdomain_rp_id`・`production_rejects_public_suffix_rp_ids` |
| 不正な RP ID の拒否（開発） | `development_rejects_malformed_rp_id`・`development_rejects_production_rp_ids_with_any_origin`、既存の `development_rejects_alternate_rp_id_spellings` |
| `PKEY-17` に沿う | 一部だけ。下の「`PKEY-17` との対応」（対照 1 組が不一致。足りるかの判定は人が行う） |
| 試験が通る | 下の「実行したコマンド」 |

### `PKEY-17` との対応

組の対応は `task-197-rp-config.md` と既存の試験による。

- 開発の区分で拒否する 2 組と、本番で受理する対照 1 組は一致する。
- 本番で origin が `localhost` の対照 1 組は不一致で、`PKEY-18`・`PKEY-40` (b) に合わせて拒否のまま（`production_keeps_rejecting_localhost_origin_pair`）。`PKEY-17` を全部満たしたとは扱わない。

### 実行したコマンド（どれも終了コード 0）

- `cargo test -p fandhe-auth-core --lib rp_config`: 変更の前は 39 件、後は 43 件で失敗 0
- `cargo test -p fandhe-auth-core --test rp_profile`: 3 件、失敗 0
- `cargo test -p fandhe-auth-core --test config_item_list_scan`: 14 件、失敗 0
- `cargo test -p fandhe-auth-core --doc rp_config`: 失敗 0
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8302 件が通り、失敗 0）・`make test-ci-2`（371 件が通り、失敗 0）

試験が効くことは、判定を一時的に 2 通り変えて確かめ、戻した（コミットしていない）。全長 253 の条件を外すと `production_rp_id_length_boundaries` が落ち、開発の区分の RP ID の比較を外すと足した開発の区分の試験 2 本を含む 9 件が落ちた。

### 残り

- 人が決める。まだ伺えていない。`PKEY-17` と `PKEY-18` の食い違い（本番で origin が `localhost` の組）。#5444 へ引き継ぐ。答えが出るまで拒否を緩めない。
- 人が決める。まだ伺えていない。特別用途の TLD の下位の扱い。今は 1 ラベルの名前を拒否し、`example.test` のような下位は受理する。答えが出るまで変えない。受け先は #5444 とする（Claude の案）。1/8 で #5443 で伺うとした分も、ここで #5444 に移す。
- `webauthn-rs` 側の検査の確かめと公開の範囲は、1/8 の記録のとおり。

## 3/8: 許可する origin の検査の確認と負の試験（#5444）

### 位置づけ

- 基準のコミットは `ee605869e`（`origin/main`）、spec の pin は `30fab29`。
- origin の検査は `TASK-197` の PR で入っていた。この段は判定を変えず、`rp_config::tests` に試験 7 本を足し、`development_rejects_malformed_origins` を拒否の理由まで見る形にした。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。`PKEY-40` は検討中のまま。

### 受け入れ条件と根拠

| 受け入れ条件 | 根拠（`rp_config::tests`） |
|---|---|
| 不正な origin の拒否（本番） | `production_rejects_origin_that_is_not_a_bare_scheme_host_port`・`production_rejects_allow_list_with_one_malformed_origin`・`production_origin_host_length_boundaries`、既存の `production_rejects_malformed_origins`・`production_rejects_http_origin_pairs` |
| 不正な origin の拒否（開発） | `development_rejects_localhost_lookalike_origins`、既存の `development_rejects_malformed_origins`・`development_rejects_non_localhost_origin_hosts` |
| `PKEY-18` に沿う | 下の「`PKEY-18` との対応」（ライブラリ側の検査は未検証。足りるかの判定は人が行う） |
| 試験が通る | 下の「実行したコマンド」 |

port の両端（1・65535）の受理は `production_accepts_origin_port_boundaries`・`development_accepts_localhost_port_boundaries` が持つ。文字種・長さ・port の形の規則は本体の設計で、行に定めは無い。

### `PKEY-18` との対応

| 部分 | 試験 |
|---|---|
| 本番で RP ID が `localhost` の拒否 | `production_rejects_localhost_rp_id`・`production_rejects_localhost_subdomain_rp_id` |
| 本番で RP ID が origin の suffix でない組の拒否（本体の検査関数） | `production_rejects_non_suffix_hosts`・`production_rejects_rp_id_not_origin_suffix_pairs`・`production_rejects_rp_id_crossing_origin_public_suffix`・`production_rejects_allow_list_with_one_non_suffix_origin` |
| 開発の localhost の対照の受理 | `development_accepts_localhost_control_pairs` |
| ライブラリ側の検査 | 未検証 |

`webauthn-rs` は、今は試験用の crate `minimal-host` の dev-dependency に 0.5.5 がある。RP ID と origin の検査は確かめていない。

### 実行したコマンド（下の `make test-ci-2` の 1 回目を除き、終了コード 0）

- `cargo test -p fandhe-auth-core --lib rp_config`: 変更の前は 43 件、後は 50 件で失敗 0
- `cargo test -p fandhe-auth-core --test rp_profile`: 3 件、失敗 0
- `cargo test -p fandhe-auth-core --test config_item_list_scan`: 14 件、失敗 0
- `cargo test -p fandhe-auth-core --doc rp_config`: 失敗 0
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8364 件が通り、失敗 0）・`make test-ci-2`（371 件が通り、失敗 0）

`make test-ci-2` の 1 回目は、時間を測る試験 `outbound_stalled_contract` の 1 件（`a_conforming_client_passes_the_stalled_peer_contract`、`HealthyDelayed`）が落ちて終了コード 2 だった。計算機の負荷が高い時の実行で、その試験だけの流し直し（15 件）と `make test-ci-2` の流し直しは通った。原因は調べていない。

試験が効くことは、判定を一時的に 4 通り変えて確かめ、戻した（コミットしていない）。

| 変え方 | 落ちた試験（足した分と、理由まで見る形にした分） |
|---|---|
| 本番で許可リストの先頭だけを形の検査にかける | `production_rejects_allow_list_with_one_malformed_origin`（ほか既存 4 件） |
| origin の host の DNS 名の検査を外す | `production_rejects_origin_that_is_not_a_bare_scheme_host_port`・`production_origin_host_length_boundaries`・`production_rejects_allow_list_with_one_malformed_origin`（ほか既存 2 件） |
| 開発の判定を `localhost` の前方一致だけにする | `development_rejects_localhost_lookalike_origins`・`development_rejects_malformed_origins` |
| port の範囲から 65535 を外す | `production_accepts_origin_port_boundaries`・`development_accepts_localhost_port_boundaries` |

### 残り

- 本番の区分で origin が `localhost` の組（`PKEY-17` と `PKEY-18`・`PKEY-40` (b) の食い違い）: 拒否のまま。下の出典によると、利用者は拒否のままとする推奨に「推奨で」と答えた。`PKEY-17` の対照 1 組は行のとおりにならない。仕様への注（この組は `PKEY-18` を優先する）は次の仕様の記録で足すもので、この段では足していない。`PKEY-17` を満たしたかの判定は人に残る。
- 特別用途の TLD の下位の RP ID（`example.test` など）: 本番で受理のまま。下の出典によると、利用者は受理のままとする推奨に「推奨で」と答えた。
- 上の 2 件の出典は #5444 のコメント（2027-01-01T15:33:09Z。利用者の判断を Claude が記録したもの） https://github.com/Fandhe-AI/fandhe-auth/issues/5444#issuecomment-8284433260 。2/8 の記録の「まだ伺えていない」と `task-197-rp-config.md` の「人の確認待ち」は、その時点の記述である。
- `webauthn-rs` 側の検査の確かめと公開の範囲は、1/8 の記録のとおり。

## 4/8: 環境区分の検査の確認と試験（#5445）

### 位置づけ

- 基準のコミットは `6bd533ac3`（`origin/main`）、spec の pin は `30fab29`。
- 区分ごとの検査は `TASK-197` の PR で入っていた。この段は判定を変えず、`rp_config::tests` に試験 2 本を足した。
- 「緩い設定」は spec の用語ではない。開発の区分だけが許すもの（RP ID が `localhost`、origin の host が `localhost`、http の origin）と、`PKEY-19` の公開サフィックスの RP ID と読んだ（Claude の読み）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。`PKEY-19`・`PKEY-40` は検討中のまま。

### 受け入れ条件と根拠

| 受け入れ条件 | 根拠（`rp_config::tests`） |
|---|---|
| 本番の区分で緩い設定を拒否する | `no_config_is_accepted_by_both_profiles`・`production_rejects_allow_list_with_one_localhost_or_ip_origin`、既存の localhost・http・公開サフィックスの試験 |
| `PKEY-19`・`PKEY-24` に沿う | 下の 2 つの対応（足りるかの判定は人が行う） |
| 試験が通る | 下の「実行したコマンド」 |

`no_config_is_accepted_by_both_profiles` は RP ID 5 つと許可リスト 81 通りの 405 組を、1 つの設定で両方の区分にかける。受理は開発 4 組・本番 5 組で、両方で受理される組は 0 件だった。組の選びは本体の設計である。

### `PKEY-19` との対応

20 組の対応は `task-197-rp-config.md` のとおり。この段では、本番の正しい許可リストに localhost の origin（http と https）か IP の origin が 1 件混ざると、位置によらず全体を拒否することを足した。https の localhost は RP ID の suffix でないための拒否（`PKEY-18`・`PKEY-40` (b)）で、IP の origin を形式不正とするのは本体の設計である。

### `PKEY-24` との対応

この段で確かめたのは、localhost の特例を開発の区分に限る検査だけである。ブラウザでの登録・ログインと Cookie の保存・送信は未確認で、この repo では `TASK-199`（#1805。子の #1811・#1812）が追う（Cookie の確認の置き場は組込み先へ移す予定だが、受け先の記録までは今の行が有効）。拒否したときに起動しない実行は組込み先の担当で、未確認。

### 実行したコマンド（どれも終了コード 0）

この節の一覧と下の表は `40e99b54a` の時点のもの。後の流し直しは節の末尾の段落による。

- `cargo test -p fandhe-auth-core --lib rp_config`: 変更の前は 50 件、後は 52 件で失敗 0
- `cargo test -p fandhe-auth-core --test rp_profile`: 3 件、失敗 0
- `cargo test -p fandhe-auth-core --test config_item_list_scan`: 14 件、失敗 0
- `cargo test -p fandhe-auth-core --doc rp_config`: 失敗 0
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8383 件が通り、失敗 0）・`make test-ci-2`（372 件が通り、失敗 0）

試験が効くことは、判定を一時的に 4 通り変えて確かめ、戻した（コミットしていない）。

| 変え方 | 落ちた試験（足した分。ほかに既存の試験も落ちた） |
|---|---|
| 本番の localhost の RP ID の拒否を外す | `no_config_is_accepted_by_both_profiles` |
| 本番の http の拒否を外す | 足した 2 本 |
| http の拒否を先頭の origin だけに当てる | 足した 2 本 |
| 本番の分岐の先頭で、開発の条件を満たす設定を受理する | `no_config_is_accepted_by_both_profiles` |

`a0b48deb9`（`main` の取り込みと、3 件の許可リスト・`https` の IP を試験に足した後）で、上の `cargo test` の 4 つ（`--lib rp_config` は 52 件）と `make build`・`make lint`・`make check` を流し直し、どれも終了コード 0 だった。`make test-ci-1`・`make test-ci-2` と上の表の 4 通りは流し直しておらず、先端の全体の結果は PR の CI による。同じ版で、RP ID の suffix の判定を許可リストの先頭 2 件だけに当てる変え方をすると `production_rejects_allow_list_with_one_localhost_or_ip_origin` が落ちることを確かめ、戻した（コミットしていない）。

### 残り

- `webauthn-rs` 側の RP ID と origin の検査は未検証。#1766 が追う（`PKEY-18` の「ライブラリの検査」）。
- `RpConfig`・`validate`・`RpConfigRejected` の公開の範囲と表示名の欄は、#5449 の着手の前に利用者へ伺う。

## 5/8: 検査の負の試験（#5446）

### 位置づけ

- 基準のコミットは `a7ee5021f`（`origin/main`）、spec の pin は `30fab29`。
- 判定（`validate` と補助関数）・公開の範囲・依存は変えていない。`rp_config::tests` に試験 6 本と補助関数 1 つを足し、`development_rejects_alternate_rp_id_spellings` の確かめを `is_err()` から拒否の理由の一致に変えた。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。`PKEY-19`・`PKEY-40` は検討中のまま。この段の確かめは実装の担当が自分で行ったもので、別の監査は通していない。

### 受け入れ条件と根拠

| 受け入れ条件 | 根拠（`rp_config::tests`） |
|---|---|
| 負の試験が 5 件以上（試験の関数の数と読んだ。Claude の読み） | 足した 6 本（下の表）。前段までの負の試験は各節を参照 |
| 全て拒否される | 6 本とも拒否の理由の一致まで確かめ、受理される対照を並べる |
| 試験が通る | 下の「実行したコマンド」 |

### 実行したコマンド（どれも `572e00793` の版で終了コード 0）

- `cargo test -p fandhe-auth-core --lib rp_config`: 変更の前は 52 件、後は 58 件で失敗 0
- `cargo test -p fandhe-auth-core --test rp_profile`: 3 件、失敗 0
- `cargo test -p fandhe-auth-core --test config_item_list_scan`: 14 件、失敗 0
- `cargo test -p fandhe-auth-core --doc rp_config`: 失敗 0
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8395 件が通り、失敗 0）・`make test-ci-2`（372 件が通り、失敗 0）

`make check` の 1 回目は、呼び出しに付けた時間の上限（560 秒）で打ち切られた（終了コード 124）。上限を付けずに流し直した結果が上の行である。

その後 `main`（`57f3c6c6b`）を取り込んだ。`572e00793` との差は、`rp_config.rs` では監査の指摘で直した試験のコメント 1 行だけで、`Cargo.lock` には無い。取り込みとこの直しの後の版では `cargo test -p fandhe-auth-core --lib rp_config`（58 件、失敗 0）・`make build`・`make lint`・`make check` を流した（終了コード 0）。上のほかのコマンドと下の表の 8 通りは流し直しておらず、先端の結果は PR の CI による。

### 壊し方と落ちた試験

判定を一時的に 1 か所ずつ変えて `--lib rp_config` を流し、毎回戻した（コミットしていない）。8 通りとも、下の試験だけが落ちた。前段までの 52 件はどれでも落ちなかった。

| 変え方 | 落ちた試験 |
|---|---|
| 開発の origin の判定を先頭 2 件だけにする | `development_rejects_bad_origin_at_any_position` |
| 本番の host の一致の判定を先頭 3 件だけにする | `production_rejects_bad_origin_at_any_position` |
| 本番の http の判定を先頭 3 件だけにする | `production_rejects_bad_origin_at_any_position` |
| origin の解析を先頭 3 件だけにかける | `production_rejects_bad_origin_at_any_position`・`production_rejects_suffix_crossing_origin_at_any_position` |
| 公開サフィックスの境の判定を先頭 2 件だけにする | `production_rejects_suffix_crossing_origin_at_any_position` |
| 境の判定のラベル数の比較を `>` から `>=` にする | `production_rejects_rp_id_equal_to_origin_public_suffix` |
| host に登録可能なドメインが無ければ受理する | `production_rejects_origin_host_that_is_public_suffix` |
| private の公開サフィックスなら受理する | `production_rejects_rp_id_crossing_private_public_suffix`・`production_rejects_origin_host_that_is_public_suffix` |

公開サフィックスを使う試験の結果は、`Cargo.lock` の `psl`（2.1.278）の一覧による。

### 残り

- `webauthn-rs` 側の RP ID と origin の検査は未検証（#1766）。
- `RpConfig`・`validate`・`RpConfigRejected` の公開の範囲と表示名の欄は、#5449 の着手の前に利用者へ伺う。
- `PKEY-17` の対照 1 組は拒否のままで（3/8）、満たしたかの判定は人に残る。
- 不正な punycode のラベルと、同じ origin の重複を受理する（この段より前からの動きで、変えていない）。拒否に変えるかは利用者に伺う。

## 6/8: 認証済みの主体を操作の引数で受ける（#5447）

### 位置づけ

`PKEY-41`（Must・検討中）の主体の型と、資格情報の種別による拒否を crate 内に置いた（`authenticated_principal`）。満たした・確定したとは扱わない（`ACPT-7`）。基準は `main` の `8dd10659a`、行は spec の `30fab2951` の版を引く。置き場は行の中で分ける形（`D-2026-12-05-1`）で、`LIB-15` の判定の記録までは今の core で要求が効く。`HAPR-6`・`HAPR-11` と使う型なので、passkey 専用にしていない。

主体が示すのは資格情報の種別の規則を通ったことだけで、セッションが有効なことは示さない。有効性（`SESS-9`）・スコープ（`LIFE-29`）・鮮度（`SESS-38`）と本人は、今までどおり関門が操作ごとに引く。呼び出し側が作った照会の結果は受けない（`AMTH-23`）。

### 受け入れ条件と根拠

| 条件 | 根拠 |
|---|---|
| 認証が要る操作が主体を引数で受ける | 下の表の 3 つの入口の要求の型。今ある入口についてだけ |
| 主体を渡さずに呼べない | 欄は `Option` でない必須。作る口は `from_credential` だけ。`tests/principal_argument_scan.rs`（発見的な走査。`TASK-83` の代わりにならない） |
| `PKEY-41` に沿う | 無い・判別できない資格情報とエージェントは拒否し、外向きは「認証なし」の 1 種類（`THRT-25`） |

| `PKEY-41` の操作 | core の入口 | この段 |
|---|---|---|
| 追加登録 | `start_passkey_add`・`finish_passkey_add` | 主体を受ける |
| 削除 | `delete_passkey_with_session` | 主体を受ける |
| 再認証 | start・finish の入口は無い。検証の後に呼ぶ crate 内の関数が 2 つある（`record_passkey_reauthentication` は照会済みのセッション、`reauthenticate_session` は生のセッションの値を受ける） | 変えていない。どちらも今は試験からだけ呼ぶ。主体を受ける入口は `TASK-194` |
| 一覧・名前変更 | 入口は無い | 変えていない。入口は `TASK-195` |
| 最初の登録（`PKEY-42`） | 無い | 変えていない。`TASK-782` |

### 採らなかった形

| 案 | 理由 |
|---|---|
| 組込み先が作った（セッション ID, 本人）を信じる | 偽の組を作れ、今より緩む |
| 照会済みの本人を主体にして渡す | 照会と操作の間の失効を見落としうる。既存の拒否の試験が入口の外へ移る |
| 重要な操作の入口を全て置き換える | `PKEY-41` の列挙の外。管理の操作は `TASK-454`・`TASK-457` |

### 実行したコマンド（どれも終了コード 0）

- `cargo test -p fandhe-auth-core --lib --locked`: 変更の前は 3485 件、後は 3489 件で失敗 0（無視は前後とも 2 件）
- `cargo test -p fandhe-auth-core --tests --locked`・`--doc --locked`: 失敗 0
- `cargo test -p fandhe-auth-core --test principal_argument_scan --locked`: 5 件、失敗 0（監査の指摘で 1 件足した後）
- `cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings`
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8413 件が通り、失敗 0）・`make test-ci-2`（372 件が通り、失敗 0）

### 壊し方と落ちた試験

一時的に 1 か所ずつ変えて流し、毎回戻した（コミットしていない）。

| 変え方 | 落ちた試験 |
|---|---|
| エージェントの拒否の理由を `Missing` にする | `pkey41_missing_and_agent_are_refused` |
| `Missing` の外向きを `Invalid` にする | `pkey41_refusals_look_the_same_outside` |
| 削除の要求の欄を `PresentedSession` に戻す | `pkey41_every_passkey_request_requires_the_principal`・`pkey41_operations_do_not_take_the_raw_session_value`・`broken_copies_are_detected` |
| 削除の要求の欄を `Option` で包む | `pkey41_every_passkey_request_requires_the_principal`・`broken_copies_are_detected` |

エージェントは値を持たないため、「受理する」変異は型を変えないと書けず、流していない。

### 残り

- 再認証・一覧・名前変更・最初の登録の入口は未実装（`TASK-194`・`TASK-195`・`TASK-782`）。
- `PKEY-42` は認証済みの主体が `sid` を持つ前提だが、この段の型は提示されたセッションの値だけで `sid` を持たない（`PKEY-41` の今回の動作には影響しない）。主体に持たせるか関門の照会の結果から取るかは未決で、設計の判定は人（`TASK-782` で決めるのは Claude の案）。
- 型の名前（「認証済み」と、示す範囲が種別だけであることのずれ）・置き場（`LIB-15`）・公開の範囲は人の確認待ち。公開の範囲は `RpConfig` と同じく #5449 の着手の前に伺う（Claude の案）。
- 種別の分類は組込み先が行い、誤った分類は型では防げない。エージェントの値をセッションとして渡しても、関門の照会で行が引けず拒否される想定（この段で試験していない）。
- `invitation_issue`・`reinvite_issue`・`host_authorizer` の `TODO(TASK-781)` は `PKEY-41` の操作でなく、受け先は `TASK-457`。
- 200 件の契約テスト・メモリ実装での確かめ・偽装の変異の検知は #5448、使い方の文書は #5449。
- `security-auditor` の監査はこの段の実装の担当では流していない（担当の自己点検だけ）。
- この記録は 30 KB に近い。7/8（#5448）で追記する前に、主題ごとのファイルに分ける。
