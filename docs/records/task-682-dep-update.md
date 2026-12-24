# TASK-682 依存の更新の追随の記録

`TASK-682`（親 #1050、対象 `DPOL-43`）の記録の置き場。段ごとの節を各 issue が追記する。置き場とファイル名は〔提案〕で暫定。
事実だけを書く。結果の判定・方針の決定・例外の承認・「確定」への変更は人が行う（`ACPT-7`）。`DPOL-43` を満たした・確定したとは述べない。
spec の本文は写さない。道具の生の出力・絶対パス・ホスト名は書かない（パスは `<tmp>` と書く）。

## 1/4 更新の差（#1051）

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 実行日時（UTC） | 2026-12-23T14:49:38Z 〜 2026-12-23T14:49:40Z |
| 対象の repo の commit | `386c3c78d1032ff0dfb4e9c85f8f09b77f4268b0` |
| `Cargo.lock` の blob | `f4332209569f06bc88f704694c610b361a59c4b8` |
| `crates/trial-deps/fuzz/Cargo.lock` の blob | `91248f83baba770f52e3c644adc2c49f24c67423` |
| cargo | 1.100.0（`3acc79c0c` 2026-11-05） |
| `rust-version` | ルートの `Cargo.toml` は `1.100`。fuzz の `Cargo.toml` には指定が無い |
| コマンド | 各 workspace で `cargo update --dry-run` と `cargo update --dry-run --verbose` |
| 終了コード | 2 つの workspace の 2 コマンドとも 0 |
| 2 つの `Cargo.lock` の sha256 | 実行の前後で一致 |

### 2. 手順

対象の commit の `Cargo.toml`・`Cargo.lock`・`crates` を `git archive` で repo の外の `<tmp>` に展開し、
ルートと `crates/trial-deps/fuzz`（別の workspace）で上のコマンドを流した。repo の `Cargo.lock` は更新していない。

### 3. 差の要約

| lockfile | Updating | Adding | Removing | 出力の `Locking N packages` |
| --- | --- | --- | --- | --- |
| `Cargo.lock` | 22 | 1 | 1 | 23（`highest Rust 1.100 compatible versions`） |
| `crates/trial-deps/fuzz/Cargo.lock` | 7 | 0 | 0 | 7（`highest Rust 1.100.0 compatible versions`） |

どちらも N は Updating と Adding の和と一致し、Removing を含まない。

### 4. 差の一覧

#### `Cargo.lock`

| 種類 | crate | 今の版 | 差の版 |
| --- | --- | --- | --- |
| Updating | autocfg | 1.5.1 | 1.5.2 |
| Updating | aws-lc-rs | 1.19.0 | 1.20.0 |
| Updating | aws-lc-sys | 0.47.0 | 0.48.0 |
| Updating | block-buffer | 0.12.2 | 0.12.3 |
| Updating | cc | 1.11.2 | 1.15.0 |
| Updating | cpufeatures | 0.3.1 | 0.3.2 |
| Updating | find-msvc-tools | 0.1.15 | 0.1.18 |
| Removing | fs_extra | 1.3.0 | - |
| Updating | getrandom | 0.4.3 | 0.4.4 |
| Updating | jobserver | 0.1.35 | 0.1.36 |
| Updating | libc | 0.2.191 | 0.2.192 |
| Updating | memchr | 2.8.3 | 2.8.4 |
| Updating | pem | 4.0.0 | 4.0.1 |
| Updating | psl | 2.1.278 | 2.1.283 |
| Updating | r-efi | 6.0.0 | 7.2.0 |
| Updating | rand | 0.10.4 | 0.10.5 |
| Updating | smallvec | 1.16.6 | 1.16.7 |
| Updating | thiserror | 2.0.21 | 2.0.24 |
| Updating | thiserror-impl | 2.0.21 | 2.0.24 |
| Updating | tokio | 1.54.2 | 1.55.0 |
| Updating | tracing | 0.1.44 | 0.1.45 |
| Updating | tracing-core | 0.1.36 | 0.1.37 |
| Updating | tracing-subscriber | 0.3.23 | 0.3.24 |
| Adding | windows-link | - | 0.101.0 |

#### `crates/trial-deps/fuzz/Cargo.lock`

| 種類 | crate | 今の版 | 差の版 |
| --- | --- | --- | --- |
| Updating | cc | 1.11.2 | 1.15.0 |
| Updating | find-msvc-tools | 0.1.15 | 0.1.18 |
| Updating | getrandom | 0.4.3 | 0.4.4 |
| Updating | jobserver | 0.1.35 | 0.1.36 |
| Updating | libc | 0.2.191 | 0.2.192 |
| Updating | psl | 2.1.278 | 2.1.283 |
| Updating | r-efi | 6.0.0 | 7.2.0 |

### 5. 補足: 差に含まれない新しい版

`--verbose` の `Unchanged ... (available: ...)` の行。#1053 の材料で、上の差の件数には数えない。

| lockfile | crate | 今の版 | 利用できる版 |
| --- | --- | --- | --- |
| `Cargo.lock` | base64 | 0.22.1 | 0.23.1 |
| `Cargo.lock` | metrics | 0.24.6 | 0.25.1 |

`crates/trial-deps/fuzz/Cargo.lock` にはこの行が無かった。

### 6. 読み方と限界

- 結果は実行時点の crates.io の index による。別の日に流すと変わりうる。
- cargo は出力に示した Rust の版に合う範囲で版を選んでいる。版の選び方の決定は `D-2026-11-21-2`。
- `--dry-run` は解決の差だけを見る。差を当てた後のビルド・試験・監査は未検証で、確かめるのは `TASK-120`。
- `r-efi` は 2 つの lockfile とも 6.0.0 から 7.2.0 へのメジャー版をまたぐ差である。`deny.toml` の例外は `r-efi@=6.0.0` の版の完全一致で、
  版が変わると `scripts/check-license-exceptions.sh` の L1 に当たる作りである。

### 7. 残り

重複版の件数は #1052、方針の案は #1053、方針の決定は #1054、実際の更新の継続は `TASK-120`。

## 2/4 重複版の件数（#1052）

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 実行日時（UTC。`cargo-deny` の主と補足の実行） | 2026-12-23T15:12:09Z 〜 2026-12-23T15:12:11Z |
| 対象の repo の commit | `d7b484b07e8956c9f21c3ab9974f47243be0c4e5` |
| `Cargo.lock` の blob | `f4332209569f06bc88f704694c610b361a59c4b8`（1/4 と同じ） |
| `crates/trial-deps/fuzz/Cargo.lock` の blob | `91248f83baba770f52e3c644adc2c49f24c67423`（1/4 と同じ） |
| `deny.toml` の blob | `02903d472ee4a771b80c599bbaf31ca45bcd95c3` |
| 道具 | cargo-deny 0.19.8、cargo 1.100.0（`3acc79c0c` 2026-11-05） |
| 終了コード | 主・補足とも、2 つの workspace で 0 |
| 2 つの `Cargo.lock` の sha256 | 実行の前後で一致 |

対象の commit を `git archive` で repo の外の `<tmp>` に展開し、ルートと `crates/trial-deps/fuzz` のそれぞれを cwd にして、
`scripts/run-dependency-audit.sh` の bans の検査と同じ引数で流した。

```bash
cargo-deny --locked --format json check --config "<tmp>/deny.toml" --disable-fetch bans
```

### 2. 数え方

- 件数は、`code` が `duplicate` の診断の数。crate 名ごとに 1 件で、版の数ではない。`docs/records/task-101-strict-rerun.md` の `duplicate` と同じ呼び名である。
- どの実行も、この件数は集計行の bans の `warnings` と一致した。
- `deny.toml` の `[graph]` に `targets` の指定は無い。
- `cargo tree -d` の行数は件数に使っていない。

### 3. 件数

| lockfile | `duplicate`（主の件数） | errors | 終了コード |
| --- | --- | --- | --- |
| `Cargo.lock` | 4 | 0 | 0 |
| `crates/trial-deps/fuzz/Cargo.lock` | 0 | 0 | 0 |

### 4. 一覧（`Cargo.lock`）

直接の依存元は `cargo tree --locked --workspace --all-features --target all -i <crate>@<版>` の 1 段目。

| crate | 版 | 古い側の版を直接引く crate | 新しい側の版を直接引く crate |
| --- | --- | --- | --- |
| getrandom | 0.2.17／0.4.3 | ring | jobserver・jsonwebtoken・rand |
| hashbrown | 0.16.1／0.17.2 | hashlink・sqlx-core | indexmap |
| syn | 2.0.119／3.0.10 | zeroize_derive | serde_derive・thiserror-impl・tokio-macros などの複数 |
| windows-sys | 0.52.0／0.61.2 | ring | etcetera・mio・socket2・tokio |

`Cargo.lock` の対象を Linux の 1 target（`x86_64-unknown-linux-gnu`）に絞った一時の設定では、`windows-sys` は現れなかった。

### 5. 補足: dev-dependencies を含めた件数

`<tmp>` の `deny.toml` の写しの `[bans]` に `multiple-versions-include-dev = true` を足した設定の件数。repo の `deny.toml` は変えていない。
主の件数には足さない。

| lockfile | `duplicate` | errors | 終了コード |
| --- | --- | --- | --- |
| `Cargo.lock` | 6 | 0 | 0 |
| `crates/trial-deps/fuzz/Cargo.lock` | 0 | 0 | 0 |

主の件数から増えるのは次の 2 件。

| crate | 版 | `crates/trial-deps` の dev-dependencies からだけ入る版 |
| --- | --- | --- |
| base64 | 0.22.1／0.23.1 | 0.23.1（jsonwebtoken・pem 経由） |
| untrusted | 0.7.1／0.9.0 | 0.7.1（aws-lc-rs 経由） |

### 6. 違反に数えていないこと

重複版の 4 件は違反に数えていない。

- 診断の `severity` は `warning` で、errors は 0、終了コードは 0 だった。
- `deny.toml` の `[bans]` の `multiple-versions` は `warn` で、`scripts/check-deny-settings.sh` はこの値が `warn` であることを検査する。
- `scripts/run-dependency-audit.sh` は、cargo-deny の合否を終了コードと errors の件数で決める。warnings の件数は表示するだけである。

### 7. 読み方と限界

- 件数は実行時点の `Cargo.lock` の値で、依存を更新すると変わりうる。1/4 の更新の差を当てた後の件数は測っていない。
- `multiple-versions` を `deny` に上げるかは未決で、人が決める（`docs/records/task-680-deps-audit-ci.md` の (d)）。

### 8. 残り

方針の案は #1053、方針の決定は #1054、実際の更新の継続は `TASK-120`。

## 3/4 追随の方針の案（#1053）

**決めるのは利用者で、決定の記録は #1054。この節は Claude の案〔提案〕で、決定ではない。** 上の 1/4・2/4 と違い、この節は事実に加えて案と読みを含む。
案の値は、利用者が決めるまで運用に使わない。`DPOL-43` を満たした・確定したとは述べない（`ACPT-7`）。

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 差・件数 | この記録の 1/4・2/4 |
| lockfile の blob | `f4332209…`（`Cargo.lock`）・`91248f83…`（fuzz）。作業時点の `HEAD` と一致した |
| 公開日の取得元・取得の終了（UTC） | crates.io の公開 API（`/api/v1/crates/<name>`）・2026-12-23T15:52:30Z |
| 日数の基準時刻 | 2026-12-23T14:49:38Z（1/4 の実行日時）。後に公開された版・yanked・pre-release は数えない |
| 遅れの定義 | 今の版より新しい最初の版が公開されてから基準時刻までの日数。小数 1 桁 |
| 直接の依存元 | `cargo metadata --locked --all-features` の workspace の member の `dependencies`（ルートの workspace） |

### 2. 材料（測った値）

| crate | 直接の依存元（`fandhe-auth-` を省く） | 今の版より新しい最初の版（公開日） | 遅れ（日） | 差の版（公開日） | 差の版の公開からの日数 |
| --- | --- | --- | --- | --- | --- |
| autocfg | 推移のみ | 1.5.2（2026-12-14） | 9.5 | 1.5.2（2026-12-14） | 9.5 |
| aws-lc-rs | trial-deps（dev） | 1.20.0（2026-12-12） | 11.6 | 1.20.0（2026-12-12） | 11.6 |
| aws-lc-sys | 推移のみ | 0.48.0（2026-12-12） | 11.6 | 0.48.0（2026-12-12） | 11.6 |
| block-buffer | 推移のみ | 0.12.3（2026-12-18） | 4.9 | 0.12.3（2026-12-18） | 4.9 |
| cc | 推移のみ | 1.11.3（2026-11-20） | 33.1 | 1.15.0（2026-12-18） | 5.3 |
| cpufeatures | 推移のみ | 0.3.2（2026-12-09） | 13.7 | 0.3.2（2026-12-09） | 13.7 |
| find-msvc-tools | 推移のみ | 0.1.16（2026-11-27） | 26.4 | 0.1.18（2026-12-11） | 12.3 |
| getrandom | 推移のみ | 0.4.4（2026-12-07） | 16.3 | 0.4.4（2026-12-07） | 16.3 |
| jobserver | 推移のみ | 0.1.36（2026-12-16） | 7.6 | 0.1.36（2026-12-16） | 7.6 |
| libc | 推移のみ | 0.2.192（2026-12-20） | 3.6 | 0.2.192（2026-12-20） | 3.6 |
| memchr | 推移のみ | 2.8.4（2026-12-06） | 17.5 | 2.8.4（2026-12-06） | 17.5 |
| pem | trial-deps（dev） | 4.0.1（2026-12-14） | 8.9 | 4.0.1（2026-12-14） | 8.9 |
| psl | core（normal） | 2.1.279（2026-12-14） | 9.1 | 2.1.283（2026-12-23） | 0.4 |
| r-efi | 推移のみ | 7.0.0（2026-06-23） | 183.3 | 7.2.0（2026-11-13） | 40.1 |
| rand | 推移のみ | 0.10.5（2026-12-09） | 14.2 | 0.10.5（2026-12-09） | 14.2 |
| smallvec | 推移のみ | 1.16.7（2026-12-19） | 4.2 | 1.16.7（2026-12-19） | 4.2 |
| thiserror | 推移のみ | 2.0.22（2026-12-23） | 0.5 | 2.0.24（2026-12-23） | 0.1 |
| thiserror-impl | 推移のみ | 2.0.22（2026-12-23） | 0.5 | 2.0.24（2026-12-23） | 0.1 |
| tokio | adapter-pg（dev） | 1.55.0（2026-12-20） | 2.8 | 1.55.0（2026-12-20） | 2.8 |
| tracing | it-harness（dev）・trial-deps（normal） | 0.1.45（2026-12-14） | 8.7 | 0.1.45（2026-12-14） | 8.7 |
| tracing-core | 推移のみ | 0.1.37（2026-12-11） | 11.9 | 0.1.37（2026-12-11） | 11.9 |
| tracing-subscriber | it-harness・trial-deps（dev） | 0.3.24（2026-12-14） | 8.7 | 0.3.24（2026-12-14） | 8.7 |
| windows-link | 推移のみ | - | - | 0.101.0（2026-11-30） | 22.9 |
| base64（差に含まれない） | it-harness（dev）・rp-stub（normal） | 0.23.0（2026-07-23） | 153.0 | 0.23.1（2026-08-04） | 141.1 |
| metrics（差に含まれない） | trial-deps（normal） | 0.25.0（2026-11-30） | 22.8 | 0.25.1（2026-12-01） | 21.8 |

`windows-link` は追加（`Adding`）のため遅れを出していない。`fs_extra` は削除のため表に無い。
`psl` は 2026-12-14 から 12-23 の間に、今の版より新しい版が 5 つ出ている。

| 数字 | 案への効き方（Claude の読み） |
| --- | --- |
| `Cargo.lock` の差は Updating 22・Adding 1・Removing 1、fuzz は Updating 7 | 1 回にまとめて見る量の目安。頻度を下げるほど 1 回の量が増える傾向とみる |
| Updating 22 件のうち、いずれかの member の直接依存は 6 件、推移のみは 16 件。`core` の normal の直接依存は `psl` だけ | crate ごとより、まとめた更新が向く |
| `r-efi` は 6.0.0 → 7.2.0 で、例外は `r-efi@=6.0.0` の版の完全一致 | 差をそのまま当てると `scripts/check-license-exceptions.sh` の L1 に当たる作り。人の判断が先に要る |
| 差に含まれない新しい版が 2 件（`base64`・`metrics`） | `cargo update` だけでは追えない。`Cargo.toml` の要求の変更は別枠にする |
| `duplicate` は `Cargo.lock` 4 件・fuzz 0 件（dev を含めると 6 件・0 件） | 違反に数えない。更新の前後で件数を記録し、増えたら理由を書く、という使い方にする |
| 遅れは 0.5 日から 183.3 日（差に含まれない `base64` は 153.0 日） | 遅れの上限と、待ちの日数の材料 |

先例（対応の期限の材料。方針ではない）:

- #6439: PR 本文が 2026-12-06 公開とする advisory（RUSTSEC-2026-0649・0650）に対し、`serde_json` だけを上げる PR を 2026-12-07 に作成・マージした。
- #6524: yank された版を対象の 4 crate だけ上げる PR を 2026-12-10 に作成・マージした。yank の日は調べていない。

### 3. 外部の慣行（2026-12-23 確認。この repo の要件ではない）

- [GitHub Dependabot options reference](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference):
  `schedule.interval` は daily・weekly・monthly・quarterly・semiannually・yearly・cron（quarterly 以降の 3 つは GHES では 3.19 から）。
  版の更新には既定で 3 日の cooldown があり、security updates には適用しない。
- [Renovate Minimum Release Age](https://docs.renovatebot.com/key-concepts/minimum-release-age/): 例に 14 日（設定例には 7 日もある）を使い、版ごとに待つ。
  脆弱性の更新の待ちは別の設定で、既定は無し（null）。
- [OWASP ASVS 5.0.0 V15](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md):
  15.1.1 は "risk based remediation time frames" を文書で定めること、15.2.1 は部品が "documented update and remediation time frames" を超えていないことを求める。
- [Cargo Book `cargo update`](https://doc.rust-lang.org/cargo/commands/cargo-update.html): spec を指定しなければ全依存を更新し、指定すればその依存に絞った控えめな更新になる。
  公開からの日数で版を待つ機能の記載は、このページには見当たらなかった。

### 4. 既に決まっていて、案で変えないこと

- 版の選び方（最新の安定版が MSRV を超える・advisory がある場合）は `D-2026-11-21-2`。
- 検査の合格（`DPOL-34`）、毎日と変更ごとの監査（`DPOL-35`）、例外は理由と期限を付けて人が承認すること（`DPOL-20`）。
- 個別の条件がある crate: `r-efi`・`libfuzzer-sys`（例外）、`jsonwebtoken`・`openidconnect`（`TASK-822`）、`subtle`（`D-2026-12-17-1` の見直しの契機）、`webauthn-rs` 0.5.5（`PKEY-4`）。

下の「待ち」を 1 日以上にする案は、最新でない版を一定期間選ぶことになる。版は安全な最新の安定版とする今の扱い（`D-2026-11-20-14` の (4)(a)）との関係は、利用者が決める必要がある。

### 5. 案の軸〔提案〕

遅れの許容を 2 つの量に分ける。

- 上限: 新しい版が出てから取り込むまで、最長で何日遅れてよいか。
- 待ち: 公開から何日たった版を取り込むか（公開直後の版の取り消しや、悪意ある公開への備え）。

関係式は `上限 ≧ 更新の間隔 + 待ち + 1 回の処理にかかる日数`。満たさない組は、運用を守っても上限を超えうる。
処理の日数 7 日は仮の値で、実測の根拠は無い。

### 6. 選択肢〔提案〕（semver の範囲内で lock だけが動く通常の更新）

advisory・yank への対応はこの表に含めない（次の項の別枠で、周期と待ちに乗せない）。

| 案 | 頻度 | 待ち | 遅れの上限（間隔 + 待ち + 処理） | 長所と短所 |
| --- | --- | --- | --- | --- |
| A | 週 1 回 | 3 日 | 17 日（7 + 3 + 7） | 1 回の量が小さい。PR と監査の回数が多い |
| B | 月 1 回 | 7 日 | 45 日（31 + 7 + 7） | 回数を抑えられる。遅れは A より長く、待ちで次の回へ回る版が増える |
| C | 四半期に 1 回 | 7 日 | 106 日（92 + 7 + 7） | 回数が最も少ない。1 回の差が大きくなり、失敗の切り分けが難しくなりうる |

今回の差に当てた値（`Cargo.lock` の Updating 22 件。差に含まれない 2 件は別に数える）:

| 案 | 差の版が待ちを満たさない | うち、待ちを満たす新しい版が 1 つも無い | 今の遅れが上限を超える（Updating） | 同（差に含まれない） |
| --- | --- | --- | --- | --- |
| A | 4 件（`psl`・`thiserror`・`thiserror-impl`・`tokio`） | 3 件（`psl` 以外） | 4 件（`cc`・`find-msvc-tools`・`memchr`・`r-efi`） | `base64`・`metrics` |
| B | 8 件（`block-buffer`・`cc`・`libc`・`psl`・`smallvec`・`thiserror`・`thiserror-impl`・`tokio`） | 6 件（`cc`・`psl` 以外） | 1 件（`r-efi`） | `base64` |
| C | B と同じ 8 件 | B と同じ 6 件 | 1 件（`r-efi`） | `base64` |

- 「待ちを満たさない」は見送りの件数ではない。途中の版が待ちを満たす crate は、その版まで上げられる。途中の版の MSRV と advisory は確かめていない。
- 途中の版を選ぶには版の指定が要り、引数なしの `cargo update` だけでは当てられないとみる（Claude の読み）。

Claude の推奨は B〔提案〕。差の多くが推移の依存で、急ぐ advisory・yank は別枠で扱え、今の遅れが 45 日を超えるのは版を限った例外の `r-efi` と要求の変更が要る `base64` だけだから。
ただし `psl`（`core` の normal の直接依存）は約 10 日で 5 版出ていて、この理由では扱いが決まらない。月 1 回でよいかは利用者に伺う。

### 7. 種類ごとの扱いの案〔提案〕

| 種類 | 案 |
| --- | --- |
| advisory・yank | 通常の周期と待ちに乗せない。見つけ次第、対象の crate だけを上げる。対応の期限（日数）は利用者が決める。`DPOL-34` の検査の扱いは変えない |
| semver の範囲内 | 上の A〜C |
| `Cargo.toml` の要求を変える更新（今回は `base64`・`metrics`） | 通常の更新と別の PR にし、同じ周期で「上げる・見送る（理由）」を記録する。上限を別に置くかは利用者に伺う |
| 版を限った例外・個別の条件がある crate | 自動で上げない。差に出たら利用者に伺う。伺っている間は上限の対象外とし、理由を記録する。例外の期限 2027-06-12 の見直しに合わせて見る案もある |
| 本番と、試験・dev だけの依存 | 同じ周期を基本にする。周期を分けることも選べる |

### 8. 1 回の更新で残す記録の案〔提案〕

差の件数、更新の前後の `duplicate` の件数、見送った crate と理由、監査と試験の結果、失敗した件数。更新の実行と継続は `TASK-120`。

### 9. 利用者に決めてほしいこと（#1054）

1. 通常の更新の頻度・遅れの上限・待ちの日数は、A・B・C のどれか、または別の値か。
2. 待ちを置く場合、安全な最新の安定版を選ぶ今の扱いに対して、待ちの間は最新を選ばないことを認めるか。
3. advisory・yank への対応の期限は何日か。
4. `psl` のように版が頻繁に出る直接依存を、通常の周期と別に扱うか。
5. `Cargo.toml` の要求の変更を伴う更新に、上限を別に置くか。
6. 版の完全一致の例外で止まる `r-efi` の扱いを、いつ伺えばよいか。
7. 方針の見直しの時期をどうするか（案: `DPOL-35` の見直しと同じ、本番の開始から 3 か月の後）。

### 10. 読み方と限界

- 差・件数・公開日は 1 時点の値で、傾向を示さない。
- 更新の差を当てた後のビルド・試験・監査・重複版の件数は測っていない。
- 日数の案は Claude の読みで、外部の慣行の値はこの repo の要件ではない。

### 11. 残り

決定と記録は #1054、実際の更新の継続は `TASK-120`。規約への反映は利用者の指示で別に行う（`D-2026-12-03-20` の (5)(n)）。

## 4/4 追随の方針の決定（#1054。2026-12-24）

#1054 のコメント「利用者の決定」の写し（答えは「8・15・17 は受け入れる、ほかは推奨で」。17 点への一括の答えで、この issue は 9。問いと文は Claude が書いた）。3/4 の 9 章への答え。

| 対象 | 方針 |
| --- | --- |
| 通常の更新 | 月 1 回。公開から 7 日待った版を取り込み、遅れは最長 45 日（間隔 31 日＋待ち 7 日＋作業 7 日。作業の日数は仮の値） |
| 脆弱性 | 待たない。悪用が確認されたものか乗っ取りにつながるものは 3 日、ほかは 14 日 |
| 公開が取り下げられた版 | 14 日以内に替える |
| `psl` | 週 1 回。待ちは 3 日、遅れは最長 17 日 |

- 待ちの間は「最新の安定版を選ぶ」という今の扱いの例外とする。
- 見直しは本番の開始から 3 か月後。
- 期限は対応の期限で、検査の合否と例外の承認（`DPOL-34`・`DPOL-20`）は変えない（記録者の読み）。

Claude の案として進め方に含めるもの（個別には問うていない）:

- `base64`・`metrics` の要求の変更は、同じ月の回で「上げる・見送る（理由）」を記録する。
- `r-efi` の例外は、最初の回の前に伺う。

数の根拠（決定ではない）:

- 45 日は 31＋7＋7（3/4 の 6 章の B）。
- `psl` の 17 日は 7＋3＋7（同じ章の A の式。記録者の読み）。
- 脆弱性の 3 日・14 日の出典はコメントに無い。
- 3/4 の 9 章の 5（要求の変更の上限）・6（`r-efi`）は、上の Claude の案で、利用者の個別の答えは無い。

残り: 規約（`.claude/rules/dependency-policy.md`）への反映は別の作業。実際の更新の継続は `TASK-120`（3/4 の 11 章。利用者の答えではない）。

## 更新の記録: `getrandom` と `r-efi`（2026-12-24）

2 package だけの更新で、ほかの依存はこの更新では上げていない。`Cargo.toml` は変えていない。

| crate | 旧 | 新（公開日 UTC） | ライセンスの式 | 対象の lockfile |
| --- | --- | --- | --- | --- |
| `getrandom` | 0.4.3 | 0.4.4（2026-12-07） | `MIT OR Apache-2.0` | ルートと fuzz |
| `r-efi` | 6.0.0 | 7.2.0（2026-11-13） | `MIT OR Apache-2.0 OR LGPL-2.1-or-later`（旧版と同じ） | ルートと fuzz |

- コマンド: 各 workspace で `cargo update -p getrandom@0.4.3 --precise 0.4.4`。`r-efi` は連れて上がった。`r-efi` だけの更新は、`getrandom` 0.4.3 の要求が `^6` で解決できなかった。
- 2 つの lockfile の差は、上の 2 package の版・checksum と、依存の行の `getrandom` の版だけ。
- 当てはめ（Claude の読み。決定ではない）: `getrandom` の更新は上の 4/4 の通常の更新の方針（公開から 7 日待ち）の範囲。`r-efi` の例外の決定（`D-2026-12-24-2` の (3)(j)。#1090・#1054 の 2026-12-24 のコメント）は、依存の更新で `r-efi` が 7.2.0 に上がる場面を対象にしており、この形が当たる。`jsonwebtoken`・`openidconnect` の版は動かない。

`getrandom` の変更点（2 版の `.crate` の差分と CHANGELOG を読んだ。checksum は lockfile と一致。展開した中身はビルドも実行もしていない）:

- Linux: 取得の経路のファイル（`linux_android_with_fallback.rs`・`sys_fill_exact.rs`）は同一。`use_file.rs` の差は定数の書き方とコメント。
- macOS: 取得が `getentropy`（256 バイトずつ）から `CCRandomGenerateBytes`（一度に全部）に変わった。失敗時は、errno の OS エラーではなく内部コードのエラーを返す（`Err` を返す点は同じ）。
- そのほか: Redox の取得の経路、NuttX・QNX の対応、`r-efi` の要求 `^7`、`libc` の下限（lockfile の 0.2.191 は満たす）、`wasi_p1` の誤りの値の判定、`esp_idf` の関数の署名、内部のエラーコードの番号の振り直し、`extern_impl` の `u32`・`u64` の属性の削除。弱い値を成功として返す向きの変更は見つからなかった。
- 「検証済み」の判定（`DPOL-47`）: `docs/records/task-715-crypto-deps.md` の利用者の判定は 0.2.17 と 0.4.3 が対象で、0.4.4 には当てない。0.4.4 の判定は利用者に残る。材料は、出所（crates.io）が一致、advisory は下の CI の結果待ち、保守の状況は調べ直していない。
- `r-efi` は UEFI で `getrandom_backend = "efi_rng"` を指定したときだけの依存で、`cargo tree` では `--target all` にだけ現れ、Linux・macOS・Windows の木には 0 件。`r-efi` の 2 版の中身の差分は読んでいない。

例外と検査: `deny.toml` の例外と `scripts/check-license-exceptions.sh` の対象を 7.2.0 だけに替えた（期限は同じ 2027-06-12）。自己試験は 6.0.0 を違反にする 1 件（S104）を足した。cargo-deny 0.19.8 の使い捨ての構成（path の package）で、例外が 7.2.0・7.2.0+x の単独 LGPL に当たり、6.0.0・7.0.0・7.1.0・7.2.1・8.0.0 の単独 LGPL は拒否（終了コード 4）になることを確かめた。

検査の結果（手元）:

| 検査 | 終了コード |
| --- | --- |
| `make license-exceptions`・`deny-expiry`・`deny-settings`・`lint`・`build` | 0 |
| `cargo deny check licenses bans sources`（2 つの workspace。`--locked --disable-fetch`） | 0 |
| `make audit-fetch`・`make audit-run` | 2 |

- advisory の監査は**実行失敗**。手元の共有の advisory DB に未追跡のファイルが 1 件あり、取得の前の確認で止まった（DB は消していない）。cargo-deny の advisories と cargo-audit の結果は無い。PR の CI の `deps-audit` で確かめ、成功するまでマージしない（`DPOL-34`）。
- 補足（監査の代わりではない）: advisory DB を一時ディレクトリに取り直した写し（commit `b935532369496f94343cd356147c9516516e0f42`）に、`getrandom`・`r-efi` のディレクトリは無かった。
