# 依存の更新の記録: `getrandom` と `r-efi`（2026-12-24。`TASK-682` の方針による更新）

方針と前の記録は [task-682-dep-update.md](task-682-dep-update.md)。

2 package だけの更新で、ほかの依存はこの更新では上げていない。`Cargo.toml` は変えていない。

| crate | 旧 | 新（公開日 UTC） | ライセンスの式 | 対象の lockfile |
| --- | --- | --- | --- | --- |
| `getrandom` | 0.4.3 | 0.4.4（2026-12-07） | `MIT OR Apache-2.0` | ルートと fuzz |
| `r-efi` | 6.0.0 | 7.2.0（2026-11-13） | `MIT OR Apache-2.0 OR LGPL-2.1-or-later`（旧版と同じ） | ルートと fuzz |

- コマンド: 各 workspace で `cargo update -p getrandom@0.4.3 --precise 0.4.4`。`r-efi` は連れて上がった。`r-efi` だけの更新は、`getrandom` 0.4.3 の要求が `^6` で解決できなかった。
- 2 つの lockfile の差は、上の 2 package の版・checksum と、依存の行の `getrandom` の版だけ。
- 当てはめ（Claude の読み。決定ではない）: `getrandom` の更新は`task-682-dep-update.md` の 4/4 の通常の更新の方針（公開から 7 日待ち）の範囲。`r-efi` の例外の決定（`D-2026-12-24-2` の (3)(j)。#1090・#1054 の 2026-12-24 のコメント）は、依存の更新で `r-efi` が 7.2.0 に上がる場面を対象にしており、この形が当たる。`jsonwebtoken`・`openidconnect` の版は動かない。

`getrandom` の変更点（2 版の `.crate` の差分と CHANGELOG を読んだ。checksum は lockfile と一致。展開した中身はビルドも実行もしていない）:

- Linux: 取得の経路のファイル（`linux_android_with_fallback.rs`・`sys_fill_exact.rs`）は同一。`use_file.rs` の差は定数の書き方とコメント。
- macOS: 取得が `getentropy`（256 バイトずつ）から `CCRandomGenerateBytes`（一度に全部）に変わった。失敗時は、errno の OS エラーではなく内部コードのエラーを返す（`Err` を返す点は同じ）。
- そのほか: Redox の取得の経路、NuttX・QNX の対応、`r-efi` の要求 `^7`、`libc` の下限（lockfile の 0.2.191 は満たす）、`wasi_p1` の誤りの値の判定、`esp_idf` の関数の署名、内部のエラーコードの番号の振り直し、`extern_impl` の `u32`・`u64` の属性の削除。弱い値を成功として返す向きの変更は見つからなかった。
- 「検証済み」の判定（`DPOL-47`）: `docs/records/task-715-crypto-deps.md` の利用者の判定は 0.2.17 と 0.4.3 が対象で、0.4.4 には当てない。0.4.4 は、下の表の材料で利用者が別に判定した（下の「判定」）。
- `r-efi` は UEFI で `getrandom_backend = "efi_rng"` を指定したときだけの依存で、`cargo tree` では `--target all` にだけ現れ、Linux・macOS・Windows の木には 0 件。

`r-efi` の変更点（2 版の `.crate` の差分。checksum は新旧の lockfile と一致。展開した中身はビルドも実行もしていない）:

- `Cargo.toml.orig` の差は版の行だけで、依存の増減は無い。両版とも `build.rs`・proc-macro は無い。`repository` の欄とライセンスの式は同じ。
- 単独のライセンスのファイルは両版とも無い。`AUTHORS` の差は追加の 3 行で削除は無く、ライセンスの語を含む行は変わっていない。
- 定義（型・定数・プロトコル）の追加が中心（`NEWS.md` と行数の集計による。増えたファイルの `gpt.rs`・`industry`・プロトコル 6 件は本文を読んでいない）。`unsafe` を含む `src` の行は 329 → 347 で、増えた 18 行は `unsafe` な関数ポインタの型。`unsafe` ブロックは 3 → 3、`unsafe impl` は 0 → 0。本体のある関数で増えた試験でないものは `Status::description` と `Display` の `fmt`。
- 7.0.0 の互換を壊す変更は `MemoryAttributesTable` の v2（`reserved` を `flags` に改名）。`getrandom` の `efi_rng.rs` は使わない。
- `efi_rng.rs` が使う型・定数（`BootServices`・`Handle`・`BY_PROTOCOL`・`OPEN_PROTOCOL_GET_PROTOCOL`）の定義は差分に現れず、`protocols/rng.rs` は同一。`efi_rng.rs` 自体の差は、誤りの定数 2 つが `error.rs` へ移ったことだけ。

`getrandom` 0.4.4 の材料（`docs/records/task-715-crypto-deps.md` の 2/4・6d・6e の項目。確認日 2026-12-24）:

| 項目 | 事実 |
| --- | --- |
| license・`rust-version` | `MIT OR Apache-2.0`・1.85 |
| repository | `rust-random/getrandom` |
| spec の個別の記録の ID | 確かめていない |
| 引く根 | `jobserver`（`cc` 経由の build）、`jsonwebtoken`（dev）、`rand`（`proptest` の dev と、試験専用の `adapter-pg` の `sqlx-postgres` の通常の辺。0.4.3 の依存元も同じ 3 つ）。本体の crate の通常・build の辺は 0 件 |
| 依存 | `cfg-if`・`libc`・`r-efi`・`rand_core`・`wasm-bindgen`・`js-sys`（target・任意の別あり）。0.4.3 と同じ名前。`build.rs` は同一 |
| 出所 | crates.io。lock の checksum と取得した `.crate` の sha256 が一致 |
| yanked・公開日・最新の安定版 | yanked でない・2026-12-07・0.4.4 |
| 版の履歴 | 49 版中の yanked は 0.1.9・0.1.10。0.4 系は 0.4.0（2026-02-02）〜0.4.4 で、0.4.3 は 2026-06-17。0.4.3・0.4.4 とも trusted publishing |
| RustSec | `packages/getrandom.html` は 404。advisory-db（commit `b9355323`）に `crates/getrandom/` なし |
| 上流の公開 advisory | repo の公開分 0 件。GitHub の advisory 検索（`getrandom@0.4.4`）0 件 |
| 監査の実行 | 下の CI の `cargo-audit`・cargo-deny の advisories は該当なし |
| 外部の監査・形式検証の公開記録 | 見つからなかった（探した所: 上流の `README.md`・`SECURITY.md`） |
| 保守状況（上流） | archived でない。`master` の最終 commit 2026-12-07。`SECURITY.md` あり（GitHub の security advisory 経由。最新リリースだけ対応。ボランティアの reasonable-effort 保守で、90 日の猶予を求める） |
| crates.io の owner の数 | 利用者 1・チーム 1 |
| 確かめていないこと | crates.io の中身と上流の git のソースの一致 |

判定（2026-12-24。判定者: 利用者。選択肢への回答で、伺ったのは Claude、問いと説明の文も Claude が書いた。記入は Claude。#1054 の同日のコメント。spec には未記録）:

- `getrandom` 0.4.4 を「検証済み」とする。基準は 2026-12-12 の 3 つ（出所が確か・未対応の脆弱性がない・保守が続いている）で、外部の監査の記録は必須にしない。
- 範囲は試験専用で使うことまで。本体で使うときは改めて伺う。
- 示した代償: macOS では乱数の取り方が別の OS の関数に変わり、実機では確かめていない。配布物と git のソースの一致も確かめていない。
- `LIB-21`・`DPOL-47` を確定に変えるものではない（`ACPT-7`）。
- Claude の補足（答えには無い）: 版が変わったら、この判定をそのまま当てない（2026-12-12 の記録の扱いに揃えた）。

例外と検査: `deny.toml` の例外と `scripts/check-license-exceptions.sh` の対象を 7.2.0 だけに替えた（期限は同じ 2027-06-12）。自己試験は 6.0.0 を違反にする 1 件（S104）を足した。cargo-deny 0.19.8 の使い捨ての構成（path の package）で、例外が 7.2.0・7.2.0+x の単独 LGPL に当たり、6.0.0・7.0.0・7.1.0・7.2.1・8.0.0 の単独 LGPL は拒否（終了コード 4）になることを確かめた。

検査の結果（手元）:

| 検査 | 終了コード |
| --- | --- |
| `make license-exceptions`・`deny-expiry`・`deny-settings`・`lint`・`build` | 0 |
| `cargo deny check licenses bans sources`（2 つの workspace。`--locked --disable-fetch`） | 0 |
| `make test`（5,758 件合格・失敗 0・除外 259）・`make check`・`make secret-scan` | 0 |
| `make audit-fetch`・`make audit-run` | 2 |

- advisory の監査は**実行失敗**。手元の共有の advisory DB に未追跡のファイルが 1 件あり、取得の前の確認で止まった（DB は消していない）。cargo-deny の advisories と cargo-audit の結果は無い。PR の CI の `deps-audit` で確かめ、成功するまでマージしない（`DPOL-34`）。
- CI の監査（PR #7723 の head `ea1b7aae`。actions/runs/51507046862/job/159179179737）: `make audit-fetch`・`make audit-run` が成功。advisory DB の commit は `b935532369496f94343cd356147c9516516e0f42`（取得 2026-12-24T04:12:59Z）。ルートと fuzz の 2 つの workspace で、cargo-deny の advisories・bans・licenses・sources は終了コード 0・errors 0（warnings はルートの bans が 4・licenses が 3、fuzz の licenses が 8）、cargo-audit は vulnerabilities 0・warnings 0。この後のコミットで push し直すので、マージの前に、最後の head でも `deps-audit` の成功を確かめる。
- 補足（監査の代わりではない）: advisory DB を一時ディレクトリに取り直した写し（commit `b935532369496f94343cd356147c9516516e0f42`）に、`getrandom`・`r-efi` のディレクトリは無かった。
