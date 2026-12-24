# 依存の更新の結果の記録の様式

`TASK-120` の 5/6（#1095）。対象は `ACPT-41`・`DPOL-43`。手順は [update-procedure.md](update-procedure.md)。
これは **空の様式** で、記録そのものではない。`ACPT-41`・`DPOL-43` を満たした・確定したと述べない（`ACPT-7`・`CG-2`）。名前と欄は暫定〔提案〕。
記入した票は `docs/records/task-682-update-<番号>.md` に置く〔提案〕。番号は main と open PR の両方で空いているものを選ぶ。
監査の欄の写し方・「未記録の規則」・「書かないもの」は [record-form.md](record-form.md) のとおりで、ここでは定義し直さない。

## 失敗の件数の数え方〔提案〕

spec に単位の定めは見つけていない。以下は Claude の案。

- 単位は lockfile と package の組。同じ crate の 2 つの版は別に数える。
- 通常の回の対象は、更新の前の `cargo update --dry-run --verbose` で `Updating`・`Downgrading` の行に出た組と、`Unchanged ... (available: ...)` の行に出た組。`Adding`・`Removing` は差の件数にだけ数える。
- `psl`・脆弱性・取り下げの回の対象は、[update-procedure.md](update-procedure.md) の 1 章の範囲の crate の組だけ。dry-run の行に出ない版（下げる版など）へ替える組も数える。範囲の外で一緒に動いた package は差の件数にだけ数える。
- 版を下げる更新（`Downgrading`）も、上げる更新と同じく 4 つの結果に分ける。
- 結果は次の 4 つに分け、混ぜない。

| 結果 | 意味 |
| --- | --- |
| 成功 | 取り込み、監査と試験が通った（途中の版を取り込んだ場合を含む。遅れは表に書く） |
| 失敗 | 取り込もうとして、解決・build・lint・試験・監査のどれかで止まり、戻した。止まった段を添える |
| 見送り | 試していない（待ちの日数・人の判断待ち・要求の変更が要る）。理由別に数える |
| 未確認 | 通信や環境の都合で検査できなかった |

- 確かめの式は「対象 = 成功 + 失敗 + 見送り + 未確認」。
- 切り分けられないまとまりは、含まれる package を全部失敗に数え、「切り分け未了」と添える。
- 失敗が 0 件でも、見送り・未確認の件数を必ず並べて書く。未実施を 0 件と書かない。

## 空の様式

### 基準

| 欄 | 値 |
| --- | --- |
| 回の種類 | `<通常／psl／脆弱性／取り下げ>` |
| 日時（UTC） | `<YYYY-MM-DDThh:mm:ssZ>` |
| 対象の repo の commit | `<40 桁の 16 進>` |
| `Cargo.lock` の blob（前・後） | `<40 桁>`・`<40 桁>` |
| `crates/trial-deps/fuzz/Cargo.lock` の blob（前・後） | `<40 桁>`・`<40 桁>` |
| cargo の版 | `<版>` |
| PR | `<番号>` |

### 差の件数

| lockfile | Updating | Downgrading | Adding | Removing |
| --- | --- | --- | --- | --- |
| `Cargo.lock` | `<N>` | `<N>` | `<N>` | `<N>` |
| `crates/trial-deps/fuzz/Cargo.lock` | `<N>` | `<N>` | `<N>` | `<N>` |

### crate ごと

| crate | 今の版 | 利用できる最新の版 | 取り込んだ版と公開日（UTC） | 待ちの日数 | 遅れの日数 | ライセンスの式 | lockfile | 結果 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `<名前>` | `<版>` | `<版>` | `<版>`（`<YYYY-MM-DD>`） | `<N>` | `<N>` | `<式>` | `<ルート／fuzz>` | `<成功／失敗／見送り／未確認>` |

### 版ごとの確認（手順 3・5）

取り込んだ版と、取り込もうとした版を書く。一緒に動いた package も含める。読んでいない欄は「未確認」と書く。

| crate と版 | yank | `rust-version` | 変更履歴 | `build.rs`・proc-macro | `unsafe` | 依存の増減 |
| --- | --- | --- | --- | --- | --- | --- |
| `<名前> <版>` | `<なし／あり>` | `<版／指定なし>` | `<要点>` | `<有無と差>` | `<差>` | `<増減／なし>` |

### 監査

[record-form.md](record-form.md) の「空の表」を写し、次を添える。

| lockfile | advisories | bans | licenses | sources | cargo-audit |
| --- | --- | --- | --- | --- | --- |
| `Cargo.lock` | `<終了コードと件数>` |  |  |  |  |
| `crates/trial-deps/fuzz/Cargo.lock` |  |  |  |  |  |

PR の CI の `deps-audit`: head `<40 桁>`、run `<ID>`、job `<ID>`、結果 `<success／failure／未実施>`。

### 依存の確認（逆引き）

`.claude/rules/dependency-policy.md` の「依存を足す・更新するときの確認手順」の読み方による（参考の結果）。

| 対象 | 結果（一致なし／絞り込みで 0 件／検出あり／実行失敗） | 検出したときの逆依存の根 |
| --- | --- | --- |
| `rsa` | `<結果>` | `<根／なし>` |
| `native-tls` |  |  |
| `openssl` |  |  |
| `web-sys`（`fandhe-auth-webauthn-wasm` を除く） |  |  |
| `reqwest` |  |  |

未評価の DPOL: `<ID の列挙>`。

### 試験

| コマンド | 更新前の終了コード | 更新後の終了コード | 失敗の数 |
| --- | --- | --- | --- |
| `make lint` | `<N／未実施>` | `<N／未実施>` | `<N>` |
| `make build` |  |  |  |
| `make test` |  |  |  |
| `make check` |  |  |  |
| `make secret-scan` |  |  |  |
| `make rsa-absent` |  |  |  |
| fuzz の workspace（`<コマンド>`） |  |  |  |

### 重複版の件数（`duplicate`）

前 `<N>`、後 `<N>`。増えた理由: `<理由／増えていない>`。

### 件数の集計

| lockfile | 対象 | 成功 | 失敗 | 見送り（理由別） | 未確認 |
| --- | --- | --- | --- | --- | --- |
| `Cargo.lock` | `<N>` | `<N>` | `<N>` | `<理由: N>` | `<N>` |
| `crates/trial-deps/fuzz/Cargo.lock` |  |  |  |  |  |

### 失敗・見送りの一覧

| crate | 版 | 止まった段 | 理由 | 次の扱い | 追跡先 |
| --- | --- | --- | --- | --- | --- |
| `<名前>` | `<版>` | `<解決／build／lint／試験／監査／未着手>` | `<理由>` | `<扱い／未決>` | `<TASK-N／#番号>` |

### 例外

- この回で `deny.toml` の例外を足した・変えた件数と決定の ID: `<件数>`・`<ID／なし>`。
- 自動処理が例外を追加した件数は、人が [exception-form.md](exception-form.md) の「自動処理による例外の追加 0 件の確認」の手順で数える。ここには材料だけを書く。

### 判定（人）

判定者・日付・結果: （空。人が記入する）
