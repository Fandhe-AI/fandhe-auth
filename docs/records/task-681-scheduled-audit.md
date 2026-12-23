# TASK-681 依存の監査の定期の実行と通知の記録

`DPOL-35`（定期の監査と、見つかったときに人へ知らせること）の実装の記録。対象の Issue は #1045（親）と #1046〜#1049。
この記録は `DPOL-35`・`DPOL-34` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。
「〔提案〕」の印があるものは Claude の案で、利用者の決定ではない。

## 許可の範囲（利用者の決定）

利用者の 2026-12-22 の決定（選択肢への回答。伺ったのは Claude で、問いと説明の文も Claude が書いた）。記録は #1045 のコメント 3 件（issuecomment-7962235124・7963135604・7963263853）と、spec の `D-2026-12-22-10` の (3)(i)(j)(m)(q)。

| 項 | 認めたこと | 条件・期限・代償 |
| --- | --- | --- |
| (i) | `scheduled.yml` を変えて、毎日 1 回、`main` の版で監査する。取得日を残し、失敗したら issue で知らせる | 変えてよい workflow は `scheduled.yml` だけ。書き込みの権限は知らせるジョブの issue だけ。advisory の扱いは人が決める |
| (j) | PR の監査を PR の head の版で動かす形（`ci.yml` の `deps-audit`）を、結線の後も同じ範囲で続ける | 期限は 2027-06-12 |
| (m) | 例外を持つ `deny.toml` のまま、毎日の監査を流す | 例外は licenses の 2 件（`r-efi`・`libfuzzer-sys`）だけ。`advisories.ignore` は認めない。結果を `DPOL-35` の確かめに使えるのは、本番の依存で例外が 1 件も効いていないことを確かめる 2 つの検査が合格している間だけ |
| (q) | 必須チェックに入れないまま定期実行する | 対象は `scheduled.yml` のジョブだけで、PR の検査を担うジョブに広げない。期限は 2027-06-12 で、過ぎたら見直す。承知した代償: 監査が赤でもマージは止まらず、動かなかった日は知らせが出ない |

(m) の守り方: `advisories.ignore` が空でなければ、`scripts/scheduled-audit.sh` が合格にしない（検出ありとして知らせる）。例外が 2 件だけで本番の依存に効いていないことは、`ci.yml` の `lint` ジョブの `license-exceptions` が見る。定期の側では流さないので、結果を使う人が、同じ commit の `lint` の合格を確かめる。

## 形〔提案〕

| 部分 | 内容 |
| --- | --- |
| `.github/workflows/scheduled.yml` の `audit` | 道具の導入 → toolchain → `scripts/scheduled-audit.sh`。権限は `contents: read` だけ。runner は `ci.yml` の `deps-audit` と同じ `ubuntu-latest`。キャッシュは使わない |
| 同 `notify` | `scripts/notify-scheduled-audit.sh`。`audit` の結果によらず動く（`if: always()`）。権限は `contents: read` と `issues: write`。トークンは通知の step の `env` だけに渡す |
| `scripts/install-audit-tools.sh` | 版と SHA256 を同じ checkout の `ci.yml` の `env` から読む（宣言は 1 か所のまま）。cargo-deny は既存の `install-cargo-deny.sh`、cargo-audit は `ci.yml` の手順の写し（→ 2026-12-23: 写しではなくなった。下の「写しと、ずれたときの検出」の追記） |
| `scripts/scheduled-audit.sh` | PR の監査と同じ `fetch-advisory-db.sh`・`run-dependency-audit.sh`・`deny.toml`・2 つの lockfile を使い、結果の行を記録と出力に写す。`make` を通さないのは、終了コードの 1（検出あり）と 2（検査不能）を分けるため |

- 監査の対象は、起動した ref の先端の commit。`schedule` は既定ブランチの最新の commit で動く（GitHub の公式の文書の「Events that trigger workflows」）。
- 手動の起動は `main` 以外の ref も選べる。job summary とログに、起動した ref が `main` か `main` 以外かを固定の語で残す（ref の名前は出さない。`GITHUB_REF` が無い手元の実行は「main 以外」になる）。合否と出力は変えない。
- `ci-complete` の `needs` と必須チェックには入れない（PR で起動しない）。マージは止めない。
- 合格（0）になるのは、10 個の検査の行・結果の行・例外の期限の確認・実行の前後の不変・2 つの DB の commit の一致・取得日時が揃うときだけで、欠ければ検査不能（2）にする。`advisories.ignore` が空でないときは、ほかが揃っても検出あり（1）にする。

### 写しと、ずれたときの検出

`ci.yml` は変えられないため、`deps-audit` の手順のうち次は写しになった。`scripts/hooks/test-hooks-33.sh`（`make test-hooks`・CI）が、ずれを落とす。

| 写し | ずれの検出 |
| --- | --- |
| cargo-audit の資産の名前・URL（cargo-deny は `install-cargo-deny.sh` の既存の写し） | `ci.yml` の行と script の行の照合 |
| 監査の step の並び（取得 → 道具 → 版 → toolchain → DB の取得 → 5 つの検査）と toolchain の導入の引数 | `ci.yml` の step の名前と `run:` の照合。step が増減・改名したら落ちるので、定期の側も見直す |
| runner・`actions/checkout` の sha | `ci.yml` の値との照合 |

版と SHA256 は写していない。導入した実物が違えば、SHA256 の検証と、監査の入口の版の照合でも止まる。
検出できないもの: `ci.yml` の step の `env:` の追加と、curl の再試行の指定などの違い。

2026-12-23 の追記（#7550。上の文と表は記録した時点のもので、書き換えない）: 利用者の決定（2026-12-22。#1040 の issuecomment-7973764160）で、`ci.yml` の `deps-audit` の導入の 1 手順を `scripts/install-audit-tools.sh` の呼び出しに替えた。cargo-audit の導入の写しは無くなり、上の表の 1 行目の照合は、2 つの workflow が同じスクリプトを呼び、独自の導入手順を持たないことの照合に替えた。step の並び・toolchain・runner・`actions/checkout` の照合は残した。導入の step の `env:` の追加と curl の指定の違いも、導入についてはこの照合で落ちる。

## 頻度と見直し

- 毎日 1 回（20:23 UTC）。1 日 1 回は初期値で、根拠は薄い。見直しは本番の開始から 3 か月の後（`DPOL-35`）。
- 時刻は〔提案〕。毎時 0 分を避けたのは、GitHub の公式の文書が、混む時刻に毎時の初めを挙げ、別の分を勧めているため。遅れて始まることがあり、混み方によっては実行が落ちることもある（同じ文書）。
- 依存の変更のたびの監査は `ci.yml` の `deps-audit`（TASK-680）が流す。

## 記録の置き場（#1047）〔提案〕

実行ごとに、advisory DB の commit と取得日時を次の 2 か所に残す。欄は `docs/dependency-audit/record-form.md` に合わせ、値は取得の段の行からだけ写す（取得に失敗した実行は「未記録」）。

| 置き場 | 残る期間 |
| --- | --- |
| 実行のログ（`scheduled-audit: advisory DB ...` の行） | 90 日（2026-12-22 に repo の設定を API で読んだ値。設定できる上限も 90 日） |
| job summary | 公式の文書に期間の記載を見つけていない。run を消すと一緒に消える |
| 通知の issue・コメント（合格しなかった日と、合格に戻った日だけ） | 期限なし |

90 日より長く毎日の取得日を残す置き場は無い。要るかは人が決める（repo への書き込みか、外の置き場が要り、今の許可の範囲の外）。

## 通知（#1048）〔提案〕

- 既存の action は使えない。`Fandhe-AI/actions` の `main-red-issue` は `workflow_run` から呼ばれた `push` の run だけを受け、それ以外は失敗する。
  `idempotent-issue` は指定のラベルが無いと作り（ラベルの定義は変えない許可の範囲の外）、open の issue がある間に出た別の advisory を知らせない。
- 同じ状態で増やさない方法: 結果の種別と、合格しなかった検査・件数・advisory の ID から「状態のキー」を作り、本文とコメントの 1 行目の目印に入れる。

| open の通知の issue | 今回の結果 | 動き |
| --- | --- | --- |
| 無い | 合格 | 何もしない |
| 無い | 合格しない | issue を 1 件作る |
| ある | 最後の目印と同じ | 何もしない |
| ある | 最後の目印と違う（新しい advisory・検査不能への変化・合格に戻った） | 同じ issue に 1 件コメントする |

- 目印として読むのは、`github-actions[bot]` が書き、1 行目が目印と完全に一致するものだけ。
- 自動では close しない。合格に戻る前に人が close すると、次の実行で新しい issue ができる。
- 監査のジョブの出力は信頼しない。通知の側で、commit・時刻・検査の名前・件数・advisory の ID の形を検査し、1 つでも合わなければ値を全部捨てて「検査不能」として知らせる。advisory の題名・crate 名・道具の出力は載せない。
- 監査のジョブが道具の導入で失敗した・時間切れになった・取り消されたときも「検査不能」として知らせる。監査のスクリプトが途中で落ちたとき（Python の例外を含む）も、終了コードは検出あり（1）ではなく検査不能（2）で、出力は `status` を最後に書くので、途中までの出力は「検査不能」になる。
- advisory の扱いは決めない。本文に、人が決めると書く。
- 知らせた記録は issue とコメントで、期限なく残る。

具体の警報の道具への結線は、組込み先の担当で、ここでは作らない（道具は `TASK-17` で決まった。`D-2026-12-22-10` の (3)(e)）。この repo の中の経路は issue までで、issue での知らせは、運用の監視の警報の経路の代わりには数えない（spec の記録者の読み。同 (4)(i)）。

### 残る限界

- 知らせが届くのは、この repo の通知を受けている人だけで、担当者の割り当てはしない。運用担当を誰にするかは人が決める。
- `schedule` が動かなかった日は、知らせるものが無い。public の repo では 60 日活動が無いと GitHub が止める（公式の文書）。動いているかは Actions の画面で確かめる。
- 待っている定期の run は取り消されうる。GitHub が同じ concurrency の group で待たせるのは 1 本だけで、後から起動した run が、待っていた run を取り消す。取り消された run は監査も通知もしないが、後の run が `main` の新しい先端を監査する。訓練は別の group にしたので、毎日の実行を取り消さない。
- run の再実行（Re-run）は、元の run と同じ commit と workflow の版を使う。修正の後の確かめは、新しく起動する（本文にも書いた）。
- 状態の目印は issue の本文とコメントの 1 行目にある。書き込みの権限を持つ人が bot の書いた本文を編集すると、状態を変えられる。同じ `github-actions[bot]` の名前で書く別の workflow も、同じ形の目印を書ける。
- open の通知の issue が 2 件以上あるときは、番号の小さいものだけを見る。
- 検出と検査不能が日ごとに入れ替わると、そのたびにコメントが付く。
- bans・licenses・sources の違反は、種類ごとの件数だけで前の状態と比べる。別の違反に同じ件数で入れ替わったときは、新しいコメントが付かない。違反の中身は run のログで見る。
- 通知の issue には誰でもコメントできる。大量に書かれてコメントを足せなくなると、知らせを書けず、run の失敗としてだけ現れる（コメント数の上限の値は確かめていない）。
- 毎日の実行の強さは、`main` の版の `deny.toml`・`scripts/`・`ci.yml`（道具の版と SHA256 の宣言）で決まる。手動の起動は、選んだ ref の版の同じファイルで動くので、`main` 以外の結果は `main` の監査の代わりにならない。`advisories.ignore` のほかの緩和（`yanked` などの値を下げる変更）は、定期の監査では見つけない（検査を足すのは #7500）。
- 通知のジョブ自体の失敗（GitHub の API の失敗など）は、run の失敗としてだけ現れる。状態を書けていないので、次の実行で改めて知らせる。

## 該当する状態での確かめ（#1049）〔提案〕

`scripts/scheduled-audit.sh --drill` は、`mktemp -d` の中に、公開済みの advisory（`RUSTSEC-2021-0003`）に当たる `smallvec` 1.6.0 だけを持つ使い捨ての lockfile を作り、同じスクリプト・同じ `deny.toml`・同じ DB で監査する。
repo の lockfile は変えない。2 つの道具がそろってこの advisory を出さなければ検査不能にする。通知は題名に `[訓練]` が付き、本物の通知と別の issue になる。

手元で確かめたこと（2026-12-22。cargo-deny 0.19.8・cargo-audit 0.22.2、DB の commit `29d9e4e844651b31bd6068413007e75158cdb6e4`。人の確認ではない）:

| 流したもの | 結果 |
| --- | --- |
| `scripts/scheduled-audit.sh`（`e054c656` の lockfile） | 終了コード 0。10 個の検査がすべて合格 |
| `scripts/scheduled-audit.sh --drill` | 終了コード 1。ルートの `advisories` と `cargo-audit` が `RUSTSEC-2021-0003` を 1 件ずつ出し、ほかの 8 個は合格 |
| 上の出力を `scripts/notify-scheduled-audit.sh --dry-run` に渡す | 題名と本文が期待どおり。GitHub への書き込みは無し |

`scripts/hooks/test-hooks-33.sh` は、偽の道具と偽の `gh` で同じ流れと、通知の状態の移り変わりを試験する。偽の道具なので、本物の検出は示さない。bash 3.2 では Linux のコンテナの中で通ることを見た。このとき、bash 3.2 では SHA256 の照合の失敗で導入が止まらないことが分かり、`install-audit-tools.sh` と既存の `install-cargo-deny.sh` を、照合の失敗で明示して止める形に直した（CI で使う bash 5 では、直す前も止まる）。macOS の上では、`main` への push で初めて走る（PR では macOS のジョブを省くため）。

### マージの後の確かめの手順（GitHub の上では未実施）

1. ふつうの実行を手で流し、`audit` が合格し、job summary に取得日が出て、issue ができないことを見る。

    ```bash
    gh workflow run scheduled.yml -R Fandhe-AI/fandhe-auth --ref main
    ```

2. 訓練を流す。`audit` は失敗（赤）になるのが期待で、`[訓練]` の付いた issue が 1 件できる。

    ```bash
    gh workflow run scheduled.yml -R Fandhe-AI/fandhe-auth --ref main -f drill=true
    ```

    本文の結果が「検出あり」で、`RUSTSEC-2021-0003` が 2 行あることを見る。「検査不能」で段が「不明」なら、失敗したジョブの出力が通知のジョブに届いていない（ジョブの間の受け渡しは手元では確かめていない）。
    訓練の run は `main` の先端の commit に失敗のチェックを付ける。必須チェックではなく、`main-red-notify.yml` の対象でもない。

3. 訓練をもう 1 回流し、issue もコメントも増えないことを見る。
4. issue の本文の advisory の ID・commit・取得日時・run の URL を、run の job summary と照らす。結果（run と issue の番号）を #1049 に書き、訓練の issue を人が close する。
5. 次の日の `schedule` の run が動いたことを見る。

`main` 以外の ref で起動すると、通知は書き込みをせず、本文をログに出すだけになる。

## 人の判断が要る点

閉じたもの（2026-12-22。`D-2026-12-22-10` の (3)。上の「許可の範囲」）:

- (a) 必須チェックに入れない例外を `schedule` の後も続けるか → (q) で認められた。期限は 2027-06-12。
- (c) licenses の例外 2 件を持つ `deny.toml` での監査が `DPOL-35` にも及ぶか → (m) で条件つきで認められた。`DPOL-35` を満たしたとは、まだ書かない。

残るもの:

- (b) 記録の置き場（上の〔提案〕）と、90 日より長く残すか。
- (d) 通知を受ける運用担当。
- (e) 〔提案〕の印のある設計（時刻・通知の状態の持ち方・訓練の入力）を、このまま使うか。
