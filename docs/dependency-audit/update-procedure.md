# 依存を新しい版へ更新して監査と試験を流す手順

`TASK-120` の 5/6（#1095）。対象は `ACPT-41` の操作 (3) と `DPOL-43`。
これは手順であり、`ACPT-41`・`DPOL-43`・`DPOL-34` を満たした・確定したとは述べない。判定は人が行う（`ACPT-7`・`CG-2`）。
手順は〔提案〕（Claude の案）で、頻度・待ち・期限の値は利用者の決定（`D-2026-12-24-1` の (3)(h)）。ファイル名は暫定〔提案〕。
結果は [update-record-form.md](update-record-form.md) の写しに書く。

## 1. 回の種類と期限

正は `docs/records/task-682-dep-update.md` の「4/4 追随の方針の決定」。ここは要点だけ。期限は対応の期限で、検査の合否と例外の承認は緩めない。

| 種類 | 扱い |
| --- | --- |
| 通常 | 月 1 回。公開から 7 日待った版。遅れは最長 45 日 |
| `psl` | 週 1 回。待ちは 3 日。遅れは最長 17 日 |
| 脆弱性 | 待たない。悪用が確認されたものか乗っ取りにつながるものは 3 日、ほかは 14 日 |
| 取り下げ（yank） | 14 日以内に替える |
| `Cargo.toml` の要求の変更 | 部品ごとに別の PR（〔提案〕）。`base64`・`metrics` は次の月次の更新（2027-01）で上げる。1 つずつ別の PR にし、試験が通れば上げる。書き換えが大きいか試験が落ちるときは、見送って理由を記録する（利用者の決定 `D-2026-12-24-4` の (3)(d)。#7739）。同じ月の回で「上げる・見送る（理由）」を記録する（`task-682-dep-update.md` の 4/4。Claude の案） |

脆弱性と yank は通常の回に混ぜず、対象の crate だけを上げる〔提案〕。

回の種類ごとの対象の範囲〔提案〕。手順は同じものを使い、手順 2〜5 で版を決めて当てる範囲だけが違う。

| 回 | 対象の範囲 |
| --- | --- |
| 通常 | 2 つの lockfile の全 crate |
| `psl` | `psl` だけ |
| 脆弱性・取り下げ | advisory・yank が当たった crate だけ。取り下げは、古い版へ下げて替える場合を含む |

対象外の crate が一緒に動いた場合は、差の件数に数え、待ちの日数を確かめる。満たさないときは手順 4 による。

## 2. 止めて利用者に伺う場面

- `deny.toml` の例外の追加・変更が要る。implement-issue-tree のランのエージェントは例外を足せない（`D-2026-12-22-6` の (3)(c)(d)(e)）。
- `r-efi` が 7.2.0 より新しい版になる。`libfuzzer-sys` が 0.4.13 から動く（例外が版の完全一致のため）。
- 最新の安定版が MSRV を超えるか advisory がある場合は、`D-2026-11-21-2` の (3)(a)(b) の選び方に従い、条件を満たす版が無ければ止める。版や例外を自分で選ばない。
- `jsonwebtoken`・`openidconnect` の版が動く（`TASK-822` の確認）。
- 暗号・乱数の部品の版が動く。「検証済み」の判定は版ごとで、新しい版に当てない（例: `getrandom` 0.4.4 の判定は試験専用で使う範囲だけ。`DPOL-47`）。
- `subtle` のメジャー更新か advisory、`webauthn-rs` 0.5.5 からの変更。
- 脆弱性・取り下げの回で、一緒に動く package が通常の待ち（7 日。`psl` は 3 日）を満たさない〔提案〕。
- 新しい crate が lockfile に加わる。`.claude/rules/dependency-policy.md` の「依存を足す・更新するときの確認手順」に従い、承認の範囲の外なら伺う。

## 3. 手順

対象は 2 つの workspace（ルートと `crates/trial-deps/fuzz`）。

1. main から作業ブランチを作り、更新の前に手順 8 の試験を一通り流して結果を控える（元からある失敗を追随の失敗に数えないため）。更新の前の重複版（`duplicate`）の件数も測る（数え方は `task-682-dep-update.md` の「2/4 重複版の件数」）。
2. 各 workspace で `cargo update --dry-run --verbose` を流し、差（`Updating`・`Downgrading`・`Adding`・`Removing`）と `Unchanged ... (available: ...)` の行を写す。`psl`・脆弱性・取り下げの回は、1 章の範囲の行を見る。
3. crate ごとに、crates.io で公開日・yank・`rust-version`・ライセンスを確かめ、取り込む版を決める。待ちを満たす途中の版があればそれを選ぶ。問い合わせの User-Agent は一般的な名前にし、個人・組織の連絡先を入れない。
4. `cargo update -p <名前>@<今の版> --precise <版>` で 1 つずつ当てる。引数なしの `cargo update` は、待ちを満たさない版も取り込むので使わない。一緒に上がった package も差に数え、待ちの日数を確かめる（例: `r-efi` は単独では解決できず、`getrandom` と一緒に上がった）。一緒に動いた package が待ちを満たさないときは、次のとおりにする〔提案〕。
    - 通常と `psl` の回は、その package も待ちを満たす版にできるかを試す。できなければ、主の crate と一緒に動いた組をまとめて元の版に戻し、理由を「待ちの日数」として見送りに数える。
    - 脆弱性と取り下げの回は、戻すか取り込むかを自分で選ばず、2 章のとおり止めて伺う。
5. `git diff` で、2 つの lockfile の差が意図した package だけであることを確かめる。変更履歴と、`build.rs`・proc-macro・`unsafe`・依存の増減を読む。取得して展開した `.crate` は実行しない。
6. 監査は `make audit-fetch`、続けて `make audit-run`。GNU Make は終了コード 1 を 2 に変えるので、結果は `audit-run: result: ` の行（`ok`／`findings`／`error`）で読む。事前の設定の検査が失敗すると、この行は `config check failed (exit N)` になる。監査は流れていないので「実行失敗」と書く。欄の写し方は [record-form.md](record-form.md)。
    - 手元の advisory DB に変更があって取得が止まったときは、DB を消さず「実行失敗」と書く。検出 0 件とは書かない。
    - PR の CI の `deps-audit` の成功を、最後の head で確かめる。
7. `.claude/rules/dependency-policy.md` の「依存を足す・更新するときの確認手順」は、版の更新にも当てる。同節の監査のコマンドは手順 6 の入口で流し、ここでは `cargo tree` の逆引き 5 つ（`rsa`・`native-tls`・`openssl`・`web-sys`・`reqwest`）を同節のとおりに流して読む〔提案〕。5 つとも workspace が対象で、`web-sys` だけは `--exclude` と `SERVER_FEATURES` を使う。結果と、未評価の DPOL（「未評価」と書く）を PR 本文と記録票に書く。
8. 試験は `make lint`・`make build`・`make test`・`make check`・`make secret-scan`・`make rsa-absent`（CI の `lint` ジョブの別の step。cargo-deny が要る）。fuzz の workspace はルートの `make build`・`make test` に入らない。fuzz の側で確かめたコマンドがあれば記録し、無ければ「未実施」と書く。
9. 失敗したら crate ごとに切り分け、失敗した crate を元の版に戻して残りを流し直す。検査・試験の期待を緩めて通さない（`AUDB-6`）。
10. 更新の後の `duplicate` の件数を測る。違反には数えず、増えたら理由を書く。
11. 記録票を `docs/records/` に置き、PR にする。4 検査と `cargo-audit` の 5 つが全て成功しない変更はマージしない（`DPOL-34`）。

## 4. 人が決めること・限界

- 未決: 月次の回を誰が起こすか、失敗した crate を次にいつ試すか、`ACPT-41` の操作 (4) を誰がいつ行うか、fuzz の workspace の試験の範囲。
- 自動で更新する仕組みは置いていない。
- 依存の見方（K11 の 4 つ）の記録は、この手順に含めない（#6333 の範囲）。
- この手順を通しで流した更新はまだ無い。
