# 暫定の実装の差し替えの手順（TASK-9）

[README.md](README.md) から原文のまま移した節。本文の「台帳」「版の固定の記録の形式」「backend の切り出しの記録」「frontend の枠」「db の枠」は `README.md` の節を指す。

## 差し替えの手順（#86）

暫定の実装を、相手側が公開した版に差し替えるときの手順である。根拠は `A-2026-10-16-5`（版の固定）・`CG-6`（差し替え前の再試験）・
`CG-7`（`fandhe-db` の実測）。差し替えの TASK は台帳の「差し替え・再試験の TASK」の列で引く。
版の値・試験の中身・相手側の本文は書かない。判定・確定・例外の承認は人が行う（ACPT-7・CG-2）。

### 適用範囲と担当

| 台帳の行 | 差し替えの TASK | この repo が行うこと | 相手側が行うこと |
| --- | --- | --- | --- |
| 1〜6 | TASK-527（置き換え） | 記録の参照だけ。差し替えも版の固定も行わない | 部品の版の固定と再試験（`.claude/rules/dependency-policy.md` の「版」の節） |
| 7 | TASK-372（再試験は TASK-89） | `crates/client` の差し替えと版の固定 | 提供元は公開の版を出すまで |
| 8 | TASK-90 | frontend の crate を作った後に、`interim` の差し替え（crate は未作成。作る前に利用者に確かめる） | 画面は組込み先 |
| 9 | TASK-628 | 契約テストを流す対象の差し替えまで（Cargo の依存ではない。枠は #87 の `crates/db-tests/src/runner.rs`） | `fandhe-db` 向けの実装は組込み先（LIB-14） |

未決: 差し替えのとき、どの再試験の範囲を必須にするか。#86 は手順の形だけを置き、範囲の確定は人が行う。

### 着手の条件（1 つでも欠けたら止めて人に知らせる）

- 相手側の公開の版（tag・crate の版・commit）がある（`A-2026-10-16-5`）。未公開の main・git 依存は使わない（DPOL-25）。
- `crates/backend` に依存や中身を足す場合は、「backend の切り出しの記録」の判定 (1)〜(4) の全欄に人の「満たす」の記入がある
  （`D-2026-11-20-3` の (ア)）。frontend・db を独立 crate にする場合も、それぞれの節の LIB-15 の判定が要る。
- 差し替えの TASK の担当が、台帳の「この repo での扱い」の列で本体側にある。

### 手順（順番どおり）

1. 台帳の行・差し替えの TASK・提供元を特定する。
2. 「版の固定の記録の形式」の表に新しい行（`V-n`）を追記する。依存を上げる前に記録日を入れる（`A-2026-10-16-5`）。
    判定の欄は空のままにする（記入は人）。
3. 差し替えの前の再試験（基準線）を暫定の実装で流し、記録先を控える。範囲は `CG-6` と各差し替え TASK が指す ID で引く
    （行 8 は ACPT-17、行 9 は ADB の契約テスト。試験の中身は各 TASK の範囲で、ここでは書かない）。
4. 作業ブランチで依存を足す。版と feature を明示し、`--all-features` は使わない（DPOL-31）。sources は crates.io だけ（DPOL-25）。
    `Cargo.lock` をコミットする。行 9 は Cargo の依存ではなく、契約テストを流す対象の実装を替える。
5. 書き換えは境界の子 module（例: `crates/backend/src/interim/<部品>.rs`）の中に限る。境界の外から提供元の crate を直接 `use` しない。
    暫定版と提供版を feature・環境変数・設定で切り替える経路を作らない（DPOL-30〜32・CSRF-7）。
    `TODO(TASK-n)` は消さずに移すか、片づいたものだけ消す。
6. 下の「差し替えの後の確認コマンド」を流す。
7. 差し替えの後に再試験を流し、基準線と同じ期待が成り立つかを比べる（CG-6）。期待・安全条件は緩めない（AUDB-6・AUDB-69）。
    行 9 では、PostgreSQL での合格を `fandhe-db` が契約を満たす根拠にしない（TASK-628）。ADB-1〜26 の実測までは移行せず（CG-7）、
    実測の前の値を実測済みとして書かない。
8. 版の固定の記録の行の「依存を上げた PR・commit」「依存の監査」「再試験の記録先」を埋める。「判定」の欄は人が記入する。
    AI・自動処理は埋めない（ACPT-7・CG-2）。
9. PR の本文に `TASK-N`・`V-n`・引いた ID を書く。満たしていない期待は ID 付きで残りとして書く。

### 差し替えの後の確認コマンド

| コマンド | 合格の条件 |
| --- | --- |
| `make check` | 終了コード 0（editorconfig-checker・shellcheck） |
| `make lint` | 終了コード 0（`cargo fmt --check`・`cargo clippy --workspace --all-targets --locked -- -D warnings`・crate 間の依存の検査） |
| `make build` と `make test` | 終了コード 0、失敗 0（`--locked`） |
| `git grep -n -e 'fandhe_backend' -e 'fandhe_frontend' -- 'crates/' ':!crates/*/src/interim/'` | 一致なし（境界の外から直接使っていない） |
| `cargo tree --locked --workspace -e normal,build --target all -i <提供元の crate>` | 逆依存の根が、境界を持つ crate だけ |
| `git diff origin/main -- '*.toml'` と `git grep -nE 'cfg\(feature' -- 'crates/'` | 暫定と提供の切り替えの feature が足されていないことを目視 |

- `make crate-deps` が見るのは `fandhe-auth-*` の間の辺だけである。外部 crate の検査は未実装（`TODO(TASK-714)`）で、外部依存の検査として数えない。
- 依存の監査は `.claude/rules/dependency-policy.md` の「依存を足す・更新するときの確認手順」のコマンドを正として流す。ここへ複製しない。
  `deny.toml` は未作成（TASK-668）で、現時点の `cargo deny` は本番の基準では流せない。
  `cargo tree -i` は一致が無いと非 0 で終わるため、合否は終了コードではなく出力の文言（`did not match any packages`）で決める。
  `Cargo.lock` は依存を足す差し替えでは必ず差分が出る。差分が意図した crate だけかを目視で確かめる。

### 戻し方

差し替えの PR を revert する。実行時の切り替えは作らない。戻した場合も版の固定の記録の古い行は書き換えず、
新しい行（`V-n`）を追記して戻したことを記録する。

### 書かないもの

版の値・試験の中身・相手側の本文や値・秘密値・実機の名前・ホームのパス・内部のアドレス（`.claude/rules/security.md`・`.claude/rules/spec-reference.md`）。
