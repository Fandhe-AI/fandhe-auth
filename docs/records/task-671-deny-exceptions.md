# TASK-671 例外の様式の記録

`DPOL-20` の例外の扱い（TASK-671）の実測・設計・限界の記録。2/4〜4/4（#335〜#337）は章を追記する。
この記録は `DPOL-20` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。

## 1/4 advisories.ignore と例外の様式（#334）

- `deny.toml` の `[advisories]` の `ignore` は `[]` のまま。この段で値は変えず、コメントの参照だけを足した。
- 様式は `docs/dependency-audit/exception-form.md`（〔提案〕・暫定）。
- cargo-deny 0.19.8 の受け付けの確かめ（使い捨ての設定の写し・`--locked`・`--disable-fetch`）:
  - `ignore` の `{ id, reason }` と文字列だけの ID は、どちらも終了コード 0（`advisory-not-detected` の警告が 1 件）。
  - `ignore` の `{ crate, reason }` は終了コード 0（`yanked-not-detected` の警告が 1 件）。yanked の版への無視で、advisory には効かない。
  - `[bans] skip` の `{ crate, reason }` は設定として読めた（`unmatched-skip` の警告が 1 件）。
- 既存の `[[licenses.exceptions]]` の r-efi の塊は、必須の 4 見出し（理由・対象・期限・承認の根拠）を持ち、様式に合うと書き手は読む。期限行だけ、日付の直後の句点を空白に改めて様式（日付の直後は空白か行末）に合わせた。ほかは変えていない。
- 限界: advisory の ID での無視は crate を限れない。様式に合うかの機械的な検査と期限切れの検出は #335 以降で、今は無い。

## 2/4 期限切れの検出（#335）

- `scripts/check-deny-expiry.sh`（`make deny-expiry`）を足した。規則 X1〜X5・終了コード・限界は `docs/dependency-audit/exception-form.md` の「期限の検査」に書いた（〔提案〕・暫定）。
- `make audit-run` が呼び、期限切れがあれば `audit-run: result: findings`（終了コード 1）になる。道具の実行は止めず、1 回の実行に揃える。
- 実物の `deny.toml`（r-efi の 1 件・期限 2027-06-12）で合格する。試験は `scripts/hooks/test-hooks-26.sh` と part 25 の追記。
- この段は `DPOL-20` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。人の承認の記録の様式（#336）と、自動処理が足した例外の件数の確認（#337）は別の段。
