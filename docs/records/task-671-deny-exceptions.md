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

## 3/4 人の承認の記録の様式（#336）

- 様式は `docs/dependency-audit/exception-form.md` の節「人の承認の記録（3/4・#336）」に追記した（〔提案〕・暫定。新しいファイルは作らない）。`deny.toml`・scripts・Makefile は変えていない。
- 記録は 2 層。`deny.toml` の `# 承認の根拠:` の行（役割・日付・決定 ID と項）と、spec の決定の記録（正）。この repo に置くのは参照の行と、PR 本文に写す空の表だけ。
- 空の表の欄: 区分・対象・理由・期限・承認した人の役割・指名の根拠・承認日・決定 ID と項・新規か延長か・AI 等による承認 0 件。個人の名前は書かない。
- 既存の r-efi の `# 承認の根拠:` の行は、新しい値の形（役割の決定（日付。決定 ID の項））に合うと書き手は読む。行は変えていない。
- 限界: 公開の CI から private の決定 ID の実在は確かめられない。承認の行の機械による検査は無い。
- 未決（人が決める）: 指名の記録のしかた、記入済みの表の置き場、承認者と変更を出した側を分けるか（`DPOL-49` は当てない）、承認の行の検査（#337）。（→ 2026-12-20: 承認の行の検査は #337 で A1〜A3 として足した。上の文は記録した時点のもので、書き換えない）
- この段は `DPOL-20` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。

## 4/4 自動処理による例外の追加 0 件の確認（#337）

- 規則（〔提案〕・暫定）: `scripts/check-deny-expiry.sh` に A1（承認の根拠の行が無い）・A2（複数・形の誤り。役割は 2 値の許可リスト、日付はありえる暦の日で未来でない、決定 ID と項が要る）・A3（塊に属さない行）を足した。詳細は `docs/dependency-audit/exception-form.md` の節。
- 試験: 自己試験の見本と `scripts/hooks/test-hooks-26.sh`（A 系 11 事例ほか）・`test-hooks-25.sh`（承認の行が無いと `audit-run: exception expiry: findings`）。既存の期待は変えず、見本に承認の行を足した。
- 実物の `deny.toml`（例外 1 件）で `make deny-expiry` は合格する。
- 手順: 自動処理・Claude Code は例外を足さず承認の欄を埋めない。自動処理による追加の件数は人が `git log -p -- deny.toml` で数える（`ACPT-41`）。
- 限界: 人の承認であることと決定 ID の実在は確かめられない。base と head の差の検査・CI への結線は TASK-680。承認者と変更を出した側を分けるかは未決（人が決める）。
- この段は `DPOL-20`・`ACPT-41` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。
