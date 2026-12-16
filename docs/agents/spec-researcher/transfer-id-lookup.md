# 移管・置き換えた ID の引き方

`.claude/agents/research/spec-researcher.md` から原文のまま移した部分（Step 3b の番号付きの手順（行 75〜79））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

1. ID を引いたら、そのファイル末尾の「移管・置き換えた ID」の表と `docs/spec/migration/library-boundary-map.md` にも同じ ID があるか確かめる
2. 表にある ID は、報告で「移管」「置き換え（→ `Y`）」と書く。表に無いのに行に移管先を示す注記があれば、行内分割（本体の要求値・契約と、組込み先の実行）として原文で範囲を確かめる
3. 一部移管（例: `SESS-25`・`ORST` の一部）は、本体に残る範囲と移管の範囲を分けて書く
4. 移管先（組込み先）の ID の値・本文は写さない。ID だけ返す（他所有者の値は相手の repo・ID で引く。`D-2026-10-15-21`）
5. 新しいファイル（`library-boundary.md`・`host-ports.md`・`plugin-contract.md`・`identity-link.md`・`auth-methods.md`・`ui-safety.md`）と旧 ID から移した行（`ui-safety.md` の `UISF` は旧 `LGUI`・`DVUI`・`IRUI` の安全条件を移した行）は、旧 ID で問われたら、本体に残る行か移管した行かを元のファイルの記述と末尾の表で確かめ、移管した行なら移管先の新 ID を探す（画面のファイルの `LGUI-14` 等は本体に残る行を含む）
