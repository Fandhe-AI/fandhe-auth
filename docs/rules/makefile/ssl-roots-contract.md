# `ssl-roots` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の索引先。次の段落は、表の行の説明を原文のまま移したもの。

検査のみ。`openssl`・`openssl-sys` の逆依存の根（直接の親）が許可表の正確な名前の中だけで、来源が crates.io であることを `cargo tree --prefix depth` で確かめる（DPOL-10・DPOL-11・TASK-665 2/6）。範囲は `no-vendored` の走査 A と同じ。許可表と読みは〔提案〕で暫定。自己試験つき。終了コードの 1（違反・自己試験の失敗）・2（検査不能）の区別は直接実行に適用される。`lint` の末尾から呼ばれる（5/6）。名前は暫定
