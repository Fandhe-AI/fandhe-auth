# Plugin の契約の版と本体の版の対応表

根拠は `LIB-10`・`PLG-37`・`D-2026-11-21-9` の (4)(c)。`TASK-717` 5/8（#5217）。

- 行の意味: 本体の版 X.Y.Z は、契約の版の major が M で、minor が N 以下の Plugin を受ける。
- 版を上げるとき: 本体の版か `PluginContractVersion::CURRENT` を変える PR は、同じ PR で行を末尾に足す。既にある行は書き換えない。
- 値は暫定: 契約の版 `1.0` は提案、本体の版 `0.0.0` は未公開の版。
- 照合は `tests/plugin_contract_version_table.rs`（`make test`）。判定は人が行う（`ACPT-7`）。

| 本体の版 | 契約の版 |
|---|---|
| 0.0.0 | 1.0 |
| 0.0.1 | 1.0 |
| 0.0.2 | 1.0 |
