# TASK-726 表 D: 一覧に入れない行と理由

`task-726-config-items.md` の 6 章。突き合わせで挙がった行のうち、表 A〜C に載せないものを理由ごとに並べる。
多くは検索の該当箇所の抜粋で分類した（記録者の読み）。分類は行の要求値を変えず、各行の扱いは行が正。

## D1 受け入れ・再試験の行（数値は引用元の行の値。項目を増やさない）

`ACPT-9`、`ACPT-13`、`ACPT-14`、`ACPT-15`、`ACPT-16`、`ACPT-21`、`ACPT-22`、`ACPT-24`、`ACPT-25`、`ACPT-29`、`ACPT-31`、`ACPT-32`、`ACPT-33`、`ACPT-37`、`ACPT-47`、`ACPT-48`

## D2 数値の境界ではない構造の検査（`validate` などが扱う。結線の受け手は #5294・#5297 と各行の TASK）

`DPOL-30`、`DPOL-32`、`DPOL-48`、`LIB-1`、`OCL-3`、`OCL-5`、`OCL-8`、`OCL-13`、`OCL-15`、`OCL-19`、`OCL-31`、`OCL-40`、`OCL-42`、`OCL-53`、`OCL-58`、`OCL-61`、`OCL-62`、`OPRV-4`、`OPRV-8`、`OPRV-10`、`OPRV-43`、`OPRV-58`、`OPRV-73`、`PKEY-18`、`PKEY-19`、`PKEY-24`、`PKEY-43`、`PLG-29`、`PLG-42`、`SIGN-6`、`SIGN-7`、`SIGN-63`

## D3 固定の形・長さ・定数で、設定にしない

`AAUD-19`、`AGCR-27`、`AMTH-17`、`CLM-4`、`CLM-9`、`CLM-12`、`CLM-14`、`CLM-34`、`CLM-35`、`CLM-39`、`DGRT-17`、`DGRT-23`、`HAPR-9`、`HAPR-10`、`IRUI-23`、`RVPG-13`、`SECR-4`、`SECR-34`、`SIGN-16`、`SIGN-17`、`TKEX-8`

## D4 実行時の規則（期限の頭打ち・境界の判定・保持）で、設定の値は他の行が持つ

`ADLG-21`、`ADLG-29`、`AUDB-9`、`AUDB-13`、`AUDB-16`、`AUDB-27`、`AUDB-29`、`AUDB-65`、`AUDB-71`、`AUDB-76`、`AUDB-79`、`AUDB-82`、`HOST-1`、`HOST-6`、`OPRV-26`、`OPRV-47`、`RVPG-6`、`RVPG-31`、`RVPG-60`、`SESS-4`、`SESS-12`、`SESS-16`、`SESS-17`、`SESS-21`、`SESS-22`、`SESS-23`、`SESS-38`、`SESS-42`、`SESS-43`、`SESS-44`、`UISF-5`

このうち `OPRV-26`・`OPRV-47` は、`D-2026-12-09-2` の (3)(V-02) の (2) で締める側だけの設定の口を足す向きの 5 行に入る（他の 3 行は表 A〜C に載せた。以下は記録者の読み）。

- `OPRV-47`: 値は `SESS-18` の絶対期限（表 B の T1）に従い、口も T1 の値が対象。
- `OPRV-26`: 行に既定値が無く（`max_age` の 600 秒・3,600 秒は試験の値）、口の対象の値は本節の見出しのように他の行が持つとは読めない。行そのものは実行時の判定の規則のため、本節に残す。未決の点は `task-726-config-items.md` の 7 章の項 11。

## D5 振る舞いの試験・画面・記録の行（数値は試験の条件・PoC の値・引用元の行の値で、設定項目を定めない）

`DVUI-2`、`UISF-6`、`AAUD-9`、`ADLG-1`、`ADLG-2`、`ADLG-3`、`ADLG-5`、`ADLG-7`、`ADLG-13`、`ADLG-16`、`ADLG-25`、`AGCR-3`、`AGCR-7`、`AGCR-20`、`AGCR-31`、`AGCR-44`、`AGCR-49`、`AGCR-55`、`AMTH-25`、`AUDB-4`、`AUDB-26`、`AUDB-54`、`AUDB-55`、`AUDB-66`、`AUDB-80`、`AUDB-81`、`CSRF-15`、`CSRF-25`、`CSRF-36`、`DGRT-3`、`DGRT-14`、`DGRT-34`、`DPOL-28`、`DPOL-31`、`DPOL-49`、`DVUI-15`、`HAPR-12`、`HAPR-13`、`HAPR-14`、`HOST-24`、`IDLK-13`、`IDLK-14`、`IDLK-15`、`IDLK-26`、`LIB-13`、`LIFE-2`、`LIFE-5`、`LIFE-6`、`LIFE-8`、`LIFE-29`、`LIFE-39`、`LIFE-42`、`OCL-35`、`OCL-44`、`OCL-49`、`OCL-50`、`OPRV-19`、`OPRV-20`、`OPRV-35`、`PKEY-11`、`PKEY-13`、`PKEY-23`、`PKEY-28`、`PKEY-32`、`PKEY-42`、`PLG-33`、`RVPG-14`、`RVPG-16`、`RVPG-18`、`RVPG-28`、`RVPG-36`、`RVPG-54`、`SESS-37`、`SIGN-5`、`SIGN-29`、`SIGN-31`、`SIGN-36`、`SIGN-37`、`SIGN-45`、`SIGN-46`、`SIGN-53`、`SIGN-58`、`SIGN-61`、`UISF-31`、`UISF-34`

## D6 延期・本体の範囲外（トークン交換）

`AGCR-51`、`TKEX-10`、`TKEX-12`、`TKEX-13`、`TKEX-14`

## D7 実行・運用の値で組込み先が持つ、または移管した行

`AUDB-70`、`AVLB-7`、`AVLB-17`、`AVLB-22`、`AVLB-23`、`AVLB-39`、`LGUI-23`、`OCL-28`、`OCL-45`、`ORST-13`、`ORST-15`、`ORST-21`、`ORST-23`、`PLG-47`

## D8 上限を置かないと決まった項目（`D-2026-12-18-5` の (3)(b)）

`IDLK-3`

## D9 試行の制限の試験・前段の行（値は表 B の B6 の行が持つ）

`AMTH-7`、`CSRF-18`、`CSRF-45`、`CSRF-52`、`DGRT-16`、`LGUI-12`、`LIFE-25`、`THRT-1`、`THRT-2`、`THRT-4`、`THRT-27`、`THRT-28`
