# TASK-325 3/8: 型の doc の義務と対照の対応

ケース・対照の一覧と見ないものは `t325-store-contract.md`。「破る形が落ちる対照」の名前は、`Fault` が対照表（`controls.rs`）、「片枝」が `branch.rs`、「写し」が `local.rs`、「保持中」が `held.rs`。模擬の合格は確定の根拠にしない（ACPT-7）。

## 排他の側（`SessionLock`。`shared.rs`）

| doc の文 | 破る形が落ちる対照 | 見ない |
|---|---|---|
| 同じ key の排他は、全インスタンスを通して同時に 1 つだけ | NoExclusion、WaitGivesUp、RecordPerInstance | 別のプロセス、貸出の期限切れで 2 者が持つ形 |
| 世代は、保存中の refresh を書き換える（失効で消す場合を含む）たびに、書き換えと同じ原子性で進む | RevokeKeepsGeneration、LoginKeepsGeneration、StoreBumpsAfterRefresh、StoreWritesRefreshAfterGeneration | poll の境目以外の割れ、失効・再ログインの側の途中の状態 |
| 進んだ世代は排他の解放より前に見える | GenerationHiddenUntilUnlock（generation・held store・held revoke）、RevocationGenerationHiddenWhileHeld（保持中の失効の世代。held revoke）、保持中の drop まで見せない模擬（held store） | 行の lock で別の口が待つ形（確かめられないと数える）、時間で追いつく複製、保持中の再ログインで進んだ世代 |
| 記録の追加の条件は `SessionTokenStore` が持つ | 下の表 | |
| `Guard` は排他を持つ間だけ生かす印で、drop（取り消し・panic の巻き戻しを含む）で解放する | GuardNeverReleases、GuardKeptOnPanic | 取り消しは通常の drop と同じ経路とみなし、別には流さない。取得を待つ途中の取り消し |
| 貸出の期限は組込み先が決める | | 見ない |
| 期限は更新 1 回の所要（2 回分の保存を含む）より長くする | | 見ない |
| key は一意の非秘密の識別子。秘密値を使わず、key・結果をログ・誤りに出さない | | 見ない |
| `generation` は排他を取らずに読む | | 排他を取る実装は、理由つきの不合格にならない（保持中の別の口の読みは確かめられないと数え、同じ口の読みは試験が止まる） |
| `generation` は共有の記録の今の世代を読む | GenerationIgnoringKey、RecordPerInstance、写し（世代） | 時間で追いつく複製 |
| 呼び出し側は、保存中の refresh と同時に世代を読んで `observed` に渡す | 呼び出し側の条件で、口の実装の義務ではない | |
| `acquire` は `key` の排他を取り、取った時点の世代を返す | AcquireReadsGenerationBeforeWaiting、AcquireReturnsFirstGeneration、AcquireIgnoringKey | |
| `Error` の内容は呼び出し側へ出さない | crate の側の扱いで、口の実装の義務ではない | |

## 記録の側（`SessionTokenStore`。`session_refresh.rs`）

Provider の口は別の口で、ここに含めない。

| doc の文 | 破る形が落ちる対照 | 見ない |
|---|---|---|
| 失効した記録は世代によらず `Missing`・`Superseded`（印を付けて残す作りでも） | BeginIgnoringRevocation、SupersededBeforeMissing、StoreIgnoringRevocation、StoreRevivesRevoked、片枝（開始・保存の失効の戻り値）、写し（有無） | |
| 失効で消すときも世代を進め、前の世代に戻さない | RevokeKeepsGeneration、LoginKeepsGeneration、片枝（失効・再ログインの世代） | 失効の重ねがけ（文から決まらない） |
| 世代の読み取りは排他の取得と同じ最新の記録を読む | GenerationHiddenUntilUnlock、GenerationIgnoringKey、写し（世代） | 時間で追いつく複製 |
| 読み取りと保存は、排他を条件の代わりにせず、それぞれ 1 つの原子的な操作 | 割れ方の表の包み、プロセス内の lock の 16 形。公開の 26 件でも落ちるのは SplitBegin、BeginMarksAfterCheck（begin is unique）、SplitStore、SplitStoreHidesTheSecondWrite、StoreRechecksOnlyPresence、StoreBumpsAfterRefresh（store is unique）、StoreWritesRefreshAfterGeneration。ほかの 9 形は模擬専用の総当たりだけ（下の追記） | 実際の保存先で同時の呼び出しが重ならない回、poll の境目以外、割り込みが 2 か所要る形 |
| 印は全インスタンスが見る共有の記録に持つ | RecordPerInstance、写し（印）、保持中の書き込みを見せない模擬（held mark） | 別のプロセス、行の lock で別の口が待つ形（確かめられないと数える） |
| 印が解けるのは世代を進める書き換えと解放だけ | ReleaseOnAcquire、SupersededBeginClearsMark、RefusedStoreClearsMark | 試した経路（取得・解放・不成立の開始と保存・巻き戻し・時間）以外で解く形（読み取りの口、ログ書き込みなど） |
| 世代を進める書き換えは同じ原子的な操作で印を消す | StoreKeepsMark、LoginKeepsMark、StoreClearsMarkAfterWriting | 失効・再ログインの側の途中の状態 |
| 時間の経過や排他の解放では解かない | MarkExpiresWithTime、ReleaseOnUnlock、MarkExpiresAfterUses、LeaseExpiryDropsMark、UnwindingRollsBackMark | `pass_time` を超える実際の期限 |
| 読み取り・保存・解放は有限の時間で返る。貸出の期限は保存 2 回分を含む | | 見ない |
| ログアウトさせる側は Provider の系列も失効させる | | 見ない |
| 開始は排他を取った後、送信の前にだけ呼ばれる（解放・保存の呼ばれる時も同じく呼び出し側の条件） | 口の実装の義務ではない | |
| 開始は、確認して印を置き refresh を返すまでが 1 つの原子的な操作 | SplitBegin、BeginChecksRecordBeforeWaiting、BeginMarksAfterCheck、BeginReadsRefreshAfterWaiting、BeginTakesNumberEarly | 上と同じ |
| 判定の順は `Missing`・`Superseded`・`Unresolved`、ほかだけ `Current` | SupersededBeforeMissing、UnresolvedBeforeSuperseded、BeginNeverMarks | |
| 世代が違う記録の refresh は返さない | BeginIgnoringGeneration | |
| `Current` は記録の今の refresh | AlteredRefresh、StaleRefresh、写し（refresh） | |
| 開始が `Err` のときは印が残ってもよい | 許す条件。`Err` を理由に緩めた所を抜ける形は LosingBeginClearsMarkAndFails、BeginStopsMarkingAfterContention | 同時でない呼び出しの `Err`（環境の失敗として不合格） |
| 解放は、世代が等しく印が `mark` のときだけ、1 つの原子的な操作で解く | ReleaseIgnoringGeneration、ReleaseIgnoringNumber、ReleaseIgnoringKey、ReleaseDoesNothing、SplitRelease の 3 形 | poll の境目以外の割れ、割り込みが 2 か所要る形、保持中の解放の確定 |
| 違えば何も変えない（遅れた・二重の解放が後の印を消さない） | ReleaseIgnoringNumberAfterLogin、ReleaseRewritesRecord、写し（番号） | |
| 解放は `refresh` と世代を変えない | ReleaseRewritesRecord、片枝（解放の世代・refresh）、ReleaseWritesAccessToken（アクセストークンも変えないことを見る。Claude の読み） | |
| 解けなければ印が残り、以後は Provider へ出さない | | `Err` を起こす場面 |
| 保存は、有効で世代が等しいときだけ書き、世代を 1 進め、印を消す（印があっても成立） | StoreIgnoringGeneration、StoreRefusedWhileMarked、StoreKeepsMark、StoreWritesOldRefresh、StoreReportsWithoutWriting、片枝（保存の世代）、StoreKeepsOldAccessToken、StoreDropsAccessToken、StoreWritesRefreshAsAccessToken（新しい組はアクセストークンを含む） | 読み戻しが返さない所に置いたアクセストークン |
| 保存の確認・書き込み・世代の加算・印の消去が 1 つの原子的な操作 | SplitStore、StoreRechecksOnlyPresence、StoreBumpsAfterRefresh、StoreWritesRefreshAfterGeneration、StoreClearsMark の 3 形 | 上と同じ |
| 不成立なら何も書かず、消された記録を作り直さず `Superseded` | RefusedStoreWrites、RefusedStoreRevivesRevoked、RefusalAsError、StoreInsertsAbsentKey、RefusedStoreInsertsAbsentKey、RefusedStoreWritesAccessToken、RevokedRefusedStoreWritesAccessToken、RevokedRefusedStoreWritesOtherRefresh、RefusedStoreWritesInvalidRowForAbsentKey | |
| 条件を確かめられない失敗は `Err` | | `Err` を起こす場面 |
| 保存の層が内部で送り直した後の不成立は `Err`（#8051。`t325-discarded-refresh.md`） | | 見ない |
| `Err` の後の同じ引数の保存は、確定していれば何も書かない（書くのは 1 回だけ） | StoreIgnoringGeneration（繰り返し）、SplitStore（同時の 4 件） | `Err` の後の遅れた確定 |
| 印の番号は、同じ key で使い直さない（`SendMark`） | NumbersRestartPerGeneration、BeginTakesNumberEarly、写し（番号） | |
| 一度も無かった記録は `Missing`（`StoredRefresh::Missing`） | BeginInsertsAbsentKey | |
| 保存は排他を持つ間に呼ばれ、保持中の書き込み（印・保存・失効の効き）は他の口に見える（Claude の読み） | 保持中の drop まで見せない模擬（held の 4 件） | 行の lock で別の口が待つ形 |

## ログアウトの保存の口（`SessionLogoutStore`。`session_logout.rs`。#8052）

型の doc の義務を見る試験は `entry/logout.rs`（模擬だけ）。失効後の記録が有効に戻らないことと、失敗で Provider へ出ないことを見る。
確定の後の `Err` と呼び直しは、refresh を返さない模擬で Provider へ出ないことを固定する（残り。`t325-session-logout.md`）。
失効と取り出しの原子性を破る形の対照、別のプロセス、`Err` の後の遅れた確定は見ない。
（2026-12-30 追記。#8248）失効と取り出しの原子性を破る形は、`db-tests` の別の入口の 12 件が模擬の対照つきで見る（`t325-logout-contract.md`）。別のプロセスと `Err` の後の遅れた確定は、今も見ない。

## 追記（2026-12-28。#8151）

上の表が引くケースは、`crates/db-tests/src/contract/session_token_store/` へ移した。ケース名は変えていない。

失効した記録の値の欄を変えられるのは失効の操作と再ログインだけで、開始・解放・不成立の保存は直前の読み戻しと同じであることを見る（RevokedBeginWritesOtherRefresh・RevokedReleaseWritesOtherRefresh・StaleReleaseRestoresErasedRefresh・StaleReleaseRestoresErasedTokens・LaterCallsEraseRevokedTokens・RevokedRefusedStoreErasesTokens）。失効の重ねがけで refresh を消すなら世代が進むことも見る（RepeatedRevocationErasesWithoutAdvancing）。重ねがけでアクセストークンだけを消す形は、世代を進めなくても通す（RepeatedRevocationErasesAccessTokenOnly。`SessionLock` の文が世代を求めるのは refresh の書き換え）。保持中に限って失効した記録に書く形は held revoke で見る（HeldRevokedRefusedStoreWritesAccessToken）。保持中の保存は、排他の解放の後の記録全体と、保持中の別の口の読み戻しで見る（StoreDropsAccessTokenWhileHeld・AccessTokenRolledBackOnRelease）。同時の保存は違う組を渡し、成立した側の組だけが残ることを見る（LosingStoreWritesAccessToken）。失効の直後に表にある別の値へ置き換える形は、型の doc の文から誤りと言えないので見ない。開始と、印が合う解放はアクセストークンを変えないことを見る（BeginErasesAccessToken・ReleaseWritesAccessToken。Claude の読み。`client` の doc には書いていない。doc を変えるかは人が決める）。

## 追記（2026-12-28。#8181 の AI レビューの指摘）

同時の開始の勝者がちょうど 1 件という条件を改めた。`begin_refresh` の doc は「`Err` のときは印が残っていてもよい」とするので、印を置いた側が `Err` を返す実装を不合格にしていた。`Current` は多くて 1 件とし、0 件は `Err` があるときだけ通す。その後の順の開始が印を置けた場合も含め、次の順の開始が `Unresolved` であることを見る。同時の保存も、`store_renewed` の doc が確定の分からない失敗を `Err` にするので、`Stored` が 0 件でも、`Err` の側の組が書かれたか、全部が `Err` で何も書かず印が残る形を通す。`Stored` が 2 件、`Err` の無い 0 件、不成立を返した側があるのに何も書かれていない形は不合格。割り込みの総当たり（開始・保存・解放）は、`Err` の呼び出しを「実行して返り値を捨てる」か「実行しない」のどちらかと一致すればよい。順の呼び出し（`shared mark` を含む）の `Err` は、今までどおり不合格。どれも型の doc の文に合わせた Claude の読み。

通す形の模擬は LosingBeginReturnsError、WinningBeginReturnsError、ContendedBeginsAllFail（不合格の側から移した）、WinningStoreReturnsError、ContendedStoresAllFail。足した陰性の模擬は LosingBeginClearsMarkAndFails、BeginStopsMarkingAfterContention、ContendedStoresWriteAndFail。対照表は 100 種類（模擬〔モック〕。CG-2）。

## 追記（2026-12-28。#8181 の独立の監査の指摘）

同時の開始と保存を 2 つの口に分けた。口ごとの lock だけで直列にする形（上の表の 6 形）が公開の 26 件でも落ちる。重なるかは保存先と進める関数によるので、実際の保存先では重ならない回がありうる。同時の開始の前後で記録が変わらないこと（FailingBeginWritesRefresh、FailingBeginWritesAccessToken）、`Err` の保存が印だけを解く形（ContendedStoresClearMarkAndFail）、何も書かれていないのに不成立を返す形（RefusesAlthoughNothingWasWritten）を見る。`Err` の保存が遅れて確定する形（FailedStoresCommitLate）は公開の 26 件を通す（総当たりは通さないので流さない）。対照表は 104 種類。

公開の 26 件を通り、模擬専用の 3 件でだけ落ちる対照は次のとおり。どれも 2 者が同じ refresh を送りうる形で、違う操作（保存と開始、解放と開始など）が決まった所で割り込むことが要る。公開のケースが同時に出すのは同じ操作どうし（開始どうし・保存どうし）だけなので、見ていない。

- 開始: BeginChecksRecordBeforeWaiting、BeginReadsRefreshAfterWaiting、BeginTakesNumberEarly、共有の lock の外で先に記録を読む形（`Gated::reading_before_the_lock`）
- 保存が印を別の操作で消す: StoreClearsMarkBeforeWriting、StoreClearsMarkAfterWriting、StoreClearsMarkAgainLater
- 解放: SplitRelease、SplitReleaseAfterWaiting、SplitReleaseRechecksGeneration

## 追記（2026-12-28。#8181 の 6 回目の監査の指摘）

同時の保存を、2 つの口から 2 件ずつの計 4 件にした。口から 1 件ずつでは、口をまたぐと直列で同じ口の中では割れる形（接続の単位で重ねて取れる lock など）が公開の 26 件を通った。この形は、開始の 2 形（begin is unique）と保存の 4 形（store is unique）で落ちることを対照で固定した（`Gated::reentrant_by_port`。開始は口ごとに 4 件を出すので、前から落ちていた）。対照表は 104 種類のまま。重なるかは保存先と進める関数による点は変わらない。

## 追記（2026-12-29。#8224）

違う操作を別の口と同じ口で重ねるケースを公開の入口に足し、26 件を 29 件にした（`overlap begin`・`overlap store`・`overlap release`。`D-2026-12-29-2` の (3)(f)）。上の「公開の 26 件を通り、模擬専用の 3 件でだけ落ちる対照」の 10 形は、模擬ではこの 3 件で落ちる。どれで落ちるかと残る限界は `t325-store-overlap.md`。実際の保存先で重ならない回は何も確かめないので、2 者が同じ refresh を送りうる実装が残らないとは言えない。
