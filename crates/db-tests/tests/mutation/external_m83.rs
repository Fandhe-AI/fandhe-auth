//! 変異（仮称 m83-*）: 接続の登録の往復を壊した実装（TASK-800 5/6。AUDB-83 の操作 (6)・AUDB-4）。
//!
//! 往復を壊す形は、`put` が項目を落とす・切り詰める、`list` が一部の登録を落とす、`put` を「読んでから書く」2 往復に分ける、
//! の 3 種。「落とす」は、固定の値か未設定への置き換えとして書く（書き手の読み）。
//! 置き換え（`D-2026-12-29-2` の (3)(c)）を壊す形は、拒否する・古い欄を残す・欄ごとに別々に書く・一部の欄や緩めた値
//! （大文字小文字・末尾の空白・並びの件数や順）だけを比べて書かない・一度見た内容は書かない・競り負けを書かずに「登録済み」で
//! 返す形。接続の取り違えは、ID を緩く照合する形（大文字小文字・末尾の空白・正規化・先頭だけ・`LIKE`）と、全件を 1 つの塊で
//! 書き戻す形。長い ID を拒否と返しながら書く・別の行を消す形もある。全部を `ALL` に入れる。
//! 模擬の保存は往復ごとに順を譲り、結果は毎回同じになる（AUDB-15）。
//! 〔モック〕の検知で、AUDB-83 の充足・確定の根拠にしない（ACPT-7）。不合格の理由に ID・値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{
    Detection, Mutant, MutationSummary, Shape, SharedDetections, assess, run_mutant,
};
use super::yield_once;
use fandhe_auth_core::db_contract::{ExternalRegistration, ExternalStore, Rejection, StoreError};
use fandhe_auth_core::external_login::{
    ConnectionConfig, ConnectionId, OidcConnectionConfig, PluginId, SamlConnectionConfig,
};
use fandhe_auth_core::outbound_http::OutboundAllowlist;
use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_db_tests::contract::external::cases;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    DropsMap,
    DropsPluginId,
    DropsMethod,
    DropsAllowedScopes,
    DropsDestination,
    RejectsReplacement,
    KeepsStaleRedirect,
    KeepsValuesWhenUnset,
    SplitFields,
    SkipsSamePlugin,
    SkipsSomeFieldsEqual,
    SkipsSeenContent,
    FoldsCase,
    TrimsTrailingSpace,
    NormalizesAccent,
    ComparesPrefix,
    RewritesWholeSet,
    LosesRaceAsRegistered,
    RefusesLongButWrites,
    RefusesLongButTouchesOther,
    SkipsSameListLengths,
    SkipsListOrder,
    FoldsValueCase,
    TrimsValueSpace,
    TruncatesValues,
    MatchesIdByLike,
    ComparesLongPrefix,
    ListDropsLast,
    ListDropsSaml,
    SplitReadThenWrite,
}

/// 対照と変異の差は `mode` だけ。ロックは `await` の向こうへ持ち越さない。
struct Registrations {
    rows: Mutex<Vec<ExternalRegistration>>,
    mode: Mode,
    /// 「一度見た内容は書かない」の変異が覚える内容。
    seen: Mutex<Vec<ExternalRegistration>>,
}

impl std::fmt::Debug for Registrations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Registrations(..)")
    }
}

/// 登録の一部だけを差し替える（読む口と組み立て直す口だけで作る）。`map` は SAML の対応表にだけ効く。
fn altered(
    reg: &ExternalRegistration,
    plugin: Option<PluginId>,
    map: Option<BTreeMap<String, String>>,
) -> ExternalRegistration {
    let c = reg.config();
    let id = c.connection_id().clone();
    let plugin = plugin.unwrap_or_else(|| c.plugin_id().clone());
    let list = c.allowlist().cloned();
    ExternalRegistration::from_stored(if let Some(s) = c.oidc_config() {
        ConnectionConfig::oidc(id, plugin, s.clone(), list.expect("allowlist"))
    } else if let Some(s) = c.oauth_config() {
        ConnectionConfig::oauth(id, plugin, s.clone(), list.expect("allowlist"))
    } else {
        let s = c.saml_config().expect("saml").clone();
        let s = match map {
            Some(m) => s.with_authn_context_map(m),
            None => s,
        };
        ConnectionConfig::saml(id, plugin, s)
    })
}

/// 固定の目印だけの登録。
fn marker(id: ConnectionId, plugin: PluginId) -> ExternalRegistration {
    ExternalRegistration::from_stored(ConnectionConfig::saml(
        id,
        plugin,
        SamlConnectionConfig::new(),
    ))
}

/// OIDC の設定を持つ登録の、設定だけを書き換える。ほかの方式はそのまま返す。
fn with_oidc(
    reg: &ExternalRegistration,
    edit: impl FnOnce(OidcConnectionConfig) -> OidcConnectionConfig,
) -> ExternalRegistration {
    let c = reg.config();
    let (Some(s), Some(list)) = (c.oidc_config(), c.allowlist()) else {
        return reg.clone();
    };
    ExternalRegistration::from_stored(ConnectionConfig::oidc(
        c.connection_id().clone(),
        c.plugin_id().clone(),
        edit(s.clone()),
        list.clone(),
    ))
}

/// 許可リストの宛先を 1 件だけにする。
fn one_destination(reg: &ExternalRegistration) -> ExternalRegistration {
    let c = reg.config();
    let Some(list) = c.allowlist() else {
        return reg.clone();
    };
    let list = OutboundAllowlist::new(
        list.connection_id().clone(),
        list.destination_urls().into_iter().take(1),
    )
    .expect("one destination");
    let (id, plugin) = (c.connection_id().clone(), c.plugin_id().clone());
    ExternalRegistration::from_stored(if let Some(s) = c.oidc_config() {
        ConnectionConfig::oidc(id, plugin, s.clone(), list)
    } else {
        ConnectionConfig::oauth(id, plugin, c.oauth_config().expect("oauth").clone(), list)
    })
}

/// 保存のときに落とした値の置き換え先（固定の目印）。
fn dropped(reg: &ExternalRegistration, mode: Mode) -> ExternalRegistration {
    match mode {
        Mode::DropsMap => altered(reg, None, Some(BTreeMap::new())),
        Mode::DropsPluginId => altered(
            reg,
            Some(PluginId::new("audb83-dropped-plugin".to_owned()).expect("marker")),
            None,
        ),
        // 方式を落として、どれも空の OIDC にする。
        Mode::DropsMethod if reg.method() != ExternalAuthMethod::Oidc => {
            let id = reg.connection_id().clone();
            let list = OutboundAllowlist::new(id.clone(), ["https://audb83-dropped.example/x"])
                .expect("marker");
            ExternalRegistration::from_stored(ConnectionConfig::oidc(
                id,
                reg.plugin_id().clone(),
                OidcConnectionConfig::new(),
                list,
            ))
        }
        Mode::DropsAllowedScopes => with_oidc(reg, |s| s.with_allowed_scopes(Vec::new())),
        Mode::DropsDestination => one_destination(reg),
        Mode::TruncatesValues => mapped(reg, &|v| v.chars().take(VALUE_LIMIT).collect(), &|v| v),
        _ => reg.clone(),
    }
}

/// 置き換えるときに、古い内容の一部を残す。
fn replaced(
    old: &ExternalRegistration,
    new: &ExternalRegistration,
    mode: Mode,
) -> ExternalRegistration {
    let before = old.config().oidc_config();
    match (mode, before) {
        (Mode::KeepsStaleRedirect, Some(before)) => {
            with_oidc(new, |s| match before.redirect_uri() {
                Some(v) => s.with_redirect_uri(v),
                None => s,
            })
        }
        (Mode::KeepsValuesWhenUnset, Some(before)) => {
            with_oidc(new, |s| match (s.issuer(), before.issuer()) {
                (None, Some(v)) => s.with_issuer(v),
                _ => s,
            })
        }
        _ => new.clone(),
    }
}

/// 先頭だけを比べる変異が見る長さ。
const PREFIX: usize = 64;

/// ID の照合。対照は完全一致で、変異だけがそろえる。
fn same_id(mode: Mode, a: &ExternalRegistration, b: &ExternalRegistration) -> bool {
    let (a, b) = (a.connection_id().as_str(), b.connection_id().as_str());
    match mode {
        Mode::FoldsCase => a.eq_ignore_ascii_case(b),
        Mode::TrimsTrailingSpace => a.trim_end() == b.trim_end(),
        // 試験の ID が使う 1 文字だけを合成する。
        Mode::NormalizesAccent => {
            a.replace("e\u{301}", "\u{e9}") == b.replace("e\u{301}", "\u{e9}")
        }
        Mode::ComparesPrefix => a.chars().take(PREFIX).eq(b.chars().take(PREFIX)),
        Mode::ComparesLongPrefix => a.chars().take(VALUE_LIMIT).eq(b.chars().take(VALUE_LIMIT)),
        // 後から保存する ID を `LIKE` の形として使う。
        Mode::MatchesIdByLike => like(
            &b.chars().collect::<Vec<_>>(),
            &a.chars().collect::<Vec<_>>(),
        ),
        _ => a == b,
    }
}

/// 登録の文字列と並びの全部に手を加えた写し（接続 ID は変えない）。
fn mapped(
    reg: &ExternalRegistration,
    text: &dyn Fn(&str) -> String,
    list: &dyn Fn(Vec<String>) -> Vec<String>,
) -> ExternalRegistration {
    fn set<C>(c: C, v: Option<&str>, f: &dyn Fn(&str) -> String, with: fn(C, String) -> C) -> C {
        match v {
            Some(v) => with(c, f(v)),
            None => c,
        }
    }
    let items = |v: &[String]| list(v.iter().map(|i| text(i)).collect());
    let c = reg.config();
    let id = c.connection_id().clone();
    let plugin = PluginId::new(text(c.plugin_id().as_str())).expect("plugin");
    let destinations = c.allowlist().map(|a| {
        OutboundAllowlist::new(
            a.connection_id().clone(),
            a.destination_urls().iter().map(|u| text(u)),
        )
        .expect("allowlist")
    });
    ExternalRegistration::from_stored(if let Some(s) = c.oidc_config() {
        let mut n = s
            .clone()
            .with_code_challenge_methods(items(s.code_challenge_methods()))
            .with_allowed_scopes(items(s.allowed_scopes()));
        n = set(n, s.issuer(), text, |c, v| c.with_issuer(v));
        n = set(n, s.client_id(), text, |c, v| c.with_client_id(v));
        n = set(n, s.jwks_uri(), text, |c, v| c.with_jwks_uri(v));
        n = set(n, s.token_endpoint(), text, |c, v| c.with_token_endpoint(v));
        n = set(n, s.authorization_endpoint(), text, |c, v| {
            c.with_authorization_endpoint(v)
        });
        n = set(n, s.redirect_uri(), text, |c, v| c.with_redirect_uri(v));
        ConnectionConfig::oidc(id, plugin, n, destinations.expect("allowlist"))
    } else if let Some(s) = c.oauth_config() {
        let mut n = s
            .clone()
            .with_code_challenge_methods(items(s.code_challenge_methods()))
            .with_allowed_scopes(items(s.allowed_scopes()));
        n = set(n, s.client_id(), text, |c, v| c.with_client_id(v));
        n = set(n, s.authorization_endpoint(), text, |c, v| {
            c.with_authorization_endpoint(v)
        });
        n = set(n, s.token_endpoint(), text, |c, v| c.with_token_endpoint(v));
        n = set(n, s.userinfo_endpoint(), text, |c, v| {
            c.with_userinfo_endpoint(v)
        });
        n = set(n, s.redirect_uri(), text, |c, v| c.with_redirect_uri(v));
        ConnectionConfig::oauth(id, plugin, n, destinations.expect("allowlist"))
    } else {
        ConnectionConfig::saml(id, plugin, c.saml_config().expect("saml").clone())
    })
}

/// 値か並びを緩く比べる変異が使う、そろえた形。
fn loosened(mode: Mode, reg: &ExternalRegistration) -> Option<ExternalRegistration> {
    let same = |v: &str| v.to_owned();
    let keep = |v: Vec<String>| v;
    Some(match mode {
        Mode::SkipsSameListLengths => mapped(reg, &same, &|v| vec!["x".to_owned(); v.len()]),
        Mode::SkipsListOrder => mapped(reg, &same, &|mut v| {
            v.sort_unstable();
            v
        }),
        Mode::FoldsValueCase => mapped(reg, &str::to_lowercase, &keep),
        Mode::TrimsValueSpace => mapped(reg, &|v| v.trim_end().to_owned(), &keep),
        _ => return None,
    })
}

/// 保存する値を切り詰める長さ。
const VALUE_LIMIT: usize = 255;

/// `pattern` の `_` を任意の 1 文字、`%` を任意の並びとして照合する。
fn like(pattern: &[char], value: &[char]) -> bool {
    match pattern.split_first() {
        None => value.is_empty(),
        Some(('%', rest)) => (0..=value.len()).any(|i| like(rest, &value[i..])),
        Some((p, rest)) => value
            .split_first()
            .is_some_and(|(v, tail)| (*p == '_' || p == v) && like(rest, tail)),
    }
}

/// 「同じ内容」と取り違えて書かない変異。
fn skips(mode: Mode, old: &ExternalRegistration, new: &ExternalRegistration) -> bool {
    match mode {
        Mode::SkipsSamePlugin => old.plugin_id() == new.plugin_id(),
        Mode::SkipsSomeFieldsEqual => {
            old.plugin_id() == new.plugin_id()
                && old.config().allowlist() == new.config().allowlist()
        }
        _ => loosened(mode, old).is_some_and(|o| Some(o) == loosened(mode, new)),
    }
}

impl Registrations {
    fn has(&self, reg: &ExternalRegistration) -> bool {
        let g = self.rows.lock().unwrap();
        g.iter().any(|r| r.connection_id() == reg.connection_id())
    }

    fn append(&self, reg: &ExternalRegistration) {
        self.rows.lock().unwrap().push(dropped(reg, self.mode));
    }
}

impl ExternalStore for Registrations {
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        yield_once().await;
        if self.mode == Mode::SplitReadThenWrite {
            // 変異: 往復 1 で有無を読み、往復 2 で無条件に足す。
            let seen = self.has(registration);
            yield_once().await;
            if seen {
                // 置き換えは 1 回で行い、壊すのは「無ければ足す」だけにする。
                let mut g = self.rows.lock().unwrap();
                for r in g.iter_mut() {
                    if r.connection_id() == registration.connection_id() {
                        r.clone_from(registration);
                    }
                }
            } else {
                self.append(registration);
            }
            return Ok(());
        }
        let new = dropped(registration, self.mode);
        if self.mode == Mode::SkipsSeenContent {
            let mut seen = self.seen.lock().unwrap();
            if seen.contains(&new) {
                return Ok(());
            }
            seen.push(new.clone());
        }
        if self.mode == Mode::RewritesWholeSet {
            // 変異: 全件を 1 つの塊で読み、順を譲ってから直した塊を書き戻す。
            let mut all = self.rows.lock().unwrap().clone();
            yield_once().await;
            match all
                .iter_mut()
                .find(|r| r.connection_id() == new.connection_id())
            {
                Some(r) => *r = new,
                None => all.push(new),
            }
            *self.rows.lock().unwrap() = all;
            return Ok(());
        }
        if matches!(
            self.mode,
            Mode::RefusesLongButWrites | Mode::RefusesLongButTouchesOther
        ) && (new.connection_id().as_str().len() > VALUE_LIMIT
            || new.plugin_id().as_str().len() > VALUE_LIMIT)
        {
            // 変異: 長い ID に「拒否」を返しながら、その行を書くか、別の行を消す。
            let mut g = self.rows.lock().unwrap();
            if self.mode == Mode::RefusesLongButTouchesOther {
                g.pop();
            } else {
                match g
                    .iter_mut()
                    .find(|r| r.connection_id() == new.connection_id())
                {
                    Some(r) => *r = new,
                    None => g.push(new),
                }
            }
            return Err(StoreError::Unknown);
        }
        if self.mode == Mode::LosesRaceAsRegistered {
            // 変異: 行を読み、順を譲り、行が変わっていたら書かずに「登録済み」を返す。
            let find = |rows: &[ExternalRegistration]| {
                rows.iter()
                    .find(|r| r.connection_id() == new.connection_id())
                    .cloned()
            };
            let before = find(&self.rows.lock().unwrap());
            yield_once().await;
            let mut g = self.rows.lock().unwrap();
            if find(&g) != before {
                return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
            }
            match g
                .iter_mut()
                .find(|r| r.connection_id() == new.connection_id())
            {
                Some(r) => *r = new,
                None => g.push(new),
            }
            return Ok(());
        }
        if self.mode == Mode::SplitFields {
            // 変異: Plugin の ID を先に書き、順を譲ってから残りを書く。
            let torn = {
                let mut g = self.rows.lock().unwrap();
                match g
                    .iter_mut()
                    .find(|r| r.connection_id() == new.connection_id())
                {
                    Some(r) => {
                        *r = altered(r, Some(new.plugin_id().clone()), None);
                        true
                    }
                    None => false,
                }
            };
            if torn {
                yield_once().await;
            }
        }
        // 対照と項目の変異: 1 往復で「無ければ足し、あれば全体を置き換える」を原子的に行う。
        let mut g = self.rows.lock().unwrap();
        match g.iter_mut().find(|r| same_id(self.mode, r, &new)) {
            Some(r) if skips(self.mode, r, &new) => {}
            Some(r) if self.mode == Mode::RejectsReplacement && *r != new => {
                return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
            }
            Some(r) => *r = replaced(r, &new, self.mode),
            None => g.push(new),
        }
        Ok(())
    }

    async fn list_connection_registrations(&self) -> Result<Vec<ExternalRegistration>, StoreError> {
        yield_once().await;
        let mut out = self.rows.lock().unwrap().clone();
        match self.mode {
            Mode::ListDropsLast => {
                out.pop();
            }
            Mode::ListDropsSaml => out.retain(|r| r.method() != ExternalAuthMethod::Saml),
            _ => {}
        }
        Ok(out)
    }
}

fn store(mode: Mode) -> Registrations {
    Registrations {
        rows: Mutex::new(Vec::new()),
        mode,
        seen: Mutex::new(Vec::new()),
    }
}

fn control() -> Registrations {
    store(Mode::Control)
}

const ROUNDTRIP: &[&str] = &["AUDB-83/roundtrip"];
const LIST_CASES: &[&str] = &["AUDB-83/list-all", "AUDB-83/roundtrip"];

const DROP_MAP: Mutant = Mutant {
    id: "m83-drop-map",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const DROP_PLUGIN: Mutant = Mutant {
    id: "m83-drop-plugin",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const DROP_METHOD: Mutant = Mutant {
    id: "m83-drop-method",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const LIST_DROP_LAST: Mutant = Mutant {
    id: "m83-list-drop-last",
    shape: Shape::DropsListedEntries,
    targets: LIST_CASES,
};
const LIST_DROP_SAML: Mutant = Mutant {
    id: "m83-list-drop-saml",
    shape: Shape::DropsListedEntries,
    targets: LIST_CASES,
};
const DROP_SCOPES: Mutant = Mutant {
    id: "m83-drop-scopes",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const DROP_DESTINATION: Mutant = Mutant {
    id: "m83-drop-destination",
    shape: Shape::DropsField,
    targets: ROUNDTRIP,
};
const REPLACE: &[&str] = &["AUDB-83/replace"];
const REJECTS_REPLACEMENT: Mutant = Mutant {
    id: "m83-rejects-replacement",
    shape: Shape::KeepsStaleField,
    targets: REPLACE,
};
const STALE_REDIRECT: Mutant = Mutant {
    id: "m83-stale-redirect",
    shape: Shape::KeepsStaleField,
    targets: REPLACE,
};
const STALE_UNSET: Mutant = Mutant {
    id: "m83-stale-unset",
    shape: Shape::KeepsStaleField,
    targets: REPLACE,
};
const SPLIT_FIELDS: Mutant = Mutant {
    id: "m83-split-fields",
    shape: Shape::SplitFieldWrites,
    targets: &["AUDB-83/concurrent-replace"],
};
const SPLIT_PUT: Mutant = Mutant {
    id: "m83-split-put",
    shape: Shape::SplitReadThenWrite,
    targets: &["AUDB-83/concurrent-put"],
};

fn mode_of(m: &Mutant) -> Mode {
    match m.id {
        "m83-drop-map" => Mode::DropsMap,
        "m83-drop-plugin" => Mode::DropsPluginId,
        "m83-drop-method" => Mode::DropsMethod,
        "m83-list-drop-last" => Mode::ListDropsLast,
        "m83-list-drop-saml" => Mode::ListDropsSaml,
        "m83-split-put" => Mode::SplitReadThenWrite,
        "m83-drop-scopes" => Mode::DropsAllowedScopes,
        "m83-drop-destination" => Mode::DropsDestination,
        "m83-rejects-replacement" => Mode::RejectsReplacement,
        "m83-stale-redirect" => Mode::KeepsStaleRedirect,
        "m83-stale-unset" => Mode::KeepsValuesWhenUnset,
        "m83-split-fields" => Mode::SplitFields,
        "m83-skip-same-plugin" => Mode::SkipsSamePlugin,
        "m83-skip-some-fields" => Mode::SkipsSomeFieldsEqual,
        "m83-skip-seen" => Mode::SkipsSeenContent,
        "m83-skip-list-lengths" => Mode::SkipsSameListLengths,
        "m83-skip-list-order" => Mode::SkipsListOrder,
        "m83-fold-value-case" => Mode::FoldsValueCase,
        "m83-trim-value-space" => Mode::TrimsValueSpace,
        "m83-truncate-values" => Mode::TruncatesValues,
        "m83-fold-case" => Mode::FoldsCase,
        "m83-trim-space" => Mode::TrimsTrailingSpace,
        "m83-normalize" => Mode::NormalizesAccent,
        "m83-prefix" => Mode::ComparesPrefix,
        "m83-long-prefix" => Mode::ComparesLongPrefix,
        "m83-like-id" => Mode::MatchesIdByLike,
        "m83-rewrite-set" => Mode::RewritesWholeSet,
        "m83-lost-race-registered" => Mode::LosesRaceAsRegistered,
        "m83-refused-but-written" => Mode::RefusesLongButWrites,
        "m83-refused-touches-other" => Mode::RefusesLongButTouchesOther,
        other => unreachable!("未知の変異 ID: {other}"),
    }
}

/// 対照の表は変異によらず同じなので、1 回流して全ての変異の判定に使う（#8260）。
fn baseline() -> &'static TableRun {
    static RUN: OnceLock<TableRun> = OnceLock::new();
    RUN.get_or_init(|| block_on(run_cases("control", control, &cases())))
}

/// 一覧の試験と個別の試験が同じ結果を見るので、変異ごとに 1 回だけ全表を流す。
fn detect(m: &Mutant) -> Detection {
    static RUNS: SharedDetections = SharedDetections::new();
    RUNS.get(m.id, || {
        let mode = mode_of(m);
        let run = block_on(run_cases(m.id, move || store(mode), &cases()));
        assess(baseline(), &run, m.targets)
    })
}

const ALL: [&Mutant; 30] = [
    &DROP_MAP,
    &DROP_PLUGIN,
    &DROP_METHOD,
    &LIST_DROP_LAST,
    &LIST_DROP_SAML,
    &SPLIT_PUT,
    &DROP_SCOPES,
    &DROP_DESTINATION,
    &REJECTS_REPLACEMENT,
    &STALE_REDIRECT,
    &STALE_UNSET,
    &SPLIT_FIELDS,
    &SKIP_SAME_PLUGIN,
    &SKIP_SOME_FIELDS,
    &SKIP_SEEN,
    &SKIP_LIST_LENGTHS,
    &SKIP_LIST_ORDER,
    &FOLD_VALUE_CASE,
    &TRIM_VALUE_SPACE,
    &TRUNCATE_VALUES,
    &FOLD_ID_CASE,
    &TRIM_ID_SPACE,
    &NORMALIZE_ID,
    &PREFIX_ID,
    &LONG_PREFIX_ID,
    &LIKE_ID,
    &REWRITE_SET,
    &LOST_AS_REGISTERED,
    &REFUSED_WRITES,
    &REFUSED_TOUCHES,
];

#[test]
fn control_passes_contract_table() {
    let r = block_on(run_cases("control", control, &cases()));
    assert_eq!((r.executed(), r.failed()), (11, 0), "{:?}", r.outcomes());
}

#[test]
fn control_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("control", control, &cases()),
        (&SPLIT_PUT, control, &cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn drop_map_is_detected() {
    assert_eq!(
        detect(&DROP_MAP),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/roundtrip",
                "AUDB-83/replace",
                "AUDB-83/concurrent-replace",
                "AUDB-83/replace-field",
                "AUDB-83/similar-ids",
                "AUDB-83/concurrent-distinct"
            ]
        }
    );
}

#[test]
fn drop_plugin_is_detected() {
    assert_eq!(
        detect(&DROP_PLUGIN),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/roundtrip",
                "AUDB-83/replace",
                "AUDB-83/concurrent-replace",
                "AUDB-83/replace-field",
                "AUDB-83/similar-ids",
                "AUDB-83/concurrent-distinct"
            ]
        }
    );
}

#[test]
fn drop_method_is_detected() {
    assert_eq!(
        detect(&DROP_METHOD),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/roundtrip",
                "AUDB-83/replace",
                "AUDB-83/concurrent-replace",
                "AUDB-83/replace-field",
                "AUDB-83/similar-ids",
                "AUDB-83/concurrent-distinct"
            ]
        }
    );
}

#[test]
fn list_drop_last_is_detected() {
    assert_eq!(
        detect(&LIST_DROP_LAST),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/list-all",
                "AUDB-83/roundtrip",
                "AUDB-83/no-secret-form",
                "AUDB-83/replace",
                "AUDB-83/concurrent-replace",
                "AUDB-83/replace-field",
                "AUDB-83/similar-ids",
                "AUDB-83/concurrent-distinct"
            ]
        }
    );
}

#[test]
fn list_drop_saml_is_detected() {
    assert_eq!(
        detect(&LIST_DROP_SAML),
        Detection::Detected {
            failed: vec![
                "AUDB-83/reput-idempotent",
                "AUDB-83/concurrent-put",
                "AUDB-83/list-all",
                "AUDB-83/roundtrip",
                "AUDB-83/no-secret-form",
                "AUDB-83/replace",
                "AUDB-83/concurrent-replace",
                "AUDB-83/replace-field",
                "AUDB-83/similar-ids",
                "AUDB-83/concurrent-distinct"
            ]
        }
    );
}

#[test]
fn split_put_is_detected() {
    assert_eq!(
        detect(&SPLIT_PUT),
        Detection::Detected {
            failed: vec!["AUDB-83/concurrent-put"]
        }
    );
}

/// 1 欄を落とす・置き換えを壊す形は、狙いのケースだけでなく、落ちるケースの全部を固定する。
#[test]
fn field_and_replacement_mutants_are_detected() {
    let failed = |m: &Mutant| match detect(m) {
        Detection::Detected { failed } => failed,
        other => panic!("{}: {other:?}", m.id),
    };
    for m in [&DROP_SCOPES, &DROP_DESTINATION] {
        assert_eq!(
            failed(m),
            // `concurrent-put` は SAML の行なので、OIDC・OAuth の欄と宛先は落ちない。
            [
                "AUDB-83/reput-idempotent",
                "AUDB-83/roundtrip",
                "AUDB-83/replace",
                "AUDB-83/concurrent-replace",
                "AUDB-83/replace-field",
                "AUDB-83/similar-ids",
                "AUDB-83/concurrent-distinct"
            ],
            "{}",
            m.id
        );
    }
    assert_eq!(
        failed(&REJECTS_REPLACEMENT),
        [
            "AUDB-83/replace",
            "AUDB-83/concurrent-replace",
            "AUDB-83/replace-field",
            "AUDB-83/similar-ids",
            "AUDB-83/concurrent-distinct"
        ]
    );
    assert_eq!(
        failed(&STALE_REDIRECT),
        [
            "AUDB-83/replace",
            "AUDB-83/concurrent-replace",
            "AUDB-83/replace-field",
            "AUDB-83/similar-ids",
            "AUDB-83/concurrent-distinct"
        ]
    );
    assert_eq!(
        failed(&STALE_UNSET),
        [
            "AUDB-83/replace",
            "AUDB-83/concurrent-replace",
            "AUDB-83/replace-field"
        ]
    );
    assert_eq!(failed(&SPLIT_FIELDS), ["AUDB-83/concurrent-replace"]);
}

/// 分けた put は、1 本ずつ呼べば再 put でも件数が 1 のまま（自明に壊れた変異ではない）。
#[test]
fn split_put_is_correct_sequentially() {
    let s = store(Mode::SplitReadThenWrite);
    let reg = marker(
        ConnectionId::new("audb83-seq".to_owned()).unwrap(),
        PluginId::new("audb83-plugin".to_owned()).unwrap(),
    );
    block_on(async {
        s.put_connection_registration(&reg).await.unwrap();
        s.put_connection_registration(&reg).await.unwrap();
        assert_eq!(s.list_connection_registrations().await.unwrap().len(), 1);
    });
}

/// 項目を落とす変異は最初の put から効く（再 put に限らない）。
#[test]
fn drops_are_effective_on_the_first_put() {
    for mode in [Mode::DropsMap, Mode::DropsPluginId, Mode::DropsMethod] {
        let s = store(mode);
        let reg = ExternalRegistration::from_stored(ConnectionConfig::saml(
            ConnectionId::new("audb83-first".to_owned()).unwrap(),
            PluginId::new("audb83-plugin".to_owned()).unwrap(),
            SamlConnectionConfig::new().with_authn_context_map(BTreeMap::from([(
                "audb83-ctx".to_owned(),
                "audb83-lv".to_owned(),
            )])),
        ));
        block_on(s.put_connection_registration(&reg)).unwrap();
        let listed = block_on(s.list_connection_registrations()).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0] != reg, "a field must differ after the first put");
    }
}

#[test]
fn summary_records_external_m83() {
    let mut summary = MutationSummary::default();
    for m in ALL {
        summary.push(m, detect(m));
    }
    assert_eq!(summary.executed(), 30);
    assert_eq!(summary.undetected(), 0);
}

const FIELD: &[&str] = &["AUDB-83/replace-field"];
const SIMILAR: &[&str] = &["AUDB-83/similar-ids"];
const DISTINCT: &[&str] = &["AUDB-83/concurrent-distinct"];
const CONCURRENT_REPLACE: &[&str] = &["AUDB-83/concurrent-replace"];

const LONG_CASES: &[&str] = &["AUDB-83/replace-field", "AUDB-83/similar-ids"];
const REFUSED_WRITES: Mutant = Mutant {
    id: "m83-refused-but-written",
    shape: Shape::RejectsButWrites,
    targets: LONG_CASES,
};
const REFUSED_TOUCHES: Mutant = Mutant {
    id: "m83-refused-touches-other",
    shape: Shape::RejectsButWrites,
    targets: LONG_CASES,
};

// 一部や緩い形で比べて書かない・値を切り詰める・別の接続に当たる・書かずに「登録済み」を返す形。
const SKIP_SAME_PLUGIN: Mutant = Mutant {
    id: "m83-skip-same-plugin",
    shape: Shape::KeepsStaleField,
    targets: FIELD,
};
const SKIP_SOME_FIELDS: Mutant = Mutant {
    id: "m83-skip-some-fields",
    shape: Shape::KeepsStaleField,
    targets: FIELD,
};
const SKIP_SEEN: Mutant = Mutant {
    id: "m83-skip-seen",
    shape: Shape::KeepsStaleField,
    targets: FIELD,
};
const SKIP_LIST_LENGTHS: Mutant = Mutant {
    id: "m83-skip-list-lengths",
    shape: Shape::KeepsStaleField,
    targets: FIELD,
};
const SKIP_LIST_ORDER: Mutant = Mutant {
    id: "m83-skip-list-order",
    shape: Shape::KeepsStaleField,
    targets: FIELD,
};
const FOLD_VALUE_CASE: Mutant = Mutant {
    id: "m83-fold-value-case",
    shape: Shape::KeepsStaleField,
    targets: FIELD,
};
const TRIM_VALUE_SPACE: Mutant = Mutant {
    id: "m83-trim-value-space",
    shape: Shape::KeepsStaleField,
    targets: FIELD,
};
const TRUNCATE_VALUES: Mutant = Mutant {
    id: "m83-truncate-values",
    shape: Shape::DropsField,
    targets: FIELD,
};
const FOLD_ID_CASE: Mutant = Mutant {
    id: "m83-fold-case",
    shape: Shape::ConfusesIds,
    targets: SIMILAR,
};
const TRIM_ID_SPACE: Mutant = Mutant {
    id: "m83-trim-space",
    shape: Shape::ConfusesIds,
    targets: SIMILAR,
};
const NORMALIZE_ID: Mutant = Mutant {
    id: "m83-normalize",
    shape: Shape::ConfusesIds,
    targets: SIMILAR,
};
const PREFIX_ID: Mutant = Mutant {
    id: "m83-prefix",
    shape: Shape::ConfusesIds,
    targets: SIMILAR,
};
const LONG_PREFIX_ID: Mutant = Mutant {
    id: "m83-long-prefix",
    shape: Shape::ConfusesIds,
    targets: SIMILAR,
};
const LIKE_ID: Mutant = Mutant {
    id: "m83-like-id",
    shape: Shape::ConfusesIds,
    targets: SIMILAR,
};
const REWRITE_SET: Mutant = Mutant {
    id: "m83-rewrite-set",
    shape: Shape::RewritesWholeRow,
    targets: DISTINCT,
};
const LOST_AS_REGISTERED: Mutant = Mutant {
    id: "m83-lost-race-registered",
    shape: Shape::KeepsStaleField,
    targets: CONCURRENT_REPLACE,
};

/// 落ちるケースの全部を固定する。`m83-refused-*` 以外は、狙いのケースを足す前の表に合格した（`m83-refused-*` は、長い ID の
/// 拒否を許す前の表では「put 失敗」で落ちていた）。
#[test]
fn skipping_and_confusing_mutants_are_detected() {
    for m in [
        &SKIP_SAME_PLUGIN,
        &SKIP_SOME_FIELDS,
        &SKIP_SEEN,
        &SKIP_LIST_LENGTHS,
        &SKIP_LIST_ORDER,
        &FOLD_VALUE_CASE,
        &TRIM_VALUE_SPACE,
        &TRUNCATE_VALUES,
        &FOLD_ID_CASE,
        &TRIM_ID_SPACE,
        &NORMALIZE_ID,
        &PREFIX_ID,
        &LONG_PREFIX_ID,
        &LIKE_ID,
        &REWRITE_SET,
        &LOST_AS_REGISTERED,
        &REFUSED_WRITES,
        &REFUSED_TOUCHES,
    ] {
        assert_eq!(
            detect(m),
            Detection::Detected {
                failed: m.targets.to_vec()
            },
            "{}",
            m.id
        );
    }
}
