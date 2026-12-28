//! 本人の引き当ての試験（`PLG-19`・`PLG-40`・`PLG-32`・`IDLK-2`）。保存の口は呼び出しを記録する代替〔モック〕。

use std::future::{Future, ready};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::CompleteError;
use super::accepted_login::{AcceptedLogin, AcceptedUser};
use super::complete::{CompletePorts, CompleteRequest};
use super::complete_error::CompleteRejectReason as R;
use super::complete_tests::{Call, Env, rejections};
use super::evidence_match_tests::{CONN, ISSUER, matching_assertion};
use super::flow_store_tests::{presented, run};
use super::linked_login::complete_linked_login;
use crate::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, PrincipalId, Recorded, Rejection, StoreError,
};

type Answer = Result<Option<PrincipalId>, StoreError>;

/// 引き当ての答えを固定し、渡された鍵と書き込みの回数を記録する代替。
struct Links<'e> {
    env: &'e Env,
    answer: Answer,
    looked_up: Mutex<Vec<ExternalIdentityKey>>,
    writes: AtomicUsize,
}

impl<'e> Links<'e> {
    fn new(env: &'e Env, answer: Answer) -> Self {
        Self {
            env,
            answer,
            looked_up: Mutex::new(Vec::new()),
            writes: AtomicUsize::new(0),
        }
    }

    fn lookups(&self) -> usize {
        self.looked_up.lock().unwrap().len()
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
impl IdentityLinkStore for Links<'_> {
    fn link_external_identity(
        &self,
        _link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        self.writes.fetch_add(1, Ordering::SeqCst);
        ready(Ok(IdentityLinkOutcome::Linked))
    }

    fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Answer> + Send {
        self.env.log.push("find");
        self.looked_up.lock().unwrap().push(key.clone());
        ready(self.answer.clone())
    }

    fn list_external_identities(
        &self,
        _principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        ready(Ok(Vec::new()))
    }

    fn unlink_external_identity(
        &self,
        _unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        self.writes.fetch_add(1, Ordering::SeqCst);
        ready(Ok(IdentityUnlinkOutcome::NotLinked))
    }
}

const STEPS: [&str; 8] = [
    "consume", "binding", "status", "secret", "open", "plugin", "nonce", "find",
];

fn login(env: &Env, links: &Links<'_>, call: &Call<'_>) -> Result<AcceptedLogin, CompleteError> {
    let (request, ports) = env.parts(call);
    run(complete_linked_login(request, ports, links))
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![7]).unwrap()
}

// 保存の口の境界は `IdentityLinkStore` だけ（本人・セッション・許可を作る口を要求しない）。future は `Send`。
const _: () = {
    fn _bounds<'a, L: IdentityLinkStore>(
        request: CompleteRequest<'a>,
        ports: CompletePorts<'a, Env, Env, Env>,
        links: &'a L,
    ) -> impl Future<Output = Result<AcceptedLogin, CompleteError>> + Send + 'a {
        complete_linked_login(request, ports, links)
    }
};

#[test]
fn plg19_unlinked_identity_yields_no_linked_user_and_writes_nothing() {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let links = Links::new(&env, Ok(None));
    let accepted = login(&env, &links, &Call::good(&state)).expect("accepted");
    assert!(matches!(accepted.user(), AcceptedUser::NoLinkedUser));
    assert_eq!(env.log.take(), STEPS);
    assert_eq!(links.lookups(), 1);
    assert_eq!(links.writes(), 0);
}

#[test]
fn plg19_repeated_logins_stay_unlinked() {
    let env = Env::new();
    let links = Links::new(&env, Ok(None));
    for flow in ["flow-1", "flow-2"] {
        let out = env.start_for(flow, super::FlowPurpose::Login);
        let state = presented(&out);
        let accepted = login(&env, &links, &Call::good(&state)).expect("accepted");
        assert!(
            matches!(accepted.user(), AcceptedUser::NoLinkedUser),
            "{flow}"
        );
    }
    assert_eq!(links.lookups(), 2);
    assert_eq!(links.writes(), 0);
}

#[test]
fn idlk2_linked_identity_yields_the_principal() {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let links = Links::new(&env, Ok(Some(principal())));
    let accepted = login(&env, &links, &Call::good(&state)).expect("accepted");
    assert!(matches!(accepted.user(), AcceptedUser::Linked(id) if *id == principal()));
    let looked_up = links.looked_up.lock().unwrap();
    let want = matching_assertion("unused").identity_key();
    assert!(*looked_up == [want]);
    assert_eq!(looked_up[0].connection_id().as_str(), CONN);
    assert_eq!(looked_up[0].issuer().as_str(), ISSUER);
    assert_eq!(links.writes(), 0);
}

// PLG-19・AUDB-28: 引き当ての失敗は本人なしに畳まない。
#[test]
fn plg19_lookup_failure_is_not_no_linked_user() {
    let failures = [
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyLinked),
        StoreError::Unknown,
    ];
    let outside = super::secrecy_scan::error_surface(&CompleteError::new(R::StateMissing));
    for failure in failures {
        let env = Env::new();
        let out = env.start();
        let state = presented(&out);
        let links = Links::new(&env, Err(failure));
        let error = login(&env, &links, &Call::good(&state)).expect_err("rejected");
        assert_eq!(error.reason(), R::DependencyUnavailable, "{failure:?}");
        assert_eq!(super::secrecy_scan::error_surface(&error), outside);
        assert_eq!(env.log.take(), STEPS, "{failure:?}");
        assert_eq!(links.lookups(), 1, "{failure:?}");
        assert_eq!(links.writes(), 0, "{failure:?}");
        let replay = login(&env, &links, &Call::good(&state));
        assert_eq!(replay.unwrap_err().reason(), R::StateConsumed);
        assert_eq!(links.lookups(), 1, "{failure:?}");
    }
}

#[test]
fn plg40_rejected_completion_never_looks_up() {
    for c in rejections() {
        let env = Env::new();
        let out = env.start_for("flow-1", c.purpose);
        let state = presented(&out);
        (c.setup)(&env);
        let mut call = Call::good(&state);
        (c.call)(&mut call);
        let links = Links::new(&env, Ok(Some(principal())));
        let error = login(&env, &links, &call).expect_err(c.name);
        assert_eq!(error.reason(), c.want, "{}", c.name);
        assert_eq!(links.lookups(), 0, "{}", c.name);
        assert_eq!(links.writes(), 0, "{}", c.name);
    }
}

/// `src` の下の本番の `.rs`（`(相対パス, 本文)`）。`*_tests` の名前と、行頭の `#[cfg(test)] mod … {` は除く。
fn production_sources() -> Vec<(String, String)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("readable source dir") {
            let path = entry.expect("dir entry").path();
            let name = path.file_name().and_then(|n| n.to_str()).expect("name");
            let stem = name.strip_suffix(".rs").unwrap_or(name);
            if stem.ends_with("_tests") || stem == "tests" {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, out);
            } else if name.ends_with(".rs") {
                let body = std::fs::read_to_string(&path).expect("readable source");
                let rel = path.strip_prefix(root).expect("under root");
                out.push((rel.to_string_lossy().into_owned(), without_test_mods(&body)));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    out
}

fn without_test_mods(body: &str) -> String {
    let mut out = String::new();
    let mut lines = body.lines().peekable();
    while let Some(line) = lines.next() {
        let opens = |next: &&str| next.starts_with("mod ") && next.ends_with('{');
        if line == "#[cfg(test)]" && lines.peek().is_some_and(opens) {
            // rustfmt 済みなら、module の閉じは行頭の `}`。
            let _ = lines.find(|l| *l == "}");
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// 注記と定義の行を除き、`needles` が現れる件数。0 件のファイルは除く。
fn calls_by_file<'a>(
    sources: &'a [(String, String)],
    needles: &[&str],
    definition: &str,
) -> Vec<(&'a str, usize)> {
    sources
        .iter()
        .map(|(name, src)| {
            let count = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//") && !l.contains(definition))
                .map(|l| needles.iter().map(|n| l.matches(n).count()).sum::<usize>())
                .sum();
            (name.as_str(), count)
        })
        .filter(|(_, count)| *count > 0)
        .collect()
}

// PLG-40: 引き当て・結果の組み立て・根拠の照合の本番の呼び出し箇所を固定する。
// 限界: 字句の走査で、別名の取り込み・マクロ・関数の値渡し・改行をまたぐ呼び出しは見ない。
#[test]
fn plg40_lookup_has_one_production_call_site() {
    const CHECKS: [(&[&str], &str, &str); 3] = [
        (
            &[".find_linked_principal(", "::find_linked_principal("],
            "fn find_linked_principal(",
            "external_login/linked_login.rs",
        ),
        (
            &["AcceptedLogin::new("],
            "fn new(",
            "external_login/linked_login.rs",
        ),
        (
            &["verify_evidence("],
            "fn verify_evidence(",
            "external_login/complete.rs",
        ),
    ];
    let mut sources = production_sources();
    for (needles, definition, file) in CHECKS {
        assert_eq!(
            calls_by_file(&sources, needles, definition),
            [(file, 1)],
            "{needles:?}"
        );
    }
    // 陽性対照: 別のファイルに足した呼び出しを見つける。
    sources.push((
        "planted.rs".to_string(),
        "links.find_linked_principal(&k);\nAcceptedLogin::new(m, None);\nverify_evidence(&b);"
            .to_string(),
    ));
    for (needles, definition, file) in CHECKS {
        assert_eq!(
            calls_by_file(&sources, needles, definition),
            [(file, 1), ("planted.rs", 1)],
            "{needles:?}"
        );
    }
}
