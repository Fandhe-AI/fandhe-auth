//! 6 種の不一致のコールバックを 3 クライアントで各 10 件流す件数の試験（`OCL-55`）。
//! 検証部は本物の `IdTokenVerifier`、他の口は全て偽〔モック〕。通っても満たしたことにならない
//! （`ACPT-7`・`CG-2`）。失敗時の文言には値を出さない。

use std::collections::{BTreeMap, HashSet};

use super::normal_callbacks::{CLIENTS, Client, access_token_of};
use super::*;
use crate::thin_verifier::tests::id_token_fakes::{Rig, Setup, Val};

const CASES_PER_DEFECT: usize = 10;

/// 1 件で 1 点だけ変える不一致。
#[derive(Clone, Copy, Debug)]
enum Defect {
    State,
    /// 認可応答の `iss` パラメータ（ID トークンの `iss` クレームではない）。
    IssParam,
    IssParamMissing,
    CodeVerifier,
    Nonce,
    AtHash,
}

/// 不一致の種類・期待する区分と記録用の綴り・交換の回数・解析と署名の口の回数。
const CASES: [(Defect, CallbackRejected, &str, usize, usize); 6] = {
    use CallbackRejected as R;
    use Defect as D;
    [
        (D::State, R::StateMismatch, "state_mismatch", 0, 0),
        (D::IssParam, R::IssParamMismatch, "iss_param_mismatch", 0, 0),
        (
            D::IssParamMissing,
            R::IssParamMissing,
            "iss_param_missing",
            0,
            0,
        ),
        (
            D::CodeVerifier,
            R::CodeExchangeRejected,
            "code_exchange_rejected",
            1,
            0,
        ),
        (D::Nonce, R::NonceMismatch, "nonce_mismatch", 1, 1),
        (D::AtHash, R::AtHashMismatch, "at_hash_mismatch", 1, 1),
    ]
};

/// `text` に `values` のどれかが含まれるか（空の値は数えない）。
fn leaks(text: &str, values: &[String]) -> bool {
    values
        .iter()
        .any(|v| !v.is_empty() && text.contains(v.as_str()))
}

/// 1 クライアントぶんの開始の口と検証部。乱数はクライアントをまたいで共有する。
struct Harness<'a> {
    client: Client,
    starter: AuthorizationStarter,
    rig: Rig,
    random: &'a CountingRandom,
}

/// 1 件の拒否の区分と綴り（成立は `None`）、値の混入の有無、口の呼び出し回数。
struct Run {
    rejected: Option<CallbackRejected>,
    label: Option<&'static str>,
    leaked: bool,
    exchanges: usize,
    decodes: usize,
    signatures: usize,
}

impl<'a> Harness<'a> {
    fn new(client: Client, random: &'a CountingRandom) -> Self {
        let (name, redirect_uri, alg) = client;
        Self {
            client,
            starter: starter_for(name, redirect_uri),
            rig: Setup::new(ISSUER, name, alg).build().unwrap(),
            random,
        }
    }

    /// 要求を 2 件開始し、片方のコールバックを流す。不一致の値はもう片方の本物の値にする。
    /// `issued` には流した要求の `state`・`nonce`・`code_challenge` を足す。
    fn run(&self, defect: Option<Defect>, i: usize, issued: &mut HashSet<String>) -> Run {
        let name = self.client.0;
        let [mine, other] =
            [(); 2].map(|()| self.starter.start(self.random, &FakeSha, &CLOCK).unwrap());
        let [mut state, mut nonce, challenge] =
            ["state", "nonce", "code_challenge"].map(|p| param(&mine, p));
        issued.extend([state.clone(), nonce.clone(), challenge]);

        let access = access_token_of(name, i);
        let mut hashed = access.clone();
        let mut iss = Some(ISSUER.to_owned());
        let mut bound_to = &mine;
        match defect {
            None => {}
            Some(Defect::State) => state = param(&other, "state"),
            Some(Defect::IssParam) => iss = Some(format!("https://other-{i}.example")),
            Some(Defect::IssParamMissing) => iss = None,
            Some(Defect::CodeVerifier) => bound_to = &other,
            Some(Defect::Nonce) => nonce = param(&other, "nonce"),
            Some(Defect::AtHash) => hashed = runtime_value(&format!("swapped-{name}-{i}")),
        }
        {
            let mut segments = self.rig.segments.lock().unwrap();
            let text = |v: &str| Some(Val::Str(SecretString::new(v)));
            segments.set("nonce", text(&nonce));
            segments.set("at_hash", text(&left_half(&hashed)));
        }
        let mut exchange = Exchange::for_request(bound_to);
        exchange.id_token = self.rig.token.compact.clone();
        exchange.access_token = SecretString::new(access);
        let code = runtime_value(&format!("code-{name}-{i}"));

        // 記録に出てはいけない値。`complete` が消費する前に集める。
        let mut values: Vec<String> = [&mine, &other]
            .iter()
            .flat_map(|started| {
                ["state", "nonce", "code_challenge"]
                    .map(|p| param(started, p))
                    .into_iter()
                    .chain([started.pending.code_verifier.expose().to_owned()])
            })
            .collect();
        values.extend([
            code.clone(),
            exchange.access_token.expose().to_owned(),
            left_half(exchange.access_token.expose()),
            left_half(&hashed),
            exchange.id_token.expose().to_owned(),
        ]);
        values.extend(iss.clone());
        // 集め漏れがあると混入の判定が素通りするので、流した値が全て対象であることを先に確かめる。
        let mut flowed = vec![
            ("state", state.clone()),
            ("nonce", nonce.clone()),
            ("code_challenge", param(&mine, "code_challenge")),
            (
                "code_verifier",
                mine.pending.code_verifier.expose().to_owned(),
            ),
            ("code", code.clone()),
            ("access", exchange.access_token.expose().to_owned()),
            ("access half", left_half(exchange.access_token.expose())),
            ("at_hash", left_half(&hashed)),
            ("id", exchange.id_token.expose().to_owned()),
        ];
        flowed.extend(iss.clone().map(|v| ("iss", v)));
        let binding = binding_of(mine.state_cookie);
        let other_binding = binding_of(other.state_cookie);
        values.extend([binding.clone(), other_binding]);
        flowed.push(("browser_binding", binding.clone()));
        for (kind, value) in &flowed {
            assert!(leaks(value, &values), "{name} {i}: {kind} not watched");
        }

        let seen = |calls: &Mutex<Vec<bool>>| calls.lock().unwrap().len();
        let (decoded, signed) = (seen(&self.rig.decoded), seen(&self.rig.signed));
        let outcome = ready(mine.pending.complete(
            params_with_iss(Some(&state), iss.as_deref(), Some(&code), Some(&binding)),
            &FakeSha,
            &CLOCK,
            &exchange,
            &self.rig.verifier,
        ));
        let rejected = outcome.result.err();
        let label = rejected.map(CallbackRejected::record_label);
        let recorded = format!("{label:?} {rejected:?} {rejected:#?}");
        Run {
            rejected,
            label,
            leaked: leaks(&recorded, &values),
            exchanges: exchange.count(),
            decodes: seen(&self.rig.decoded) - decoded,
            signatures: seen(&self.rig.signed) - signed,
        }
    }

    /// 解析と署名の口に渡ったのが、交換で返した ID トークンだけであること。
    fn assert_only_exchanged_token_verified(&self) {
        for calls in [&self.rig.decoded, &self.rig.signed] {
            assert!(calls.lock().unwrap().iter().all(|matched| *matched));
        }
    }
}

#[test]
fn ocl55_each_of_six_mismatches_fails_10_of_10_for_three_clients() {
    let random = CountingRandom::default();
    let mut issued = HashSet::new();
    for client in CLIENTS {
        let name = client.0;
        let harness = Harness::new(client, &random);
        let mut recorded = BTreeMap::new();
        for (defect, expected, label, exchanges, verifications) in CASES {
            for i in 0..CASES_PER_DEFECT {
                let run = harness.run(Some(defect), i, &mut issued);
                let got = run.rejected;
                assert!(got == Some(expected), "{name} {defect:?} {i}: {got:?}");
                assert!(!run.leaked, "{name} {defect:?} {i}: value in record");
                assert_eq!(run.label, Some(label), "{name} {defect:?} {i}");
                *recorded.entry(run.label).or_insert(0) += 1;
                assert_eq!(run.exchanges, exchanges, "{name} {defect:?} {i}");
                assert_eq!(run.decodes, verifications, "{name} {defect:?} {i}");
                assert_eq!(run.signatures, verifications, "{name} {defect:?} {i}");
            }
        }
        harness.assert_only_exchanged_token_verified();
        // 綴りは 6 種に分かれ、種類ごとの件数が合う。
        let expected: BTreeMap<_, _> = CASES
            .iter()
            .map(|(_, _, label, ..)| (Some(*label), CASES_PER_DEFECT))
            .collect();
        assert_eq!(expected.len(), 6, "{name}");
        assert_eq!(recorded, expected, "{name}");
    }
    // 同じ要求を数え直していないこと。
    assert_eq!(
        issued.len(),
        CLIENTS.len() * CASES.len() * CASES_PER_DEFECT * 3
    );
}

// 陽性対照: 不一致を入れなければ、同じ組み立てで通る。
#[test]
fn ocl55_the_same_harness_without_a_defect_succeeds() {
    let random = CountingRandom::default();
    for client in CLIENTS {
        let name = client.0;
        let harness = Harness::new(client, &random);
        for i in 0..CASES_PER_DEFECT {
            let run = harness.run(None, i, &mut HashSet::new());
            let got = run.rejected;
            assert!(got.is_none(), "{name} {i}: {got:?}");
            assert!(run.label.is_none(), "{name} {i}");
            assert_eq!(
                [run.exchanges, run.decodes, run.signatures],
                [1; 3],
                "{name} {i}"
            );
        }
        harness.assert_only_exchanged_token_verified();
    }
}

// 陽性対照: 値を混ぜた文字列は、同じ判定で検出される。
#[test]
fn ocl55_the_leak_check_detects_a_planted_value() {
    let values = [String::new(), runtime_value("planted")];
    let label = CallbackRejected::StateMismatch.record_label();
    assert!(!leaks(label, &values));
    assert!(leaks(&format!("{label} {}", values[1]), &values));
}
