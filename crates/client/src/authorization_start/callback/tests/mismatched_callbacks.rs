//! 6 種の不一致のコールバックを 3 クライアントで各 10 件流す件数の試験（`OCL-55`）。
//! 検証部は本物の `IdTokenVerifier`、他の口は全て偽〔モック〕。通っても満たしたことにならない
//! （`ACPT-7`・`CG-2`）。失敗時の文言には値を出さない。

use std::collections::HashSet;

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

/// 不一致の種類・期待する区分・交換の回数・解析と署名の口の回数。
const CASES: [(Defect, CallbackRejected, usize, usize); 6] = {
    use CallbackRejected as R;
    [
        (Defect::State, R::StateMismatch, 0, 0),
        (Defect::IssParam, R::IssParamMismatch, 0, 0),
        (Defect::IssParamMissing, R::IssParamMissing, 0, 0),
        (Defect::CodeVerifier, R::CodeExchangeRejected, 1, 0),
        (Defect::Nonce, R::NonceMismatch, 1, 1),
        (Defect::AtHash, R::AtHashMismatch, 1, 1),
    ]
};

/// 1 クライアントぶんの開始の口と検証部。乱数はクライアントをまたいで共有する。
struct Harness<'a> {
    client: Client,
    starter: AuthorizationStarter,
    rig: Rig,
    random: &'a CountingRandom,
}

/// 1 件の拒否の区分（成立は `None`）と口の呼び出し回数。
struct Run {
    rejected: Option<CallbackRejected>,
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
        let [mine, other] = [(); 2].map(|()| self.starter.start(self.random, &FakeSha).unwrap());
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

        let seen = |calls: &Mutex<Vec<bool>>| calls.lock().unwrap().len();
        let (decoded, signed) = (seen(&self.rig.decoded), seen(&self.rig.signed));
        let outcome = ready(mine.pending.complete(
            params_with_iss(Some(&state), iss.as_deref(), Some(&code)),
            &FakeSha,
            &exchange,
            &self.rig.verifier,
        ));
        Run {
            rejected: outcome.err(),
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
        for (defect, expected, exchanges, verifications) in CASES {
            for i in 0..CASES_PER_DEFECT {
                let run = harness.run(Some(defect), i, &mut issued);
                let got = run.rejected;
                assert!(got == Some(expected), "{name} {defect:?} {i}: {got:?}");
                assert_eq!(run.exchanges, exchanges, "{name} {defect:?} {i}");
                assert_eq!(run.decodes, verifications, "{name} {defect:?} {i}");
                assert_eq!(run.signatures, verifications, "{name} {defect:?} {i}");
            }
        }
        harness.assert_only_exchanged_token_verified();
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
            assert_eq!(
                [run.exchanges, run.decodes, run.signatures],
                [1; 3],
                "{name} {i}"
            );
        }
        harness.assert_only_exchanged_token_verified();
    }
}
