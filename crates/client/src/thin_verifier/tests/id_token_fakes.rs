//! ID トークンの検証部の試験の偽の口〔モック〕。コールバックの結線の試験からも使う。
//! 時間の値は試験用の仮の値で、要件の値ではない。

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use fandhe_auth_secret::SecretString;

use crate::thin_verifier::id_token::{IdTokenPorts, IdTokenVerifier, VerificationClock};
use crate::thin_verifier::jwks_refresh::{
    FetchedJwks, JwksFetchFailed, JwksRefreshDriver, JwksSource, RefreshIntervals, RefreshTimer,
    jwks_refresh,
};
use crate::thin_verifier::{
    AllowedAlg, ClaimSet, ClaimValue, DecodeFailed, DecodedSegments, ExpectedIssuer,
    IatFutureTolerance, JwkEntry, JwsDecodePort, PolicyRejected, SignatureRejected,
    ThinJwsVerifyPort,
};

pub(crate) const NOW: i64 = 1_000;
pub(crate) const KID: &str = "k1";
pub(crate) const FLOOR: Duration = Duration::from_secs(10);
pub(crate) const MAX_STALE: Duration = Duration::from_secs(300);

/// クレームの値の指定。
#[derive(Clone)]
pub(crate) enum Val {
    Str(SecretString),
    Arr(Vec<SecretString>),
    Int(i64),
}

/// 偽の解析の結果の指定。
#[derive(Clone)]
pub(crate) struct Segments {
    pub(crate) alg: String,
    pub(crate) typ: Option<String>,
    pub(crate) kid: Option<String>,
    pub(crate) claims: Vec<(String, Val)>,
    pub(crate) fails: bool,
}

impl Segments {
    /// 値が無ければクレームを外す。
    pub(crate) fn set(&mut self, name: &str, value: Option<Val>) {
        self.claims.retain(|(n, _)| n != name);
        if let Some(value) = value {
            self.claims.push((name.to_owned(), value));
        }
    }
}

pub(crate) fn alg_name(alg: AllowedAlg) -> &'static str {
    match alg {
        AllowedAlg::Es256 => "ES256",
        AllowedAlg::Rs256 => "RS256",
    }
}

/// 偽のトークンの部分を実行時に作る（固定値を置かない。`SECR-23`・`SECR-24`）。
fn runtime_part(label: &str) -> SecretString {
    SecretString::new(format!("{label}-{}", std::process::id()))
}

/// 偽のトークンの部分と、そこから組んだ値。偽の口は、渡された値がこれと一致するかだけを残す。
#[derive(Clone)]
pub(crate) struct FakeToken {
    pub(crate) header: SecretString,
    pub(crate) payload: SecretString,
    pub(crate) signature: SecretString,
    pub(crate) signing_input: SecretString,
    pub(crate) compact: SecretString,
}

impl FakeToken {
    fn generate() -> Self {
        let [header, payload, signature] = ["head", "load", "sig"].map(runtime_part);
        let input = format!("{}.{}", header.expose(), payload.expose());
        let compact = SecretString::new(format!("{input}.{}", signature.expose()));
        Self {
            header,
            payload,
            signature,
            signing_input: SecretString::new(input),
            compact,
        }
    }
}

/// 呼び出しごとの、引数が [`FakeToken`] の部分と一致したか。回数は長さで数える。値は残さない。
pub(crate) type Calls = Arc<Mutex<Vec<bool>>>;

struct Decoder(Arc<Mutex<Segments>>, FakeToken, Calls);

impl JwsDecodePort for Decoder {
    fn decode(
        &self,
        header: &SecretString,
        payload: &SecretString,
    ) -> Result<DecodedSegments, DecodeFailed> {
        let expected = &self.1;
        let matches = header.expose() == expected.header.expose()
            && payload.expose() == expected.payload.expose();
        self.2.lock().unwrap().push(matches);
        let segments = self.0.lock().unwrap();
        if segments.fails {
            return Err(DecodeFailed);
        }
        let claims = segments.claims.iter().map(|(name, value)| {
            let value = match value {
                Val::Str(v) => ClaimValue::Str(v.clone()),
                Val::Arr(v) => ClaimValue::StrArray(v.clone()),
                Val::Int(v) => ClaimValue::Int(*v),
            };
            (name.clone(), value)
        });
        Ok(DecodedSegments {
            alg: segments.alg.clone(),
            typ: segments.typ.clone(),
            kid: segments.kid.clone(),
            claims: ClaimSet::new(claims.collect()).ok_or(DecodeFailed)?,
        })
    }
}

struct Signature {
    alg: AllowedAlg,
    accepts: bool,
    token: FakeToken,
    calls: Calls,
}

impl ThinJwsVerifyPort for Signature {
    fn alg(&self) -> AllowedAlg {
        self.alg
    }

    fn verify(
        &self,
        _: &JwkEntry,
        signing_input: &SecretString,
        signature: &SecretString,
    ) -> Result<(), SignatureRejected> {
        let matches = signing_input.expose() == self.token.signing_input.expose()
            && signature.expose() == self.token.signature.expose();
        self.calls.lock().unwrap().push(matches);
        self.accepts.then_some(()).ok_or(SignatureRejected)
    }
}

/// 手で進める時計。検証部と JWKS の駆動側で同じものを使う。
#[derive(Clone)]
pub(crate) struct FakeClock {
    instant: Arc<Mutex<Instant>>,
    pub(crate) unix: Arc<Mutex<Option<i64>>>,
}

impl FakeClock {
    pub(crate) fn advance(&self, d: Duration) {
        *self.instant.lock().unwrap() += d;
    }
}

impl VerificationClock for FakeClock {
    fn instant(&self) -> Instant {
        *self.instant.lock().unwrap()
    }

    fn unix_seconds(&self) -> Option<i64> {
        *self.unix.lock().unwrap()
    }
}

impl RefreshTimer for FakeClock {
    fn now(&self) -> Instant {
        self.instant()
    }

    fn sleep(&self, _: Duration) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }
}

struct Source {
    alg: AllowedAlg,
    calls: AtomicUsize,
}

impl JwksSource for Source {
    fn fetch(&self) -> impl Future<Output = Result<FetchedJwks, JwksFetchFailed>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(FetchedJwks {
            keys: vec![JwkEntry {
                kid: KID.to_owned(),
                alg: Some(self.alg),
                use_sig: true,
                kty_matches: true,
            }],
            max_age: None,
        }))
    }
}

/// 検証部の組み立ての指定。[`Setup::new`] は全て正しい組を作る。
pub(crate) struct Setup {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) registered: AllowedAlg,
    pub(crate) port_alg: AllowedAlg,
    pub(crate) key_alg: AllowedAlg,
    pub(crate) signature_accepts: bool,
    pub(crate) max_token_len: usize,
    pub(crate) iat_future_tolerance: Duration,
    pub(crate) fetched: bool,
    pub(crate) segments: Segments,
    pub(crate) token: FakeToken,
}

impl Setup {
    pub(crate) fn new(issuer: &str, client_id: &str, alg: AllowedAlg) -> Self {
        let text = |v: &str| Val::Str(SecretString::new(v));
        let claims = [
            ("iss", text(issuer)),
            ("sub", text("subject")),
            ("aud", text(client_id)),
            ("exp", Val::Int(NOW + 10)),
            ("iat", Val::Int(NOW - 10)),
            ("sid", text("session")),
        ];
        Self {
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            registered: alg,
            port_alg: alg,
            key_alg: alg,
            signature_accepts: true,
            max_token_len: 4096,
            iat_future_tolerance: Duration::from_secs(5),
            fetched: true,
            segments: Segments {
                alg: alg_name(alg).to_owned(),
                typ: Some("JWT".to_owned()),
                kid: Some(KID.to_owned()),
                claims: claims.map(|(n, v)| (n.to_owned(), v)).into(),
                fails: false,
            },
            token: FakeToken::generate(),
        }
    }

    pub(crate) fn build(self) -> Result<Rig, PolicyRejected> {
        let intervals = RefreshIntervals::new(MAX_STALE / 3, FLOOR, MAX_STALE).unwrap();
        let (keys, driver) = jwks_refresh(intervals);
        let clock = FakeClock {
            instant: Arc::new(Mutex::new(Instant::now())),
            unix: Arc::new(Mutex::new(Some(NOW))),
        };
        let (decoded, signed) = (Calls::default(), Calls::default());
        let segments = Arc::new(Mutex::new(self.segments));
        let ports = IdTokenPorts {
            decoder: Box::new(Decoder(
                Arc::clone(&segments),
                self.token.clone(),
                Arc::clone(&decoded),
            )),
            signature: Box::new(Signature {
                alg: self.port_alg,
                accepts: self.signature_accepts,
                token: self.token.clone(),
                calls: Arc::clone(&signed),
            }),
            clock: Box::new(clock.clone()),
        };
        let verifier = IdTokenVerifier::new(
            ExpectedIssuer::new(self.issuer)?,
            &self.client_id,
            self.registered,
            self.max_token_len,
            IatFutureTolerance::new(self.iat_future_tolerance)?,
            keys,
            ports,
        )?;
        let mut rig = Rig {
            verifier,
            token: self.token,
            segments,
            clock,
            decoded,
            signed,
            driver,
            source: Source {
                alg: self.key_alg,
                calls: AtomicUsize::new(0),
            },
        };
        if self.fetched {
            rig.poll_refresh();
        }
        Ok(rig)
    }
}

/// 組み立てた検証部と、偽の口の観測点。
pub(crate) struct Rig {
    pub(crate) verifier: IdTokenVerifier,
    pub(crate) token: FakeToken,
    /// 偽の解析の口と共有する。組み立てた後にクレームを差し替える。
    pub(crate) segments: Arc<Mutex<Segments>>,
    pub(crate) clock: FakeClock,
    pub(crate) decoded: Calls,
    pub(crate) signed: Calls,
    driver: JwksRefreshDriver,
    source: Source,
}

impl Rig {
    /// JWKS の駆動側を 1 回だけ poll する。
    pub(crate) fn poll_refresh(&mut self) {
        let mut run = pin!(self.driver.run(&self.source, &self.clock));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(run.as_mut().poll(&mut cx).is_pending());
    }

    pub(crate) fn fetches(&self) -> usize {
        self.source.calls.load(Ordering::SeqCst)
    }
}
