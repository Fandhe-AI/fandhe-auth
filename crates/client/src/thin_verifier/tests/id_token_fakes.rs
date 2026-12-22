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
    AllowedAlg, ClaimSet, ClaimValue, DecodeFailed, DecodedSegments, ExpectedIssuer, JwkEntry,
    JwsDecodePort, PolicyRejected, SignatureRejected, ThinJwsVerifyPort,
};

pub(crate) const NOW: i64 = 1_000;
pub(crate) const KID: &str = "k1";
/// 単体の試験が提示する偽のトークン。偽の口は、渡された値がこの切り出しと一致するかだけを残す。
pub(crate) const TOKEN: &str = "head.load.sig";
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

/// 呼び出しごとの、引数が [`TOKEN`] の切り出しと一致したか。回数は長さで数える。値は残さない。
pub(crate) type Calls = Arc<Mutex<Vec<bool>>>;

struct Decoder(Segments, Calls);

impl JwsDecodePort for Decoder {
    fn decode(
        &self,
        header: &SecretString,
        payload: &SecretString,
    ) -> Result<DecodedSegments, DecodeFailed> {
        let matches = header.expose() == "head" && payload.expose() == "load";
        self.1.lock().unwrap().push(matches);
        if self.0.fails {
            return Err(DecodeFailed);
        }
        let claims = self.0.claims.iter().map(|(name, value)| {
            let value = match value {
                Val::Str(v) => ClaimValue::Str(v.clone()),
                Val::Arr(v) => ClaimValue::StrArray(v.clone()),
                Val::Int(v) => ClaimValue::Int(*v),
            };
            (name.clone(), value)
        });
        Ok(DecodedSegments {
            alg: self.0.alg.clone(),
            typ: self.0.typ.clone(),
            kid: self.0.kid.clone(),
            claims: ClaimSet::new(claims.collect()).ok_or(DecodeFailed)?,
        })
    }
}

struct Signature {
    alg: AllowedAlg,
    accepts: bool,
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
        let matches = signing_input.expose() == "head.load" && signature.expose() == "sig";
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
    pub(crate) fetched: bool,
    pub(crate) segments: Segments,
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
            fetched: true,
            segments: Segments {
                alg: alg_name(alg).to_owned(),
                typ: Some("JWT".to_owned()),
                kid: Some(KID.to_owned()),
                claims: claims.map(|(n, v)| (n.to_owned(), v)).into(),
                fails: false,
            },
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
        let ports = IdTokenPorts {
            decoder: Box::new(Decoder(self.segments, Arc::clone(&decoded))),
            signature: Box::new(Signature {
                alg: self.port_alg,
                accepts: self.signature_accepts,
                calls: Arc::clone(&signed),
            }),
            clock: Box::new(clock.clone()),
        };
        let verifier = IdTokenVerifier::new(
            ExpectedIssuer::new(self.issuer)?,
            &self.client_id,
            self.registered,
            self.max_token_len,
            keys,
            ports,
        )?;
        let mut rig = Rig {
            verifier,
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
