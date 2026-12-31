//! 認可コードフローの開始（`OCL-47`）。Provider のメタデータを検査し、認可要求を作る。
//!
//! `state`・`nonce`・PKCE の `code_verifier` は認可要求ごとにここで作り、呼び出し側から受ける口は置かない
//! （`OCL-59` の (a) の開始側）。HTTP・乱数・SHA-256 は trait で受け、依存は足さない（`LIB-16`・`DPOL-4`）。
//! 本番の `https` だけを扱う。名前は仮称で、満たしたとは言わない（`ACPT-7`）。
// TODO(TASK-538): 保存と暗号の口の契約テスト、Cookie の `SameSite` の 2 構成の比較（CSRF-49）。

mod callback;
mod pending_store;
mod provider_metadata;
mod request_values;
mod state_cookie;

#[cfg(test)]
mod tests;

use std::fmt;

use fandhe_auth_secret::SecretString;

pub(crate) use callback::IdTokenVerifyPort;
pub(crate) use provider_metadata::VerifiedIssuer;

use crate::pending_port::{
    PendingContext, PendingPut, PendingSealPort, PendingStartKey, PendingStartStore,
};
use crate::thin_verifier::id_token::VerificationClock;
use crate::thin_verifier::{ExpectedIssuer, IatFutureTolerance};
use provider_metadata::{ProviderMetadataSource, VerifiedMetadata, is_https_url};
use request_values::{CodeVerifier, Nonce, RandomSource, RequestState, Sha256Port, code_challenge};
use state_cookie::{
    BrowserBindingValue, SameSite, StateCookieMaxAge, StateSetCookieValue, state_cookies_to_clear,
};

/// 設定の不正。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsRejected {
    Issuer,
    ClientId,
    RedirectUri,
    Scopes,
    /// `state` の Cookie の有効時間が範囲の外。
    StateCookieMaxAge,
}

/// RP の登録の設定。登録の値は全て必須で、既定値を持つのは `state` の Cookie の有効時間と `SameSite` だけ。
#[derive(Debug, Clone)]
pub(crate) struct AuthorizationSettings {
    issuer: ExpectedIssuer,
    client_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    /// `state` の Cookie の有効時間。`Max-Age` と、開始した値の期限の両方に使う。
    state_cookie_max_age: StateCookieMaxAge,
    /// `state` の Cookie の発行と消去の `SameSite`。
    state_cookie_same_site: SameSite,
    /// 開始した台より遅れた時計で受けるコールバックの許容幅。
    clock_tolerance: IatFutureTolerance,
}

/// `redirect_uri` の条件。設定を作るときと、保存した値の読み戻しで同じものを使う。
fn is_redirect_uri(uri: &str) -> bool {
    is_https_url(uri) && !uri.contains('#')
}

impl AuthorizationSettings {
    /// - `issuer`: [`is_https_url`] を満たし、query・fragment なし（取得の宛先になる）
    /// - `client_id`: 非空で制御文字なし
    /// - `redirect_uri`: [`is_https_url`] を満たし、fragment なし
    /// - `scopes`: `openid` を含み、重複なしの RFC 6749 の scope-token
    /// - `clock_tolerance`: ID トークンの検証部に渡す許容幅と同じ値
    pub(crate) fn new(
        issuer: ExpectedIssuer,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
        clock_tolerance: IatFutureTolerance,
    ) -> Result<Self, SettingsRejected> {
        if !is_https_url(issuer.as_str()) || issuer.as_str().contains(['?', '#']) {
            return Err(SettingsRejected::Issuer);
        }
        let client_id = client_id.into();
        if client_id.is_empty() || client_id.chars().any(char::is_control) {
            return Err(SettingsRejected::ClientId);
        }
        let redirect_uri = redirect_uri.into();
        if !is_redirect_uri(&redirect_uri) {
            return Err(SettingsRejected::RedirectUri);
        }
        let token = |s: &String| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_graphic() && !b"\"\\".contains(&b))
        };
        let unique = scopes
            .iter()
            .enumerate()
            .all(|(i, s)| !scopes[..i].contains(s));
        if !scopes.iter().any(|s| s == "openid") || !unique || !scopes.iter().all(token) {
            return Err(SettingsRejected::Scopes);
        }
        Ok(Self {
            issuer,
            client_id,
            redirect_uri,
            scopes,
            state_cookie_max_age: StateCookieMaxAge::default(),
            state_cookie_same_site: SameSite::default(),
            clock_tolerance,
        })
    }

    /// この設定の認可要求の値を暗号にするときの関連データ。開始と戻りで同じになる。
    fn pending_context(&self, key: &PendingStartKey) -> PendingContext {
        PendingContext::new(&self.issuer, &self.client_id, key)
    }

    /// `state` の Cookie の有効時間（秒）を短くする。1〜600 だけを受ける（既定は 600。`CSRF-49`）。
    /// 開始からこの秒数が過ぎたコールバックは、Cookie が残っていても拒む（`OCL-49`）。
    pub(crate) fn with_state_cookie_max_age_secs(
        mut self,
        secs: u32,
    ) -> Result<Self, SettingsRejected> {
        self.state_cookie_max_age =
            StateCookieMaxAge::new(secs).ok_or(SettingsRejected::StateCookieMaxAge)?;
        Ok(self)
    }

    /// `state` の Cookie の `SameSite` を切り替える（`CSRF-49`）。既定は Lax。
    ///
    /// Strict は比較のためだけに crate の中で選べる。公開の設定に出すかは未決（`D-2026-12-31-1` の (3)(a)）。
    /// Strict では、別サイトから始まる開始と、サイトをまたぐ戻りに Cookie が付かない見込みで、
    /// 戻りは正しいものも拒まれる（ブラウザでは未確認）。
    pub(crate) fn with_state_cookie_same_site(mut self, same_site: SameSite) -> Self {
        self.state_cookie_same_site = same_site;
        self
    }
}

/// 開始できない理由。区分だけで、値と URL は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartRejected {
    MetadataUnavailable,
    IssuerMismatch,
    AuthorizationEndpointInvalid,
    TokenEndpointInvalid,
    S256NotSupported,
    RandomUnavailable,
    /// 時刻が分からないか、期限を表せない。
    ClockUnavailable,
    /// 開始した値を保存できない（鍵の重なりを含む）。
    StateStoreUnavailable,
    /// 開始した値を、暗号の口で中身の見えない値にできない。
    StateSealFailed,
}

/// 認可要求の URL。`state`・`nonce` を含むので秘密値の型で持つ。
pub(crate) struct AuthorizationRedirect(SecretString);

impl AuthorizationRedirect {
    /// リダイレクトの直前だけで呼び、ログ・記録に渡さない。
    pub(crate) fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for AuthorizationRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationRedirect(<redacted>)")
    }
}

/// コールバックの照合に使う値。値を返す口と `Clone` は置かず、照合が値ごと消費する形にする。
pub(crate) struct PendingAuthorization {
    state: RequestState,
    nonce: Nonce,
    code_verifier: CodeVerifier,
    issuer: ExpectedIssuer,
    client_id: String,
    redirect_uri: String,
    token_endpoint: String,
    guard: CallbackGuard,
}

/// 開始した値を消費する前に確かめる値。`state`・`nonce`・`code_verifier` は持たない。
pub(crate) struct CallbackGuard {
    /// 開始時の Cookie の値。コールバックで受けた値と比べる（`OCL-49`）。
    browser_binding: BrowserBindingValue,
    /// 開始の時刻（UNIX 秒）。これより `clock_tolerance` を越えて前の時刻では受けない。
    started_at: i64,
    clock_tolerance: IatFutureTolerance,
    /// 消去値の `SameSite`。保存せず、読み戻しでは受けた側の設定の値になる。
    state_cookie_same_site: SameSite,
    /// 期限（UNIX 秒）。この時刻ちょうどからは受けない。
    expires_at: i64,
}

impl fmt::Debug for CallbackGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallbackGuard(<redacted>)")
    }
}

impl fmt::Debug for PendingAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingAuthorization(<redacted>)")
    }
}

impl PendingAuthorization {
    /// 期限（UNIX 秒）。この時刻ちょうどから無効。保存の口に、値とは別に渡す。
    pub(crate) fn expires_at_unix_secs(&self) -> i64 {
        self.guard.expires_at
    }
}

/// 1 回の認可要求。
#[derive(Debug)]
pub(crate) struct StartedAuthorization {
    pub(crate) redirect: AuthorizationRedirect,
    pub(crate) pending: PendingAuthorization,
    /// 利用側は `redirect` と同じ応答の `Set-Cookie` に付ける。
    pub(crate) state_cookie: StateSetCookieValue,
}

/// 開始した値を保存できた認可要求。照合に使う値は持たない。
#[derive(Debug)]
#[must_use]
pub(crate) struct BegunAuthorization {
    pub(crate) redirect: AuthorizationRedirect,
    /// 利用側は `redirect` と同じ応答の `Set-Cookie` に、順のまま全部付ける。
    /// 古い `state` の Cookie の消去（無いこともある）が先で、今回の発行が最後。
    pub(crate) set_cookies: Vec<StateSetCookieValue>,
}

/// 開始した値を置く先。保存の口と、値を中身の見えない形にする暗号の口の組。
pub(crate) struct PendingStorage<'a, S, C> {
    pub(crate) store: &'a S,
    pub(crate) cipher: &'a C,
}

/// 検査を通ったメタデータを持つ開始の口。[`Self::from_metadata_source`] だけで作る。
#[derive(Debug)]
pub(crate) struct AuthorizationStarter {
    settings: AuthorizationSettings,
    metadata: VerifiedMetadata,
}

impl AuthorizationStarter {
    /// 設定した発行者のメタデータを取得して検査する。通らなければ開始の口は作れない。
    pub(crate) async fn from_metadata_source<S: ProviderMetadataSource>(
        settings: AuthorizationSettings,
        source: &S,
    ) -> Result<Self, StartRejected> {
        let fetched = source
            .fetch(&settings.issuer)
            .await
            .map_err(|_| StartRejected::MetadataUnavailable)?;
        let metadata = fetched.verify(&settings.issuer)?;
        Ok(Self { settings, metadata })
    }

    /// 認可要求を 1 つ作り、照合に使う値を 1 つの暗号文にして `storage` に保存する。
    /// 保存できたときだけ URL と Cookie を返す。
    ///
    /// `cookie_headers` は、この要求の `Cookie` ヘッダの値の全部（複数あれば 1 本ずつ。`,` でつながない）。
    /// `state` の Cookie が 7 個以上あれば、その消去を返す（`CSRF-49`）。渡さなければ上限は効かない。
    /// 1 回で消すのは多くて 20 個（`D-2026-12-30-5` の (3)(a)）。消去の 1 行は 98 バイトで、20 個で約 2 KB。
    /// 20 個を超えるのは、同時の開始か、Cookie の送られない開始があるとき。21 個以上は数回の開始に分けて消し、
    /// 1 つずつ開始すれば、180 個からでも 10 回で 1 個まで減る。ただし前段がその大きさの要求ヘッダを通す場合に限る
    /// （下の限界）。
    ///
    /// 呼び出し側の義務と限界:
    /// - 返る `set_cookies` は全部、別々の `Set-Cookie` として足す。上書き（`HeaderMap::insert` など）や
    ///   一部だけの付与では、発行だけが残っても動くので、上限が効かないことに気付けない。
    /// - 開始の入口は、GET か CSRF の検査を通した POST に限る。組み込む側の義務で（`D-2026-12-31-1` の (3)(b)）、
    ///   この部品は HTTP を受けないので、守られていないことを検出できない。別サイトからの POST では
    ///   Cookie が送られないのに応答の Cookie は保存されうるので、数が足りず上限が効かない。
    /// - `Strict`（crate の中の比較用）では、別サイトからの GET の開始でも Cookie が送られない見込みで、数が 0 に
    ///   見える。1 回の開始で消す上限（20 個）と、7 個までの上限の両方が効かない。
    /// - 7 個は、同じホスト（ポートは区別しない）でこの部品を使うアプリの合計（`D-2026-12-30-5` の (3)(b)）。
    ///   片方のアプリの開始が、もう片方の途中のログインを消すことがある。
    /// - 2 つのタブの同時開始は、残っている `state` の Cookie が 5 個以下なら両方成立する（同 (3)(c)）。
    ///   6 個以上では、後の開始が先のタブの Cookie も消すことがあり、そのタブは開始からやり直しになる。
    /// - 同時の開始は互いを数えないので、一時的に 7 個を超える。次の開始で消える（20 個を超える数があるときは
    ///   数回かかる）。
    /// - 保存の行は消さず、この crate では数も制限しない。期限で消し、開始の回数は前段で制限する。
    /// - たまった Cookie で要求ヘッダが前段の上限を超えると、消去まで届かず、Cookie の有効時間（最大 10 分）が
    ///   切れるまで開始できない。`Cookie` は 1 個およそ 67 バイトで、1 行 8 KB の上限なら約 120 個（計算の値で、
    ///   ほかの Cookie があれば減る。前段では確かめていない）。防ぐのは、開始の入口の条件と前段の回数の制限。
    pub(crate) async fn begin<S: PendingStartStore, C: PendingSealPort>(
        &self,
        storage: PendingStorage<'_, S, C>,
        random: &dyn RandomSource,
        sha256: &(dyn Sha256Port + Sync),
        clock: &(dyn VerificationClock + Sync),
        cookie_headers: &[&[u8]],
    ) -> Result<BegunAuthorization, StartRejected> {
        let StartedAuthorization {
            redirect,
            pending,
            state_cookie,
        } = self.start(random, sha256, clock)?;
        let key = pending.state.store_key(sha256);
        // 発行する名前は消さない。応答のヘッダの順で、新しい Cookie が消えないようにする。
        let issued = pending.state.cookie_name(sha256);
        let mut set_cookies: Vec<StateSetCookieValue> = state_cookies_to_clear(cookie_headers)
            .iter()
            .filter(|name| name.as_str() != issued.as_str())
            .map(|name| StateSetCookieValue::clear(name, self.settings.state_cookie_same_site))
            .collect();
        set_cookies.push(state_cookie);
        let context = self.settings.pending_context(&key);
        let expires_at = pending.expires_at_unix_secs();
        let sealed = pending
            .seal(storage.cipher, &context)
            .map_err(|_| StartRejected::StateSealFailed)?;
        match storage.store.put(key, sealed, expires_at).await {
            Ok(PendingPut::Stored) => Ok(BegunAuthorization {
                redirect,
                set_cookies,
            }),
            Ok(PendingPut::AlreadyExists) | Err(_) => Err(StartRejected::StateStoreUnavailable),
        }
    }

    /// 認可要求を 1 つ作る。呼ぶたびに 4 つの値を新しく作り、`self` には残さない。
    /// `clock` はコールバックと同じ時刻の基準にする。時刻が分からなければ何も返さない。
    fn start(
        &self,
        random: &dyn RandomSource,
        sha256: &dyn Sha256Port,
        clock: &dyn VerificationClock,
    ) -> Result<StartedAuthorization, StartRejected> {
        // 期限が Cookie の寿命より後ろにずれないよう、時刻は値を作る前に読む。
        let started_at = clock
            .unix_seconds()
            .ok_or(StartRejected::ClockUnavailable)?;
        let expires_at = self
            .settings
            .state_cookie_max_age
            .expires_at(started_at)
            .ok_or(StartRejected::ClockUnavailable)?;
        let unavailable = |_| StartRejected::RandomUnavailable;
        let state = RequestState::generate(random).map_err(unavailable)?;
        let nonce = Nonce::generate(random).map_err(unavailable)?;
        let code_verifier = CodeVerifier::generate(random).map_err(unavailable)?;
        let browser_binding = BrowserBindingValue::generate(random).map_err(unavailable)?;
        let challenge = code_challenge(&code_verifier, sha256);
        let state_cookie = StateSetCookieValue::issue(
            &state.cookie_name(sha256),
            &browser_binding,
            self.settings.state_cookie_max_age,
            self.settings.state_cookie_same_site,
        );
        let scope = self.settings.scopes.join(" ");
        let url = authorization_url(
            self.metadata.authorization_endpoint(),
            &[
                ("response_type", "code"),
                ("client_id", &self.settings.client_id),
                ("redirect_uri", &self.settings.redirect_uri),
                ("scope", &scope),
                ("state", state.expose()),
                ("nonce", nonce.expose()),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        );
        Ok(StartedAuthorization {
            redirect: AuthorizationRedirect(url),
            pending: PendingAuthorization {
                state,
                nonce,
                code_verifier,
                issuer: self.settings.issuer.clone(),
                client_id: self.settings.client_id.clone(),
                redirect_uri: self.settings.redirect_uri.clone(),
                token_endpoint: self.metadata.token_endpoint().to_owned(),
                guard: CallbackGuard {
                    browser_binding,
                    started_at,
                    clock_tolerance: self.settings.clock_tolerance,
                    state_cookie_same_site: self.settings.state_cookie_same_site,
                    expires_at,
                },
            },
            state_cookie,
        })
    }
}

/// 引数を付けた URL を作る。`endpoint` は query・fragment を持たない検査済みの値。
fn authorization_url(endpoint: &str, params: &[(&str, &str)]) -> SecretString {
    // 再確保で途中の写しを残さないよう、上限の長さを先に取る。
    let cap: usize = params.iter().map(|(k, v)| k.len() + 3 * v.len() + 2).sum();
    let mut url = String::with_capacity(endpoint.len() + cap);
    url.push_str(endpoint);
    for (i, (key, value)) in params.iter().enumerate() {
        url.push(if i == 0 { '?' } else { '&' });
        url.push_str(key);
        url.push('=');
        percent_encode_into(&mut url, value);
    }
    SecretString::new(url)
}

/// RFC 3986 の unreserved 以外を全て `%XX` にする（空白は `%20`）。
fn percent_encode_into(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
}
