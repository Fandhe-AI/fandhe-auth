//! コールバックの `state`・一度だけの使用・ブラウザの結び付け・期限・`iss`・`nonce`・`at_hash`・PKCE の照合
//! （`OCL-47`・`OCL-48`・`OCL-49`・`OCL-59` の (a)）。
//!
//! 期待値は [`PendingAuthorization`] と交換の結果からだけ読み、照合を利用側の口や引数に委ねない。
//! `code_verifier` は RP では比べられないので交換の要求に結び付け、比較は Provider が行う。
//! HTTP と ID トークンの検証は trait で受ける。名前は仮称。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::request_values::{CodeVerifier, Sha256Port, at_hash};
use super::state_cookie::{StateCookieName, StateSetCookieValue};
use super::{AuthorizationSettings, CallbackGuard, PendingAuthorization, PendingStorage};
use crate::pending_port::{
    PendingConsume, PendingPeek, PendingSealPort, PendingStartKey, PendingStartStore,
};
use crate::thin_verifier::id_token::VerificationClock;
use crate::thin_verifier::{AcceptedClaims, ClaimValue, ExpectedIssuer, PresentedToken, Rejection};

#[cfg(test)]
mod tests;

/// コールバックの、復号済みの値。重複したパラメータと `error` 応答はここでは扱わない。
///
/// `browser_binding` は、応答の `state` から求めた名前の Cookie の値（ヘッダの解析は利用側）。
/// 同じ名前の Cookie が 2 つ以上あれば `None` を渡す。
pub(crate) struct CallbackParams {
    state: Option<SecretString>,
    /// RFC 9207 の `iss`。秘密値ではないが、未検証の値なので表示しない型で持つ。
    iss: Option<SecretString>,
    code: Option<SecretString>,
    browser_binding: Option<SecretString>,
}

impl CallbackParams {
    pub(crate) fn new(
        state: Option<SecretString>,
        iss: Option<SecretString>,
        code: Option<SecretString>,
        browser_binding: Option<SecretString>,
    ) -> Self {
        Self {
            state,
            iss,
            code,
            browser_binding,
        }
    }
}

impl fmt::Debug for CallbackParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallbackParams(<redacted>)")
    }
}

/// コールバックの拒否の区分。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallbackRejected {
    StateMismatch,
    /// `state` に当たる開始した値が保存に無い。
    StateNotFound,
    /// `state` に当たる開始した値は消費済み。
    StateAlreadyUsed,
    /// 保存の口が失敗した（消費の成否が分からない場合を含む）。
    StateStoreUnavailable,
    /// 保存の口が返した値を復号できないか、形が合わない（改ざん・取り違え・鍵の入れ替えを含む）。
    /// 記録だけの区分で、応答はほかの拒否と同じにする。
    StateValueRejected,
    /// 結び付けの Cookie の値が無い。
    BrowserBindingMissing,
    /// 結び付けの Cookie の値が開始時の値と違う。
    BrowserBindingMismatch,
    /// 開始からの有効時間が過ぎたか、時刻が分からない。
    RequestExpired,
    /// 今の時刻が、開始の時刻より許容幅を越えて前。
    RequestNotYetStarted,
    /// 認可応答の `iss` パラメータが無い。
    IssParamMissing,
    /// 認可応答の `iss` パラメータが開始時の発行者と違う。
    IssParamMismatch,
    CodeMissing,
    /// Provider が交換を拒んだ（`code_verifier` の不一致を含む。原因はここでは区別しない）。
    CodeExchangeRejected,
    CodeExchangeUnavailable,
    IdToken(Rejection),
    NonceMismatch,
    /// ID トークンに `at_hash` が無い。
    AtHashMissing,
    /// ID トークンの `at_hash` がアクセストークンと合わない。
    AtHashMismatch,
}

impl CallbackRejected {
    /// 拒否の理由の記録用の綴り（`OCL-55`。〔提案〕）。
    ///
    /// 記録にだけ使い、応答・画面に出さない。固定の綴り（`a-z`・`_`・`:`）だけを返し、値は足せない。
    /// `code_exchange_rejected` は `code_verifier` の不一致以外でも返る。
    pub(crate) fn record_label(self) -> &'static str {
        match self {
            Self::StateMismatch => "state_mismatch",
            Self::StateNotFound => "state_not_found",
            Self::StateAlreadyUsed => "state_already_used",
            Self::StateStoreUnavailable => "state_store_unavailable",
            Self::StateValueRejected => "state_value_rejected",
            Self::BrowserBindingMissing => "browser_binding_missing",
            Self::BrowserBindingMismatch => "browser_binding_mismatch",
            Self::RequestExpired => "request_expired",
            Self::RequestNotYetStarted => "request_not_yet_started",
            Self::IssParamMissing => "iss_param_missing",
            Self::IssParamMismatch => "iss_param_mismatch",
            Self::CodeMissing => "code_missing",
            Self::CodeExchangeRejected => "code_exchange_rejected",
            Self::CodeExchangeUnavailable => "code_exchange_unavailable",
            // 接頭辞で、認可応答の `iss` パラメータと ID トークンのクレームの不一致を読み分ける。
            Self::IdToken(reason) => reason.id_token_label(),
            Self::NonceMismatch => "nonce_mismatch",
            Self::AtHashMissing => "at_hash_missing",
            Self::AtHashMismatch => "at_hash_mismatch",
        }
    }
}

/// コードの交換の要求。[`PendingAuthorization::complete`] だけが作る。
pub(crate) struct CodeExchangeRequest<'a> {
    token_endpoint: &'a str,
    client_id: &'a str,
    redirect_uri: &'a str,
    code: &'a SecretString,
    code_verifier: &'a CodeVerifier,
}

impl<'a> CodeExchangeRequest<'a> {
    pub(crate) fn token_endpoint(&self) -> &'a str {
        self.token_endpoint
    }

    pub(crate) fn client_id(&self) -> &'a str {
        self.client_id
    }

    pub(crate) fn redirect_uri(&self) -> &'a str {
        self.redirect_uri
    }

    pub(crate) fn code(&self) -> &'a SecretString {
        self.code
    }

    /// 送信の直前だけで呼び、ログ・記録に渡さない。
    pub(crate) fn expose_code_verifier(&self) -> &'a str {
        self.code_verifier.expose()
    }
}

impl fmt::Debug for CodeExchangeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeExchangeRequest(<redacted>)")
    }
}

/// 交換で得たトークン。
pub(crate) struct ExchangedTokens {
    id_token: PresentedToken,
    access_token: SecretString,
}

impl ExchangedTokens {
    pub(crate) fn new(id_token: PresentedToken, access_token: SecretString) -> Self {
        Self {
            id_token,
            access_token,
        }
    }
}

impl fmt::Debug for ExchangedTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExchangedTokens(<redacted>)")
    }
}

/// 交換の失敗。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeExchangeFailed {
    Rejected,
    Unavailable,
}

/// コードの交換の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装の義務（型では保証できない）: `token_endpoint` だけへ POST の本文で送る（URL に載せない）・
/// TLS を検証しリダイレクトを追わない・有限の時間で返す・値を保持も記録もしない。
/// 信頼する CA は設定で渡されたものだけにし、OS の信頼ストアは使わない
/// （`HOST-7` の (1)・`DPOL-46`。どちらもこの口を名指ししていないので、同じ条件を当てる読み）。
// TODO(TASK-685): 本番の実装。クライアント認証は TASK-323。
pub(crate) trait CodeExchangePort {
    fn exchange(
        &self,
        request: CodeExchangeRequest<'_>,
    ) -> impl Future<Output = Result<ExchangedTokens, CodeExchangeFailed>> + Send;
}

/// ID トークンの検証の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装の義務: 期待する `iss`・`aud` に渡された `issuer`・`client_id` を使い、種別は ID トークンに固定する。
/// crate 内の実装は `IdTokenVerifier`。公開の口にするときは外から差し替えられない形にする（`OCL-59`）。
pub(crate) trait IdTokenVerifyPort {
    fn verify_id_token(
        &self,
        id_token: PresentedToken,
        issuer: &ExpectedIssuer,
        client_id: &str,
    ) -> impl Future<Output = Result<AcceptedClaims, Rejection>> + Send;
}

/// コールバックの照合を通った結果。検証部の本番の口と、開始した値の本番の保存が未実装のため、
/// セッションの発行の根拠にしない。
pub(crate) struct PartiallyMatched {
    claims: AcceptedClaims,
    access_token: SecretString,
}

impl PartiallyMatched {
    pub(crate) fn claims(&self) -> &AcceptedClaims {
        &self.claims
    }

    pub(crate) fn access_token(&self) -> &SecretString {
        &self.access_token
    }
}

impl fmt::Debug for PartiallyMatched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PartiallyMatched(<redacted>)")
    }
}

/// コールバックの照合の結果と、応答に付ける Cookie の消去。
#[must_use]
#[derive(Debug)]
pub(crate) struct CallbackOutcome {
    pub(crate) result: Result<PartiallyMatched, CallbackRejected>,
    /// `state` と結び付けの値が一致したときだけ `Some`（消費前の `RequestNotYetStarted` は除く）。
    /// 利用側は成否によらず応答に付ける。
    /// どちらかの欠落・不一致で `None` にするのは、取り違えた照合や別のブラウザで、まだ使える Cookie を
    /// 消さない側に倒すため。残る Cookie は有効時間で消える。
    pub(crate) clear_state_cookie: Option<StateSetCookieValue>,
}

impl CallbackOutcome {
    fn refused(rejected: CallbackRejected, clear: Option<StateSetCookieValue>) -> Self {
        Self {
            result: Err(rejected),
            clear_state_cookie: clear,
        }
    }
}

impl CallbackGuard {
    /// 開始したブラウザか（`OCL-49`）。結び付けの値の欠落も拒む。
    fn check_browser(
        &self,
        presented: Option<&SecretString>,
        sha256: &dyn Sha256Port,
    ) -> Result<(), CallbackRejected> {
        match presented {
            None => Err(CallbackRejected::BrowserBindingMissing),
            Some(value) if self.browser_binding.matches(value, sha256) => Ok(()),
            Some(_) => Err(CallbackRejected::BrowserBindingMismatch),
        }
    }

    /// 期限より前で、開始の時刻より前なら差が許容幅の内（ちょうどを含む）か。時刻が分からなければ期限切れとする。
    /// 許容幅は台ごとの時計のずれのためで、期限には足さない。
    fn check_time(&self, now: Option<i64>) -> Result<(), CallbackRejected> {
        let now = now.ok_or(CallbackRejected::RequestExpired)?;
        // 下限を表せないときは、許容幅を縮めて通さず拒む。
        let earliest = self.started_at.checked_sub(self.clock_tolerance.as_secs());
        if earliest.is_none_or(|earliest| now < earliest) {
            Err(CallbackRejected::RequestNotYetStarted)
        } else if now < self.expires_at {
            Ok(())
        } else {
            Err(CallbackRejected::RequestExpired)
        }
    }
}

/// コールバックを受ける入口。結び付けと時刻を確かめてから、開始した値を 1 回だけ消費して照合する。
///
/// - `settings` は開始に使ったもの。発行者か `client_id` が違うと復号できず、拒否になる。
/// - 消費の前の復号の失敗は、保存を変えず Cookie も消さない（結び付けを確かめられないため）。
/// - 照合に使うのは、消費して得た値を復号したもの。`peek` の値は、消費の前の確かめにだけ使う。
/// - 期限は復号した中の値で判定する。保存の側の期限が延びていても、受ける時間は延びない。
/// - 結び付けの不一致と、許容幅を越えて開始より前の拒否では、保存を変えない。期限切れは消費してから拒む。
/// - 交換と ID トークンの検証は、期限内の消費に成功するまで呼ばない。
/// - 消費の後の失敗でも値は戻さない（開始からやり直す）。
pub(crate) async fn complete_callback<
    S: PendingStartStore,
    C: PendingSealPort,
    E: CodeExchangePort,
    V: IdTokenVerifyPort,
>(
    settings: &AuthorizationSettings,
    storage: PendingStorage<'_, S, C>,
    params: CallbackParams,
    sha256: &(dyn Sha256Port + Sync),
    clock: &(dyn VerificationClock + Sync),
    exchange: &E,
    verifier: &V,
) -> CallbackOutcome {
    use CallbackRejected as R;
    let Some(presented) = params.state.as_ref() else {
        return CallbackOutcome::refused(R::StateMismatch, None);
    };
    let key = PendingStartKey::derive(presented, sha256);
    let context = settings.pending_context(&key);
    let peeked = match storage.store.peek(&key).await {
        Ok(PendingPeek::Pending(sealed)) => sealed,
        Ok(PendingPeek::Consumed) => {
            return CallbackOutcome::refused(R::StateAlreadyUsed, None);
        }
        Ok(PendingPeek::NotFound) => return CallbackOutcome::refused(R::StateNotFound, None),
        Err(_) => return CallbackOutcome::refused(R::StateStoreUnavailable, None),
    };
    let Some(guard) = PendingAuthorization::open(storage.cipher, &context, &peeked, settings)
        .map(|pending| pending.guard)
    else {
        return CallbackOutcome::refused(R::StateValueRejected, None);
    };
    // 結び付けが合わない要求は消費しない。`state` を知る第三者が本人の要求を使えなくするのを防ぐ。
    if let Err(rejected) = guard.check_browser(params.browser_binding.as_ref(), sha256) {
        return CallbackOutcome::refused(rejected, None);
    }
    // 保存で見つかった `state` なので、提示の値から開始時の Cookie の名前を求める。
    let clear = StateSetCookieValue::clear(
        &StateCookieName::derive(presented, sha256),
        settings.state_cookie_same_site,
    );
    let now = clock.unix_seconds();
    let in_time = guard.check_time(now);
    if in_time == Err(R::RequestNotYetStarted) {
        // 開始前は時計が追い付けば通るので、未消費の行と対の Cookie を残す。
        return CallbackOutcome::refused(R::RequestNotYetStarted, None);
    }
    // 一度だけの使用はここで決まる。期限切れでも消費し、時計の遅れた別の台で後から成立させない。
    let consumed = storage
        .store
        .consume_once(&key, now.unwrap_or(i64::MAX))
        .await;
    if let Err(rejected) = in_time {
        return CallbackOutcome::refused(rejected, Some(clear));
    }
    match consumed {
        Ok(PendingConsume::Consumed(sealed)) => {
            match PendingAuthorization::open(storage.cipher, &context, &sealed, settings) {
                Some(pending) => {
                    pending
                        .complete(params, sha256, clock, exchange, verifier)
                        .await
                }
                None => CallbackOutcome::refused(R::StateValueRejected, Some(clear)),
            }
        }
        Ok(PendingConsume::Expired) => CallbackOutcome::refused(R::RequestExpired, Some(clear)),
        Ok(PendingConsume::AlreadyConsumed) => {
            CallbackOutcome::refused(R::StateAlreadyUsed, Some(clear))
        }
        Ok(PendingConsume::NotFound) => CallbackOutcome::refused(R::StateNotFound, Some(clear)),
        Err(_) => CallbackOutcome::refused(R::StateStoreUnavailable, Some(clear)),
    }
}

impl PendingAuthorization {
    /// コールバックを照合する。成否によらず `self` を消費する。
    /// `state`・結び付けの値・期限・`iss` の順に見て、合わなければ交換も ID トークンの検証も呼ばない。
    /// 結び付けの値・`iss`・`at_hash` は欠落も拒否し、時刻が分からなければ期限切れとする。
    /// 消去値の有無は [`CallbackOutcome::clear_state_cookie`]。
    async fn complete<E: CodeExchangePort, V: IdTokenVerifyPort>(
        self,
        params: CallbackParams,
        sha256: &(dyn Sha256Port + Sync),
        clock: &(dyn VerificationClock + Sync),
        exchange: &E,
        verifier: &V,
    ) -> CallbackOutcome {
        let state_matches = params
            .state
            .is_some_and(|presented| self.state.matches(&presented, sha256));
        if !state_matches {
            // 取り違えた照合で、まだ使える Cookie を消さない側に倒す。残る Cookie は有効時間で消える。
            return CallbackOutcome::refused(CallbackRejected::StateMismatch, None);
        }
        // `state` で引いた値では `state` は必ず一致するので、開始したブラウザかをここで比べる（OCL-49）。
        if let Err(rejected) = self
            .guard
            .check_browser(params.browser_binding.as_ref(), sha256)
        {
            return CallbackOutcome::refused(rejected, None);
        }
        // 名前は提示された値でなく開始時の `state` から求める。
        let clear = StateSetCookieValue::clear(
            &self.state.cookie_name(sha256),
            self.guard.state_cookie_same_site,
        );
        let result = match self.guard.check_time(clock.unix_seconds()) {
            Ok(()) => {
                self.complete_matched(params.iss, params.code, sha256, exchange, verifier)
                    .await
            }
            Err(rejected) => Err(rejected),
        };
        CallbackOutcome {
            result,
            clear_state_cookie: Some(clear),
        }
    }

    /// `state`・結び付けの値・期限を確かめた後の照合。[`Self::complete`] だけが呼ぶ。
    async fn complete_matched<E: CodeExchangePort, V: IdTokenVerifyPort>(
        self,
        iss: Option<SecretString>,
        code: Option<SecretString>,
        sha256: &(dyn Sha256Port + Sync),
        exchange: &E,
        verifier: &V,
    ) -> Result<PartiallyMatched, CallbackRejected> {
        // RFC 9207: コードと `code_verifier` を送る前に、応答の発行者を完全一致で確かめる。
        let iss = iss.ok_or(CallbackRejected::IssParamMissing)?;
        if iss.expose() != self.issuer.as_str() {
            return Err(CallbackRejected::IssParamMismatch);
        }
        let code = code
            .filter(|code| !code.expose().is_empty())
            .ok_or(CallbackRejected::CodeMissing)?;
        let request = CodeExchangeRequest {
            token_endpoint: &self.token_endpoint,
            client_id: &self.client_id,
            redirect_uri: &self.redirect_uri,
            code: &code,
            code_verifier: &self.code_verifier,
        };
        let tokens = exchange.exchange(request).await.map_err(|e| match e {
            CodeExchangeFailed::Rejected => CallbackRejected::CodeExchangeRejected,
            CodeExchangeFailed::Unavailable => CallbackRejected::CodeExchangeUnavailable,
        })?;
        let claims = verifier
            .verify_id_token(tokens.id_token, &self.issuer, &self.client_id)
            .await
            .map_err(CallbackRejected::IdToken)?;
        let nonce_matches = match claims.claims().get("nonce") {
            Some(ClaimValue::Str(presented)) => self.nonce.matches(presented, sha256),
            _ => false,
        };
        if !nonce_matches {
            return Err(CallbackRejected::NonceMismatch);
        }
        let expected = at_hash(&tokens.access_token, sha256);
        match claims.claims().get("at_hash") {
            None => return Err(CallbackRejected::AtHashMissing),
            Some(ClaimValue::Str(presented)) if presented.expose() == expected => {}
            Some(_) => return Err(CallbackRejected::AtHashMismatch),
        }
        Ok(PartiallyMatched {
            claims,
            access_token: tokens.access_token,
        })
    }
}
