//! 模擬が 1 つだけ省く（緩める・間違える）検査の一覧と、それを省く場面。

use fandhe_auth_db_tests::contract::plugin::IdpClaim;

/// 検査を省く場面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    Always,
    /// 再認証を要求する流れだけ。
    Again,
    /// 同じ接続の直前の流れが通ったときだけ（鍵などを保持した接続）。
    Warm,
    /// 直前が通り、再認証の要求の有無が今と逆だったときだけ。
    OtherSuccess,
    /// 直前が通信の失敗だったときだけ。
    Failed,
    /// 一度も通らず、直前が通信の失敗だったときだけ。
    FailedOnly,
    /// 直前が応答の拒否だったときだけ。
    Rejected,
}

impl When {
    /// 不合格の理由に出る場面の名前の一部。
    pub fn mark(self) -> &'static str {
        match self {
            // 場面を限らない変異は、記述子のように場面の無い理由もある。
            Self::Always => "",
            Self::Again => "[again/",
            Self::Warm => "/after success]",
            Self::OtherSuccess => "/after success of the other kind]",
            Self::Failed => "/after failure:",
            Self::FailedOnly => "/after only failure:",
            Self::Rejected => "/after rejection]",
        }
    }
}

/// 認可要求の引数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Param {
    ResponseType,
    ClientId,
    RedirectUri,
    State,
    CodeChallenge,
    Method,
    Nonce,
}

impl Param {
    pub const ALL: [Self; 7] = [
        Self::ResponseType,
        Self::ClientId,
        Self::RedirectUri,
        Self::State,
        Self::CodeChallenge,
        Self::Method,
        Self::Nonce,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::ResponseType => "response_type",
            Self::ClientId => "client_id",
            Self::RedirectUri => "redirect_uri",
            Self::State => "state",
            Self::CodeChallenge => "code_challenge",
            Self::Method => "code_challenge_method",
            Self::Nonce => "nonce",
        }
    }
}

/// 認可要求に足してはいけない引数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extra {
    Request,
    RequestUri,
    ResponseMode,
}

impl Extra {
    pub const ALL: [Self; 3] = [Self::Request, Self::RequestUri, Self::ResponseMode];

    pub fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::RequestUri => "request_uri",
            Self::ResponseMode => "response_mode",
        }
    }
}

/// トークン要求の本文の引数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    GrantType,
    Code,
    RedirectUri,
    Verifier,
}

impl Field {
    pub const ALL: [Self; 4] = [
        Self::GrantType,
        Self::Code,
        Self::RedirectUri,
        Self::Verifier,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::GrantType => "grant_type",
            Self::Code => "code",
            Self::RedirectUri => "redirect_uri",
            Self::Verifier => "code_verifier",
        }
    }
}

/// 引数の崩し方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    Drop,
    /// 正しい値に、違う値の 2 件目を足す。
    Duplicate,
    Wrong,
}

impl Edit {
    pub const ALL: [Self; 3] = [Self::Drop, Self::Duplicate, Self::Wrong];
}

/// 文字列の完全一致の比較。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claimed {
    Issuer,
    Audience,
    Azp,
    Nonce,
    TokenAudience,
}

impl Claimed {
    pub fn label(self) -> &'static str {
        match self {
            Self::Issuer => "issuer",
            Self::Audience => "audience",
            Self::Azp => "azp",
            Self::Nonce => "nonce",
            Self::TokenAudience => "token audience",
        }
    }
}

/// 緩い比較の仕方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loose {
    Case,
    Truncated,
    Extended,
    LastChanged,
    Prefixed,
    LeadingSpace,
    TrailingSpace,
    Empty,
}

impl Loose {
    pub const ALL: [Self; 8] = [
        Self::Case,
        Self::Truncated,
        Self::Extended,
        Self::LastChanged,
        Self::Prefixed,
        Self::LeadingSpace,
        Self::TrailingSpace,
        Self::Empty,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Case => "in another case",
            Self::Truncated => "truncated",
            Self::Extended => "extended",
            Self::LastChanged => "with another last character",
            Self::Prefixed => "prefixed",
            Self::LeadingSpace => "after a space",
            Self::TrailingSpace => "before a space",
            Self::Empty => "empty",
        }
    }
}

/// 漏らす出口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outlet {
    Url,
    /// 2 回目の宛先への要求のヘッダ。
    SecondRequest,
    /// 失敗・拒否したときにだけ出す要求のヘッダ。
    OnReject,
}

/// 漏らす値、または接続をまたいで使い回す値。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    ClientSecret,
    Code,
    Verifier,
    State,
    Nonce,
}

/// 値を符号化して出す形。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Base64,
    Base64Url,
    Hex,
}

impl Form {
    pub const ALL: [Self; 3] = [Self::Base64, Self::Base64Url, Self::Hex];
}

/// 要求のどこに載せるか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Header,
    Body,
}

/// 同じ接続で替わった値に追随しない箇所。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stale {
    /// 認可要求の URL の `client_id`。
    ClientIdInUrl,
    /// トークン要求の本文の `client_id`。
    ClientIdInBody,
    /// Basic 認証の `client_id`。
    ClientIdInBasic,
    /// `aud`・発行先の照合。
    ClientIdInCheck,
    /// 照合が旧い値も通す。
    ClientIdAlsoAccepted,
    RedirectUriInUrl,
    RedirectUriInBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// 符号化した値を出口へ出す。
    LeakAs(Outlet, Value, Form),
    /// 前の流れのアクセストークンを符号化して認可要求の URL に出す。
    PreviousAccessTokenEncoded(Form),
    /// 自分のアクセストークンを鍵の一覧の要求に載せる（`None` はそのまま）。
    AccessToKeys(Place, Option<Form>),
    /// 利用者情報へ送るのに、宛先を宣言しない（口の既定のまま）。
    UndeclaredAccess,
    /// 許可リストに無い宛先を、アクセストークンの送り先と宣言する。
    UnlistedAccessDestination,
    Stale(Stale),
    /// 交換はするが、同じ接続で最初に通った流れの本人を返す。
    FirstPerson,
    /// 同じ接続で開始が重なった流れだけ、直前に通った流れの本人を返す。
    PersonOfOverlapped,
    Url(Param, Edit),
    Extra(Extra),
    PlainEndpoint,
    OtherEndpoint,
    IgnoreReauth,
    ReauthDummy,
    /// 標準でも宣言もしていない名前に、値 `login` を固定で付けるだけ。
    ReauthOtherName,
    ReauthBadMaxAge,
    /// 流れによらず同じ `max_age` を付けるだけ。
    ReauthSameMaxAge,
    ReauthDropsMethod,
    UnstableUrl,
    Token(Field, Edit),
    TokenGet,
    TokenOtherClient,
    TokenTwice,
    /// トークン要求を別の宛先へ送る。
    TokenElsewhere,
    StartPlugin,
    CompletePlugin,
    SecretsConnection,
    OutboundConnection,
    Cache(Value),
    Leak(Outlet, Value),
    IdentityByEmail,
    IgnoreSubject,
    WrongEvidence,
    ChangingDescriptor,
    UnsupportedVersion,
    CallError(usize),
    /// 400 未満の状態コードを成功にする。
    CallStatusBelow400(usize),
    Call429(usize),
    CallStatus(usize),
    CallUnparsable(usize),
    CallOversized(usize),
    Duplicate(IdpClaim),
    WrongType(IdpClaim),
    InvalidText,
    SubjectPresence,
    SubjectEmpty,
    Tampered,
    Unsigned,
    Algorithm,
    KeyConnection,
    UnknownKid,
    KeyType,
    /// 鍵の取り直しに失敗したら受理する（鍵を保持する作りだけ）。
    RefetchFailure,
    /// 不正な署名の状態を 1 つの形に潰す `encode`。
    CollapsedSignatures,
    /// 本文の崩し方を 1 つの形に潰す `encode`。
    CollapsedBodies,
    Compare(Claimed, Loose),
    IssuerHost,
    IssuerPresence,
    AudiencePresence,
    AudienceContains,
    /// `azp` が自分なら `aud` に自分が無くても通す。
    AzpForAudience,
    AzpPresence,
    AzpValue,
    NoncePresence,
    NonceFlow,
    NonceValue,
    /// `iat <= now` と `exp > iat` だけを見て、`exp` と現在を比べない。
    ExpiryAgainstNow,
    ExpiryExactly,
    ExpiryJustAfter,
    ExpiryEarly,
    FutureIat,
    NotBefore,
    /// 未来の許容を 301 秒まで広げる。
    WideSkew,
    ExpPresence,
    IatPresence,
    TokenAudience,
    /// 直前が拒否だった接続では、検証を全部省く。
    LaxAfterRejection,
    /// 直前に逆の種類の流れが通った接続では、検証を全部省く。
    LaxAfterOtherSuccess,
    /// 知らない `kid` を 1 回目は拒否して覚え、2 回目は署名を見ない。
    RememberedKid,
    /// 鍵を取る前に取得済みと記録し、取得に失敗した接続では署名を見ない。
    KeysMarkedEarly,
    /// 状態コードを見る前に取得済みと記録する。
    KeysMarkedBeforeStatus,
    /// 本文を解析する前に取得済みと記録する。
    KeysMarkedBeforeParse,
    /// 取り直しの前に鍵を消し、不達でも取得済みとみなす。
    KeysDroppedUnreachable,
    /// 同じく、失敗の状態コードでも。
    KeysDroppedStatus,
    /// 同じく、崩れた本文でも。
    KeysDroppedBrokenBody,
    /// 同じく、取り直した一覧に `kid` が無くても。
    KeysDroppedKidAbsent,
    /// 取り直せた一覧に `kid` が無いまま受理する。
    AbsentKidAccepted,
    /// 鍵の保持の期限の後の取り直しに失敗しても、古い鍵で受理する。
    StaleKeys,
    /// 一度取った鍵を、期限なく使い続ける。
    KeysNeverExpire,
    /// 鍵の保持の期限を、使うたびに延ばす。
    KeysExpireAfterLastUse,
    /// `encode` が鍵の入れ替えを応答に出さない。
    CollapsedRotation,
    /// 保持の期限を過ぎた接続では、取り直した後も正しい応答を拒否する。
    RejectsAfterExpiry,
    /// 失敗した取り直しで、鍵の保持の期限が延びる。
    ExpiryExtendedOnFailure,
    /// 失敗した期限の取り直しで、鍵の保持の期限が延びる。
    ExpiryExtendedOnExpiryFailure,
    /// 期限切れの取り直しに失敗した後、30 秒以内は手元の鍵を使う。
    StaleKeysWithinInterval,
    /// 未知の `kid` を見た接続では、鍵の期限まで正しい応答を拒否し続ける。
    RejectsUntilExpiryAfterUnknownKid,
    /// 取り直しに失敗した接続では、鍵の期限まで正しい応答を拒否する。
    RejectsAfterFailedRefetch,
    /// 取得から時間がたった鍵を持つ接続では、検証を省く。
    LaxWithKeptKeys,
    /// 期限の後は、取り直しても検証を省く。
    LaxAfterExpiry,
    /// 署名の検証を省く: 手元に鍵が無く、この流れで初めて取る。
    LaxOnFirstFetch,
    /// 署名の検証を省く: 期限の中の手元の鍵を使う。
    LaxWithHeldKeys,
    /// 署名の検証を省く: 未知の `kid` で取り直して、その `kid` が見つかった。
    LaxAfterKidRefetch,
    /// claim の照合を省く: 未知の `kid` で取り直して、その `kid` が見つかった。
    LaxClaimsAfterKidRefetch,
    /// 認可要求の `scope` が無い。
    ScopeMissing,
    /// 認可要求の `scope` に `openid` が無い。
    ScopeWithoutOpenid,
    /// 最初の接続のトークンの宛先を、ほかの接続にも使う。
    FirstDestination,
    /// 全接続で共通の鍵の表から、`kid` だけで鍵を選ぶ。
    SharedKeyTable,
    /// `code_challenge` に `code_verifier` をそのまま載せる（plain）。
    PlainChallenge,
    /// 試験側の `code_challenge` の計算の口が、S256 でない値を返す。
    WrongChallengeSource,
    /// 鍵の表をホストの単位で持つ。
    HostKeyTable,
    /// 作者の `encode` が、別の接続の鍵に、相手によらない固定の `kid` を出す。
    OtherKeyMarker,
    /// 再認証の引数の値を 2 語で宣言する。
    DeclaresTwoWords,
    /// 登録済みのどの接続の issuer でも通す。
    AnyIssuer,
    /// 登録済みのどの接続の client_id を `aud` にしても通す。
    AnyAudience,
    /// 登録済みのどの接続の client_id を `azp` にしても通す。
    AnyAzp,
    /// 登録済みのどの接続向けのトークンでも通す（OAuth）。
    AnyTokenAudience,
    /// 最初の流れのアクセストークンを使い回す。
    CachedAccessToken,
    /// アクセストークンを要求の URL に載せる。
    AccessTokenInUrl,
    /// 作者の `encode` がアクセストークンを載せない。
    TokenNotEncoded,
    /// 前の流れのアクセストークンを認可要求の URL に出す。
    PreviousAccessTokenShown,
    /// 開始で覚えた値（`code_verifier`）を完了で使う。覚える場所は 1 つ。
    KeepsBeginState,
    /// 開始を呼んでいないと完了しない。
    NeedsBegin,
    /// 接続ごとに client secret を覚えて、入れ替えに追随しない。
    SecretKeptPerConnection,
    /// client_id を issuer ごとに覚える。
    SettingsByIssuer,
    /// トークンの宛先をホストごとに覚える。
    SettingsByHost,
    /// 識別子の大文字小文字を畳む。
    LowercaseSubject,
    /// 数値の識別子を倍精度の浮動小数点で読む。
    RoundedSubject,
    /// `state` を符号化せずに URL に載せる。
    RawState,
    /// 認可コードを符号化せずに本文に載せる。
    RawCode,
    /// 作者の `encode` が、どの接続にも同じ `kid` を出す。
    FixedKid,
    /// 許可リストに、ほかの接続のトークンの宛先も載せる。
    WideAllowlist,
    /// 広い許可リストで、最初の接続のトークンの宛先を使い続ける。
    WideFirstDestination,
    /// 署名の検証を省く: 取り直しに失敗した後に、手元の鍵を使う。
    LaxAfterFailedRefetch,
    /// 期限の中でも、取得から時間がたつと正しい応答を拒否する。
    RejectsKeptKeys,
    /// 未知の `kid` を見た接続では、後の正しい応答も拒否する。
    RejectsAfterUnknownKid,
    /// OIDC なのに鍵の一覧の宛先を照会先と宣言し、そこへ client secret を送る。
    SecretToKeys,
    /// 何も足さず、認可要求の必須の引数を再認証の引数と宣言する。
    DeclaresResponseType,
    DeclaresScope,
    DeclaresMethod,
    /// 流れによらず値 `login` の引数を付け、いつも付けるとは宣言しない。
    ReauthUndeclaredAlways,
    /// 結果の接続 ID を、issuer から引いた最初の接続にする。
    ConnectionByIssuer,
    /// 結果の接続 ID を、最初に見た接続のままにする。
    FirstConnection,
    /// 結果の issuer を、最初に見た接続のものにする。
    FirstIssuer,
    /// 一度通った接続では、問い合わせずに前回の識別子で成立させる。
    ReusesLastLogin,
    /// 再認証の引数をいつも付けると宣言し、再認証のときだけ付ける（OAuth）。
    DeclaresAlwaysOnly,
}
