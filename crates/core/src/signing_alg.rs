//! 署名方式（ES256 既定・RS256 互換）の型と、登録の指定からの選択。
//!
//! 役割: ID トークン・アクセストークン・Logout Token の署名に使う方式を 2 値だけで表し、
//! 登録の指定（指定なしを含む）から使う方式を決める規則を 1 か所に置く
//! （SIGN-1・SIGN-2・SIGN-8・OCL-14。`D-2026-10-15-27`）。
//! 呼び出し元は後続の署名・検証の部品（TASK-347 の 2/8 以降）と、登録の検証（TASK-303）である。
//!
//! 範囲外: 署名・検証の処理、鍵の種類との対応（crate 内の `jws_issue` の `IssueKeys`・`issue_for_client`。TASK-347 の 5/8）。
//! 登録の署名方式の欄（`id_token_alg`）の型・検証・ヘッダへの反映は TASK-303 の範囲で、
//! 登録の文字列からの変換と不正値の拒否（OCL-14・OCL-15。`TODO(TASK-303)`）もそこに含む。
//! 許可する方式をヘッダ・JWKS・discovery の文字列から導かないため（SIGN-6）、
//! `FromStr`・`TryFrom<&str>`・serde の `Deserialize` は実装しない。
//!
//! ステータス: 根拠の行は確定のものと検討中のものを含む。この型があることは
//! SIGN-1・SIGN-2・SIGN-8 を満たしたことを意味しない（ACPT-7）。置き場と名前は提案で、人の確認待ち。
//!
//! ```
//! use fandhe_auth_core::signing_alg::SigningAlg;
//!
//! assert_eq!(SigningAlg::for_registration(None), SigningAlg::Es256);
//! assert_eq!(SigningAlg::for_registration(Some(SigningAlg::Rs256)), SigningAlg::Rs256);
//! // wildcard の無い match で、列挙子が 2 つだけであることを固定する。
//! let name = match SigningAlg::DEFAULT {
//!     SigningAlg::Es256 => "ES256",
//!     SigningAlg::Rs256 => "RS256",
//! };
//! assert_eq!(name, "ES256");
//! ```

/// 出す署名方式。ES256 と RS256 の 2 つだけ（SIGN-8）。
///
/// `#[non_exhaustive]` を付けない（LIB-22）。出す方式を 2 つに限るのは SIGN-8 の要求であり、
/// 方式を足す変更（例: SIGN-53 の EdDSA）は、組込み先の `match` のビルドを壊す破壊的変更として
/// 気づかれるべきだからである〔提案〕。
/// `Default` は実装しない。「指定なしは ES256」の規則を [`SigningAlg::for_registration`] と
/// [`SigningAlg::DEFAULT`] の 1 か所に置くためである〔提案。spec に定め無し〕。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningAlg {
    /// ES256。指定なしのときの既定（SIGN-1）。
    Es256,
    /// RS256。互換用（SIGN-2）。
    Rs256,
}

impl SigningAlg {
    /// 指定なしのときの方式（SIGN-1・OCL-14。`D-2026-10-15-27`）。
    pub const DEFAULT: SigningAlg = SigningAlg::Es256;

    /// 出す方式の全集合。この 2 つだけ（SIGN-8）。
    pub const ALL: [SigningAlg; 2] = [SigningAlg::Es256, SigningAlg::Rs256];

    /// 登録の指定から使う方式を選ぶ。`None`（指定なし）は ES256、`Some(x)` は `x`（SIGN-1・SIGN-2）。
    #[must_use]
    pub const fn for_registration(registered: Option<SigningAlg>) -> SigningAlg {
        match registered {
            Some(alg) => alg,
            None => Self::DEFAULT,
        }
    }

    /// JWS のヘッダ・JWKS の `alg` に出す名前（大文字の完全な綴り。SIGN-1・SIGN-2・SIGN-8）。
    #[must_use]
    pub const fn header_name(self) -> &'static str {
        match self {
            SigningAlg::Es256 => "ES256",
            SigningAlg::Rs256 => "RS256",
        }
    }
}
