//! 実行時に生成した秘密値の登録簿（TASK-500 2/6。AAUD-30）。
//!
//! 役割: 試験が実行時に作った秘密値を種類・段つきで集め、走査（#1390）の針の元にする。値は 16 進にして
//! `SecretString` で持ち（SECR-15・SECR-31）、新しい秘密値の型を作らない。
//!
//! 契約: 追加だけで、上書き・削除の口を持たない（鍵の上書きで走査から外れた PoC の欠けを繰り返さない）。
//! 空の値は拒否し、短い値は黙って落とさず登録する（検査不能として数えるのは走査側）。誤り・`Debug` に
//! 値・長さ・パスを載せない（SECR-11・SECR-23）。ファイルへの書き出しは Unix 限定（`file`）。
//! 検査を外す引数・環境変数は持たない（DPOL-30〜32）。名前・形式は仮置きで、人が確認する。

use std::fmt;

use fandhe_auth_secret::SecretString;

#[cfg(unix)]
mod file;
#[cfg(unix)]
mod read;
#[cfg(unix)]
pub use file::RegistryFile;

/// 登録簿の形式の識別子（仮置き。形式を変えたら末尾の版を上げる）。
pub const REGISTRY_FORMAT: &str = "fandhe-auth-scan-registry/1";

/// 段の名前の最大長。
pub const STAGE_MAX_LEN: usize = 32;

/// 秘密値の種類（`secret-handling.md` の「秘密値とは」の列挙に対応）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistryKind {
    SessionValue,
    RefreshToken,
    AuthorizationCode,
    DeviceCode,
    UserCode,
    InvitationToken,
    ConfirmationCode,
    RecoveryCode,
    ClientSecret,
    ClientPrivateKey,
    /// 署名鍵の PKCS#8 の全文。
    SigningKeyPkcs8,
    /// 署名鍵の秘密のスカラー。全文とは別に登録する。
    SigningKeyScalar,
    Kek,
    HmacKey,
    DbPassword,
    ServiceSharedValue,
    SyntheticPasskeyKey,
    /// 〔提案〕
    AccessToken,
    /// 〔提案〕PoC の登録簿の欠けに当たる。
    ClientAssertion,
}

impl RegistryKind {
    /// 全種類。
    pub const ALL: [RegistryKind; 19] = [
        Self::SessionValue,
        Self::RefreshToken,
        Self::AuthorizationCode,
        Self::DeviceCode,
        Self::UserCode,
        Self::InvitationToken,
        Self::ConfirmationCode,
        Self::RecoveryCode,
        Self::ClientSecret,
        Self::ClientPrivateKey,
        Self::SigningKeyPkcs8,
        Self::SigningKeyScalar,
        Self::Kek,
        Self::HmacKey,
        Self::DbPassword,
        Self::ServiceSharedValue,
        Self::SyntheticPasskeyKey,
        Self::AccessToken,
        Self::ClientAssertion,
    ];

    /// `label` の逆引き。未知の語は `None`。
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.label() == s)
    }

    /// 書き出しに使う固定の ASCII の語。
    pub fn label(self) -> &'static str {
        match self {
            Self::SessionValue => "session-value",
            Self::RefreshToken => "refresh-token",
            Self::AuthorizationCode => "authorization-code",
            Self::DeviceCode => "device-code",
            Self::UserCode => "user-code",
            Self::InvitationToken => "invitation-token",
            Self::ConfirmationCode => "confirmation-code",
            Self::RecoveryCode => "recovery-code",
            Self::ClientSecret => "client-secret",
            Self::ClientPrivateKey => "client-private-key",
            Self::SigningKeyPkcs8 => "signing-key-pkcs8",
            Self::SigningKeyScalar => "signing-key-scalar",
            Self::Kek => "kek",
            Self::HmacKey => "hmac-key",
            Self::DbPassword => "db-password",
            Self::ServiceSharedValue => "service-shared-value",
            Self::SyntheticPasskeyKey => "synthetic-passkey-key",
            Self::AccessToken => "access-token",
            Self::ClientAssertion => "client-assertion",
        }
    }
}

/// 誤りの種類。値・長さ・パス・`io::Error` の文言を載せない（SECR-11・SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// 空の値。
    EmptyValue,
    /// 段の名前が `[a-z0-9-]`・1〜32 文字を満たさない。
    InvalidStage,
    /// 登録が 0 件。
    EmptyRegistry,
    /// 置き場が絶対パスでない。
    PlacementNotAbsolute,
    /// 置き場が無い・ディレクトリでない・解決できない。
    PlacementUnavailable,
    /// 置き場がリポジトリ・作業ツリー・target の中。
    PlacementInRepository,
    /// 面の指定が 0 件。
    NoSurface,
    /// 面が解決できない。
    SurfaceUnavailable,
    /// 置き場が面と同じか、その中。
    PlacementInSurface,
    /// ディレクトリ・ファイルを作れない。
    CreateFailed,
    /// 作ったものの権限が期待と違う。
    ModeMismatch,
    /// 書き込みに失敗した。
    WriteFailed,
    /// 後片付けに失敗した。
    CleanupFailed,
    /// 置き場の親を、ほかの利用者が書き込めて sticky も無い（AAUD-30）。
    PlacementWritableByOthers,
    /// 登録簿のファイルを開けない・通常のファイルでない・読めない。
    ReadFailed,
    /// 形式の識別子が違う。
    UnknownFormat,
    /// 件数の行が無い・件数が合わない・末尾が欠けている。
    Truncated,
    /// 行の形・種類・段・16 進が不正。
    MalformedEntry,
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyValue => "scan registry error: empty value",
            Self::InvalidStage => "scan registry error: invalid stage label",
            Self::EmptyRegistry => "scan registry error: registry is empty",
            Self::PlacementNotAbsolute => "scan registry error: placement is not absolute",
            Self::PlacementUnavailable => "scan registry error: placement is unavailable",
            Self::PlacementInRepository => "scan registry error: placement is inside a repository",
            Self::NoSurface => "scan registry error: no surface given",
            Self::SurfaceUnavailable => "scan registry error: surface is unavailable",
            Self::PlacementInSurface => "scan registry error: placement is inside a surface",
            Self::CreateFailed => "scan registry error: create failed",
            Self::ModeMismatch => "scan registry error: unexpected permissions",
            Self::WriteFailed => "scan registry error: write failed",
            Self::CleanupFailed => "scan registry error: cleanup failed",
            Self::PlacementWritableByOthers => {
                "scan registry error: placement is writable by others"
            }
            Self::ReadFailed => "scan registry error: read failed",
            Self::UnknownFormat => "scan registry error: unknown format",
            Self::Truncated => "scan registry error: truncated registry",
            Self::MalformedEntry => "scan registry error: malformed entry",
        })
    }
}

impl std::error::Error for RegistryError {}

/// 段（試験の区切り）の名前。行に入るので `[a-z0-9-]`・1〜32 文字だけを受ける。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StageLabel(String);

impl StageLabel {
    /// 検査して作る。改行・タブ・`/`・大文字・空は拒否する。
    pub fn new(s: &str) -> Result<Self, RegistryError> {
        let ok = !s.is_empty()
            && s.len() <= STAGE_MAX_LEN
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(RegistryError::InvalidStage)
        }
    }

    /// 書き出しに使う文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 登録簿の 1 件。値は 16 進の `SecretString`。`Debug` は種類・段だけ。
pub struct RegistryEntry {
    kind: RegistryKind,
    stage: StageLabel,
    hex: SecretString,
}

impl RegistryEntry {
    /// 種類。
    pub fn kind(&self) -> RegistryKind {
        self.kind
    }

    /// 段。
    pub fn stage(&self) -> &StageLabel {
        &self.stage
    }

    /// 16 進の値。
    pub fn hex_value(&self) -> &SecretString {
        &self.hex
    }
}

impl fmt::Debug for RegistryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryEntry")
            .field("kind", &self.kind)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

/// 秘密値の登録簿。追加だけで、上書き・削除の口を持たない。`Debug` は件数だけ。
#[derive(Default)]
pub struct ValueRegistry {
    entries: Vec<RegistryEntry>,
}

impl fmt::Debug for ValueRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValueRegistry")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// バイト列を小文字の 16 進にする。暗号の処理ではない（DPOL-47）。
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

impl ValueRegistry {
    /// 空の登録簿。
    pub fn new() -> Self {
        Self::default()
    }

    /// バイト列の値を登録する。同じ種類・段でも別の 1 件として残す。空は拒否する。
    pub fn record_bytes(
        &mut self,
        kind: RegistryKind,
        stage: &StageLabel,
        bytes: &[u8],
    ) -> Result<(), RegistryError> {
        if bytes.is_empty() {
            return Err(RegistryError::EmptyValue);
        }
        self.entries.push(RegistryEntry {
            kind,
            stage: stage.clone(),
            hex: SecretString::new(to_hex(bytes)),
        });
        Ok(())
    }

    /// 秘密値の型の値を登録する（呼び出し元に取り出しを書かせない）。
    pub fn record_value(
        &mut self,
        kind: RegistryKind,
        stage: &StageLabel,
        value: &SecretString,
    ) -> Result<(), RegistryError> {
        self.record_bytes(kind, stage, value.expose().as_bytes())
    }

    /// 登録の件数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 登録が 0 件か。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 段ごとの件数。
    pub fn count_in_stage(&self, stage: &StageLabel) -> usize {
        self.entries.iter().filter(|e| &e.stage == stage).count()
    }

    /// 登録の並び（走査が使う）。
    pub fn entries(&self) -> &[RegistryEntry] {
        &self.entries
    }
}
