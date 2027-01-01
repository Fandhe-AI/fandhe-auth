//! 鍵の語に当たる口の固定の表（`key_port_scan` の部品）。区分は `docs/records/task-509-secret-store.md` の 4 章に合わせる。
//!
//! 合成の試行の passkey の鍵（`SECR-9`。記録の K7）を読む・作る・使う行は無い。行を足す・変えるときは、
//! その口で何の鍵がどこへ出るかを PR に書く。区分は案で人の確認待ち。

/// （ファイル・trait の名前・整列したメソッド名）。
pub const TABLE: [(&str, &str, &[&str]); 20] = [
    // 計算を頼む。鍵の材料は口の実装の中にある。
    (
        "core/src/access_claims/sid.rs",
        "SidMacPort",
        &["mac_sha256"],
    ),
    (
        "core/src/access_claims/sub.rs",
        "SubMacPort",
        &["mac_sha256"],
    ),
    (
        "core/src/low_entropy_hmac.rs",
        "LowEntropyMacPort",
        &["mac_sha256"],
    ),
    ("core/src/es256_sign.rs", "Es256SignPort", &["sign_es256"]),
    (
        "core/src/rs256_sign.rs",
        "Rs256SignPort",
        &["public_modulus", "sign_rs256"],
    ),
    (
        "core/src/signing_key_management/generate.rs",
        "SigningKeyGeneratePort",
        &["generate_es256", "generate_rs256"],
    ),
    (
        "core/src/external_login/flow_seal.rs",
        "FlowCipherPort",
        &["open", "seal"],
    ),
    (
        "client/src/pending_port.rs",
        "PendingSealPort",
        &["open", "seal"],
    ),
    (
        "core/src/external_login/flow_store.rs",
        "StateKeyPort",
        &["derive"],
    ),
    // 秘密の値を渡す（鍵か、秘密値の型の値を受け渡す）。
    (
        "core/src/dpop/nonce_key.rs",
        "NonceKeyProvider",
        &["current_key"],
    ),
    (
        "core/src/secret_provider.rs",
        "SecretProvider",
        &["connection_secrets"],
    ),
    (
        "core/src/external_login/start.rs",
        "PluginBeginPort",
        &["begin", "descriptor"],
    ),
    (
        "client/src/refresh_coalesce/session_logout.rs",
        "SessionLogoutStore",
        &["revoke_session"],
    ),
    (
        "core/src/client_registry/client_secret_auth.rs",
        "ClientSecretVerifyPort",
        &["verify_client_secret"],
    ),
    // DB の契約と、語だけが当たる口。
    (
        "core/src/api_key/store.rs",
        "ApiKeyStore",
        &[
            "issue_api_key",
            "list_api_keys",
            "lookup_api_key",
            "record_api_key_use",
            "revoke_api_key",
        ],
    ),
    (
        "core/src/db_contract/signing_key.rs",
        "SigningKeyStore",
        &[
            "active_signing_keys",
            "register_signing_key",
            "switch_active_signing_key",
        ],
    ),
    (
        "core/src/signing_key_management/store.rs",
        "SigningKeyRingPort",
        &["load", "save"],
    ),
    (
        "core/src/db_contract/credential.rs",
        "CredentialStore",
        &[
            "find_principal_by_handle",
            "list_credentials",
            "register_additional_credential",
            "register_credential",
            "rename_credential",
            "update_sign_count",
        ],
    ),
    (
        "core/src/db_contract/enrollment.rs",
        "EnrollmentStore",
        &[
            "consume_first_passkey_grant",
            "credential_enrollment",
            "find_pending_first_passkey_grant",
            "issue_first_passkey_grant",
        ],
    ),
    (
        "core/src/db_contract/identity_link.rs",
        "IdentityLinkStore",
        &[
            "find_linked_principal",
            "link_external_identity",
            "list_external_identities",
            "list_linked_identity_summaries",
            "unlink_external_identity",
        ],
    ),
];
