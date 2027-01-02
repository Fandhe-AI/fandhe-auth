//! DPoP proof の検証部（D1〜D14）の検査の区分と拒否の型。
//!
//! 役割: 本体の DPoP proof の検証部（自作。PoC-9 の `dpop` crate の後継）のうち、前半の検査 D1〜D6 を差し込む
//! 「検査の枠」を持つ。対応は TASK-426、AGCR-11〜AGCR-16。呼び出し元は
//! 後に作る検証の入口（TASK-427・TASK-428・TASK-777）。D1〜D6 の通しの試験は `front_half_tests` にある。
//! D7（署名の検証。AGCR-17）は `signature` に口まで置き、本番の実装は無い（暗号の crate は人が選ぶ）。
//!
//! 境界: HTTP を受けない。ヘッダの値を全て集めて渡すのは組込み先である（AGCR-11 の前提）。時刻・乱数・I/O を読まない
//! （DPOL-1・DPOL-3）。HTTP・JSON の型を公開の型に出さない（LIB-3）。暗号は自作しない（LIB-21・DPOL-47）。
//! 署名の検証の部品と JSON・base64url の解析の依存は、後の段で人の確認を経て選ぶ。
//! D1〜D6 は依存を足さず、`compact`・`claims`・`header`・`jwk` の自前の厳格な検査で置いた（採否は人の確認待ちのまま。
//! 自前の解析は人のレビュー〔AGCR-29・TASK-431〕の対象で、確認済みではない）。
//!
//! 順序: [`DpopCheck::FRONT_HALF`] は D1→D6 の一覧の順である。実行の順は spec に定めが無く、決まっているのは
//! AGCR-17 の D7（署名の検証）がクレームの意味の検査より前であることだけ。D3 はクレームの有無と型だけを見る。
//! クレームの意味の検査は、署名の検証の後に `SignedProof` を受けて行う。D8（`htm`）は `method`、D9（`htu`）は `htu`、D11（`iat`）は `iat`、D12（`ath`）は `ath`、D13（`cnf.jkt` の突き合わせ）は `cnf` にある（AGCR-18〜AGCR-22）。
//! D14（`jti` の一度だけの使用。AGCR-23）の判定は `replay`。検査の順序の接続は後の段（TASK-777）。使用済み `jti` の保管の口と書き込みの段も `replay`、nonce の HMAC の計算を頼む口は `nonce_mac`、nonce の作成と検証は `nonce`、D10（proof の `nonce` の検査。AGCR-25）の結線は `verifier`、公開 URL の解決の口は `public_url`。時刻は検証の入口が `crate::ports::Clock` から 1 回読み、値（`now_ms`）で渡す。対外の種類（`/token` の `invalid_dpop_proof`・下流の 401）への対応付けは `rejection` にある。
//!
//! 作らないもの: この段に proof の受理を返す経路は無い（0 件）。依存（`Clock`・`ReplayStore` 等）を渡さずに
//! 検証を呼ぶ入口も置かない（AGCR-56）。窓と保持の関係の検査は `limits`、長さの上限と初期値の宣言は `limits`（TASK-428。AGCR-26）で、
//! 応答に載せる固定の語は `response_word` が持つ（TASK-430・AGCR-27）。
//!
//! 未結線: D1〜D6 の判定は後段の検証の入口（TASK-427 等）へ繋げていない。`mod dpop` は非公開で、crate の外にも、
//! 他の module にも出していない。検査器と後段のクレーム抽出で受理範囲がずれないことの確認と、自前の JSON・
//! base64url の検査を採るか依存を使うかの採否は、人の確認待ち（TASK-431・AGCR-29）で、確認済みではない。
//! 確認が済むまで、この判定を検証の入口へ繋げない。
//!
//! 状態: module 名・型の名前・置き場は仮称・提案で、人の確認待ち。決まるまで crate の外に出さない（`pub(crate)`）。
//! この型があることは AGCR-11〜AGCR-16 を満たしたことを意味しない（ACPT-7）。
//!
//! D1・D2 は `compact`、D3 は `claims`、D4・D5 は `header`、D6 の鍵の形は `jwk`、thumbprint は `thumbprint` にある。
//! 本物の SHA-256・ES256 での RFC 9449 の既知解は `rfc9449_kat_tests`（試験専用の依存。本番の crate は人が選ぶ）。
//! TODO(#7172): thumbprint の SHA-256・ES256 の検証の本番の実装の結線（crate は人が選ぶ）。
//! TODO(#7173): 依存の口を受ける検証の入口（4/6 で `verifier` に段を置いた。残りは後の段）。
//!
//! 2026-12-14 の追記（4/6）: 4 つの口を受ける段は `verifier`。入力は `&SignedProof` だけで、D1〜D6 の判定は入口へ繋げていない
//! （TASK-431 の確認待ちは変わらない）。成功は受理ではなく、受理を返す経路は 0 件のまま。

use core::fmt;

mod ath;
pub(crate) mod base64url;
mod claims;
pub(crate) use claims::parse_integer;
mod cnf;
mod compact;
#[cfg(test)]
mod d10_tests;
#[cfg(test)]
mod d11_tests;
#[cfg(test)]
mod d12_tests;
#[cfg(test)]
mod d13_tests;
#[cfg(test)]
mod d14_start_tests;
#[cfg(test)]
mod d14_token_resource_tests;
#[cfg(test)]
mod d1_d2_tests;
#[cfg(test)]
mod d3_tests;
#[cfg(test)]
mod d4_tests;
#[cfg(test)]
mod d5_tests;
#[cfg(test)]
mod d6_tests;
#[cfg(test)]
mod d7_tests;
#[cfg(test)]
mod d8_tests;
#[cfg(test)]
mod d9_negative_tests;
#[cfg(test)]
mod d9_tests;
#[cfg(test)]
mod failure_charset;
#[cfg(test)]
mod failure_charset_tests;
#[cfg(test)]
mod failure_record;
#[cfg(test)]
mod failure_record_tests;
#[cfg(test)]
mod failure_scan;
#[cfg(test)]
mod failure_scan_tests;
#[cfg(test)]
mod front_half_tests;
mod header;
mod htu;
mod iat;
pub(crate) mod json_shape;
mod jwk;
mod limits;
#[cfg(test)]
mod limits_tests;
mod method;
#[cfg(test)]
mod multi_instance_replay_tests;
mod nonce;
mod nonce_mac;
#[cfg(test)]
mod nonce_mac_tests;
#[cfg(test)]
mod nonce_tests;
#[cfg(test)]
mod port_contract_tests;
#[cfg(test)]
mod port_fakes;
#[cfg(test)]
mod port_swap_tests;
mod public_url;
#[cfg(test)]
mod public_url_tests;
mod rejection;
mod replay;
#[cfg(test)]
mod replay_tests;
mod response_word;
#[cfg(test)]
mod rfc9449_kat_tests;
mod signature;
pub(crate) use signature::{Es256VerifyPort, SignatureRejected, UNCOMPRESSED_POINT_LEN};
#[cfg(test)]
mod test_support;
pub(crate) mod thumbprint;
#[cfg(test)]
mod thumbprint_tests;
mod verifier;
#[cfg(test)]
mod verifier_tests;

/// 前半の検査の区分（D1〜D6）。`FRONT_HALF` の並びは一覧の順（実行の順は spec に定めが無い）。
///
/// 後続の検査（D7 以降）は列挙子を足して表す（LIB-22）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub(crate) enum DpopCheck {
    /// D1: DPoP ヘッダがちょうど 1 個（AGCR-11）。
    HeaderCount,
    /// D2: 単一の整形式の JWT（AGCR-12）。
    SingleJwt,
    /// D3: 必須のクレームの有無と型、`jti` の長さ（AGCR-13）。
    RequiredClaims,
    /// D4: `typ` の完全一致（AGCR-14）。
    Typ,
    /// D5: 署名方式は ES256 だけ（AGCR-15）。
    Alg,
    /// D6: `jwk` は EC・P-256 の公開鍵だけ、鍵の参照ヘッダを拒否（AGCR-16）。
    Jwk,
    /// D7: 署名は `jwk` の公開鍵に対して検証する（AGCR-17）。
    Signature,
    /// D8: `htm` は要求の HTTP メソッドと完全一致（AGCR-18）。
    Htm,
    /// D9: `htu` は正規化の後で信頼する公開 URL と一致（AGCR-19）。
    Htu,
    /// D10: `nonce` はサーバーが発行した値（AGCR-25。`/token` の proof に掛ける）。
    Nonce,
    /// D11: `iat` はサーバーの現在時刻に対する窓の内側（AGCR-20）。
    Iat,
    /// D12: `ath` はアクセストークンの SHA-256 の base64url と完全一致（AGCR-21）。
    Ath,
    /// D13: `cnf.jkt` は proof の鍵の thumbprint と完全一致（AGCR-22）。
    CnfJkt,
    /// D14: `jti` は一度だけ使える（AGCR-23）。
    JtiOnce,
}

impl DpopCheck {
    /// D1〜D6 を並べた一覧（実行の順ではない）。
    pub(crate) const FRONT_HALF: [DpopCheck; 6] = [
        DpopCheck::HeaderCount,
        DpopCheck::SingleJwt,
        DpopCheck::RequiredClaims,
        DpopCheck::Typ,
        DpopCheck::Alg,
        DpopCheck::Jwk,
    ];

    /// 後半の検査の一覧。D7〜D14 を置き、後の段が足す（並びは一覧の順で、実行の順ではない）。
    pub(crate) const BACK_HALF: [DpopCheck; 8] = [
        DpopCheck::Signature,
        DpopCheck::Htm,
        DpopCheck::Htu,
        DpopCheck::Nonce,
        DpopCheck::Iat,
        DpopCheck::Ath,
        DpopCheck::CnfJkt,
        DpopCheck::JtiOnce,
    ];

    /// 検査の識別子（`D1`〜`D14`）。入力に依らない固定の文字列。
    #[must_use]
    pub(crate) const fn id(self) -> &'static str {
        match self {
            DpopCheck::HeaderCount => "D1",
            DpopCheck::SingleJwt => "D2",
            DpopCheck::RequiredClaims => "D3",
            DpopCheck::Typ => "D4",
            DpopCheck::Alg => "D5",
            DpopCheck::Jwk => "D6",
            DpopCheck::Signature => "D7",
            DpopCheck::Htm => "D8",
            DpopCheck::Htu => "D9",
            DpopCheck::Nonce => "D10",
            DpopCheck::Iat => "D11",
            DpopCheck::Ath => "D12",
            DpopCheck::CnfJkt => "D13",
            DpopCheck::JtiOnce => "D14",
        }
    }

    /// 対応するビヘイビア ID（`AGCR-11`〜`AGCR-23`・`AGCR-25`）。入力に依らない固定の文字列。
    #[must_use]
    pub(crate) const fn behavior_id(self) -> &'static str {
        match self {
            DpopCheck::HeaderCount => "AGCR-11",
            DpopCheck::SingleJwt => "AGCR-12",
            DpopCheck::RequiredClaims => "AGCR-13",
            DpopCheck::Typ => "AGCR-14",
            DpopCheck::Alg => "AGCR-15",
            DpopCheck::Jwk => "AGCR-16",
            DpopCheck::Signature => "AGCR-17",
            DpopCheck::Htm => "AGCR-18",
            DpopCheck::Htu => "AGCR-19",
            DpopCheck::Nonce => "AGCR-25",
            DpopCheck::Iat => "AGCR-20",
            DpopCheck::Ath => "AGCR-21",
            DpopCheck::CnfJkt => "AGCR-22",
            DpopCheck::JtiOnce => "AGCR-23",
        }
    }
}

/// DPoP proof の拒否の理由。区分（検査）ごとに分かれる。
///
/// どの列挙子もフィールドを持たず、入力から作った値を運ばない（AGCR-27・SECR-23）。
/// 応答の説明に載せる固定の語は [`DpopError::response_word`]。`Display` は仮の内部の文言で、応答の固定の語ではない。
///
/// 後の段は細かい理由を新しい列挙子として足してよい。どの列挙子も [`DpopError::check`] で
/// ちょうど 1 つの区分に戻る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum DpopError {
    /// D1 の拒否。
    HeaderCount,
    /// D2 の拒否。
    MalformedJwt,
    /// D3 の拒否。
    RequiredClaims,
    /// D4 の拒否。
    Typ,
    /// D5 の拒否。
    Alg,
    /// D6 の拒否。
    Jwk,
    /// D7 の拒否（署名が合わない）。
    Signature,
    /// D8 の拒否（`htm` が要求のメソッドと一致しない）。
    Htm,
    /// D9 の拒否（`htu` が信頼する公開 URL と一致しない、または正規化できない）。
    Htu,
    /// D10 の拒否（`nonce` が無い・合わない）。検証の段は次の nonce と組の
    /// `PortCheckError::UseDpopNonce` で返し、`PortCheckError::Proof` には入れない。
    Nonce,
    /// D11 の拒否（`iat` が窓の外）。
    Iat,
    /// D12 の拒否（`ath` が無い・アクセストークンの値と一致しない）。
    Ath,
    /// D13 の拒否（`cnf.jkt` が無い・鍵の thumbprint と一致しない）。
    CnfJkt,
    /// D14 の拒否（`jti` が使用済み、または記録できない・成否不明）。
    Jti,
}

impl DpopError {
    /// この拒否が属する検査の区分。
    #[must_use]
    pub(crate) const fn check(self) -> DpopCheck {
        match self {
            DpopError::HeaderCount => DpopCheck::HeaderCount,
            DpopError::MalformedJwt => DpopCheck::SingleJwt,
            DpopError::RequiredClaims => DpopCheck::RequiredClaims,
            DpopError::Typ => DpopCheck::Typ,
            DpopError::Alg => DpopCheck::Alg,
            DpopError::Jwk => DpopCheck::Jwk,
            DpopError::Signature => DpopCheck::Signature,
            DpopError::Htm => DpopCheck::Htm,
            DpopError::Htu => DpopCheck::Htu,
            DpopError::Nonce => DpopCheck::Nonce,
            DpopError::Iat => DpopCheck::Iat,
            DpopError::Ath => DpopCheck::Ath,
            DpopError::CnfJkt => DpopCheck::CnfJkt,
            DpopError::Jti => DpopCheck::JtiOnce,
        }
    }
}

// 下の文言は内部の文言で、応答の固定の語ではない（応答の語は `response_word`）。
impl fmt::Display for DpopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self.check() {
            DpopCheck::HeaderCount => "dpop proof rejected (D1)",
            DpopCheck::SingleJwt => "dpop proof rejected (D2)",
            DpopCheck::RequiredClaims => "dpop proof rejected (D3)",
            DpopCheck::Typ => "dpop proof rejected (D4)",
            DpopCheck::Alg => "dpop proof rejected (D5)",
            DpopCheck::Jwk => "dpop proof rejected (D6)",
            DpopCheck::Signature => "dpop proof rejected (D7)",
            DpopCheck::Htm => "dpop proof rejected (D8)",
            DpopCheck::Htu => "dpop proof rejected (D9)",
            DpopCheck::Nonce => "dpop proof rejected (D10)",
            DpopCheck::Iat => "dpop proof rejected (D11)",
            DpopCheck::Ath => "dpop proof rejected (D12)",
            DpopCheck::CnfJkt => "dpop proof rejected (D13)",
            DpopCheck::JtiOnce => "dpop proof rejected (D14)",
        };
        f.write_str(text)
    }
}

impl core::error::Error for DpopError {}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_ERRORS: [DpopError; 14] = [
        DpopError::HeaderCount,
        DpopError::MalformedJwt,
        DpopError::RequiredClaims,
        DpopError::Typ,
        DpopError::Alg,
        DpopError::Jwk,
        DpopError::Signature,
        DpopError::Htm,
        DpopError::Htu,
        DpopError::Nonce,
        DpopError::Iat,
        DpopError::Ath,
        DpopError::CnfJkt,
        DpopError::Jti,
    ];

    fn index(c: DpopCheck) -> usize {
        match c {
            DpopCheck::HeaderCount => 0,
            DpopCheck::SingleJwt => 1,
            DpopCheck::RequiredClaims => 2,
            DpopCheck::Typ => 3,
            DpopCheck::Alg => 4,
            DpopCheck::Jwk => 5,
            DpopCheck::Signature => 6,
            DpopCheck::Htm => 7,
            DpopCheck::Htu => 8,
            DpopCheck::Iat => 9,
            DpopCheck::Ath => 10,
            DpopCheck::CnfJkt => 11,
            DpopCheck::JtiOnce => 12,
            DpopCheck::Nonce => 13,
        }
    }

    #[test]
    fn front_half_order_matches_index() {
        for (i, c) in DpopCheck::FRONT_HALF.iter().enumerate() {
            assert_eq!(index(*c), i);
        }
    }

    #[test]
    fn every_error_maps_to_a_listed_check() {
        for e in ALL_ERRORS {
            assert!(
                DpopCheck::FRONT_HALF.contains(&e.check())
                    || DpopCheck::BACK_HALF.contains(&e.check())
            );
        }
    }

    #[test]
    fn agcr_11_to_16_front_half_has_six_checks_in_order() {
        assert_eq!(DpopCheck::FRONT_HALF.len(), 6);
        let ids: Vec<&str> = DpopCheck::FRONT_HALF.iter().map(|c| c.id()).collect();
        assert_eq!(ids, ["D1", "D2", "D3", "D4", "D5", "D6"]);
        let behaviors: Vec<&str> = DpopCheck::FRONT_HALF
            .iter()
            .map(|c| c.behavior_id())
            .collect();
        assert_eq!(
            behaviors,
            [
                "AGCR-11", "AGCR-12", "AGCR-13", "AGCR-14", "AGCR-15", "AGCR-16"
            ]
        );
    }

    #[test]
    fn agcr_27_each_error_maps_to_exactly_its_check() {
        let expected = [
            DpopCheck::HeaderCount,
            DpopCheck::SingleJwt,
            DpopCheck::RequiredClaims,
            DpopCheck::Typ,
            DpopCheck::Alg,
            DpopCheck::Jwk,
            DpopCheck::Signature,
            DpopCheck::Htm,
            DpopCheck::Htu,
            DpopCheck::Nonce,
            DpopCheck::Iat,
            DpopCheck::Ath,
            DpopCheck::CnfJkt,
            DpopCheck::JtiOnce,
        ];
        for (err, check) in ALL_ERRORS.into_iter().zip(expected) {
            assert_eq!(err.check(), check);
        }
        for check in DpopCheck::FRONT_HALF
            .into_iter()
            .chain(DpopCheck::BACK_HALF)
        {
            assert!(ALL_ERRORS.iter().any(|e| e.check() == check));
        }
    }

    // Display の文言は内部用。文言の完全一致ではなく、入力の値を運ばないことと
    // 検査の D 番号を含むことを確かめる。
    #[test]
    fn agcr_27_display_carries_no_input_and_names_the_check() {
        // どの列挙子もフィールドを持たない（入力の値を運べない）。
        assert_eq!(core::mem::size_of::<DpopError>(), 1);
        for e in ALL_ERRORS {
            let text = e.to_string();
            assert!(text.contains(e.check().id()), "{text}");
            assert!(text.is_ascii());
        }
        let debug = [
            "HeaderCount",
            "MalformedJwt",
            "RequiredClaims",
            "Typ",
            "Alg",
            "Jwk",
            "Signature",
            "Htm",
            "Htu",
            "Nonce",
            "Iat",
            "Ath",
            "CnfJkt",
            "Jti",
        ];
        for (e, dbg) in ALL_ERRORS.into_iter().zip(debug) {
            assert_eq!(format!("{e:?}"), dbg);
        }
    }
}
