//! DPoP の失敗応答の説明に載せる固定の語（AGCR-27・`D-2026-10-17-40` の (4)）。
//!
//! 語は検査の区分ごとに 1 つの `&'static str` で、入力から作った値を運べない。形は英小文字・数字・`-`・`_` だけ、
//! 64 文字以内で、小文字にした検査の ID（`d1` 等）を含む。小文字にして入れるのは書き手の読みで決定ではない。
//! 語の文字列は提案で、人の確認待ち。この型があることは AGCR-27 を満たしたことを意味しない（ACPT-7）。
//! HTTP の応答は作らない（載せる実行は組込み先）。

use super::{DpopCheck, DpopError};

/// 固定の語の長さの上限（AGCR-27）。
pub(crate) const FIXED_WORD_MAX_LEN: usize = 64;

/// 語の形（空でない・上限以内・`[a-z0-9_-]` だけ）を満たすか。
#[must_use]
pub(crate) const fn is_fixed_word(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > FIXED_WORD_MAX_LEN {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

impl DpopCheck {
    /// 失敗応答の説明に載せる固定の語（AGCR-27）。網羅の `match` で、区分を足すと語の決定を強いる。
    #[must_use]
    pub(crate) const fn response_word(self) -> &'static str {
        match self {
            DpopCheck::HeaderCount => "dpop-d1-header-count",
            DpopCheck::SingleJwt => "dpop-d2-malformed-jwt",
            DpopCheck::RequiredClaims => "dpop-d3-required-claims",
            DpopCheck::Typ => "dpop-d4-typ",
            DpopCheck::Alg => "dpop-d5-alg",
            DpopCheck::Jwk => "dpop-d6-jwk",
            DpopCheck::Signature => "dpop-d7-signature",
            DpopCheck::Htm => "dpop-d8-htm",
            DpopCheck::Htu => "dpop-d9-htu",
            DpopCheck::Nonce => "dpop-d10-nonce",
            DpopCheck::Iat => "dpop-d11-iat",
            DpopCheck::Ath => "dpop-d12-ath",
            DpopCheck::CnfJkt => "dpop-d13-cnf-jkt",
            DpopCheck::JtiOnce => "dpop-d14-jti",
        }
    }
}

impl DpopError {
    /// 失敗応答の説明に載せる固定の語。区分の語に委ねる。
    #[must_use]
    pub(crate) const fn response_word(self) -> &'static str {
        self.check().response_word()
    }
}

// AGCR-27: 全ての語が形を満たすことをコンパイル時に確かめる。
const _: () = {
    let mut i = 0;
    while i < DpopCheck::FRONT_HALF.len() {
        assert!(is_fixed_word(DpopCheck::FRONT_HALF[i].response_word()));
        i += 1;
    }
    let mut j = 0;
    while j < DpopCheck::BACK_HALF.len() {
        assert!(is_fixed_word(DpopCheck::BACK_HALF[j].response_word()));
        j += 1;
    }
};

#[cfg(test)]
mod tests {
    use super::super::claims::check_required_claims;
    use super::super::compact::{check_compact_jwt, check_header_count};
    use super::super::header::{check_alg, check_typ};
    use super::super::jwk::check_jwk;
    use super::super::test_support::base;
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

    fn all_checks() -> Vec<DpopCheck> {
        DpopCheck::FRONT_HALF
            .into_iter()
            .chain(DpopCheck::BACK_HALF)
            .collect()
    }

    #[test]
    fn agcr_27_every_word_has_the_fixed_shape() {
        for c in all_checks() {
            let w = c.response_word();
            assert!(is_fixed_word(w), "{w}");
            assert!(w.len() <= FIXED_WORD_MAX_LEN);
        }
    }

    #[test]
    fn agcr_27_word_contains_lowercase_check_id_as_one_segment() {
        for c in all_checks() {
            let id = c.id().to_ascii_lowercase();
            let hits = c
                .response_word()
                .split(['-', '_'])
                .filter(|s| *s == id)
                .count();
            assert_eq!(hits, 1, "{}", c.response_word());
            let d_segments = c
                .response_word()
                .split(['-', '_'])
                .filter(|s| {
                    s.len() > 1 && s.starts_with('d') && s[1..].bytes().all(|b| b.is_ascii_digit())
                })
                .count();
            assert_eq!(d_segments, 1, "{}", c.response_word());
        }
    }

    #[test]
    fn agcr_27_words_are_distinct() {
        let mut words: Vec<&str> = all_checks().iter().map(|c| c.response_word()).collect();
        assert_eq!(words.len(), 14);
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), 14);
    }

    #[test]
    fn agcr_27_error_word_follows_its_check() {
        for e in ALL_ERRORS {
            assert_eq!(e.response_word(), e.check().response_word());
        }
    }

    #[test]
    fn agcr_27_shape_check_rejects_outside_the_set() {
        let long_ok = "a".repeat(64);
        assert!(is_fixed_word(&long_ok));
        assert!(is_fixed_word("a-b_c9"));
        for bad in [
            "",
            "Dpop-d1",
            "dpop.d1",
            "dpop+d1",
            "dpop=d1",
            "dpop/d1",
            "dpop d1",
            "dpop-é",
            "dpop\nd1",
            "AbC-_9xYz",
        ] {
            assert!(!is_fixed_word(bad), "{bad:?}");
        }
        assert!(!is_fixed_word(&"a".repeat(65)));
    }

    // AGCR-27: proof のクレームの値を変えても語は区分の語のまま、値を含まない。
    #[test]
    fn agcr_27_word_does_not_depend_on_proof_values() {
        const MARKS: [&str; 2] = ["Marker-Q9z", "Other-K3w"];
        let mut checked = 0_usize;
        for (n, mark) in MARKS.iter().enumerate() {
            let proofs = [
                base(n).h("typ", mark).render(),
                base(n).h("alg", mark).render(),
                base(n).p_del("jti").p("jti", mark).p("htm", mark).render(),
                base(n).h("jwk", mark).render(),
                base(n).h(mark, mark).render(),
            ];
            for text in proofs {
                let mut errs = Vec::new();
                match check_compact_jwt(text.as_bytes(), 4096) {
                    Ok(proof) => {
                        errs.push(check_required_claims(&proof, 128).err());
                        errs.push(check_typ(&proof).err());
                        errs.push(check_alg(&proof).err());
                        errs.push(check_jwk(&proof).err());
                    }
                    Err(e) => errs.push(Some(e)),
                }
                for e in errs.into_iter().flatten() {
                    checked += 1;
                    let w = e.response_word();
                    assert_eq!(w, e.check().response_word());
                    for m in MARKS {
                        assert!(!w.contains(m) && !w.contains(&m.to_ascii_lowercase()));
                    }
                }
            }
        }
        assert!(checked > 0, "no failure was actually checked");
        assert!(check_header_count(&[]).is_err());
    }
}
