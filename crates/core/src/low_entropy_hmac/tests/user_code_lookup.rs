//! 表記の揺れた入力が、発行した同じ 1 件の要求に当たる試験（`DGRT-18`。`TASK-413` 6/6）。
//!
//! 表は試験の中の模型で、契約ではない（照会の口は core に無い）。
//! コードと鍵は実行時に作り、assert の出力には要求とケースの番号だけを出す（`SECR-11`・`SECR-23`）。

use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

use super::{LowEntropyHmac, LowEntropyKind, LowEntropyMacPort, RingMac, secret};
use crate::device_authorization::user_code::{
    USER_CODE_ALPHABET, USER_CODE_INPUT_MAX_LEN, UserCode, generate_user_code,
};
use crate::ports::{Rng, RngError};

const REQUESTS: usize = 100;

/// 区切り 3・文字 3・前後 5 の直積。
const NOTATIONS: usize = 45;

struct SystemRng(SystemRandom);

impl Rng for SystemRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf).map_err(|_| RngError::Unavailable)
    }
}

/// ユーザーコードの HMAC で要求の ID を引く表。
struct RequestTable {
    rows: Vec<(u64, LowEntropyHmac)>,
}

impl RequestTable {
    fn digest(value: &SecretString, port: &dyn LowEntropyMacPort) -> LowEntropyHmac {
        LowEntropyHmac::of(LowEntropyKind::UserCode, value, port).expect("hmac")
    }

    fn insert(&mut self, id: u64, code: &UserCode, port: &dyn LowEntropyMacPort) {
        self.rows.push((id, Self::digest(code.as_secret(), port)));
    }

    /// `value` をそのまま HMAC にかけて、一致する ID を全件返す。
    fn matching(&self, value: &SecretString, port: &dyn LowEntropyMacPort) -> Vec<u64> {
        let wanted = Self::digest(value, port);
        self.rows
            .iter()
            .filter(|(_, stored)| stored.same_as(&wanted))
            .map(|(id, _)| *id)
            .collect()
    }

    /// 入力を正規化してから引く。`None` は正規化の拒否、空は不一致。
    fn lookup(&self, typed: &SecretString, port: &dyn LowEntropyMacPort) -> Option<Vec<u64>> {
        let code = UserCode::normalize(typed).ok()?;
        Some(self.matching(code.as_secret(), port))
    }
}

/// 表に無いコードを作る（偶然の重複を避ける試験側の処置）。
fn unused_code(table: &RequestTable, rng: &dyn Rng, port: &dyn LowEntropyMacPort) -> UserCode {
    for _ in 0..10 {
        let code = generate_user_code(rng).expect("generate");
        if table.matching(code.as_secret(), port).is_empty() {
            return code;
        }
    }
    panic!("no unused code");
}

/// `REQUESTS` 件を登録する。ID と添字は同じ。
fn issued(rng: &dyn Rng, port: &dyn LowEntropyMacPort) -> (RequestTable, Vec<UserCode>) {
    let mut table = RequestTable { rows: Vec::new() };
    let mut codes = Vec::new();
    for id in (0u64..).take(REQUESTS) {
        let code = unused_code(&table, rng, port);
        table.insert(id, &code, port);
        codes.push(code);
    }
    (table, codes)
}

/// 区切りを除いた 8 文字。
fn plain_of(code: &UserCode) -> String {
    code.as_secret().expose().replace('-', "")
}

/// 8 文字から作る入力の表記の組（`NOTATIONS` 通り）。
fn notations(plain: &str) -> Vec<String> {
    let separated = [
        format!("{}-{}", &plain[..4], &plain[4..]),
        plain.to_owned(),
        format!("{}-{}-{}", &plain[..2], &plain[2..6], &plain[6..]),
    ];
    let mut out = Vec::new();
    for s in &separated {
        let mixed: String = s
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        for t in [s.clone(), s.to_ascii_lowercase(), mixed] {
            out.extend([
                t.clone(),
                format!("  {t}"),
                format!("{t}  "),
                format!(" {t} "),
                format!("\t{t}\r\n"),
            ]);
        }
    }
    out
}

// DGRT-18: 区切りなし・小文字・前後の空白つきでも、発行した 1 件だけに当たる。
#[test]
fn notation_variants_find_the_same_request() {
    let (port, _) = RingMac::from_seed(1);
    let rng = SystemRng(SystemRandom::new());
    let (table, codes) = issued(&rng, &port);
    let mut checked = 0;
    for (id, code) in (0u64..).zip(&codes) {
        for (case, typed) in notations(&plain_of(code)).iter().enumerate() {
            let found = table.lookup(&secret(typed), &port);
            assert!(found == Some(vec![id]), "request {id} case {case}");
            checked += 1;
        }
    }
    assert!(checked == REQUESTS * NOTATIONS, "every notation is checked");
}

// DGRT-18: 対照。正規化を通さなければ、発行時の形と違う入力は当たらない。
#[test]
fn lookup_without_normalization_misses_variants() {
    let (port, _) = RingMac::from_seed(2);
    let rng = SystemRng(SystemRandom::new());
    let (table, codes) = issued(&rng, &port);
    let mut missed = 0;
    for (id, code) in (0u64..).zip(&codes) {
        let issued_form = code.as_secret().expose();
        assert!(
            table.matching(code.as_secret(), &port) == vec![id],
            "request {id}"
        );
        for (case, typed) in notations(&plain_of(code)).iter().enumerate() {
            if typed != issued_form {
                let found = table.matching(&secret(typed), &port);
                assert!(found.is_empty(), "request {id} case {case}");
                missed += 1;
            }
        }
    }
    assert!(missed >= REQUESTS * (NOTATIONS - 1), "variants are checked");
}

// DGRT-18: 表記の揺れを吸収しても、別のコードはその要求に当たらない。
#[test]
fn other_codes_do_not_find_the_request() {
    let (port, _) = RingMac::from_seed(3);
    let rng = SystemRng(SystemRandom::new());
    let (table, codes) = issued(&rng, &port);
    for (id, code) in (0u64..).zip(&codes) {
        // 1 文字だけ、集合内の次の文字に替える。
        let mut symbols = plain_of(code).into_bytes();
        let position = usize::try_from(id).expect("small") % symbols.len();
        let index = USER_CODE_ALPHABET
            .iter()
            .position(|&a| a == symbols[position])
            .expect("in alphabet");
        symbols[position] = USER_CODE_ALPHABET[(index + 1) % USER_CODE_ALPHABET.len()];
        let one_off = String::from_utf8(symbols).expect("ascii");
        for (case, typed) in notations(&one_off).iter().enumerate() {
            let found = table.lookup(&secret(typed), &port);
            assert!(
                found.is_some_and(|ids| !ids.contains(&id)),
                "request {id} case {case}"
            );
        }
    }
    for n in 0..REQUESTS {
        let unregistered = unused_code(&table, &rng, &port);
        for (case, typed) in notations(&plain_of(&unregistered)).iter().enumerate() {
            let found = table.lookup(&secret(typed), &port);
            assert!(found == Some(Vec::new()), "code {n} case {case}");
        }
    }
}

// DGRT-18: 正規化が拒否する入力は、登録済みのコードを元にしていても照会に進まない。
#[test]
fn rejected_inputs_find_nothing() {
    let (port, _) = RingMac::from_seed(4);
    let rng = SystemRng(SystemRandom::new());
    let (table, codes) = issued(&rng, &port);
    for (id, code) in (0u64..).zip(&codes) {
        let plain = plain_of(code);
        let (head, tail) = plain.split_at(4);
        let inputs = [
            format!("{head}A{tail}"),
            format!("{head}0{tail}"),
            format!("{head}\u{FF0D}{tail}"),
            format!("{head} {tail}"),
            format!("{plain:<width$}", width = USER_CODE_INPUT_MAX_LEN + 1),
        ];
        for (case, typed) in inputs.iter().enumerate() {
            let found = table.lookup(&secret(typed), &port);
            assert!(found.is_none(), "request {id} case {case}");
        }
    }
}
