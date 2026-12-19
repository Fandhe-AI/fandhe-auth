//! NFC の判定（正準分解・結合クラスの並べ替え・正準合成を行い、元の列と比べる）。

use super::tables::{CCC, COMPOSE, DECOMP};

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

fn ccc(c: char) -> u8 {
    let cp = u32::from(c);
    CCC.binary_search_by(|&(lo, hi, _)| {
        if hi < cp {
            std::cmp::Ordering::Less
        } else if lo > cp {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .map_or(0, |i| CCC[i].2)
}

fn decompose(c: char, out: &mut Vec<char>) {
    let cp = u32::from(c);
    if (S_BASE..S_BASE + S_COUNT).contains(&cp) {
        let s = cp - S_BASE;
        let parts = [
            L_BASE + s / N_COUNT,
            V_BASE + (s % N_COUNT) / T_COUNT,
            T_BASE + s % T_COUNT,
        ];
        let n = if s.is_multiple_of(T_COUNT) { 2 } else { 3 };
        out.extend(parts.iter().take(n).filter_map(|&p| char::from_u32(p)));
        return;
    }
    match DECOMP.binary_search_by_key(&cp, |&(k, _, _)| k) {
        Ok(i) => {
            let (_, a, b) = DECOMP[i];
            for p in [a, b] {
                if p != 0
                    && let Some(ch) = char::from_u32(p)
                {
                    decompose(ch, out);
                }
            }
        }
        Err(_) => out.push(c),
    }
}

fn compose_pair(a: char, b: char) -> Option<char> {
    let (x, y) = (u32::from(a), u32::from(b));
    if (L_BASE..L_BASE + L_COUNT).contains(&x) && (V_BASE..V_BASE + V_COUNT).contains(&y) {
        return char::from_u32(S_BASE + ((x - L_BASE) * V_COUNT + (y - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&x)
        && (x - S_BASE).is_multiple_of(T_COUNT)
        && (T_BASE + 1..T_BASE + T_COUNT).contains(&y)
    {
        return char::from_u32(x + (y - T_BASE));
    }
    COMPOSE
        .binary_search_by_key(&(x, y), |&(p, q, _)| (p, q))
        .ok()
        .and_then(|i| char::from_u32(COMPOSE[i].2))
}

fn to_nfc(s: &str) -> Vec<char> {
    let mut d: Vec<char> = Vec::with_capacity(s.len());
    for c in s.chars() {
        decompose(c, &mut d);
    }
    // 結合クラスが 0 でない連なりごとに、安定な並べ替え。
    let mut i = 0;
    while i < d.len() {
        if ccc(d[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < d.len() && ccc(d[i]) != 0 {
            i += 1;
        }
        d[start..i].sort_by_key(|&c| ccc(c));
    }
    let mut out: Vec<char> = Vec::with_capacity(d.len());
    let mut starter: Option<usize> = None;
    let mut last_ccc = 0u8;
    for c in d {
        let cc = ccc(c);
        if let Some(si) = starter {
            let adjacent = si + 1 == out.len();
            if (adjacent || last_ccc < cc)
                && let Some(composed) = compose_pair(out[si], c)
            {
                out[si] = composed;
                continue;
            }
        }
        out.push(c);
        last_ccc = cc;
        if cc == 0 {
            starter = Some(out.len() - 1);
        }
    }
    out
}

pub(super) fn is_nfc(s: &str) -> bool {
    to_nfc(s).iter().copied().eq(s.chars())
}
