//! 面の読み込みと検査不能の判定（TASK-500 3/6。AAUD-30・AAUD-31）。Unix 限定。
//!
//! リンクはたどらない。読めない・圧縮されている・明示なしの空は「一致 0 件」にせず検査不能にする。

use std::fs;
use std::io::Read;
use std::path::Path;

use super::{Surface, SurfaceSource, Unscannable};

const MAX_DEPTH: usize = 32;

/// 読み込みの結果。内容か、検査不能の理由。
pub(super) enum Loaded {
    Content(Vec<u8>),
    Unscannable(Unscannable),
}

fn compressed(b: &[u8]) -> bool {
    const MAGIC: [&[u8]; 7] = [
        &[0x1f, 0x8b],
        &[0x28, 0xb5, 0x2f, 0xfd],
        &[0xfd, b'7', b'z', b'X', b'Z', 0],
        b"BZh",
        b"PK\x03\x04",
        &[0x04, 0x22, 0x4d, 0x18],
        b"PGDMP",
    ];
    MAGIC.iter().any(|m| b.starts_with(m))
}

fn piece(b: Vec<u8>, out: &mut Vec<Loaded>) {
    if compressed(&b) {
        out.push(Loaded::Unscannable(Unscannable::SurfaceCompressed));
    } else {
        out.push(Loaded::Content(b));
    }
}

fn read_file(p: &Path, out: &mut Vec<Loaded>) {
    let Ok(m) = fs::symlink_metadata(p) else {
        out.push(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
        return;
    };
    if m.file_type().is_symlink() {
        out.push(Loaded::Unscannable(Unscannable::SurfaceSymlink));
    } else if m.file_type().is_file() {
        let mut b = Vec::new();
        match fs::File::open(p).and_then(|mut f| f.read_to_end(&mut b)) {
            Ok(_) => piece(b, out),
            Err(_) => out.push(Loaded::Unscannable(Unscannable::SurfaceUnreadable)),
        }
    } else {
        out.push(Loaded::Unscannable(Unscannable::SurfaceNotRegular));
    }
}

fn walk(p: &Path, depth: usize, out: &mut Vec<Loaded>) {
    let Ok(m) = fs::symlink_metadata(p) else {
        out.push(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
        return;
    };
    if m.file_type().is_symlink() {
        out.push(Loaded::Unscannable(Unscannable::SurfaceSymlink));
    } else if m.file_type().is_dir() {
        if depth >= MAX_DEPTH {
            out.push(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
            return;
        }
        let Ok(rd) = fs::read_dir(p) else {
            out.push(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
            return;
        };
        let mut children: Vec<_> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort();
        for c in children {
            walk(&c, depth + 1, out);
        }
    } else {
        read_file(p, out);
    }
}

/// 面 1 つを読む。並びは固定（ディレクトリは名前順）。
pub(super) fn load(s: &Surface) -> Vec<Loaded> {
    let mut out = Vec::new();
    let mut total = 0usize;
    match &s.source {
        SurfaceSource::Bytes(b) => piece(b.clone(), &mut out),
        SurfaceSource::File(p) => read_file(p, &mut out),
        SurfaceSource::Dir(p) => match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_dir() => walk(p, 0, &mut out),
            Ok(m) if m.file_type().is_symlink() => {
                out.push(Loaded::Unscannable(Unscannable::SurfaceSymlink));
            }
            Ok(_) => out.push(Loaded::Unscannable(Unscannable::SurfaceNotRegular)),
            Err(_) => out.push(Loaded::Unscannable(Unscannable::SurfaceUnreadable)),
        },
    }
    for l in &out {
        if let Loaded::Content(b) = l {
            total += b.len();
        }
    }
    let is_dir = matches!(s.source, SurfaceSource::Dir(_));
    let any_unscannable = out.iter().any(|l| matches!(l, Loaded::Unscannable(_)));
    let empty = if is_dir {
        total == 0 && !any_unscannable
    } else {
        total == 0 && out.iter().all(|l| matches!(l, Loaded::Content(_)))
    };
    if empty && !s.allow_empty {
        out.push(Loaded::Unscannable(Unscannable::SurfaceEmpty));
    }
    out
}

/// 登録簿のファイルが面と同じか、その中にあるか。
/// 登録簿のパスを解決できないときは、安全側（面の中）として扱う。
pub(super) fn registry_inside(registry: &Path, s: &Surface) -> bool {
    let Ok(r) = registry.canonicalize() else {
        return !matches!(s.source, SurfaceSource::Bytes(_));
    };
    match &s.source {
        SurfaceSource::Bytes(_) => false,
        SurfaceSource::File(p) => p.canonicalize().is_ok_and(|c| c == r),
        SurfaceSource::Dir(p) => p.canonicalize().is_ok_and(|c| r.starts_with(c)),
    }
}
