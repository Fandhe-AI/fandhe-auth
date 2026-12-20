//! 面の読み込みと検査不能の判定（TASK-500 3/6。AAUD-30・AAUD-31）。Unix 限定。
//!
//! リンクはたどらない。読めない・圧縮されている・明示なしの空は「一致 0 件」にせず検査不能にする。

use std::fs;
use std::io::Read;
use std::path::Path;

use super::encode;
use super::{Surface, SurfaceSource, Unscannable};

const MAX_DEPTH: usize = 32;

/// 読み込みの結果。内容（読んでいる間だけ借りる。構造体に保持しない）か、検査不能の理由。
pub(super) enum Loaded<'a> {
    Content(&'a [u8]),
    Unscannable(Unscannable),
}

type Sink<'a> = &'a mut dyn for<'x> FnMut(Loaded<'x>);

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

fn piece(b: &[u8], out: Sink<'_>) {
    if compressed(b) {
        out(Loaded::Unscannable(Unscannable::SurfaceCompressed));
    } else {
        out(Loaded::Content(b));
    }
}

fn read_file(p: &Path, out: Sink<'_>) {
    let Ok(m) = fs::symlink_metadata(p) else {
        out(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
        return;
    };
    if m.file_type().is_symlink() {
        out(Loaded::Unscannable(Unscannable::SurfaceSymlink));
    } else if m.file_type().is_file() {
        let mut b = Vec::new();
        match fs::File::open(p).and_then(|mut f| f.read_to_end(&mut b)) {
            Ok(_) => piece(&b, out),
            Err(_) => out(Loaded::Unscannable(Unscannable::SurfaceUnreadable)),
        }
    } else {
        out(Loaded::Unscannable(Unscannable::SurfaceNotRegular));
    }
}

fn walk(p: &Path, depth: usize, out: Sink<'_>) {
    let Ok(m) = fs::symlink_metadata(p) else {
        out(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
        return;
    };
    if m.file_type().is_symlink() {
        out(Loaded::Unscannable(Unscannable::SurfaceSymlink));
    } else if m.file_type().is_dir() {
        if depth >= MAX_DEPTH {
            out(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
            return;
        }
        let Ok(rd) = fs::read_dir(p) else {
            out(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
            return;
        };
        let mut children = Vec::new();
        for e in rd {
            match e {
                Ok(e) => children.push(e.path()),
                Err(_) => out(Loaded::Unscannable(Unscannable::SurfaceUnreadable)),
            }
        }
        children.sort();
        for c in children {
            walk(&c, depth + 1, out);
        }
    } else {
        read_file(p, out);
    }
}

/// 面 1 つを読み、片ごとに `out` へ渡す。並びは固定（ディレクトリは名前順）。
pub(super) fn load(s: &Surface, out: Sink<'_>) {
    let mut total = 0usize;
    let mut any_unscannable = false;
    let mut all_content = true;
    let mut track = |l: Loaded<'_>| {
        match &l {
            Loaded::Content(b) => total += b.len(),
            Loaded::Unscannable(_) => {
                any_unscannable = true;
                all_content = false;
            }
        }
        out(l);
    };
    match &s.source {
        SurfaceSource::Bytes(h) => {
            let b = encode::hex_decode(h.expose().as_bytes()).unwrap_or_default();
            piece(&b, &mut track);
        }
        SurfaceSource::Incomplete(h) => {
            let b = encode::hex_decode(h.expose().as_bytes()).unwrap_or_default();
            piece(&b, &mut track);
            track(Loaded::Unscannable(Unscannable::SurfaceUnreadable));
        }
        SurfaceSource::File(p) => read_file(p, &mut track),
        SurfaceSource::Dir(p) => match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_dir() => walk(p, 0, &mut track),
            Ok(m) if m.file_type().is_symlink() => {
                track(Loaded::Unscannable(Unscannable::SurfaceSymlink));
            }
            Ok(_) => track(Loaded::Unscannable(Unscannable::SurfaceNotRegular)),
            Err(_) => track(Loaded::Unscannable(Unscannable::SurfaceUnreadable)),
        },
    }
    let is_dir = matches!(s.source, SurfaceSource::Dir(_));
    let empty = if is_dir {
        total == 0 && !any_unscannable
    } else {
        total == 0 && all_content
    };
    if empty && !s.allow_empty {
        out(Loaded::Unscannable(Unscannable::SurfaceEmpty));
    }
}

/// 登録簿のファイル（解決済みの絶対パス）が面と同じか、その中にあるか。
pub(super) fn registry_inside(registry: &Path, s: &Surface) -> bool {
    match &s.source {
        SurfaceSource::Bytes(_) | SurfaceSource::Incomplete(_) => false,
        SurfaceSource::File(p) => p.canonicalize().is_ok_and(|c| c == registry),
        SurfaceSource::Dir(p) => p.canonicalize().is_ok_and(|c| registry.starts_with(c)),
    }
}
