//! ログと誤りの応答の見本の収集（TASK-518 2/6。SECR-23・SECR-26・AAUD-30・AAUD-31）。
//!
//! 役割: ログを経路ごと（stdout・stderr・`tracing`・`log`）に捕まえ、誤りの応答の見本を集めて、走査の入力
//! [`Surface`] にする。本文は 16 進の `SecretString` で持ち、`Debug` は固定の語か件数だけ（SECR-11・SECR-30）。
//! 契約: 空の経路・空の見本は面にしたうえで空を許さず、走査側で検査不能（2）になる（口を持たない）。
//! プロセス内の stdout・stderr は捕まえない（`unsafe` 禁止）。子プロセスの `Output` から取る。
//! 合格は AAUD-30・AAUD-31 の確定ではない（ACPT-7）。名前は仮置きで、人が確認する。

use std::error::Error;
use std::fmt::{self, Debug, Display, Write as _};
use std::io;
use std::process::Output;
use std::sync::{Arc, Mutex, MutexGuard};

use fandhe_auth_secret::SecretString;

use super::builtin::{random_value, stage_registry};
use super::{PowerControl, Surface, SurfaceKind, SurfaceSource, encode};
use crate::scan_registry::RegistryKind;

const MAX_CHAIN: usize = 16;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn hex_string(bytes: &[u8]) -> SecretString {
    SecretString::new(String::from_utf8(encode::hex(bytes, false)).unwrap_or_default())
}

pub(super) fn join_surface(
    kind: SurfaceKind,
    pieces: &[SecretString],
    incomplete: bool,
) -> Surface {
    let mut all = String::new();
    for p in pieces {
        all.push_str(p.expose());
    }
    let hex = SecretString::new(all);
    Surface {
        kind,
        source: if incomplete {
            SurfaceSource::Incomplete(hex)
        } else {
            SurfaceSource::Bytes(hex)
        },
        allow_empty: false,
    }
}

/// 捕獲の受け口。書かれた片を 16 進の `SecretString` で貯める。`Clone` は同じ貯め先を指す。
#[derive(Clone, Default)]
pub struct CaptureBuffer {
    pieces: Arc<Mutex<Vec<SecretString>>>,
}

impl CaptureBuffer {
    /// 空の受け口。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 何も書かれていないか。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        lock(&self.pieces).is_empty()
    }

    /// 貯めた片を面として取り出し、空にする。空なら走査側で検査不能になる。
    #[must_use]
    pub fn take_surface(&self, kind: SurfaceKind) -> Surface {
        let taken = std::mem::take(&mut *lock(&self.pieces));
        join_surface(kind, &taken, false)
    }
}

impl fmt::Debug for CaptureBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaptureBuffer")
    }
}

impl io::Write for CaptureBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !buf.is_empty() {
            lock(&self.pieces).push(hex_string(buf));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// ログの経路（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LogPath {
    Stdout,
    Stderr,
    Tracing,
    LogCrate,
}

impl LogPath {
    /// 面にするときの並び。
    pub const ALL: [Self; 4] = [Self::Stdout, Self::Stderr, Self::Tracing, Self::LogCrate];

    /// 固定の語。
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Tracing => "tracing",
            Self::LogCrate => "log",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Stdout => 0,
            Self::Stderr => 1,
            Self::Tracing => 2,
            Self::LogCrate => 3,
        }
    }
}

/// ログの集め役。経路ごとに受け口を持つ。空の経路を許す口は無い。
#[derive(Clone, Default)]
pub struct LogCapture {
    buffers: [CaptureBuffer; 4],
}

impl fmt::Debug for LogCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogCapture")
    }
}

impl LogCapture {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 経路の受け口の複製（`tracing`・`log` の受け側へ渡す）。
    #[must_use]
    pub fn buffer(&self, path: LogPath) -> CaptureBuffer {
        self.buffers[path.index()].clone()
    }

    /// 子プロセスの stdout・stderr を各経路へ貯める。
    pub fn push_output(&self, out: &Output) {
        let mut so = self.buffer(LogPath::Stdout);
        let mut se = self.buffer(LogPath::Stderr);
        let _ = io::Write::write(&mut so, &out.stdout);
        let _ = io::Write::write(&mut se, &out.stderr);
    }

    /// 出力が 0 の経路の固定の語（記録用。本文は出さない）。
    #[must_use]
    pub fn empty_paths(&self) -> Vec<&'static str> {
        LogPath::ALL
            .into_iter()
            .filter(|p| self.buffers[p.index()].is_empty())
            .map(LogPath::label)
            .collect()
    }

    /// `LogPath::ALL` の順に 4 面（空の経路も含める）。
    #[must_use]
    pub fn into_surfaces(self) -> Vec<Surface> {
        LogPath::ALL
            .into_iter()
            .map(|p| self.buffers[p.index()].take_surface(SurfaceKind::Log))
            .collect()
    }
}

/// 誤りの応答の見本の集め役。`Debug` は件数だけ。
#[derive(Default)]
pub struct ErrorSamples {
    lines: Vec<SecretString>,
    /// 整形の失敗・連鎖の打ち切りがあった（走査側で検査不能になる）。
    incomplete: bool,
}

impl fmt::Debug for ErrorSamples {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErrorSamples")
            .field("len", &self.lines.len())
            .field("incomplete", &self.incomplete)
            .finish()
    }
}

impl ErrorSamples {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    fn line(&mut self, tag: &str, body: &str) {
        self.lines
            .push(hex_string(format!("{tag}: {body}\n").as_bytes()));
    }

    /// 整形して 1 行にする。整形が失敗したら見本にせず、取りこぼしとして覚える。
    fn format_line(&mut self, tag: &str, f: impl FnOnce(&mut String) -> fmt::Result) {
        let mut s = String::new();
        if f(&mut s).is_ok() {
            self.line(tag, &s);
        } else {
            self.incomplete = true;
        }
    }

    /// 取りこぼしがあったか（整形の失敗・連鎖の打ち切り）。あれば面は検査不能になる。
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        self.incomplete
    }

    /// `Display` の見本。
    pub fn push_display(&mut self, v: &dyn Display) {
        self.format_line("display", |s| write!(s, "{v}"));
    }

    /// `Debug`（`{:?}`・`{:#?}`）の見本。
    pub fn push_debug(&mut self, v: &dyn Debug) {
        self.format_line("debug", |s| write!(s, "{v:?}"));
        self.format_line("debug-alt", |s| write!(s, "{v:#?}"));
    }

    /// 誤りと `source()` の連鎖の各段の `Display`・`Debug`（深さは 16 まで。超えたら検査不能）。
    pub fn push_error(&mut self, e: &dyn Error) {
        let mut cur: Option<&dyn Error> = Some(e);
        let mut depth = 0;
        while let Some(err) = cur {
            if depth >= MAX_CHAIN {
                self.incomplete = true;
                break;
            }
            self.push_display(&err);
            self.push_debug(&err);
            cur = err.source();
            depth += 1;
        }
    }

    /// 見本を `ErrorSample` の面にする。空なら走査側で検査不能になる。
    #[must_use]
    pub fn into_surface(self) -> Surface {
        join_surface(SurfaceKind::ErrorSample, &self.lines, self.incomplete)
    }
}

/// 経路の対照が出させる中身。`Debug` は値を出さない。
pub enum Emission<'a> {
    /// 値を 1 つ含む 1 行（形ごとに 1 回）。16 進の `SecretString` で持つ（SECR-30・SECR-33）。
    /// 送出の直前に [`Emission::leak_line`] で局所に戻す。
    Leak(SecretString),
    /// 値を書かない固定の行。
    Silent,
    /// `SecretString` そのもの（`{:?}` で出させる。値は出ない）。
    Redacted(&'a SecretString),
}

impl Emission<'_> {
    /// `Leak` の行を局所に復元する（送出の直前だけで使い、保持しない）。`Leak` 以外は `None`。
    #[must_use]
    pub fn leak_line(&self) -> Option<Vec<u8>> {
        match self {
            Self::Leak(h) => Some(encode::hex_decode(h.expose().as_bytes()).unwrap_or_default()),
            _ => None,
        }
    }
}

impl fmt::Debug for Emission<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Emission")
    }
}

/// 経路ごとの陽性対照（AAUD-31）。`emit` は中身を経路に流し、通った面を返す。値は実行時の乱数。
pub fn route_control(mut emit: impl FnMut(Emission<'_>) -> Surface) -> PowerControl {
    let v = random_value();
    let (registry, stage) = stage_registry(&v);
    let leak = |bytes: Vec<u8>| {
        let mut line = b"refresh_token=".to_vec();
        line.extend(bytes);
        Emission::Leak(hex_string(&line))
    };
    let secret = SecretString::new(String::from_utf8(v.clone()).unwrap_or_default());
    PowerControl {
        registry,
        stage,
        leaked: RegistryKind::RefreshToken,
        raw: vec![emit(leak(v.clone()))],
        base64: vec![emit(leak(encode::b64(&v, false)))],
        base64url: vec![emit(leak(encode::b64(&v, true)))],
        hex: vec![emit(leak(encode::hex(&v, false)))],
        negatives: [
            vec![emit(Emission::Silent)],
            vec![emit(Emission::Redacted(&secret))],
        ],
    }
}
