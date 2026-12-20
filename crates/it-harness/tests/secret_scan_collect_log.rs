//! TASK-518 (2/6): `log` crate の経路の陽性対照（SECR-23）。`set_logger` はプロセスに 1 回だけなので別のバイナリに分け、
//! 試験は 1 本にして構成を順に流す。assert には一致の有無・件数だけを渡す。
#![cfg(unix)]

use std::io::Write;
use std::sync::OnceLock;

use fandhe_auth_it_harness::secret_scan::{
    CaptureBuffer, Emission, LogCapture, LogPath, SurfaceKind, route_control, run_controls,
};

struct Sink(CaptureBuffer);

impl log::Log for Sink {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, r: &log::Record<'_>) {
        let mut b = self.0.clone();
        let _ = writeln!(b, "{} {} {}", r.level(), r.target(), r.args());
    }
    fn flush(&self) {}
}

static SINK: OnceLock<Sink> = OnceLock::new();

#[test]
fn secr23_log_crate_route_control_detects_one_three_two() {
    let cap = LogCapture::new();
    let buf = cap.buffer(LogPath::LogCrate);
    let sink = SINK.get_or_init(|| Sink(buf.clone()));
    log::set_logger(sink).expect("first logger");
    log::set_max_level(log::LevelFilter::Info);

    let c = route_control(|e| {
        match &e {
            Emission::Leak(_) => {
                let l = e.leak_line().expect("leak line");
                log::info!("{}", String::from_utf8_lossy(&l));
            }
            Emission::Silent => log::info!("nothing to see"),
            Emission::Redacted(s) => log::info!("value={s:?}"),
        }
        buf.take_surface(SurfaceKind::Log)
    });
    let r = run_controls(&c);
    assert!(r.raw_detected() == (1, 1), "raw was not detected 1/1");
    assert!(r.variants_detected() == (3, 3), "variants were not 3/3");
    assert!(
        r.negatives_clean() == (2, 2),
        "negatives were not clean 2/2"
    );
    assert!(r.passed(), "log route control did not pass");
}
