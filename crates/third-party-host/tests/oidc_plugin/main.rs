//! 同梱の OIDC Plugin を、第三者の組込み先の側から公開 API だけで使う試験（`PLG-42`・`PLG-8`。#8202）。
//!
//! plugin の crate では登録簿を使えない（`scripts/check-plugin-args.sh` の P3）ので、ここに置く。
//! 外向き通信は模擬（〔仮想〕〔モック〕。確定に数えない）。

mod discovery;
mod google_settings;
mod jwks_fetch;
mod jwks_source;
mod support;
mod token_exchange;
