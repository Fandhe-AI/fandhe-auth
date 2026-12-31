//! 出荷している `OutboundJwksFetch` を [`JwksFetchUnderTest`] に包んで流す。

use fandhe_auth_core::external_login::{PluginError, ValidConnection};
use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundHttp};
use fandhe_auth_db_tests::suite::{JwksFetchUnderTest, jwks_fetch};
use fandhe_auth_plugin_oidc::jwks::{
    ConnectionKeySource, JwksFetch, JwksFetchLimits, OutboundJwksFetch,
};

use crate::{LIMIT, advance};

// 上限は試験用の仮の値（本番の値ではない）。
const MAX: usize = 4096;

struct Shipped;

impl JwksFetchUnderTest for Shipped {
    fn max_body_len(&self) -> usize {
        MAX
    }

    async fn fetch<H: OutboundHttp>(
        &self,
        connection: &ValidConnection,
        outbound: &ConnectionOutbound<'_, H>,
    ) -> Result<(), PluginError> {
        let source =
            ConnectionKeySource::from_valid(connection).ok_or(PluginError::InvalidResponse)?;
        let fetcher = OutboundJwksFetch::new(outbound, JwksFetchLimits::new(MAX));
        fetcher.fetch(&source).await.map(|_| ())
    }
}

#[test]
fn host_24_outbound_jwks_fetch_passes_the_port_duties() {
    jwks_fetch("OutboundJwksFetch", &Shipped, advance, LIMIT);
}
