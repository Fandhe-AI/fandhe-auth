//! 期限の時刻を引数の時刻だけで決める property test（`DPOL-3`）。枠は `crate::purity_frame`。

use std::time::Duration;

use super::flow_ttl::{FlowTtl, FlowTtlError};
use crate::auth_config::AuthConfig;
use crate::purity_frame::{Generated, config, same_output};
use proptest::prelude::*;

proptest! {
    #![proptest_config(config())]

    #[test]
    fn dpol3_flow_expiry_is_same_for_same_time(g in (any::<i64>(), 1u32..=900_000).prop_map(Generated)) {
        let (now, ttl_ms) = g.0;
        let cfg = AuthConfig::new().with_external_login_flow_ttl(Duration::from_millis(u64::from(ttl_ms)));
        let ttl = FlowTtl::from_config(&cfg).unwrap();
        prop_assert!(same_output(|| ttl.expires_at(now)), "flow expiry differs between runs");
        let expected = now.checked_add(i64::from(ttl_ms));
        match ttl.expires_at(now) {
            Ok(e) => prop_assert!(Some(e.as_millis()) == expected, "expiry differs from checked add"),
            Err(e) => prop_assert!(
                expected.is_none() && e == FlowTtlError::NotRepresentable,
                "overflow is not rejected as not representable"
            ),
        }
    }
}
