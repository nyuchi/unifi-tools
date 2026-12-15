//! Zone resolution (the port of `scripts/network/zonemap.mjs`): the firewall
//! zone of an address is the zone of the network that owns it, never a lookup
//! by zone name.
pub use crate::unifi::{NetInfo, ZoneRef, assert_unique_zone_names, binding_body, is_private, zone_for_ip};
