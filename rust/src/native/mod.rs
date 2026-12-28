//! Native macOS boundaries. Mutations are restricted to explicit callers;
//! discovery, journal parsing and tests never contact the installed helper.
pub mod netcfg;
pub mod portaltransport;
pub mod routeassert;
pub mod supervisor;
pub(crate) mod util;
