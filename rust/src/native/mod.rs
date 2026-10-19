//! Native macOS boundaries. Mutations are restricted to explicit callers;
//! discovery, journal parsing and tests never contact the installed helper.
pub mod netcfg;
pub mod netenv;
pub mod portaltransport;
pub mod routeassert;
pub mod supervisor;
mod util;
