pub mod admin;
pub mod approval;
pub mod auth;
pub mod config;
pub mod error;
pub mod http;
pub mod policy;
pub mod registry;
pub mod server;
pub mod store;

pub const PRODUCT: &str = "JOONS 3.0";
pub const MODULE: &str = "JOONS Gateway 261218";
pub const REVISION: &str = "261218";
pub const BUILD_COMMIT: &str = env!("JOONS_BUILD_COMMIT");
