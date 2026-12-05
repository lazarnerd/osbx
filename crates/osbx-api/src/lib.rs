//! Shared wire protocol, HTTP/1.1 + Upgrade transport, TLS/Bearer auth, local IPC, and typed
//! clients for `osbxd` (the osbx sandbox engine daemon) and `osbx-secretsd` (the standalone
//! secrets daemon).

pub mod engine_client;
pub mod http;
pub mod secrets_client;
pub mod server;
pub mod tls;
pub mod transport;
pub mod types;

pub use engine_client::EngineClient;
pub use secrets_client::SecretsClient;
pub use transport::{AutoStartConfig, ClientConfig, Endpoint, LocalAddr};
