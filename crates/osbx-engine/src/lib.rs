//! `osbx-engine` — sandbox runtime engine library and `osbxd` daemon.

pub mod dockerfile;
pub mod images;
pub mod iso9660;
pub mod kits;
pub mod lifecycle;
pub mod mslink;
pub mod server;
pub mod state;
pub mod supervisor;
pub mod sys;
pub mod winbuild;
pub mod windows;
pub mod winiso;
pub mod wintpl;

pub use server::{EngineService, handle_request};
