pub mod addrplan;
pub mod app;
pub mod check;
pub mod clock;
pub mod dnswire;
pub mod error;
pub mod flows;
pub mod hostnat;
pub mod hostrules;
pub mod names;
pub mod netscript;
pub mod nftscript;
pub mod packet;
pub mod paths;
pub mod proof;
pub mod protocol;
pub mod ranges;
pub mod record;
pub mod report;
pub mod resolve;
pub mod ruleset;
pub mod scope;
pub mod text;

#[cfg(target_os = "linux")]
pub mod linux;

pub const EXIT_NOT_STARTED: i32 = 70;
pub const EXIT_NOT_PROVEN: i32 = 71;
pub const EXIT_RECORD_FAILED: i32 = 72;
