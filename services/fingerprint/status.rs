//! The FP01 status words shared by Fingerprint and Display.
//! Command opcodes are separate. In particular, the request to start
//! identifying is 4, while the resulting identification operation is 2.

pub const MAGIC: u32 = 0x3130_5046;
pub const W_MAGIC: usize = 0;
pub const W_ENROLLED_CNT: usize = 8;
pub const W_OP_KIND: usize = 15;
pub const W_OP_STATUS: usize = 16;
pub const W_LAST_ID: usize = 19;
pub const W_EVENT_SEQ: usize = 27;

pub const OP_IDENTIFY: u32 = 2;
pub const OS_MATCH: u32 = 4;
pub const OS_NOMATCH: u32 = 5;
pub const OS_BAD_QUALITY: u32 = 6;
