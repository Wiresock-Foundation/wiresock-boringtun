//! A pure, opt-in DPLPMTUD controller. No transport adapter is installed by this module.
//!
//! Verified receipts are constructed only inside the library after authentication.
//! External code cannot assert delivery:
//! ```compile_fail
//! use boringtun::pmtu::VerifiedAck;
//! let forged = VerifiedAck { receipt: todo!(), observed: todo!(), receiver_nonce: [1; 16] };
//! ```
//! ```compile_fail
//! use boringtun::pmtu::CapabilityConfirmed;
//! let forged = CapabilityConfirmed::new(todo!(), [1; 16], 1, todo!());
//! ```

//!
//! Host use remains opt-in and requires a separately implemented, qualified adapter:
//! ```
//! use boringtun::pmtu::{Controller, Config, Event, MonotonicMillis, State};
//! let mut controller = Controller::new(Config::default(), [1; 16]).unwrap();
//! assert_eq!(controller.status().state, State::Disabled);
//! assert!(controller.on_event(MonotonicMillis(0), Event::Tick).is_empty());
//! ```
//! The following construction paths are also unavailable outside this crate:
//! ```compile_fail
//! use boringtun::pmtu::VerifiedAck;
//! let forged = VerifiedAck::new(todo!(), todo!(), [1; 16]);
//! ```
//! ```compile_fail
//! use boringtun::pmtu::CapabilityConfirmed;
//! let forged = CapabilityConfirmed { receipt: todo!(), receiver_nonce: [1; 16], selected_version: 1, receive_max: todo!() };
//! ```

mod controller;
pub mod hints;
pub(crate) mod inner;
#[cfg(feature = "ffi-bindings")]
pub(crate) mod owner;
#[cfg(any(feature = "device", feature = "ffi-bindings"))]
pub(crate) mod shared;
mod types;
pub use controller::Controller;
#[cfg(feature = "ffi-bindings")]
pub use owner::{
    flags as event_flags, CallDisposition, CallLimits, CallOutcome, HostEvent, InnerFacts,
    OutputKind, OwnerConfig, OwnerError, OwnerReason, OwnerStatus, PathFacts, PmtuTunnel,
    ProfileUpdate, RefusedCode, RxFacts, HOST_ENCRYPTED_FRAGMENTS, HOST_FEEDBACK_INJECTION,
    HOST_IPV6_UNSUPPORTED, QUAL_CACHE_BYPASS, QUAL_DIRECT_UDP, QUAL_EXACT_RECEIVE,
    QUAL_NO_FRAGMENTATION, QUAL_ONE_DATAGRAM,
};
pub use types::*;
#[cfg(test)]
mod tests;
