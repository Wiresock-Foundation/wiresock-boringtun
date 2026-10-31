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
pub(crate) mod inner;
mod types;
pub use controller::Controller;
pub use types::*;
#[cfg(test)]
mod tests;
