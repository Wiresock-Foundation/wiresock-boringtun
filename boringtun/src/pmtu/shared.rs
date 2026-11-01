// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The process-wide DPLPMTUD accounting authority (R3 sections 6, 8 and 9).
//!
//! One [`Accounting`] holds every budget that R3 makes process-wide: the E
//! initiation and response admission buckets, the shared inner-feedback
//! bucket and the 8 MiB retained-inner pool. Every owner in the process --
//! each FFI context and, on Linux, every Device -- spends from the same
//! [`Accounting::global`] instance, so creating another context or Device never
//! replenishes or doubles a process-wide allowance.
//!
//! # Clock domains
//!
//! Owners keep their own clocks for everything per-peer: an FFI context's
//! controller, codec deadlines, per-peer pacing and per-peer response bucket
//! run on the host's monotonic milliseconds, and a Device's on its process
//! epoch. Two hosts' clocks cannot be compared, so the shared buckets are
//! charged on one accounting clock, [`Accounting::now`] -- milliseconds since
//! this instance was made, read from the same monotonic source the Device
//! uses, which therefore shares the domain (the global Device process state
//! takes this instance's epoch). An FFI owner moves the shared admission
//! buckets into its host domain for the one call that uses them
//! ([`SharedAdmission::rebased`]) and back afterwards, so refills are always
//! accounting-clock elapsed time and retry instants come back in host time.
//! The shared feedback bucket is charged on the accounting clock directly
//! (an FFI owner's per-peer feedback bucket lives in the same domain).
//!
//! The accounting clock is used for rate accounting only: no deadline,
//! evidence lease, confirmation or controller decision ever reads it.
//!
//! Lock order: these are leaf locks. They are taken briefly, after any tunnel
//! lock, and no code calls into host code -- the logging callback included --
//! or takes a tunnel lock while holding one.

use std::convert::TryFrom;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::{Mutex, MutexGuard};

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;
#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;

use super::inner::SharedFeedbackLimiter;
use super::MonotonicMillis;
use crate::noise::pmtu_control::SharedAdmission;

/// The process-wide retained-inner pool (R3 section 9).
pub(crate) const RETAINED_POOL_BYTES: usize = 8 * 1024 * 1024;

/// See the module documentation.
pub(crate) struct Accounting {
    epoch: Instant,
    admission: Mutex<SharedAdmission>,
    feedback: Mutex<SharedFeedbackLimiter>,
    pool_used: Mutex<usize>,
    pool_limit: usize,
    /// Never-reused owner attachment tokens; 0 is never issued.
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    next_attachment: AtomicU64,
    /// A test's manual accounting clock (`u64::MAX`: off).
    #[cfg(test)]
    manual: AtomicU64,
}

impl Accounting {
    pub(crate) fn new() -> Self {
        Self::with_pool_limit(RETAINED_POOL_BYTES)
    }

    pub(crate) fn with_pool_limit(pool_limit: usize) -> Self {
        Self {
            epoch: Instant::now(),
            admission: Mutex::new(SharedAdmission::new()),
            feedback: Mutex::new(SharedFeedbackLimiter::new()),
            pool_used: Mutex::new(0),
            pool_limit,
            next_attachment: AtomicU64::new(1),
            #[cfg(test)]
            manual: AtomicU64::new(u64::MAX),
        }
    }

    /// The process's one instance, shared by every FFI context and Device.
    pub(crate) fn global() -> &'static Arc<Accounting> {
        static GLOBAL: OnceLock<Arc<Accounting>> = OnceLock::new();
        GLOBAL.get_or_init(|| Arc::new(Accounting::new()))
    }

    /// The monotonic source the accounting clock counts from.
    #[cfg(feature = "device")]
    pub(crate) fn epoch(&self) -> Instant {
        self.epoch
    }

    /// Milliseconds on the accounting clock; rate accounting only.
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    pub(crate) fn now(&self) -> MonotonicMillis {
        #[cfg(test)]
        {
            let manual = self.manual.load(Ordering::Relaxed);
            if manual != u64::MAX {
                return MonotonicMillis(manual);
            }
        }
        let ms = Instant::now().duration_since(self.epoch).as_millis();
        MonotonicMillis(u64::try_from(ms).unwrap_or(u64::MAX))
    }

    pub(crate) fn admission(&self) -> MutexGuard<'_, SharedAdmission> {
        self.admission.lock()
    }

    pub(crate) fn feedback(&self) -> MutexGuard<'_, SharedFeedbackLimiter> {
        self.feedback.lock()
    }

    /// Reserve `bytes` of the retained pool before anything is copied.
    pub(crate) fn reserve(&self, bytes: usize) -> bool {
        let mut used = self.pool_used.lock();
        match used.checked_add(bytes) {
            Some(total) if total <= self.pool_limit => {
                *used = total;
                true
            }
            _ => false,
        }
    }

    /// Release a reservation, once.
    pub(crate) fn release(&self, bytes: usize) {
        let mut used = self.pool_used.lock();
        debug_assert!(*used >= bytes, "pool released more than reserved");
        *used = used.saturating_sub(bytes);
    }

    #[cfg(any(test, feature = "device"))]
    pub(crate) fn pool_used(&self) -> usize {
        *self.pool_used.lock()
    }

    /// A never-reused attachment token; `None` once spent (fail closed).
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    pub(crate) fn next_attachment(&self) -> Option<u64> {
        self.next_attachment
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                if n == 0 {
                    None
                } else {
                    Some(n.checked_add(1).unwrap_or(0))
                }
            })
            .ok()
            .filter(|&n| n != 0)
    }
}

#[cfg(all(test, feature = "ffi-bindings"))]
impl Accounting {
    /// An instance whose accounting clock is driven by the test.
    pub(crate) fn with_manual_clock(start: u64) -> Self {
        let a = Self::new();
        a.manual.store(start, Ordering::Relaxed);
        a
    }

    pub(crate) fn set_manual(&self, ms: u64) {
        self.manual.store(ms, Ordering::Relaxed);
    }

    pub(crate) fn set_next_attachment(&self, next: u64) {
        self.next_attachment.store(next, Ordering::Relaxed);
    }

    /// Whether any accounting leaf lock is held now.
    pub(crate) fn any_locked(&self) -> bool {
        self.admission.is_locked() || self.feedback.is_locked() || self.pool_used.is_locked()
    }
}
