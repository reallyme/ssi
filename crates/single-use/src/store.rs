// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Single-use value store trait, typed errors, and an in-memory implementation.

use std::sync::{Arc, Mutex, MutexGuard};
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

mod track_expirations;

use track_expirations::{SingleUseKeyKind, SingleUseState, StoredExpiration, StoredKey};

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
const DEFAULT_MAX_ENTRIES: usize = 65_536;
const SINGLE_USE_NAMESPACE_COUNT: usize = 5;
pub(crate) const MAX_SINGLE_USE_KEY_BYTES: usize = 1_024;
include!("generated/store_symbols_api.rs");

include!("generated/store_models_api.rs");

impl From<SingleUseError> for IdentityCoreErrorReason {
    fn from(reason: SingleUseError) -> Self {
        match reason {
            SingleUseError::Rejected => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SINGLE_USE_REJECTED
            }
            SingleUseError::Unavailable => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SINGLE_USE_UNAVAILABLE
            }
            SingleUseError::InvalidKey | SingleUseError::InvalidExpiry => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SINGLE_USE_INVALID_KEY
            }
            SingleUseError::CapacityExceeded => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SINGLE_USE_UNAVAILABLE
            }
        }
    }
}

include!("generated/store_providers_api.rs");

include!("generated/store_boundary_api.rs");

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Default for SystemSingleUseClock {
    fn default() -> Self {
        Self {
            monotonic_origin: Instant::now(),
        }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl SingleUseClock for SystemSingleUseClock {
    fn now(&self) -> SingleUseResult<SingleUseTime> {
        let unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SingleUseError::Unavailable)?
            .as_secs();
        Ok(SingleUseTime {
            unix_seconds,
            monotonic_seconds: self.monotonic_origin.elapsed().as_secs(),
        })
    }
}

include!("generated/store_domain_api.rs");

impl core::fmt::Debug for InMemorySingleUseStore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("InMemorySingleUseStore")
            .field("entries", &"<redacted>")
            .field("max_entries", &self.max_entries)
            .field("max_entries_per_namespace", &self.max_entries_per_namespace)
            .field("max_ttl_secs", &self.max_ttl_secs)
            .finish()
    }
}

impl Drop for InMemorySingleUseStore {
    fn drop(&mut self) {
        let entries = match self.inner.get_mut() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };
        entries.entries.clear();
        while let Some((_, mut keys)) = entries.monotonic_expirations.pop_first() {
            keys.clear();
        }
        while let Some((_, mut keys)) = entries.absolute_expirations.pop_first() {
            keys.clear();
        }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Default for InMemorySingleUseStore {
    fn default() -> Self {
        Self {
            inner: Mutex::new(SingleUseState::default()),
            clock: Arc::new(SystemSingleUseClock::default()),
            max_entries: DEFAULT_MAX_ENTRIES,
            max_entries_per_namespace: namespace_limit(DEFAULT_MAX_ENTRIES),
            max_ttl_secs: DEFAULT_MAX_SINGLE_USE_TTL_SECS,
        }
    }
}

include!("generated/store_methods_api.rs");

impl InMemorySingleUseStore {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[must_use]
    fn new_impl() -> Self {
        Self::default()
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn with_max_entries_impl(max_entries: usize) -> SingleUseResult<Self> {
        Self::with_limits(max_entries, DEFAULT_MAX_SINGLE_USE_TTL_SECS)
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn with_limits_impl(max_entries: usize, max_ttl_secs: u64) -> SingleUseResult<Self> {
        Self::with_clock_and_limits(
            Arc::new(SystemSingleUseClock::default()),
            max_entries,
            max_ttl_secs,
        )
    }

    fn with_clock_and_limits_impl(
        clock: Arc<dyn SingleUseClock>,
        max_entries: usize,
        max_ttl_secs: u64,
    ) -> SingleUseResult<Self> {
        if max_entries == 0 {
            return Err(SingleUseError::CapacityExceeded);
        }
        if max_ttl_secs == 0 {
            return Err(SingleUseError::InvalidExpiry);
        }
        Ok(Self {
            inner: Mutex::new(SingleUseState::default()),
            clock,
            max_entries,
            max_entries_per_namespace: namespace_limit(max_entries),
            max_ttl_secs,
        })
    }

    fn lock(&self) -> SingleUseResult<MutexGuard<'_, SingleUseState>> {
        self.inner.lock().map_err(|_| SingleUseError::Unavailable)
    }

    fn expiration(
        &self,
        now: SingleUseTime,
        expires_at_unix: u64,
    ) -> SingleUseResult<StoredExpiration> {
        let latest_expiry = now
            .unix_seconds
            .checked_add(self.max_ttl_secs)
            .ok_or(SingleUseError::InvalidExpiry)?;
        if expires_at_unix <= now.unix_seconds || expires_at_unix > latest_expiry {
            return Err(SingleUseError::InvalidExpiry);
        }
        let ttl = expires_at_unix
            .checked_sub(now.unix_seconds)
            .ok_or(SingleUseError::InvalidExpiry)?;
        let monotonic_deadline = now
            .monotonic_seconds
            .checked_add(ttl)
            .ok_or(SingleUseError::InvalidExpiry)?;
        Ok(StoredExpiration {
            expires_at_unix,
            monotonic_deadline,
        })
    }

    fn lock_at_current_time(
        &self,
    ) -> SingleUseResult<(MutexGuard<'_, SingleUseState>, SingleUseTime)> {
        let mut state = self.lock()?;
        // Read the clock after acquiring the state lock. Otherwise two callers
        // can sample time in one order and update state in the opposite order.
        let mut now = self.clock.now()?;
        now.monotonic_seconds = state.observe_monotonic_time(now.monotonic_seconds);
        state.prune(now.monotonic_seconds, now.unix_seconds);
        Ok((state, now))
    }

    fn ensure_capacity(
        &self,
        state: &SingleUseState,
        namespace: SingleUseNamespace,
    ) -> SingleUseResult<()> {
        let namespace_count = state
            .namespace_counts
            .get(namespace_index(namespace))
            .ok_or(SingleUseError::CapacityExceeded)?;
        if state.entries.len() >= self.max_entries
            || *namespace_count >= self.max_entries_per_namespace
        {
            return Err(SingleUseError::CapacityExceeded);
        }
        Ok(())
    }
}

pub(crate) fn validate_key(key: &str) -> SingleUseResult<()> {
    if key.is_empty() || key.len() > MAX_SINGLE_USE_KEY_BYTES {
        return Err(SingleUseError::InvalidKey);
    }
    Ok(())
}

const fn namespace_limit(max_entries: usize) -> usize {
    max_entries.div_ceil(SINGLE_USE_NAMESPACE_COUNT)
}

const fn namespace_index(namespace: SingleUseNamespace) -> usize {
    match namespace {
        SingleUseNamespace::Dpop => 0,
        SingleUseNamespace::WalletAttestation => 1,
        SingleUseNamespace::OpenId4VciCredentialNonce => 2,
        SingleUseNamespace::OpenId4VpRequestNonce => 3,
        SingleUseNamespace::Application => 4,
    }
}

impl SingleUseStore for InMemorySingleUseStore {
    fn put(
        &self,
        namespace: SingleUseNamespace,
        key: &str,
        expires_at_unix: u64,
    ) -> SingleUseResult<()> {
        validate_key(key)?;
        let (mut state, now) = self.lock_at_current_time()?;
        let expiration = self.expiration(now, expires_at_unix)?;
        let stored_key = StoredKey::new(namespace, SingleUseKeyKind::Consumable, key);
        if let Some(previous_expiration) = state.entries.get_mut(&stored_key) {
            if previous_expiration.expires_at_unix == expires_at_unix {
                return Ok(());
            }
            let replaced_expiration = *previous_expiration;
            *previous_expiration = expiration;
            state.unschedule_expiration(&stored_key, replaced_expiration);
            state.schedule_expiration(&stored_key, expiration);
            return Ok(());
        }
        self.ensure_capacity(&state, namespace)?;
        let namespace_index = namespace_index(namespace);
        let next_count = state
            .namespace_counts
            .get(namespace_index)
            .ok_or(SingleUseError::CapacityExceeded)?
            .checked_add(1)
            .ok_or(SingleUseError::CapacityExceeded)?;
        state.schedule_expiration(&stored_key, expiration);
        state.entries.insert(stored_key, expiration);
        let count = state
            .namespace_counts
            .get_mut(namespace_index)
            .ok_or(SingleUseError::CapacityExceeded)?;
        *count = next_count;
        Ok(())
    }

    fn record_once(
        &self,
        namespace: SingleUseNamespace,
        key: &str,
        expires_at_unix: u64,
    ) -> SingleUseResult<()> {
        validate_key(key)?;
        let (mut state, now) = self.lock_at_current_time()?;
        let expiration = self.expiration(now, expires_at_unix)?;
        let stored_key = StoredKey::new(namespace, SingleUseKeyKind::Recorded, key);
        if state.entries.contains_key(&stored_key) {
            return Err(SingleUseError::Rejected);
        }
        self.ensure_capacity(&state, namespace)?;
        let namespace_index = namespace_index(namespace);
        let next_count = state
            .namespace_counts
            .get(namespace_index)
            .ok_or(SingleUseError::CapacityExceeded)?
            .checked_add(1)
            .ok_or(SingleUseError::CapacityExceeded)?;
        state.schedule_expiration(&stored_key, expiration);
        state.entries.insert(stored_key, expiration);
        let count = state
            .namespace_counts
            .get_mut(namespace_index)
            .ok_or(SingleUseError::CapacityExceeded)?;
        *count = next_count;
        Ok(())
    }

    fn consume(&self, namespace: SingleUseNamespace, key: &str) -> SingleUseResult<()> {
        validate_key(key)?;
        let stored_key = StoredKey::new(namespace, SingleUseKeyKind::Consumable, key);
        let (mut state, now) = self.lock_at_current_time()?;
        match state.remove_entry(&stored_key) {
            Some((owned_key, expiration))
                if expiration.monotonic_deadline > now.monotonic_seconds
                    && expiration.expires_at_unix > now.unix_seconds =>
            {
                state.unschedule_expiration(&owned_key, expiration);
                Ok(())
            }
            Some((owned_key, expiration)) => {
                state.unschedule_expiration(&owned_key, expiration);
                Err(SingleUseError::Rejected)
            }
            _ => Err(SingleUseError::Rejected),
        }
    }

    fn prune(&self) -> SingleUseResult<()> {
        let _state = self.lock_at_current_time()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "store_proto_error_tests.rs"]
mod proto_error_tests;

#[cfg(test)]
#[path = "store_expiration_index_tests.rs"]
mod expiration_index_tests;
