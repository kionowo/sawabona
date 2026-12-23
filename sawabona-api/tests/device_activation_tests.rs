//! Integration tests for device activation logic.
//!
//! These tests verify the activation-limit enforcement and counter consistency
//! rules without requiring a running database. They exercise the decision logic
//! extracted from the `validate_license` handler:
//!
//! 1. Reactivating an inactive device at-limit must be rejected.
//! 2. Reactivating an inactive device below-limit must be allowed and must
//!    increment `current_activations`.
//! 3. Touching an already-active device must NOT change the counter.
//! 4. Deactivate/reactivate cycles must keep the counter accurate.

/// Simulated license state — mirrors the relevant fields of `License`.
#[derive(Debug, Clone)]
struct SimLicense {
    max_activations: i64,
    current_activations: i64,
}

/// Simulated device state — mirrors the relevant fields of `Device`.
#[derive(Debug, Clone)]
struct SimDevice {
    fingerprint: String,
    is_active: bool,
}

/// Simulated activation store — mimics transactional device management.
struct ActivationStore {
    license: SimLicense,
    devices: Vec<SimDevice>,
}

/// Result of an activation attempt.
#[derive(Debug, PartialEq)]
enum ActivationResult {
    /// Device was already active — only last_seen updated.
    AlreadyActive,
    /// Device was inactive and has been reactivated.
    Reactivated,
    /// New device registered.
    NewDevice,
    /// Activation denied — limit reached.
    LimitReached { active: i64, max: i64 },
}

impl ActivationStore {
    fn new(max_activations: i64) -> Self {
        Self {
            license: SimLicense {
                max_activations,
                current_activations: 0,
            },
            devices: Vec::new(),
        }
    }

    fn active_count(&self) -> i64 {
        self.devices.iter().filter(|d| d.is_active).count() as i64
    }

    /// Mirrors the transactional activation logic in `validate_license`.
    fn activate_device(&mut self, fingerprint: &str) -> ActivationResult {
        // Find index of existing device (avoids holding a mutable borrow
        // across the active_count() call).
        let existing_idx = self
            .devices
            .iter()
            .position(|d| d.fingerprint == fingerprint);

        if let Some(idx) = existing_idx {
            if self.devices[idx].is_active {
                // Already active — just touch last_seen, no counter change.
                return ActivationResult::AlreadyActive;
            }

            // Inactive device — enforce max-activation guard before reactivating
            let active = self.active_count();
            if active >= self.license.max_activations {
                return ActivationResult::LimitReached {
                    active,
                    max: self.license.max_activations,
                };
            }

            // Reactivate
            self.devices[idx].is_active = true;
            self.license.current_activations += 1;
            return ActivationResult::Reactivated;
        }

        // New device — enforce max-activation guard
        let active = self.active_count();
        if active >= self.license.max_activations {
            return ActivationResult::LimitReached {
                active,
                max: self.license.max_activations,
            };
        }

        self.devices.push(SimDevice {
            fingerprint: fingerprint.to_string(),
            is_active: true,
        });
        self.license.current_activations += 1;
        ActivationResult::NewDevice
    }

    /// Deactivate a device by fingerprint (mirrors device deactivation).
    fn deactivate_device(&mut self, fingerprint: &str) -> bool {
        if let Some(dev) = self
            .devices
            .iter_mut()
            .find(|d| d.fingerprint == fingerprint)
        {
            if dev.is_active {
                dev.is_active = false;
                self.license.current_activations -= 1;
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn test_reactivation_at_limit_rejected() {
    // License allows 2 activations.
    let mut store = ActivationStore::new(2);

    // Activate two devices — fills the limit.
    assert_eq!(store.activate_device("dev-A"), ActivationResult::NewDevice);
    assert_eq!(store.activate_device("dev-B"), ActivationResult::NewDevice);
    assert_eq!(store.license.current_activations, 2);
    assert_eq!(store.active_count(), 2);

    // Deactivate dev-A.
    assert!(store.deactivate_device("dev-A"));
    assert_eq!(store.license.current_activations, 1);
    assert_eq!(store.active_count(), 1);

    // Activate a brand-new device dev-C — takes the open slot.
    assert_eq!(store.activate_device("dev-C"), ActivationResult::NewDevice);
    assert_eq!(store.license.current_activations, 2);
    assert_eq!(store.active_count(), 2);

    // Now attempt to reactivate dev-A — limit is full (dev-B + dev-C active).
    assert_eq!(
        store.activate_device("dev-A"),
        ActivationResult::LimitReached { active: 2, max: 2 },
    );
    // Counter must NOT have changed.
    assert_eq!(store.license.current_activations, 2);
}

#[test]
fn test_reactivation_below_limit_increments_counter() {
    let mut store = ActivationStore::new(3);

    // Activate two devices.
    assert_eq!(store.activate_device("dev-A"), ActivationResult::NewDevice);
    assert_eq!(store.activate_device("dev-B"), ActivationResult::NewDevice);
    assert_eq!(store.license.current_activations, 2);

    // Deactivate dev-A.
    assert!(store.deactivate_device("dev-A"));
    assert_eq!(store.license.current_activations, 1);

    // Reactivate dev-A — should succeed (1 active < max 3).
    assert_eq!(
        store.activate_device("dev-A"),
        ActivationResult::Reactivated
    );
    assert_eq!(store.license.current_activations, 2);
    assert_eq!(store.active_count(), 2);
}

#[test]
fn test_already_active_device_does_not_change_counter() {
    let mut store = ActivationStore::new(2);

    assert_eq!(store.activate_device("dev-A"), ActivationResult::NewDevice);
    assert_eq!(store.license.current_activations, 1);

    // Touching an already-active device must NOT increment the counter.
    assert_eq!(
        store.activate_device("dev-A"),
        ActivationResult::AlreadyActive
    );
    assert_eq!(store.license.current_activations, 1);
    assert_eq!(store.active_count(), 1);

    // Call it many times — counter stays at 1.
    for _ in 0..5 {
        assert_eq!(
            store.activate_device("dev-A"),
            ActivationResult::AlreadyActive
        );
    }
    assert_eq!(store.license.current_activations, 1);
}

#[test]
fn test_deactivate_reactivate_cycle_counter_consistency() {
    let mut store = ActivationStore::new(2);

    // Activate dev-A.
    assert_eq!(store.activate_device("dev-A"), ActivationResult::NewDevice);
    assert_eq!(store.license.current_activations, 1);

    // Cycle: deactivate → reactivate × 3.
    for _ in 0..3 {
        assert!(store.deactivate_device("dev-A"));
        assert_eq!(store.active_count(), 0);
        assert_eq!(
            store.license.current_activations,
            store.active_count(),
            "Counter must equal actual active device count after deactivation"
        );

        assert_eq!(
            store.activate_device("dev-A"),
            ActivationResult::Reactivated
        );
        assert_eq!(store.active_count(), 1);
        assert_eq!(
            store.license.current_activations,
            store.active_count(),
            "Counter must equal actual active device count after reactivation"
        );
    }

    // Final state: 1 active device, counter = 1.
    assert_eq!(store.license.current_activations, 1);
    assert_eq!(store.active_count(), 1);
}

#[test]
fn test_mixed_new_and_reactivated_devices_respect_limit() {
    let mut store = ActivationStore::new(2);

    // Fill both slots.
    assert_eq!(store.activate_device("dev-A"), ActivationResult::NewDevice);
    assert_eq!(store.activate_device("dev-B"), ActivationResult::NewDevice);

    // New device rejected at limit.
    assert_eq!(
        store.activate_device("dev-C"),
        ActivationResult::LimitReached { active: 2, max: 2 },
    );

    // Free one slot.
    assert!(store.deactivate_device("dev-B"));

    // Reactivation of dev-B should work now.
    assert_eq!(
        store.activate_device("dev-B"),
        ActivationResult::Reactivated
    );
    assert_eq!(store.license.current_activations, 2);

    // Free one slot again.
    assert!(store.deactivate_device("dev-A"));

    // New device dev-C should now fit.
    assert_eq!(store.activate_device("dev-C"), ActivationResult::NewDevice);
    assert_eq!(store.license.current_activations, 2);
    assert_eq!(store.active_count(), 2);

    // dev-A reactivation rejected — limit full (dev-B + dev-C).
    assert_eq!(
        store.activate_device("dev-A"),
        ActivationResult::LimitReached { active: 2, max: 2 },
    );
}

#[test]
fn test_single_device_limit() {
    // Edge case: max_activations = 1.
    let mut store = ActivationStore::new(1);

    assert_eq!(store.activate_device("only"), ActivationResult::NewDevice);
    assert_eq!(store.license.current_activations, 1);

    // Already active — no change.
    assert_eq!(
        store.activate_device("only"),
        ActivationResult::AlreadyActive
    );
    assert_eq!(store.license.current_activations, 1);

    // Deactivate and reactivate.
    assert!(store.deactivate_device("only"));
    assert_eq!(store.license.current_activations, 0);

    assert_eq!(store.activate_device("only"), ActivationResult::Reactivated);
    assert_eq!(store.license.current_activations, 1);

    // New device rejected while single slot is occupied.
    assert_eq!(
        store.activate_device("intruder"),
        ActivationResult::LimitReached { active: 1, max: 1 },
    );
}
