//! Deterministic per-Domain host UID/GID allocator.
//!
//! Uses a dedicated high range (`200_000..=265_535`) so Domain workloads never
//! overlap with system accounts or interactive human users.

use std::collections::BTreeSet;

use quartz_types::{DomainId, ErrorClass, QuartzError, QuartzResult};

pub const DOMAIN_UID_START: u32 = 200_000;
pub const DOMAIN_UID_END: u32 = 265_535;
const POOL_SIZE: u32 = DOMAIN_UID_END - DOMAIN_UID_START + 1;

/// Allocate a deterministic, collision-free UID for `domain_id`.
///
/// The preferred slot is derived from the Domain UUID bytes, with linear
/// probing over `DOMAIN_UID_START..=DOMAIN_UID_END` when already occupied.
pub fn allocate_domain_uid(domain_id: DomainId, active: &BTreeSet<u32>) -> QuartzResult<u32> {
    let uuid = domain_id.as_uuid();
    let bytes = uuid.as_bytes();
    let mut hash: u32 = 2166136261;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16777619);
    }
    let start_offset = hash % POOL_SIZE;
    for step in 0..POOL_SIZE {
        let candidate = DOMAIN_UID_START + ((start_offset + step) % POOL_SIZE);
        if !active.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(QuartzError::new(
        ErrorClass::QuotaExceeded,
        format!("no free UIDs left in pool {DOMAIN_UID_START}..={DOMAIN_UID_END}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_deterministic_distinct_uids_in_range() {
        let d1 = DomainId::new();
        let d2 = DomainId::new();
        let mut active = BTreeSet::new();

        let u1 = allocate_domain_uid(d1, &active).unwrap();
        assert!((DOMAIN_UID_START..=DOMAIN_UID_END).contains(&u1));
        assert_eq!(allocate_domain_uid(d1, &active).unwrap(), u1);

        active.insert(u1);
        let u2 = allocate_domain_uid(d2, &active).unwrap();
        assert!((DOMAIN_UID_START..=DOMAIN_UID_END).contains(&u2));
        assert_ne!(u1, u2);
    }

    #[test]
    fn collision_probes_and_full_pool_fails_closed() {
        let d = DomainId::new();
        let preferred = allocate_domain_uid(d, &BTreeSet::new()).unwrap();
        let mut active = BTreeSet::new();
        active.insert(preferred);
        let next = allocate_domain_uid(d, &active).unwrap();
        assert_ne!(next, preferred);
        assert!((DOMAIN_UID_START..=DOMAIN_UID_END).contains(&next));

        let full: BTreeSet<u32> = (DOMAIN_UID_START..=DOMAIN_UID_END).collect();
        assert_eq!(
            allocate_domain_uid(d, &full).unwrap_err().class,
            ErrorClass::QuotaExceeded
        );
    }
}
