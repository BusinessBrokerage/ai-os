//! Cross-platform CaMeL per-cgroup taint state and Lethal Trifecta policy (v2.5).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

pub const TAINT_CLEAN: u8 = 0x0;
pub const TAINT_EXTERNAL: u8 = 0x1;
pub const TAINT_SECRET_READ: u8 = 0x2;
pub const TAINT_LETHAL_TRIFECTA: u8 = TAINT_EXTERNAL | TAINT_SECRET_READ; // 0x3

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentVerdict {
    Allow,
    RequireHumanApproval { reason: String },
    Deny { errno: i32, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketDomain {
    Unix,
    Inet,
    Inet6,
    Other(u16),
}

#[derive(Debug, Default, Clone)]
pub struct CgroupTaintTable {
    inner: Arc<RwLock<HashMap<u64, u8>>>,
}

impl CgroupTaintTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn taint(&self, cgroup_id: u64, flags: u8) -> u8 {
        let mut guard = self.inner.write().expect("taint lock poisoned");
        let entry = guard.entry(cgroup_id).or_insert(TAINT_CLEAN);
        *entry |= flags;
        *entry
    }

    pub fn get(&self, cgroup_id: u64) -> u8 {
        let guard = self.inner.read().expect("taint lock poisoned");
        *guard.get(&cgroup_id).unwrap_or(&TAINT_CLEAN)
    }

    pub fn clear(&self, cgroup_id: u64) {
        let mut guard = self.inner.write().expect("taint lock poisoned");
        guard.remove(&cgroup_id);
    }

    /// Evaluates socket egress for a cgroup. Blocks non-AF_UNIX with -EPERM (1)
    /// whenever TAINT_EXTERNAL | TAINT_SECRET_READ (0x3) is active.
    pub fn evaluate_socket_connect(&self, cgroup_id: u64, domain: SocketDomain) -> IntentVerdict {
        let state = self.get(cgroup_id);
        if (state & TAINT_LETHAL_TRIFECTA) == TAINT_LETHAL_TRIFECTA && domain != SocketDomain::Unix {
            return IntentVerdict::Deny {
                errno: 1, // -EPERM
                reason: format!(
                    "CaMeL Lethal Trifecta active (0x{state:02x}) on cgroup {cgroup_id}: non-AF_UNIX connect blocked"
                ),
            };
        }
        IntentVerdict::Allow
    }

    /// Deterministic intent downgrade outside the LLM whenever external taint is present.
    pub fn gate_mutating_intent(&self, cgroup_id: u64, action: &str) -> IntentVerdict {
        let state = self.get(cgroup_id);
        if (state & TAINT_LETHAL_TRIFECTA) == TAINT_LETHAL_TRIFECTA {
            IntentVerdict::RequireHumanApproval {
                reason: format!(
                    "Lethal Trifecta (EXTERNAL|SECRET_READ) active on cgroup {cgroup_id} for `{action}`"
                ),
            }
        } else if (state & TAINT_EXTERNAL) != 0 {
            IntentVerdict::RequireHumanApproval {
                reason: format!("TAINTED_EXTERNAL active on cgroup {cgroup_id} for `{action}`"),
            }
        } else {
            IntentVerdict::Allow
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camel_lethal_trifecta_blocks_inet_with_eperm_and_allows_unix() {
        let table = CgroupTaintTable::new();
        let cgid = 4242;
        assert_eq!(table.get(cgid), TAINT_CLEAN);
        assert_eq!(
            table.evaluate_socket_connect(cgid, SocketDomain::Inet),
            IntentVerdict::Allow
        );

        assert_eq!(table.taint(cgid, TAINT_EXTERNAL), TAINT_EXTERNAL);
        assert_eq!(
            table.evaluate_socket_connect(cgid, SocketDomain::Inet),
            IntentVerdict::Allow
        );
        assert!(matches!(
            table.gate_mutating_intent(cgid, "write_file"),
            IntentVerdict::RequireHumanApproval { .. }
        ));

        assert_eq!(table.taint(cgid, TAINT_SECRET_READ), TAINT_LETHAL_TRIFECTA);
        assert_eq!(
            table.evaluate_socket_connect(cgid, SocketDomain::Unix),
            IntentVerdict::Allow
        );
        assert!(matches!(
            table.evaluate_socket_connect(cgid, SocketDomain::Inet),
            IntentVerdict::Deny { errno: 1, .. }
        ));
        assert!(matches!(
            table.evaluate_socket_connect(cgid, SocketDomain::Inet6),
            IntentVerdict::Deny { errno: 1, .. }
        ));

        table.clear(cgid);
        assert_eq!(table.get(cgid), TAINT_CLEAN);
        assert_eq!(
            table.gate_mutating_intent(cgid, "write_file"),
            IntentVerdict::Allow
        );
    }
}
