//! A bounded userspace binder broker used to prove service registration, lookup, transactions, and death
//! notifications without a kernel binder driver. Process ids stand in for two guest processes; handles are
//! deterministic `u32`s and transactions are explicitly queued until the service owner replies.

use crate::error::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BINDER_SERVICES: usize = 64;
pub const MAX_BINDER_LINKS: usize = 256;
pub const MAX_BINDER_TRANSACTIONS: usize = 256;
pub const MAX_BINDER_DEATHS: usize = 256;
pub const MAX_BINDER_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_BINDER_NAME_BYTES: usize = 64;

/// One pending request from a client process to a service owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinderTransaction {
    pub id: u64,
    pub from: u32,
    pub to: u32,
    pub handle: u32,
    pub code: u32,
    pub payload: Vec<u8>,
}

/// One queued reply from a service owner to the original client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinderReply {
    pub id: u64,
    pub from: u32,
    pub to: u32,
    pub code: u32,
    pub payload: Vec<u8>,
}

/// A service owner's death notice, queued for the clients that linked to its service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeathNotification {
    pub to: u32,
    pub handle: u32,
    pub service: String,
}

#[derive(Debug, Clone)]
struct Service {
    name: String,
    owner: u32,
}

/// A bounded, deterministic service broker. It performs no host I/O and has no global state, so every test starts
/// from a fresh broker and a fixed pid namespace.
#[derive(Debug, Clone)]
pub struct BinderBroker {
    next_handle: u32,
    next_transaction: u64,
    services: BTreeMap<u32, Service>,
    names: BTreeMap<String, u32>,
    links: BTreeSet<(u32, u32)>,
    incoming: Vec<BinderTransaction>,
    in_flight: Vec<BinderTransaction>,
    replies: Vec<BinderReply>,
    deaths: Vec<DeathNotification>,
}

impl BinderBroker {
    pub const fn new() -> Self {
        Self {
            next_handle: 1,
            next_transaction: 1,
            services: BTreeMap::new(),
            names: BTreeMap::new(),
            links: BTreeSet::new(),
            incoming: Vec::new(),
            in_flight: Vec::new(),
            replies: Vec::new(),
            deaths: Vec::new(),
        }
    }

    fn valid_name(name: &str) -> Result<()> {
        if name.is_empty() || name.len() > MAX_BINDER_NAME_BYTES {
            return bail(format!("binder service name must be 1 to {MAX_BINDER_NAME_BYTES} bytes"));
        }
        if name.bytes().any(|byte| byte == 0) {
            return bail("binder service name contains a NUL byte");
        }
        Ok(())
    }

    /// Registers one service by name and returns its deterministic handle. Duplicate names and a full service table
    /// are explicit errors, never silently remapped.
    pub fn register(&mut self, owner: u32, name: &str) -> Result<u32> {
        Self::valid_name(name)?;
        if owner == 0 {
            return bail("binder owner pid zero is not a process");
        }
        if self.names.contains_key(name) {
            return bail(format!("binder service '{name}' is already registered"));
        }
        if self.services.len() >= MAX_BINDER_SERVICES {
            return bail(format!("binder broker has reached its {MAX_BINDER_SERVICES}-service limit"));
        }
        let handle = self.next_handle;
        self.next_handle = self
            .next_handle
            .checked_add(1)
            .ok_or_else(|| crate::Error::new("binder handle space is exhausted"))?;
        self.names.insert(name.to_string(), handle);
        self.services.insert(
            handle,
            Service {
                name: name.to_string(),
                owner,
            },
        );
        Ok(handle)
    }

    /// Resolves a service name for a client, returning `None` when the service does not exist.
    pub fn lookup(&self, client: u32, name: &str) -> Result<Option<u32>> {
        Self::valid_name(name)?;
        if client == 0 {
            return bail("binder client pid zero is not a process");
        }
        Ok(self.names.get(name).copied())
    }

    /// Links a client to a service's death notification. A client may only link once per service; duplicates are
    /// rejected to keep notifications deterministic.
    pub fn link_to_death(&mut self, client: u32, handle: u32) -> Result<()> {
        if client == 0 {
            return bail("binder client pid zero is not a process");
        }
        if !self.services.contains_key(&handle) {
            return bail(format!("binder handle {handle} is not a live service"));
        }
        if self.links.len() >= MAX_BINDER_LINKS {
            return bail(format!("binder broker has reached its {MAX_BINDER_LINKS}-link limit"));
        }
        if !self.links.insert((client, handle)) {
            return bail(format!("binder client {client} already linked to service {handle}"));
        }
        Ok(())
    }

    /// Queues a transaction to the service owner and returns its transaction id. The payload is bounded and copied,
    /// so the caller cannot mutate it behind the broker's back.
    pub fn transact(&mut self, from: u32, handle: u32, code: u32, payload: &[u8]) -> Result<u64> {
        if from == 0 {
            return bail("binder caller pid zero is not a process");
        }
        if payload.len() > MAX_BINDER_PAYLOAD_BYTES {
            return bail(format!("binder payload exceeds the {MAX_BINDER_PAYLOAD_BYTES}-byte limit"));
        }
        let Some(service) = self.services.get(&handle) else {
            return bail(format!("binder handle {handle} is not a live service"));
        };
        if self.incoming.len() + self.in_flight.len() + self.replies.len() >= MAX_BINDER_TRANSACTIONS {
            return bail(format!("binder broker has reached its {MAX_BINDER_TRANSACTIONS}-transaction limit"));
        }
        let id = self.next_transaction;
        self.next_transaction = self
            .next_transaction
            .checked_add(1)
            .ok_or_else(|| crate::Error::new("binder transaction id space is exhausted"))?;
        self.incoming.push(BinderTransaction {
            id,
            from,
            to: service.owner,
            handle,
            code,
            payload: payload.to_vec(),
        });
        Ok(id)
    }

    /// Drains pending transactions for a service owner. A client can only see its own queue.
    pub fn take_incoming(&mut self, owner: u32) -> Vec<BinderTransaction> {
        let mut taken = Vec::new();
        self.incoming.retain(|transaction| {
            if transaction.to == owner {
                taken.push(transaction.clone());
                false
            } else {
                true
            }
        });
        self.in_flight.extend(taken.clone());
        taken
    }

    /// Replies to a pending transaction. Only the addressed service owner may reply, and only once per transaction.
    pub fn reply(&mut self, owner: u32, id: u64, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_BINDER_PAYLOAD_BYTES {
            return bail(format!("binder payload exceeds the {MAX_BINDER_PAYLOAD_BYTES}-byte limit"));
        }
        let Some(index) = self
            .in_flight
            .iter()
            .position(|transaction| transaction.id == id && transaction.to == owner)
        else {
            return bail(format!("binder transaction {id} is not pending for owner {owner}"));
        };
        let transaction = self.in_flight.remove(index);
        self.replies.push(BinderReply {
            id,
            from: owner,
            to: transaction.from,
            code: transaction.code,
            payload: payload.to_vec(),
        });
        Ok(())
    }

    /// Drains replies for a client process. A client never sees another client's replies.
    pub fn take_replies(&mut self, client: u32) -> Vec<BinderReply> {
        let mut taken = Vec::new();
        self.replies.retain(|reply| {
            if reply.to == client {
                taken.push(reply.clone());
                false
            } else {
                true
            }
        });
        taken
    }

    /// Closes a process. Live services owned by that process are removed, clients linked to them receive exactly one
    /// death notice, and pending traffic involving the process is cancelled. A client close cancels its own links and
    /// traffic without notifying the owner. Returns only the notices created by this close; older pending notices
    /// stay queued for their respective clients.
    pub fn close_process(&mut self, pid: u32) -> Result<Vec<DeathNotification>> {
        if pid == 0 {
            return bail("binder pid zero is not a process");
        }
        let dying_handles: Vec<u32> = self
            .services
            .iter()
            .filter(|(_, service)| service.owner == pid)
            .map(|(handle, _)| *handle)
            .collect();
        let mut deaths = Vec::new();
        for handle in &dying_handles {
            let service_name = self.services.get(handle).map(|service| service.name.clone()).unwrap_or_default();
            for (client, linked_handle) in &self.links {
                if *linked_handle == *handle && *client != pid {
                    deaths.push(DeathNotification {
                        to: *client,
                        handle: *handle,
                        service: service_name.clone(),
                    });
                }
            }
        }
        if self.deaths.len() + deaths.len() > MAX_BINDER_DEATHS {
            return bail(format!(
                "binder broker has reached its {MAX_BINDER_DEATHS}-death-notification limit"
            ));
        }
        self.services.retain(|_, service| service.owner != pid);
        self.names.retain(|_, handle| !dying_handles.contains(handle));
        self.links
            .retain(|(client, handle)| *client != pid && !dying_handles.contains(handle));
        self.incoming.retain(|transaction| transaction.from != pid && transaction.to != pid);
        self.in_flight
            .retain(|transaction| transaction.from != pid && transaction.to != pid);
        self.replies.retain(|reply| reply.from != pid && reply.to != pid);
        self.deaths.retain(|notification| notification.to != pid);
        self.deaths.extend(deaths.iter().cloned());
        Ok(deaths)
    }

    /// Drains death notifications for one client. Other clients' notices are left untouched.
    pub fn take_deaths(&mut self, client: u32) -> Vec<DeathNotification> {
        let mut taken = Vec::new();
        self.deaths.retain(|notification| {
            if notification.to == client {
                taken.push(notification.clone());
                false
            } else {
                true
            }
        });
        taken
    }
}

impl Default for BinderBroker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::BinderBroker;

    #[test]
    fn register_lookup_transact_and_death_notification_roundtrip() {
        let mut broker = BinderBroker::new();
        let handle = broker.register(10, "servicemanager").unwrap();
        assert_eq!(1, handle);
        assert_eq!(Some(handle), broker.lookup(20, "servicemanager").unwrap());
        broker.link_to_death(20, handle).unwrap();
        let id = broker.transact(20, handle, 7, b"ping").unwrap();
        let pending = broker.take_incoming(10);
        assert_eq!(1, pending.len());
        assert_eq!(id, pending[0].id);
        assert_eq!(20, pending[0].from);
        assert_eq!(7, pending[0].code);
        assert_eq!(b"ping", pending[0].payload.as_slice());
        broker.reply(10, id, b"pong").unwrap();
        let replies = broker.take_replies(20);
        assert_eq!(1, replies.len());
        assert_eq!(id, replies[0].id);
        assert_eq!(b"pong", replies[0].payload.as_slice());

        let closed = broker.close_process(10).unwrap();
        assert_eq!(1, closed.len(), "close_process returns only the notices created by this close");
        assert_eq!(None, broker.lookup(20, "servicemanager").unwrap());
        let deaths = broker.take_deaths(20);
        assert_eq!(1, deaths.len());
        assert_eq!(handle, deaths[0].handle);
        assert_eq!("servicemanager", deaths[0].service);
        assert_eq!(20, deaths[0].to);
    }

    #[test]
    fn duplicate_invalid_and_unknown_operations_fail_closed() {
        let mut broker = BinderBroker::new();
        let handle = broker.register(10, "svc").unwrap();
        assert!(broker.register(10, "svc").is_err());
        assert!(broker.register(10, "").is_err());
        assert!(broker.lookup(20, "missing").unwrap().is_none());
        assert!(broker.link_to_death(20, 99).is_err());
        assert!(broker.transact(20, 99, 1, b"x").is_err());
        let oversized = vec![0u8; super::MAX_BINDER_PAYLOAD_BYTES + 1];
        assert!(broker.transact(20, handle, 1, oversized.as_slice()).is_err());
        assert!(broker.reply(99, 99, b"x").is_err());
    }

    #[test]
    fn client_close_cancels_links_and_pending_traffic() {
        let mut broker = BinderBroker::new();
        let handle = broker.register(10, "svc").unwrap();
        broker.link_to_death(20, handle).unwrap();
        let id = broker.transact(20, handle, 1, b"pending").unwrap();
        assert_eq!(1, id, "the first binder transaction id is deterministic");
        broker.close_process(20).unwrap();
        assert!(broker.take_incoming(10).is_empty());
        assert!(broker.take_replies(20).is_empty());
        assert!(broker.take_deaths(20).is_empty());
        assert!(broker.link_to_death(20, handle).is_ok());
    }
}
