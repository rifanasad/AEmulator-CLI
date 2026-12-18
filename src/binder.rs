//! A bounded userspace binder broker used to prove service registration, lookup, transactions, and death
//! notifications without a kernel binder driver. Process ids stand in for two guest processes; handles are
//! deterministic `u32`s and transactions are explicitly queued until the service owner replies.

use crate::emu::codec::{Reader, Writer};
use crate::error::{bail, Error, Result};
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct Service {
    name: String,
    owner: u32,
}

/// A bounded, deterministic service broker. It performs no host I/O and has no global state, so every test starts
/// from a fresh broker and a fixed pid namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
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
            .ok_or_else(|| Error::new("binder handle space is exhausted"))?;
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
            .ok_or_else(|| Error::new("binder transaction id space is exhausted"))?;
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

    /// Returns the first pending transaction for a service owner without changing broker state.
    pub fn first_incoming(&self, owner: u32) -> Option<&BinderTransaction> {
        self.incoming.iter().find(|transaction| transaction.to == owner)
    }

    /// Moves one delivered transaction into the in-flight queue after its guest copy succeeded.
    pub fn accept_incoming(&mut self, owner: u32, id: u64) -> bool {
        let Some(index) = self
            .incoming
            .iter()
            .position(|transaction| transaction.to == owner && transaction.id == id)
        else {
            return false;
        };
        let transaction = self.incoming.remove(index);
        self.in_flight.push(transaction);
        true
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

    /// Returns the first queued reply for a client without consuming it.
    pub fn first_reply(&self, client: u32) -> Option<&BinderReply> {
        self.replies.iter().find(|reply| reply.to == client)
    }

    /// Removes one reply after its guest copy succeeded.
    pub fn consume_reply(&mut self, client: u32, id: u64) -> bool {
        let Some(index) = self.replies.iter().position(|reply| reply.to == client && reply.id == id) else {
            return false;
        };
        self.replies.remove(index);
        true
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

    /// Returns the first death notification for a client without consuming it.
    pub fn first_death(&self, client: u32) -> Option<&DeathNotification> {
        self.deaths.iter().find(|notification| notification.to == client)
    }

    /// Removes one death notification after its guest copy succeeded.
    pub fn consume_death(&mut self, client: u32, handle: u32) -> bool {
        let Some(index) = self
            .deaths
            .iter()
            .position(|notification| notification.to == client && notification.handle == handle)
        else {
            return false;
        };
        self.deaths.remove(index);
        true
    }

    /// Exact byte count of the broker's encoded snapshot state, including every queued payload, service name, and
    /// length prefix, so a large pending set cannot hide behind a fixed-size struct.
    pub fn state_bytes(&self) -> usize {
        let mut bytes = 36usize;
        for service in self.services.values() {
            bytes += service.name.len() + 12;
        }
        bytes += self.links.len() * 8;
        for transaction in self.incoming.iter().chain(self.in_flight.iter()) {
            bytes += transaction.payload.len() + 28;
        }
        for reply in &self.replies {
            bytes += reply.payload.len() + 24;
        }
        for notification in &self.deaths {
            bytes += notification.service.len() + 12;
        }
        bytes
    }

    /// Encodes the broker's deterministic state into the snapshot file, including both in-flight and pending
    /// transaction queues, links, and death notices. Service names are rebuilt from the service table on decode.
    pub(crate) fn encode(&self, out: &mut Writer) -> Result<()> {
        if self.incoming.len() + self.in_flight.len() + self.replies.len() > MAX_BINDER_TRANSACTIONS {
            return bail("binder snapshot has too many outstanding transactions");
        }
        out.u32(self.next_handle);
        out.u64(self.next_transaction);
        out.u32(self.services.len() as u32);
        for (handle, service) in &self.services {
            out.u32(*handle);
            out.u32(service.owner);
            out.bytes(service.name.as_bytes());
        }
        out.u32(self.links.len() as u32);
        for (client, handle) in &self.links {
            out.u32(*client);
            out.u32(*handle);
        }
        out.u32(self.incoming.len() as u32);
        for transaction in &self.incoming {
            encode_transaction(out, transaction);
        }
        out.u32(self.in_flight.len() as u32);
        for transaction in &self.in_flight {
            encode_transaction(out, transaction);
        }
        out.u32(self.replies.len() as u32);
        for reply in &self.replies {
            encode_reply(out, reply);
        }
        out.u32(self.deaths.len() as u32);
        for notification in &self.deaths {
            out.u32(notification.to);
            out.u32(notification.handle);
            out.bytes(notification.service.as_bytes());
        }
        Ok(())
    }

    /// Decodes a broker with bounded counts, valid names, and coherent next-handle/transaction ids. Any invalid or
    /// duplicated record is an error instead of being silently dropped.
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self> {
        let next_handle = input.u32()?;
        let next_transaction = input.u64()?;
        let service_count = usize::try_from(input.u32()?).map_err(|_| Error::new("binder service count exceeds the address space"))?;
        if service_count > MAX_BINDER_SERVICES {
            return bail(format!(
                "binder service count {service_count} exceeds the {MAX_BINDER_SERVICES}-service limit"
            ));
        }
        let mut services = BTreeMap::new();
        let mut names = BTreeMap::new();
        for _ in 0..service_count {
            let handle = input.u32()?;
            let owner = input.u32()?;
            let name = String::from_utf8(input.bytes()?).map_err(|_| Error::new("binder service name is not valid UTF-8"))?;
            Self::valid_name(&name)?;
            if owner == 0 {
                return bail(format!("binder service '{name}' has owner pid zero"));
            }
            if handle == 0 {
                return bail("binder service handle zero is not a service");
            }
            if services.contains_key(&handle) {
                return bail(format!("binder service handle {handle} repeats in the snapshot"));
            }
            if names.contains_key(&name) {
                return bail(format!("binder service name '{name}' repeats in the snapshot"));
            }
            names.insert(name.clone(), handle);
            services.insert(handle, Service { name, owner });
        }

        let link_count = usize::try_from(input.u32()?).map_err(|_| Error::new("binder link count exceeds the address space"))?;
        if link_count > MAX_BINDER_LINKS {
            return bail(format!("binder link count {link_count} exceeds the {MAX_BINDER_LINKS}-link limit"));
        }
        let mut links = BTreeSet::new();
        for _ in 0..link_count {
            let client = input.u32()?;
            let handle = input.u32()?;
            if client == 0 {
                return bail("binder link has client pid zero");
            }
            if !services.contains_key(&handle) {
                return bail(format!("binder link refers to missing service handle {handle}"));
            }
            if !links.insert((client, handle)) {
                return bail(format!("binder client {client} repeats a link to service {handle}"));
            }
        }

        let incoming = decode_transactions(input, &services)?;
        let in_flight = decode_transactions(input, &services)?;
        let replies = decode_replies(input, &services)?;
        if incoming.len() + in_flight.len() + replies.len() > MAX_BINDER_TRANSACTIONS {
            return bail(format!(
                "binder snapshot has more than {MAX_BINDER_TRANSACTIONS} outstanding transactions"
            ));
        }
        let death_count = usize::try_from(input.u32()?).map_err(|_| Error::new("binder death count exceeds the address space"))?;
        if death_count > MAX_BINDER_DEATHS {
            return bail(format!(
                "binder death count {death_count} exceeds the {MAX_BINDER_DEATHS}-notification limit"
            ));
        }
        let mut deaths = Vec::new();
        let mut death_targets = BTreeSet::new();
        for _ in 0..death_count {
            let to = input.u32()?;
            let handle = input.u32()?;
            let service = String::from_utf8(input.bytes()?).map_err(|_| Error::new("binder death service name is not valid UTF-8"))?;
            Self::valid_name(&service)?;
            if to == 0 {
                return bail("binder death notification has client pid zero");
            }
            if handle == 0 {
                return bail("binder death notification has service handle zero");
            }
            if services.contains_key(&handle) {
                return bail(format!("binder death notification refers to live service handle {handle}"));
            }
            if !death_targets.insert((to, handle)) {
                return bail(format!("binder death notification for client {to} and handle {handle} repeats"));
            }
            deaths.push(DeathNotification { to, handle, service });
        }

        let mut transaction_ids = BTreeSet::new();
        for transaction in incoming.iter().chain(in_flight.iter()) {
            if !transaction_ids.insert(transaction.id) {
                return bail(format!("binder transaction id {} repeats in the snapshot", transaction.id));
            }
        }
        for reply in &replies {
            if !transaction_ids.insert(reply.id) {
                return bail(format!("binder transaction id {} repeats in the snapshot", reply.id));
            }
        }
        let highest_handle = services
            .keys()
            .copied()
            .chain(deaths.iter().map(|notification| notification.handle))
            .max()
            .unwrap_or(0);
        if next_handle == 0 || next_handle <= highest_handle {
            return bail(format!("binder next handle {next_handle} does not follow live service handles"));
        }
        let highest_transaction = transaction_ids.iter().copied().max().unwrap_or(0);
        if next_transaction == 0 || next_transaction <= highest_transaction {
            return bail(format!(
                "binder next transaction id {next_transaction} does not follow the highest queued transaction"
            ));
        }
        Ok(Self {
            next_handle,
            next_transaction,
            services,
            names,
            links,
            incoming,
            in_flight,
            replies,
            deaths,
        })
    }
}

fn encode_transaction(out: &mut Writer, transaction: &BinderTransaction) {
    out.u64(transaction.id);
    out.u32(transaction.from);
    out.u32(transaction.to);
    out.u32(transaction.handle);
    out.u32(transaction.code);
    out.bytes(&transaction.payload);
}

fn decode_transactions(input: &mut Reader<'_>, services: &BTreeMap<u32, Service>) -> Result<Vec<BinderTransaction>> {
    let count = usize::try_from(input.u32()?).map_err(|_| Error::new("binder transaction count exceeds the address space"))?;
    if count > MAX_BINDER_TRANSACTIONS {
        return bail(format!(
            "binder transaction count {count} exceeds the {MAX_BINDER_TRANSACTIONS}-transaction limit"
        ));
    }
    let mut transactions = Vec::new();
    for _ in 0..count {
        let id = input.u64()?;
        let from = input.u32()?;
        let to = input.u32()?;
        let handle = input.u32()?;
        let code = input.u32()?;
        let payload = input.bytes()?;
        if payload.len() > MAX_BINDER_PAYLOAD_BYTES {
            return bail(format!("binder payload exceeds the {MAX_BINDER_PAYLOAD_BYTES}-byte limit"));
        }
        if from == 0 || to == 0 || handle == 0 || id == 0 {
            return bail("binder transaction has a zero pid, handle, or id");
        }
        let Some(service) = services.get(&handle) else {
            return bail(format!("binder transaction {id} refers to missing service handle {handle}"));
        };
        if to != service.owner {
            return bail(format!(
                "binder transaction {id} targets pid {to} instead of service owner {}",
                service.owner
            ));
        }
        transactions.push(BinderTransaction {
            id,
            from,
            to,
            handle,
            code,
            payload,
        });
    }
    Ok(transactions)
}

fn encode_reply(out: &mut Writer, reply: &BinderReply) {
    out.u64(reply.id);
    out.u32(reply.from);
    out.u32(reply.to);
    out.u32(reply.code);
    out.bytes(&reply.payload);
}

fn decode_replies(input: &mut Reader<'_>, services: &BTreeMap<u32, Service>) -> Result<Vec<BinderReply>> {
    let count = usize::try_from(input.u32()?).map_err(|_| Error::new("binder reply count exceeds the address space"))?;
    if count > MAX_BINDER_TRANSACTIONS {
        return bail(format!(
            "binder reply count {count} exceeds the {MAX_BINDER_TRANSACTIONS}-transaction limit"
        ));
    }
    let mut replies = Vec::new();
    for _ in 0..count {
        let id = input.u64()?;
        let from = input.u32()?;
        let to = input.u32()?;
        let code = input.u32()?;
        let payload = input.bytes()?;
        if payload.len() > MAX_BINDER_PAYLOAD_BYTES {
            return bail(format!("binder payload exceeds the {MAX_BINDER_PAYLOAD_BYTES}-byte limit"));
        }
        if from == 0 || to == 0 || id == 0 {
            return bail("binder reply has a zero pid or id");
        }
        if !services.values().any(|service| service.owner == from) {
            return bail(format!("binder reply {id} comes from pid {from}, which owns no live service"));
        }
        replies.push(BinderReply {
            id,
            from,
            to,
            code,
            payload,
        });
    }
    Ok(replies)
}

impl Default for BinderBroker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::BinderBroker;
    use crate::emu::codec::{Reader, Writer};

    fn decode_encoded(bytes: &[u8]) -> crate::error::Result<BinderBroker> {
        let mut input = Reader::new(bytes);
        let broker = BinderBroker::decode(&mut input)?;
        input.finish()?;
        Ok(broker)
    }

    fn raw_services(out: &mut Writer, services: &[(u32, u32, &str)]) {
        out.u32(services.len() as u32);
        for (handle, owner, name) in services {
            out.u32(*handle);
            out.u32(*owner);
            out.bytes(name.as_bytes());
        }
    }

    fn raw_links(out: &mut Writer, links: &[(u32, u32)]) {
        out.u32(links.len() as u32);
        for (client, handle) in links {
            out.u32(*client);
            out.u32(*handle);
        }
    }

    fn raw_counts(out: &mut Writer, counts: [u32; 4]) {
        for count in counts {
            out.u32(count);
        }
    }

    fn raw_transaction(out: &mut Writer, id: u64, from: u32, to: u32, handle: u32, payload: &[u8]) {
        out.u64(id);
        out.u32(from);
        out.u32(to);
        out.u32(handle);
        out.u32(7);
        out.bytes(payload);
    }

    fn raw_reply(out: &mut Writer, id: u64, from: u32, to: u32, payload: &[u8]) {
        out.u64(id);
        out.u32(from);
        out.u32(to);
        out.u32(7);
        out.bytes(payload);
    }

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

    #[test]
    fn peek_and_commit_keep_queues_intact_until_accepted() {
        let mut broker = BinderBroker::new();
        let handle = broker.register(10, "svc").unwrap();
        broker.link_to_death(20, handle).unwrap();
        let id = broker.transact(20, handle, 3, b"first").unwrap();
        assert_eq!(Some(id), broker.first_incoming(10).map(|transaction| transaction.id));
        assert_eq!(None, broker.first_incoming(20));
        assert!(!broker.accept_incoming(10, id + 1));
        assert_eq!(Some(id), broker.first_incoming(10).map(|transaction| transaction.id));
        assert!(broker.accept_incoming(10, id));
        assert!(!broker.accept_incoming(10, id), "a delivered transaction cannot be accepted twice");
        assert_eq!(None, broker.first_incoming(10));

        broker.reply(10, id, b"answer").unwrap();
        assert_eq!(Some(id), broker.first_reply(20).map(|reply| reply.id));
        assert_eq!(None, broker.first_reply(10));
        assert!(!broker.consume_reply(20, id + 1));
        assert!(broker.consume_reply(20, id));
        assert!(!broker.consume_reply(20, id));

        let deaths = broker.close_process(10).unwrap();
        assert_eq!(1, deaths.len());
        assert_eq!(Some(handle), broker.first_death(20).map(|notification| notification.handle));
        assert_eq!(None, broker.first_death(10));
        assert!(!broker.consume_death(20, handle + 1));
        assert!(broker.consume_death(20, handle));
        assert!(!broker.consume_death(20, handle));
    }

    #[test]
    fn encoded_state_round_trips_every_queue_and_matches_state_bytes() {
        let mut broker = BinderBroker::new();
        let live = broker.register(10, "svc").unwrap();
        let dying = broker.register(30, "dying").unwrap();
        broker.link_to_death(20, live).unwrap();
        broker.link_to_death(20, dying).unwrap();
        let first = broker.transact(20, live, 7, b"one").unwrap();
        assert!(broker.accept_incoming(10, first));
        let second = broker.transact(20, live, 8, b"two").unwrap();
        assert!(broker.accept_incoming(10, second));
        broker.reply(10, second, b"answer").unwrap();
        let third = broker.transact(20, live, 9, b"three").unwrap();
        broker.close_process(30).unwrap();

        let mut out = Writer::new();
        broker.encode(&mut out).unwrap();
        assert_eq!(
            out.as_bytes().len(),
            broker.state_bytes(),
            "state_bytes must match the exact broker encoding"
        );
        let decoded = decode_encoded(out.as_bytes()).unwrap();
        assert_eq!(broker, decoded);
        assert_eq!(Some(third), decoded.first_incoming(10).map(|transaction| transaction.id));
        assert_eq!(Some(second), decoded.first_reply(20).map(|reply| reply.id));
        assert_eq!(Some(dying), decoded.first_death(20).map(|notification| notification.handle));
        assert_eq!(Some(live), decoded.lookup(20, "svc").unwrap());
        assert_eq!(None, decoded.lookup(20, "dying").unwrap());
    }

    #[test]
    fn decoder_rejects_duplicate_services_links_and_deaths() {
        let mut out = Writer::new();
        out.u32(3);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "svc"), (2, 20, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 0]);
        assert!(decode_encoded(out.as_bytes()).is_err(), "duplicate service names must be rejected");

        let mut out = Writer::new();
        out.u32(3);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "a"), (1, 20, "b")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 0]);
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "duplicate service handles must be rejected"
        );

        let mut out = Writer::new();
        out.u32(2);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[(20, 1), (20, 1)]);
        raw_counts(&mut out, [0, 0, 0, 0]);
        assert!(decode_encoded(out.as_bytes()).is_err(), "duplicate service links must be rejected");

        let mut out = Writer::new();
        out.u32(2);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[(20, 2)]);
        raw_counts(&mut out, [0, 0, 0, 0]);
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "a link to a missing service must be rejected"
        );

        let mut out = Writer::new();
        out.u32(3);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 1]);
        out.u32(20);
        out.u32(1);
        out.bytes(b"svc");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "a death notice for a live service must be rejected"
        );

        let mut out = Writer::new();
        out.u32(3);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 2]);
        out.u32(20);
        out.u32(2);
        out.bytes(b"old");
        out.u32(20);
        out.u32(2);
        out.bytes(b"old");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "duplicate death notifications must be rejected"
        );
    }

    #[test]
    fn decoder_rejects_incoherent_transactions_replies_and_counters() {
        let mut out = Writer::new();
        out.u32(2);
        out.u64(2);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [1, 0, 0, 0]);
        raw_transaction(&mut out, 1, 20, 30, 1, b"");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "a transaction targeting a non-owner must be rejected"
        );

        let mut out = Writer::new();
        out.u32(2);
        out.u64(2);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [1, 0, 0, 0]);
        raw_transaction(&mut out, 1, 20, 10, 2, b"");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "a transaction on a missing service must be rejected"
        );

        let mut out = Writer::new();
        out.u32(2);
        out.u64(2);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [1, 1, 0, 0]);
        raw_transaction(&mut out, 1, 20, 10, 1, b"");
        raw_transaction(&mut out, 1, 20, 10, 1, b"");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "a repeated transaction id must be rejected"
        );

        let mut out = Writer::new();
        out.u32(2);
        out.u64(2);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [1, 0, 1, 0]);
        raw_transaction(&mut out, 1, 20, 10, 1, b"");
        raw_reply(&mut out, 1, 10, 20, b"");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "a reply reusing a transaction id must be rejected"
        );

        let mut out = Writer::new();
        out.u32(2);
        out.u64(2);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 1, 0]);
        raw_reply(&mut out, 1, 30, 20, b"");
        assert!(decode_encoded(out.as_bytes()).is_err(), "a reply from a non-owner must be rejected");

        let mut out = Writer::new();
        out.u32(5);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 1]);
        out.u32(20);
        out.u32(5);
        out.bytes(b"old");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "next handle must follow death notification handles"
        );

        let mut out = Writer::new();
        out.u32(1);
        out.u64(1);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 0]);
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "next handle must follow live service handles"
        );

        let mut out = Writer::new();
        out.u32(2);
        out.u64(5);
        raw_services(&mut out, &[(1, 10, "svc")]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [1, 0, 0, 0]);
        raw_transaction(&mut out, 5, 20, 10, 1, b"");
        assert!(
            decode_encoded(out.as_bytes()).is_err(),
            "next transaction id must follow queued transactions"
        );

        let mut out = Writer::new();
        out.u32(0);
        out.u64(1);
        raw_services(&mut out, &[]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 0]);
        assert!(decode_encoded(out.as_bytes()).is_err(), "next handle zero must be rejected");

        let mut out = Writer::new();
        out.u32(1);
        out.u64(0);
        raw_services(&mut out, &[]);
        raw_links(&mut out, &[]);
        raw_counts(&mut out, [0, 0, 0, 0]);
        assert!(decode_encoded(out.as_bytes()).is_err(), "next transaction id zero must be rejected");
    }
}
