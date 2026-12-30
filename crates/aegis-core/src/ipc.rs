//! Capability-Gated Bounded IPC Endpoint Router.
//! No task can send or receive messages without presenting a valid capability handle.

use crate::capability::{CSpace, CapError, CapHandle, ObjectKind, Rights};

pub const MAX_ENDPOINTS: usize = 16;
pub const ENDPOINT_QUEUE_LEN: usize = 8;
pub const MAX_MSG_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcMessage {
    pub sender_tid: u16,
    pub len: usize,
    pub payload: [u8; MAX_MSG_BYTES],
}

impl IpcMessage {
    pub fn from_bytes(sender_tid: u16, data: &[u8]) -> Result<Self, IpcError> {
        if data.len() > MAX_MSG_BYTES {
            return Err(IpcError::MessageTooLarge);
        }
        let mut payload = [0u8; MAX_MSG_BYTES];
        payload[..data.len()].copy_from_slice(data);
        Ok(Self {
            sender_tid,
            len: data.len(),
            payload,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.payload[..self.len]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    AccessDenied(CapError),
    EndpointNotFound,
    QueueFull,
    QueueEmpty,
    MessageTooLarge,
}

struct EndpointQueue {
    id: u32,
    active: bool,
    head: usize,
    tail: usize,
    count: usize,
    buf: [Option<IpcMessage>; ENDPOINT_QUEUE_LEN],
}

impl EndpointQueue {
    const fn empty() -> Self {
        Self {
            id: 0,
            active: false,
            head: 0,
            tail: 0,
            count: 0,
            buf: [None; ENDPOINT_QUEUE_LEN],
        }
    }
}

pub struct IpcRouter {
    endpoints: [EndpointQueue; MAX_ENDPOINTS],
    next_id: u32,
}

impl IpcRouter {
    pub const fn new() -> Self {
        Self {
            endpoints: [const { EndpointQueue::empty() }; MAX_ENDPOINTS],
            next_id: 100,
        }
    }

    pub fn create_endpoint(&mut self) -> Result<u32, IpcError> {
        for ep in self.endpoints.iter_mut() {
            if !ep.active {
                let id = self.next_id;
                self.next_id += 1;
                ep.id = id;
                ep.active = true;
                ep.head = 0;
                ep.tail = 0;
                ep.count = 0;
                return Ok(id);
            }
        }
        Err(IpcError::QueueFull)
    }

    pub fn send(
        &mut self,
        sender_cspace: &CSpace,
        handle: CapHandle,
        sender_tid: u16,
        data: &[u8],
    ) -> Result<(), IpcError> {
        let cap = sender_cspace
            .verify(handle, ObjectKind::Endpoint, Rights::SEND)
            .map_err(IpcError::AccessDenied)?;
        let msg = IpcMessage::from_bytes(sender_tid, data)?;
        let ep = self
            .endpoints
            .iter_mut()
            .find(|e| e.active && e.id == cap.object_id)
            .ok_or(IpcError::EndpointNotFound)?;
        if ep.count >= ENDPOINT_QUEUE_LEN {
            return Err(IpcError::QueueFull);
        }
        ep.buf[ep.tail] = Some(msg);
        ep.tail = (ep.tail + 1) % ENDPOINT_QUEUE_LEN;
        ep.count += 1;
        Ok(())
    }

    pub fn recv(
        &mut self,
        receiver_cspace: &CSpace,
        handle: CapHandle,
    ) -> Result<IpcMessage, IpcError> {
        let cap = receiver_cspace
            .verify(handle, ObjectKind::Endpoint, Rights::RECV)
            .map_err(IpcError::AccessDenied)?;
        let ep = self
            .endpoints
            .iter_mut()
            .find(|e| e.active && e.id == cap.object_id)
            .ok_or(IpcError::EndpointNotFound)?;
        if ep.count == 0 {
            return Err(IpcError::QueueEmpty);
        }
        let msg = ep.buf[ep.head].take().ok_or(IpcError::QueueEmpty)?;
        ep.head = (ep.head + 1) % ENDPOINT_QUEUE_LEN;
        ep.count -= 1;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_send_recv_capabilities_and_blocks_revoked() {
        let mut router = IpcRouter::new();
        let ep_id = router.create_endpoint().unwrap();

        let mut sender_cs = CSpace::new();
        let mut receiver_cs = CSpace::new();
        let send_cap = sender_cs.mint(ep_id, ObjectKind::Endpoint, Rights::SEND).unwrap();
        let recv_cap = receiver_cs.mint(ep_id, ObjectKind::Endpoint, Rights::RECV).unwrap();

        // Authorized send + recv
        router.send(&sender_cs, send_cap, 3, b"ping-vfs").unwrap();
        let msg = router.recv(&receiver_cs, recv_cap).unwrap();
        assert_eq!(msg.sender_tid, 3);
        assert_eq!(msg.as_bytes(), b"ping-vfs");

        // Receiver cannot SEND with RECV-only cap
        assert_eq!(
            router.send(&receiver_cs, recv_cap, 2, b"illegal"),
            Err(IpcError::AccessDenied(CapError::InsufficientRights))
        );

        // Revoked sender cap must be rejected
        sender_cs.revoke(send_cap).unwrap();
        assert_eq!(
            router.send(&sender_cs, send_cap, 3, b"after-revoke"),
            Err(IpcError::AccessDenied(CapError::InvalidOrRevoked))
        );
    }
}
