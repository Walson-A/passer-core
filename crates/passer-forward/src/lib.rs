//! Reaches a TCP service of another device through the group, like `ssh -L`: the device
//! that has the service offers it as a stream capability ([`Forward`]), and the caller
//! opens a local port that leads there ([`serve`]).
//!
//! - **The host fixes the service's address.** The caller cannot choose where it leads.
//! - Each TCP connection is one stream, so membership and policy are checked every time,
//!   and removing the device cuts the connections under way.
//! - A connection lasts at most as long as its session (`lease_secs` in the policy). It
//!   then breaks, as when a network is lost: clients must be able to connect again.
//! - **On the caller's side, any program of that machine can use the local port.** The
//!   service must keep its own authentication.

#![warn(missing_docs)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use passer_bus::stream::{Incoming, MAX_CHUNK, Outgoing};
use passer_bus::{Capability, Ctx, Effect, Manifest, Mode, Module, ModuleError, Request, StreamIo};
use passer_identity::DeviceId;
use passer_node::Node;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

/// First byte of a chunk that carries data.
const DATA: u8 = 0;
/// First byte of a chunk that only says the caller is still there: a connection may stay
/// silent for hours, and a stream may not.
const ALIVE: u8 = 1;
/// How often a silent caller says so.
const ALIVE_EVERY: Duration = Duration::from_secs(20);
const BUFFER: usize = 64 * 1024;
const _: () = assert!(BUFFER < MAX_CHUNK);

/// One local TCP service, offered as a stream capability.
#[derive(Clone, Debug)]
pub struct Forward {
    /// Capability name, e.g. `web.connect`. What comes before the first dot names the module.
    pub name: String,
    /// Short human title, shown in approvals.
    pub title: String,
    /// What it does, in a sentence.
    pub description: String,
    /// What it does to the device; sets who may call it by default.
    pub effect: Effect,
    /// Where the service listens.
    pub service: SocketAddr,
}

#[async_trait]
impl Module for Forward {
    fn manifest(&self) -> Manifest {
        let mut capability = Capability::call(
            &self.name,
            &self.title,
            &self.description,
            self.effect,
            json!({ "type": "object", "additionalProperties": false }),
        );
        capability.mode = Mode::Stream;
        Manifest {
            module: self.name.split('.').next().unwrap_or_default().to_owned(),
            version: env!("CARGO_PKG_VERSION").into(),
            capabilities: vec![capability],
        }
    }

    async fn invoke(&self, _: Ctx, capability: &str, _: Value) -> Result<Value, ModuleError> {
        Err(ModuleError::Unsupported(capability.to_owned()))
    }

    async fn invoke_stream(
        &self,
        _: Ctx,
        _: &str,
        _: Value,
        io: StreamIo,
    ) -> Result<Value, ModuleError> {
        let service = TcpStream::connect(self.service)
            .await
            .map_err(|e| ModuleError::Failed(format!("the service does not answer: {e}")))?;
        let _ = service.set_nodelay(true);
        let (from_service, to_service) = service.into_split();
        tokio::select! {
            // The service has said everything.
            () = send_all(from_service, io.outgoing) => {}
            // The caller vanished: both halves drop, which closes the connection.
            () = receive_while_alive(io.incoming, to_service) => {}
        }
        Ok(json!({}))
    }
}

/// Service to caller, as is.
async fn send_all(mut from: OwnedReadHalf, to: Outgoing) {
    let mut buffer = vec![0; BUFFER];
    loop {
        match from.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(n) if to.send(&buffer[..n]).await.is_err() => return,
            Ok(_) => {}
        }
    }
}

/// Caller to service. Returns only when the caller is gone: one that has finished sending
/// may still be waiting for the answer.
async fn receive_while_alive(mut from: Incoming, mut to: OwnedWriteHalf) {
    loop {
        match from.next().await {
            Ok(Some(chunk)) => {
                if let Some((&DATA, bytes)) = chunk.split_first()
                    && to.write_all(bytes).await.is_err()
                {
                    // The service closed; what it said last is still on its way.
                    return std::future::pending().await;
                }
            }
            Ok(None) => {
                let _ = to.shutdown().await;
                return std::future::pending().await;
            }
            Err(_) => return,
        }
    }
}

/// Leads every connection made to `listener` to the service `device` offers as
/// `capability`. Runs until dropped, which cuts the connections under way. Bind the
/// listener to a loopback address.
pub async fn serve(node: Arc<Node>, device: DeviceId, capability: String, listener: TcpListener) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((local, _)) => {
                    let (node, capability) = (node.clone(), capability.clone());
                    connections.spawn(async move {
                        if let Err(e) = lead(&node, device, &capability, local).await {
                            tracing::info!("connection not forwarded: {e}");
                        }
                    });
                }
                // Out of file descriptors, most likely: let some close.
                Err(e) => {
                    tracing::warn!("accepting a local connection: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
            Some(_) = connections.join_next() => {}
        }
    }
}

/// One local connection, led through one stream.
async fn lead(
    node: &Node,
    device: DeviceId,
    capability: &str,
    local: TcpStream,
) -> Result<(), String> {
    let _ = local.set_nodelay(true);
    let opened = node
        .open_stream(
            node.peers().addr_of(&device),
            Request::stream(capability, json!({})),
        )
        .await
        .map_err(|e| format!("{e:#}"))?
        .map_err(|refusal| format!("{refusal:?}"))?;
    let StreamIo {
        mut incoming,
        outgoing,
    } = opened.io;
    // Dropped with this future: the stream then breaks on the other side.
    let _call = CancelOnDrop(opened.done);
    let (mut from_local, mut to_local) = local.into_split();

    let up = async move {
        let mut buffer = vec![DATA; BUFFER];
        loop {
            let sent = tokio::select! {
                read = from_local.read(&mut buffer[1..]) => match read {
                    // Dropping `outgoing` says this side has finished.
                    Ok(0) | Err(_) => return,
                    Ok(n) => outgoing.send(&buffer[..=n]).await,
                },
                () = tokio::time::sleep(ALIVE_EVERY) => outgoing.send(&[ALIVE]).await,
            };
            if sent.is_err() {
                return;
            }
        }
    };
    let down = async move {
        while let Ok(Some(bytes)) = incoming.next().await {
            if to_local.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = to_local.shutdown().await;
    };
    // The answer decides: a client may finish sending long before it has read everything.
    tokio::pin!(up, down);
    tokio::select! {
        () = &mut down => {}
        () = &mut up => down.await,
    }
    Ok(())
}

/// Cancels the call if nobody waits for it any more.
struct CancelOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for CancelOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}
