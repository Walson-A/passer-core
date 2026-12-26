//! One connection per member for the streams this device opens. A connection of its own for
//! each stream would cost two more round trips every time.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::anyhow;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr};
use passer_bus::{Request, Response};
use passer_identity::DeviceId;

use crate::frame::{self, read_frame_within, write_frame};
use crate::{BUS_ALPN, CLOSE_NOT_MEMBER};

/// How long a connection stays open once its last stream has ended.
const IDLE: Duration = Duration::from_secs(30);
/// On a connection that was already open, a peer that sends nothing at all for this long
/// has probably restarted or moved: QUIC alone takes half a minute to notice.
const SILENT: Duration = Duration::from_secs(5);

struct Link {
    conn: Connection,
    users: AtomicUsize,
    /// Grows with each use, so that an idle timer only closes what stayed unused.
    uses: AtomicUsize,
}

/// Keeps the connection open while a stream uses it.
pub(crate) struct LinkGuard(Arc<Link>);

impl LinkGuard {
    fn new(link: &Arc<Link>) -> Self {
        link.users.fetch_add(1, Ordering::SeqCst);
        link.uses.fetch_add(1, Ordering::SeqCst);
        Self(link.clone())
    }
}

impl Drop for LinkGuard {
    fn drop(&mut self) {
        if self.0.users.fetch_sub(1, Ordering::SeqCst) != 1 {
            return;
        }
        let link = self.0.clone();
        let uses = link.uses.load(Ordering::SeqCst);
        // Without a runtime the endpoint is going away, and the connection with it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                tokio::time::sleep(IDLE).await;
                if link.uses.load(Ordering::SeqCst) == uses {
                    link.conn.close(0u32.into(), b"idle");
                }
            });
        }
    }
}

/// The lock is held while dialing, so that simultaneous streams share one dial.
type Slot = Arc<tokio::sync::Mutex<Option<Arc<Link>>>>;

struct Entry {
    slot: Slot,
    /// The connection in `slot`, reachable without waiting for a dial in progress.
    current: Option<Connection>,
}

/// The connections this device opened for its streams.
#[derive(Clone, Default)]
pub(crate) struct Links(Arc<Mutex<HashMap<DeviceId, Entry>>>);

/// A stream the target has answered; `first` says whether it accepted.
pub(crate) struct Opened {
    pub link: LinkGuard,
    pub send: SendStream,
    pub recv: RecvStream,
    pub first: Response,
}

impl Links {
    /// Asks `peer` for a stream, on the open connection if there is one.
    pub async fn open(
        &self,
        endpoint: &Endpoint,
        peer: EndpointAddr,
        request: &Request,
    ) -> anyhow::Result<Opened> {
        let (link, reused) = self.link(endpoint, peer.clone(), None).await?;
        if !reused {
            return ask(link, request).await;
        }
        let conn = link.0.conn.clone();
        let heard = conn.stats().udp_rx.datagrams;
        let silent = async {
            tokio::time::sleep(SILENT).await;
            if conn.stats().udp_rx.datagrams != heard {
                // It is there, maybe waiting for its user's approval.
                std::future::pending::<()>().await;
            }
        };
        // Nothing has been sent on the stream but the request, so asking again is safe.
        let stale = tokio::select! {
            opened = ask(link, request) => match opened {
                Err(_) if conn.close_reason().is_some() => conn.stable_id(),
                opened => return opened,
            },
            () = silent => conn.stable_id(),
        };
        let (link, _) = self.link(endpoint, peer, Some(stale)).await?;
        ask(link, request).await
    }

    /// The connection to `peer`, opened if needed (or if the open one is `stale`), and
    /// whether it was already there.
    async fn link(
        &self,
        endpoint: &Endpoint,
        peer: EndpointAddr,
        stale: Option<usize>,
    ) -> anyhow::Result<(LinkGuard, bool)> {
        let device = peer.id;
        let slot = {
            let mut map = self.0.lock().expect("links lock");
            let entry = map.entry(device).or_insert_with(|| Entry {
                slot: Slot::default(),
                current: None,
            });
            entry.slot.clone()
        };
        let mut open = slot.lock().await;
        if let Some(link) = open.as_ref()
            && link.conn.close_reason().is_none()
            && stale != Some(link.conn.stable_id())
        {
            return Ok((LinkGuard::new(link), true));
        }
        if let Some(link) = open.take() {
            // While a dead connection lingers, a new one is sent down the same dead path.
            link.conn.close(0u32.into(), b"silent");
        }
        let conn = endpoint
            .connect(peer, BUS_ALPN)
            .await
            .map_err(|e| anyhow!("connecting: {e}"))?;
        // Removed from the group while dialing: `close` found nothing to close.
        match self.0.lock().expect("links lock").get_mut(&device) {
            Some(entry) => entry.current = Some(conn.clone()),
            None => {
                conn.close(CLOSE_NOT_MEMBER.into(), b"removed from the group");
                return Err(anyhow!("removed from the group"));
            }
        }
        let link = Arc::new(Link {
            conn,
            users: AtomicUsize::new(0),
            uses: AtomicUsize::new(0),
        });
        let guard = LinkGuard::new(&link);
        *open = Some(link);
        Ok((guard, false))
    }

    /// Cuts the connection to a device that left the group.
    pub fn close(&self, device: &DeviceId) {
        let entry = self.0.lock().expect("links lock").remove(device);
        if let Some(conn) = entry.and_then(|e| e.current) {
            conn.close(CLOSE_NOT_MEMBER.into(), b"removed from the group");
        }
    }
}

async fn ask(link: LinkGuard, request: &Request) -> anyhow::Result<Opened> {
    let (mut send, mut recv) = link
        .0
        .conn
        .open_bi()
        .await
        .map_err(|e| anyhow!("opening a stream: {e}"))?;
    write_frame(&mut send, request).await?;
    // The target may be waiting for its user's approval: allow for it.
    let first = read_frame_within(&mut recv, frame::ANSWER_TIMEOUT).await?;
    Ok(Opened {
        link,
        send,
        recv,
        first,
    })
}
