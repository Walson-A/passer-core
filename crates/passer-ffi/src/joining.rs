//! Joining when this device cannot scan: it shows a code instead.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use passer_identity::Identity;
use passer_membership::DeviceLog;
use passer_membership::pairing::Invitation;
use passer_node::{Group, PeerBook, PendingOffer, reach};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::{JoinResult, PasserError};

/// Where the device that invited this one was, so that it is found again after a restart
/// even without a coordination server or address lookup.
#[derive(Serialize, Deserialize)]
struct Inviter {
    device: String,
    addrs: Vec<String>,
    relay: Option<String>,
}

fn inviter_path(home: &Path) -> PathBuf {
    home.join("inviter.json")
}

/// Keeps the group this device has just joined.
pub(crate) fn settle(
    home: &Path,
    group_path: PathBuf,
    log: DeviceLog,
    sas: String,
    invitation: Invitation,
) -> Result<JoinResult, PasserError> {
    let group = Group::new(log, Some(group_path)).map_err(PasserError::storage)?;
    let inviter = Inviter {
        device: invitation.inviter.to_string(),
        addrs: invitation.addrs,
        relay: invitation.relay,
    };
    // Only a hint: the group is joined either way.
    if let Err(e) = serde_json::to_vec(&inviter)
        .map_err(std::io::Error::from)
        .and_then(|json| std::fs::write(inviter_path(home), json))
    {
        tracing::warn!("the inviter's address was not kept: {e}");
    }
    Ok(JoinResult {
        group_name: group.membership().name,
        sas,
    })
}

/// Tells a starting node where the inviter was.
pub(crate) fn recall_inviter(home: &Path, peers: &PeerBook) {
    let Ok(json) = std::fs::read(inviter_path(home)) else {
        return;
    };
    if let Ok(inviter) = serde_json::from_slice::<Inviter>(&json)
        && let Ok(device) = inviter.device.parse()
    {
        peers.remember(reach(device, &inviter.addrs, inviter.relay.as_deref()));
    }
}

/// A code this device shows, waiting for an approver to scan it. From
/// [`crate::PasserDevice::offer_to_join`].
#[derive(uniffi::Object)]
pub struct JoinOffer {
    link: String,
    expires_at: u64,
    pending: Mutex<Option<PendingOffer>>,
    identity: Arc<Identity>,
    home: PathBuf,
    group_path: PathBuf,
    cancelled: watch::Sender<bool>,
}

impl JoinOffer {
    pub(crate) fn new(
        pending: PendingOffer,
        identity: Arc<Identity>,
        home: PathBuf,
        group_path: PathBuf,
    ) -> Arc<Self> {
        let offer = pending.offer();
        Arc::new(Self {
            link: offer.to_link(),
            expires_at: offer.expires_at,
            pending: Mutex::new(Some(pending)),
            identity,
            home,
            group_path,
            cancelled: watch::channel(false).0,
        })
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl JoinOffer {
    /// Show as a QR code, for an approver to scan and pass to `answer_offer`. Contains a
    /// one-time secret: never share or screenshot it.
    pub fn link(&self) -> String {
        self.link.clone()
    }

    /// When the code stops working (Unix seconds).
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Waits until an approver has scanned the code and this device has joined, under
    /// `device_name`. Fails when the code expires or is cancelled. Call it once.
    pub async fn wait(&self, device_name: String) -> Result<JoinResult, PasserError> {
        let pending = self.pending.lock().expect("offer lock").take();
        let pending = pending.ok_or_else(|| PasserError::Invalid {
            message: "this code is no longer waiting".into(),
        })?;
        let mut cancelled = self.cancelled.subscribe();
        let (log, sas, invitation) = tokio::select! {
            joined = pending.wait(&self.identity, &device_name) => {
                joined.map_err(PasserError::network)?
            }
            _ = cancelled.wait_for(|c| *c) => return Err(PasserError::Cancelled),
        };
        settle(&self.home, self.group_path.clone(), log, sas, invitation)
    }

    /// Stops waiting: the code no longer works.
    pub async fn cancel(&self) {
        self.pending.lock().expect("offer lock").take();
        self.cancelled.send_replace(true);
    }
}
