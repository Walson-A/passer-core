//! Joining when this device cannot scan: it shows a code instead.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use passer_identity::Identity;
use passer_node::{Group, PendingOffer};
use tokio::sync::watch;

use crate::{JoinResult, PasserError};

/// A code this device shows, waiting for an approver to scan it. From
/// [`crate::PasserDevice::offer_to_join`].
#[derive(uniffi::Object)]
pub struct JoinOffer {
    link: String,
    expires_at: u64,
    pending: Mutex<Option<PendingOffer>>,
    identity: Arc<Identity>,
    group_path: PathBuf,
    cancelled: watch::Sender<bool>,
}

impl JoinOffer {
    pub(crate) fn new(
        pending: PendingOffer,
        identity: Arc<Identity>,
        group_path: PathBuf,
    ) -> Arc<Self> {
        let offer = pending.offer();
        Arc::new(Self {
            link: offer.to_link(),
            expires_at: offer.expires_at,
            pending: Mutex::new(Some(pending)),
            identity,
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
        let (log, sas, _) = tokio::select! {
            joined = pending.wait(&self.identity, &device_name) => {
                joined.map_err(PasserError::network)?
            }
            _ = cancelled.wait_for(|c| *c) => return Err(PasserError::Cancelled),
        };
        let group = Group::new(log, Some(self.group_path.clone())).map_err(PasserError::storage)?;
        Ok(JoinResult {
            group_name: group.membership().name,
            sas,
        })
    }

    /// Stops waiting: the code no longer works.
    pub async fn cancel(&self) {
        self.pending.lock().expect("offer lock").take();
        self.cancelled.send_replace(true);
    }
}
