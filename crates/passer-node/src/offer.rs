//! Joining without scanning: the new device shows a code, an approver scans it and sends an
//! invitation, which the new device redeems like any other.

use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use iroh::Endpoint;
use iroh::endpoint::Incoming;
use passer_identity::Identity;
use passer_membership::DeviceLog;
use passer_membership::pairing::{Invitation, Offer, OfferAnswer};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::frame::{READ_TIMEOUT, read_frame, write_frame};
use crate::{Network, OFFER_ALPN, bind, dialable_addr, join, now_secs, reach};

/// The invitation sent in an answer is redeemed at once: it need not live long.
pub(crate) const ANSWER_TTL_SECS: u64 = 120;
/// How long to wait for the relay before showing a code without it.
const ONLINE: Duration = Duration::from_secs(10);
/// How long an approver tries to reach the device it scanned.
const DIAL: Duration = Duration::from_secs(20);
/// Answers read at the same time. Anyone who knows the device's key can connect.
const MAX_ANSWERS: usize = 8;

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum AnswerReply {
    Ok,
    Error { message: String },
}

/// A device waiting for an approver to scan its code.
pub struct PendingOffer {
    endpoint: Endpoint,
    offer: Offer,
    network: Network,
}

impl PendingOffer {
    /// Starts listening for an answer, for `ttl_secs` at most.
    pub async fn open(
        identity: &Identity,
        network: Network,
        ttl_secs: u64,
    ) -> anyhow::Result<Self> {
        let endpoint = bind(identity, network.clone(), vec![OFFER_ALPN.to_vec()]).await?;
        if network != Network::LocalOnly {
            // Without its relay, a code only works on the local network: better than none.
            let _ = tokio::time::timeout(ONLINE, endpoint.online()).await;
        }
        let here = dialable_addr(&endpoint);
        let addrs = here.ip_addrs().map(ToString::to_string).collect();
        let mut offer = Offer::new(identity.id(), ttl_secs, now_secs(), addrs);
        if let Some(relay) = here.relay_urls().next() {
            offer = offer.with_relay(relay.to_string());
        }
        Ok(Self {
            endpoint,
            offer,
            network,
        })
    }

    /// What to show, as a QR code ([`Offer::to_link`]).
    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// Waits for the answer, then joins under `device_name`. Returns the verified log, the
    /// code to compare with the approver's screen, and the invitation that was redeemed
    /// (it says where the approver is).
    pub async fn wait(
        self,
        identity: &Identity,
        device_name: &str,
    ) -> anyhow::Result<(DeviceLog, String, Invitation)> {
        let left = self.offer.expires_at.saturating_sub(now_secs());
        let answered = tokio::time::timeout(Duration::from_secs(left), self.answer()).await;
        // The same key joins from a fresh endpoint: this one must be gone first.
        self.endpoint.close().await;
        let invitation = answered.map_err(|_| anyhow!("nobody scanned the code in time"))??;
        let (log, sas) = join(identity, &invitation, device_name, self.network).await?;
        Ok((log, sas, invitation))
    }

    /// The first valid answer. Others are refused and do not end the wait.
    async fn answer(&self) -> anyhow::Result<Invitation> {
        let mut reading = JoinSet::new();
        loop {
            tokio::select! {
                incoming = self.endpoint.accept(), if reading.len() < MAX_ANSWERS => {
                    let incoming = incoming.context("the endpoint closed")?;
                    let offer = self.offer.clone();
                    reading.spawn(tokio::time::timeout(READ_TIMEOUT, read_answer(incoming, offer)));
                }
                Some(read) = reading.join_next() => match read {
                    Ok(Ok(Ok(invitation))) => return Ok(invitation),
                    Ok(Ok(Err(e))) => tracing::info!("answer refused: {e:#}"),
                    _ => {}
                },
            }
        }
    }
}

async fn read_answer(incoming: Incoming, offer: Offer) -> anyhow::Result<Invitation> {
    let conn = incoming.await?;
    let (mut send, mut recv) = conn.accept_bi().await?;
    let answer: OfferAnswer = read_frame(&mut recv).await?;
    let checked = answer.check(&offer, &conn.remote_id(), now_secs());
    let reply = match &checked {
        Ok(_) => AnswerReply::Ok,
        Err(e) => AnswerReply::Error {
            message: e.to_string(),
        },
    };
    write_frame(&mut send, &reply).await?;
    send.finish()?;
    // The approver hangs up once it has the reply.
    let _ = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await;
    Ok(checked?)
}

/// Sends `invitation` to the device that showed `offer`.
pub(crate) async fn send_answer(
    endpoint: &Endpoint,
    offer: &Offer,
    invitation: &Invitation,
) -> anyhow::Result<()> {
    let addr = reach(offer.device, &offer.addrs, offer.relay.as_deref());
    let conn = tokio::time::timeout(DIAL, endpoint.connect(addr, OFFER_ALPN))
        .await
        .map_err(|_| anyhow!("the new device does not answer"))?
        .map_err(|e| anyhow!("connecting to the new device: {e}"))?;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_frame(&mut send, &OfferAnswer::new(offer, invitation)).await?;
    send.finish()?;
    let reply: AnswerReply = read_frame(&mut recv).await?;
    conn.close(0u32.into(), b"done");
    match reply {
        AnswerReply::Ok => Ok(()),
        AnswerReply::Error { message } => bail!("the new device refused: {message}"),
    }
}
