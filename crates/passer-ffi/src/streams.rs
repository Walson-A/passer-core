//! Raw byte streams for Swift and Kotlin apps: `PasserDevice::connect_stream` opens one,
//! `PasserDevice::add_stream_capabilities` serves them.
//!
//! On the caller's side, what arrives is handed to a [`StreamSink`] the app implements, piece by piece (a few
//! KiB to 256 KiB each, never one call per byte); what the app sends goes through the
//! [`StreamHandle`]. The bytes are the capability's own protocol: the core neither frames
//! nor reads them, and pieces need not line up with the app's messages.
//!
//! On the serving side the app pulls instead: its [`StreamServer`] gets a [`ServedStream`]
//! and works until it returns. The bus has already checked the permission, asked for
//! approval and shown the indicator, and ends the session whatever the app does.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use passer_bus::stream::{Incoming, Outgoing};
use passer_bus::{Indicator, LeaseInfo, Response, StreamIo};
use tokio::sync::watch;

use crate::{CallerInfo, PasserError};

/// Receives a stream's bytes. Implemented by the app.
#[uniffi::export(with_foreign)]
pub trait StreamSink: Send + Sync {
    /// The next piece the other device sent, in order.
    fn on_data(&self, bytes: Vec<u8>);
    /// The other device is done sending (`error` is `None`), or the stream broke
    /// (`error` says why). No `on_data` follows.
    fn on_closed(&self, error: Option<String>);
}

/// An open stream, as the app holds it.
#[derive(uniffi::Object)]
pub struct StreamHandle {
    outgoing: tokio::sync::Mutex<Option<Outgoing>>,
    done: tokio::sync::Mutex<Option<tokio::task::JoinHandle<anyhow::Result<Response>>>>,
    receiving: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl StreamHandle {
    pub(crate) fn start(open: passer_node::OpenStream, sink: Arc<dyn StreamSink>) -> Arc<Self> {
        let passer_node::OpenStream { io, done } = open;
        let passer_bus::StreamIo {
            mut incoming,
            outgoing,
        } = io;
        let receiving = tokio::spawn(async move {
            loop {
                match incoming.next().await {
                    Ok(Some(bytes)) => sink.on_data(bytes),
                    Ok(None) => {
                        sink.on_closed(None);
                        return;
                    }
                    Err(e) => {
                        sink.on_closed(Some(e.to_string()));
                        return;
                    }
                }
            }
        });
        Arc::new(Self {
            outgoing: tokio::sync::Mutex::new(Some(outgoing)),
            done: tokio::sync::Mutex::new(Some(done)),
            receiving: Mutex::new(Some(receiving)),
        })
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl StreamHandle {
    /// Sends bytes to the other device (any size: the core splits them). Waits while the
    /// other side is slower. Fails once the stream is closed.
    pub async fn send(&self, bytes: Vec<u8>) -> Result<(), PasserError> {
        let outgoing = self.outgoing.lock().await;
        let out = outgoing.as_ref().ok_or_else(|| PasserError::Invalid {
            message: "this side of the stream is closed".into(),
        })?;
        out.send(&bytes).await.map_err(|e| PasserError::Network {
            message: e.to_string(),
        })
    }

    /// This side is done sending; the other device may still send until it closes.
    pub async fn close(&self) {
        self.outgoing.lock().await.take();
    }

    /// Ends everything at once: no more sending, no more `on_data`.
    pub async fn cancel(&self) {
        self.outgoing.lock().await.take();
        if let Some(task) = self.receiving.lock().expect("receiving lock").take() {
            task.abort();
        }
        if let Some(task) = self.done.lock().await.take() {
            task.abort();
        }
    }

    /// The other device's final answer (JSON), once the stream ended: its result, or a
    /// typed refusal such as `interrupted` when its user pressed stop. Call it once.
    pub async fn result(&self) -> Result<String, PasserError> {
        let task = self
            .done
            .lock()
            .await
            .take()
            .ok_or_else(|| PasserError::Invalid {
                message: "the result was already taken, or the stream was cancelled".into(),
            })?;
        match task.await {
            Ok(Ok(response)) => crate::answer(response),
            Ok(Err(e)) => Err(PasserError::Network {
                message: format!("{e:#}"),
            }),
            Err(e) => Err(PasserError::Network {
                message: e.to_string(),
            }),
        }
    }
}

/// Serves the raw streams of the app's own capabilities. Implemented by the app.
#[uniffi::export(with_foreign)]
#[async_trait]
pub trait StreamServer: Send + Sync {
    /// Works on `stream` until done, then returns the final answer as a JSON string.
    /// When the session ends first (stopped, expired, the caller left), this call is
    /// cancelled and `stream` refuses to send or receive: release what it holds.
    async fn serve(
        &self,
        capability: String,
        target: Option<String>,
        input_json: String,
        caller: CallerInfo,
        stream: Arc<ServedStream>,
    ) -> Result<String, PasserError>;
}

/// A stream another device opened on this one, for the time of its session.
#[derive(uniffi::Object)]
pub struct ServedStream {
    incoming: tokio::sync::Mutex<Option<Incoming>>,
    outgoing: Mutex<Option<Arc<Outgoing>>>,
    ended: watch::Sender<bool>,
}

fn session_ended() -> PasserError {
    PasserError::Network {
        message: "the session ended".into(),
    }
}

impl ServedStream {
    pub(crate) fn new(io: StreamIo) -> Arc<Self> {
        Arc::new(Self {
            incoming: tokio::sync::Mutex::new(Some(io.incoming)),
            outgoing: Mutex::new(Some(Arc::new(io.outgoing))),
            ended: watch::Sender::new(false),
        })
    }

    /// Ends the stream when dropped. The app may keep its reference long after: both
    /// directions are released here, not with the last reference.
    pub(crate) fn end_on_drop(self: &Arc<Self>) -> EndOnDrop {
        EndOnDrop(self.clone())
    }

    async fn ended(&self) {
        // The sender lives in `self`: this never fails.
        let _ = self.ended.subscribe().wait_for(|ended| *ended).await;
    }
}

pub(crate) struct EndOnDrop(Arc<ServedStream>);

impl Drop for EndOnDrop {
    fn drop(&mut self) {
        self.0.ended.send_replace(true);
        self.0.outgoing.lock().expect("outgoing lock").take();
        // Held by a `next` in progress: that call sees the end and releases it.
        if let Ok(mut incoming) = self.0.incoming.try_lock() {
            incoming.take();
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl ServedStream {
    /// The next piece the caller sent (up to 256 KiB), or `None` once it is done sending.
    /// An error means the stream broke or the session ended.
    pub async fn next(&self) -> Result<Option<Vec<u8>>, PasserError> {
        let mut incoming = self.incoming.lock().await;
        let received = tokio::select! {
            biased;
            () = self.ended() => None,
            r = async { incoming.as_mut()?.next().await.into() } => r,
        };
        match received {
            Some(r) => r.map_err(|e| PasserError::Network {
                message: e.to_string(),
            }),
            None => {
                incoming.take();
                Err(session_ended())
            }
        }
    }

    /// Sends bytes to the caller (any size: the core splits them). Waits while the caller
    /// is slower, so a live source must drop what it cannot send in time.
    pub async fn send(&self, bytes: Vec<u8>) -> Result<(), PasserError> {
        let outgoing = self.outgoing.lock().expect("outgoing lock").clone();
        let outgoing = outgoing.ok_or_else(session_ended)?;
        tokio::select! {
            biased;
            () = self.ended() => Err(session_ended()),
            r = outgoing.send(&bytes) => r.map_err(|e| PasserError::Network {
                message: e.to_string(),
            }),
        }
    }
}

/// A session that needs a visible sign on this device.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct IndicatedSession {
    /// Identifies the session, for [`AppIndicator::hide`].
    pub id: u64,
    /// The device using the capability (its id, hex).
    pub device_id: String,
    /// The AI agent acting through it, if any.
    pub agent: Option<String>,
    /// The capability in use, e.g. `screen.view`.
    pub capability: String,
    /// Longest it may last, in seconds.
    pub duration_secs: u64,
}

/// The app's visible sign that a session is running. Must return quickly.
#[uniffi::export(with_foreign)]
pub trait AppIndicator: Send + Sync {
    /// A session that requires an indicator started.
    fn show(&self, session: IndicatedSession);
    /// The session `id` ended.
    fn hide(&self, id: u64);
}

pub(crate) struct ForeignIndicator(pub(crate) Arc<dyn AppIndicator>);

impl Indicator for ForeignIndicator {
    fn show(&self, lease: &LeaseInfo) {
        self.0.show(IndicatedSession {
            id: lease.id,
            device_id: lease.subject.device.to_string(),
            agent: lease.subject.agent.clone(),
            capability: lease.capability.clone(),
            duration_secs: lease.duration_secs,
        });
    }

    fn hide(&self, lease_id: u64) {
        self.0.hide(lease_id);
    }
}
