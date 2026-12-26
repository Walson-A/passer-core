//! A local port that leads to a service of another member.

use std::sync::Arc;

use passer_identity::DeviceId;
use passer_node::Node;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::PasserError;

/// An open local port, from [`crate::PasserDevice::forward`]. Closed by [`Self::close`], or
/// when the last reference goes.
#[derive(uniffi::Object)]
pub struct LocalForward {
    port: u16,
    task: JoinHandle<()>,
}

impl LocalForward {
    pub(crate) async fn open(
        node: Arc<Node>,
        device: DeviceId,
        capability: String,
        port: u16,
    ) -> Result<Arc<Self>, PasserError> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(PasserError::invalid)?;
        let port = listener.local_addr().map_err(PasserError::invalid)?.port();
        let task = tokio::spawn(passer_forward::serve(node, device, capability, listener));
        Ok(Arc::new(Self { port, task }))
    }
}

#[uniffi::export]
impl LocalForward {
    /// The port, on 127.0.0.1.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Closes the port and the connections made through it.
    pub fn close(&self) {
        self.task.abort();
    }
}

impl Drop for LocalForward {
    fn drop(&mut self) {
        self.task.abort();
    }
}
