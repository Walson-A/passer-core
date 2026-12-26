//! A service on one device, reached from another through a local port.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use passer_bus::{Bus, Effect};
use passer_forward::Forward;
use passer_identity::Identity;
use passer_membership::DeviceLog;
use passer_node::{Group, Network, Node, NodeOptions, join, now_secs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const T: Duration = Duration::from_secs(20);

async fn within<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(T, f).await.expect("too slow")
}

async fn node(identity: Identity, log: DeviceLog, service: Option<SocketAddr>) -> Arc<Node> {
    let group = Arc::new(Group::new(log, None).unwrap());
    let mut bus = Bus::builder(group.clone());
    if let Some(service) = service {
        bus = bus.module(Arc::new(Forward {
            name: "web.connect".into(),
            title: "Web".into(),
            description: "The web service.".into(),
            effect: Effect::Write,
            service,
        }));
    }
    let bus = Arc::new(bus.build().unwrap());
    let node = Node::spawn(Arc::new(identity), group, bus, NodeOptions::default());
    Arc::new(node.await.unwrap())
}

/// Two members, the first with a service, and the port that leads to it on the second.
async fn setup(service: SocketAddr) -> (Arc<Node>, Arc<Node>, SocketAddr) {
    let pc_id = Identity::generate();
    let log = DeviceLog::create(&pc_id, "Home", "PC", now_secs()).unwrap();
    let pc = node(pc_id, log, Some(service)).await;
    let id = Identity::generate();
    let invitation = pc.invite(300).unwrap();
    let (log, _) = within(join(&id, &invitation, "Tablet", Network::LocalOnly))
        .await
        .unwrap();
    let tablet = node(id, log, None).await;
    tablet.peers().remember(pc.addr());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap();
    tokio::spawn(passer_forward::serve(
        tablet.clone(),
        pc.id(),
        "web.connect".into(),
        listener,
    ));
    (pc, tablet, port)
}

/// Reads until the client has finished, then sends everything back.
async fn echo_service() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut all = Vec::new();
                s.read_to_end(&mut all).await.unwrap();
                s.write_all(&all).await.unwrap();
            });
        }
    });
    addr
}

/// Says `hello`, then nothing; reports when its client is gone.
async fn silent_service() -> (SocketAddr, mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (gone, was_gone) = mpsc::channel(1);
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let _ = s.read(&mut [0; 1]).await;
        gone.send(()).await.unwrap();
    });
    (addr, was_gone)
}

#[tokio::test]
async fn connections_go_through_side_by_side() {
    let (_pc, _tablet, port) = setup(echo_service().await).await;
    let mut clients = tokio::task::JoinSet::new();
    for i in 0..20usize {
        clients.spawn(async move {
            let sent: Vec<u8> = (0..300_000 + i)
                .map(|n| ((n * 7 + i) % 251) as u8)
                .collect();
            let (mut read, mut write) = TcpStream::connect(port).await.unwrap().into_split();
            write.write_all(&sent).await.unwrap();
            write.shutdown().await.unwrap();
            let mut back = Vec::new();
            read.read_to_end(&mut back).await.unwrap();
            assert!(back == sent, "connection {i} came back different");
        });
    }
    within(async {
        while let Some(r) = clients.join_next().await {
            r.unwrap()
        }
    })
    .await;
}

#[tokio::test]
async fn a_client_that_leaves_is_gone_for_the_service() {
    let (service, mut was_gone) = silent_service().await;
    let (_pc, _tablet, port) = setup(service).await;
    let mut client = TcpStream::connect(port).await.unwrap();
    let mut hello = [0; 5];
    within(client.read_exact(&mut hello)).await.unwrap();
    assert!(was_gone.try_recv().is_err());
    drop(client);
    within(was_gone.recv()).await.unwrap();
}

#[tokio::test]
async fn removal_cuts_connections_under_way_and_new_ones() {
    let (service, mut was_gone) = silent_service().await;
    let (pc, tablet, port) = setup(service).await;
    let mut client = TcpStream::connect(port).await.unwrap();
    within(client.read_exact(&mut [0; 5])).await.unwrap();
    pc.remove(tablet.id()).unwrap();
    within(was_gone.recv()).await.unwrap();
    assert!(!matches!(within(client.read(&mut [0; 1])).await, Ok(1..)));

    let mut late = TcpStream::connect(port).await.unwrap();
    assert!(!matches!(within(late.read(&mut [0; 1])).await, Ok(1..)));
}

#[tokio::test]
async fn an_absent_service_closes_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nobody = listener.local_addr().unwrap();
    drop(listener);
    let (_pc, _tablet, port) = setup(nobody).await;
    let mut client = TcpStream::connect(port).await.unwrap();
    assert!(!matches!(within(client.read(&mut [0; 1])).await, Ok(1..)));
}
