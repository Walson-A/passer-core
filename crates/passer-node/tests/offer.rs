//! A device that cannot scan shows a code; an approver scans it and invites it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use passer_bus::Bus;
use passer_identity::Identity;
use passer_membership::DeviceLog;
use passer_membership::pairing::Offer;
use passer_node::{Group, Network, Node, NodeOptions, PendingOffer, now_secs};

const T: Duration = Duration::from_secs(30);

async fn approver(admitted: Arc<Mutex<Vec<String>>>) -> Node {
    let identity = Identity::generate();
    let log = DeviceLog::create(&identity, "Home", "PC", now_secs()).unwrap();
    let group = Arc::new(Group::new(log, None).unwrap());
    let bus = Arc::new(Bus::builder(group.clone()).build().unwrap());
    let options = NodeOptions {
        on_admitted: Some(Arc::new(move |_, name: &str, sas: &str| {
            admitted.lock().unwrap().push(format!("{name} {sas}"));
        })),
        ..Default::default()
    };
    Node::spawn(Arc::new(identity), group, bus, options)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_approver_scans_and_the_device_joins() {
    let admitted = Arc::new(Mutex::new(Vec::new()));
    let pc = approver(admitted.clone()).await;
    let laptop = Identity::generate();
    let pending = PendingOffer::open(&laptop, Network::LocalOnly, 300)
        .await
        .unwrap();
    let scanned = Offer::parse_link(&pending.offer().to_link()).unwrap();
    // Someone who knows the device's key but has not seen the code: refused, and the
    // device keeps waiting.
    let mut guessed = scanned.clone();
    guessed.secret = [7; 32];

    let (joined, answered) = tokio::time::timeout(T, async {
        tokio::join!(pending.wait(&laptop, "Laptop"), async {
            let stranger = approver(Arc::default()).await;
            let refused = stranger.answer_offer(&guessed, false).await;
            assert!(refused.unwrap_err().to_string().contains("refused"));
            pc.answer_offer(&scanned, false).await
        })
    })
    .await
    .unwrap();
    answered.unwrap();
    let (log, sas, invitation) = joined.unwrap();
    assert_eq!(invitation.inviter, pc.id());
    let membership = log.verify().unwrap();
    assert!(membership.is_member(&laptop.id()));
    assert!(!membership.is_approver(&laptop.id()));
    assert_eq!(*admitted.lock().unwrap(), [format!("Laptop {sas}")]);
}

#[tokio::test]
async fn an_offer_expires_on_both_sides() {
    let pc = approver(Arc::default()).await;
    let laptop = Identity::generate();
    let pending = PendingOffer::open(&laptop, Network::LocalOnly, 1)
        .await
        .unwrap();
    let mut offer = pending.offer().clone();
    offer.expires_at = 0;
    let late = pc.answer_offer(&offer, false).await;
    assert!(late.unwrap_err().to_string().contains("expired"));
    let waited = tokio::time::timeout(T, pending.wait(&laptop, "Laptop")).await;
    assert!(waited.unwrap().is_err());
}
