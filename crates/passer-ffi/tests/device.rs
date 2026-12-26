//! The app-facing API, driven the way Swift or Kotlin would drive it: callbacks for the
//! key vault, the approval prompt and the app's own capabilities.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use passer_ffi::{
    ApprovalInfo, ApprovalPrompter, CallerInfo, CapabilityHandler, CapabilitySpec, EffectKind,
    KeyVault, NetworkKind, PasserDevice, PasserError,
};

/// Stands in for the Keychain / Keystore.
#[derive(Default)]
struct MemoryVault(Mutex<Option<Vec<u8>>>);

impl KeyVault for MemoryVault {
    fn load(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
    fn store(&self, secret: Vec<u8>) -> Result<(), PasserError> {
        *self.0.lock().unwrap() = Some(secret);
        Ok(())
    }
}

/// Stands in for a native approval sheet.
struct Sheet(bool, Mutex<Vec<ApprovalInfo>>);

#[async_trait]
impl ApprovalPrompter for Sheet {
    async fn ask(&self, request: ApprovalInfo) -> bool {
        self.1.lock().unwrap().push(request);
        self.0
    }
}

/// Stands in for the app's clipboard code.
struct Clipboard(Mutex<Vec<CallerInfo>>);

#[async_trait]
impl CapabilityHandler for Clipboard {
    async fn invoke(
        &self,
        capability: String,
        _target: Option<String>,
        input_json: String,
        caller: CallerInfo,
    ) -> Result<String, PasserError> {
        assert_eq!(capability, "clipboard.read");
        assert_eq!(input_json, "{}");
        self.0.lock().unwrap().push(caller);
        Ok(r#"{"text":"hello from the PC"}"#.into())
    }

    async fn receive_file(
        &self,
        _: String,
        _: Option<String>,
        _: String,
        _: CallerInfo,
        _: String,
    ) -> Result<String, PasserError> {
        unreachable!("no upload capability here")
    }

    async fn provide_file(
        &self,
        _: String,
        _: Option<String>,
        _: String,
        _: CallerInfo,
    ) -> Result<String, PasserError> {
        unreachable!("no download capability here")
    }
}

fn clipboard_spec() -> CapabilitySpec {
    CapabilitySpec {
        name: "clipboard.read".into(),
        title: "Read the clipboard".into(),
        description: "Returns the text currently copied on this device.".into(),
        input_schema_json: r#"{"type":"object","additionalProperties":false}"#.into(),
        effect: EffectKind::Sensitive,
        target_kind: None,
        indicator_required: false,
        stream: None,
        max_bytes: None,
    }
}

fn device(dir: &tempfile::TempDir, name: &str, vault: Arc<MemoryVault>) -> Arc<PasserDevice> {
    PasserDevice::new(dir.path().join(name).to_string_lossy().into(), vault).unwrap()
}

#[tokio::test]
async fn the_vault_keeps_the_identity() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(MemoryVault::default());
    let first = device(&dir, "pc", vault.clone()).device_id();
    let again = device(&dir, "pc", vault.clone()).device_id();
    assert_eq!(first, again);
    assert_eq!(vault.0.lock().unwrap().as_ref().unwrap().len(), 32);
}

#[tokio::test]
async fn phone_joins_and_reads_the_pc_clipboard_after_approval() {
    let dir = tempfile::tempdir().unwrap();

    // The PC: creates the group, implements clipboard.read, asks its user.
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    let clipboard = Arc::new(Clipboard(Mutex::default()));
    pc.add_capabilities(vec![clipboard_spec()], clipboard.clone());
    let sheet = Arc::new(Sheet(true, Mutex::default()));
    pc.set_approval_prompter(sheet.clone());
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();

    // The phone scans the QR code.
    let invite = pc.invite(5, false).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    assert!(matches!(phone.members(), Err(PasserError::NoGroup)));
    let joined = phone
        .join(invite.link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    assert_eq!(joined.group_name, "Home");
    assert_eq!(joined.sas.len(), 6);
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();
    let pc_addr = pc.addresses().await.unwrap().remove(0);
    phone.add_peer_address("PC".into(), pc_addr).await.unwrap();

    let members = phone.members().unwrap();
    assert_eq!(members.len(), 2);
    assert!(
        members
            .iter()
            .any(|m| m.name == "iPhone" && m.this_device && !m.approver)
    );

    // A plain read works without asking.
    let info = phone
        .call("PC".into(), "device.info".into(), String::new())
        .await
        .unwrap();
    assert!(info.contains("\"name\":\"PC\""));

    // A sensitive read asks the PC's user first, then runs the app's handler.
    let text = phone
        .call("PC".into(), "clipboard.read".into(), "{}".into())
        .await
        .unwrap();
    assert_eq!(text, r#"{"text":"hello from the PC"}"#);
    let asked = sheet.1.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].requester_name, "iPhone");
    assert_eq!(asked[0].title, "Read the clipboard");
    let callers = clipboard.0.lock().unwrap().clone();
    assert_eq!(callers[0].device_name, "iPhone");
    assert_eq!(callers[0].agent, None);

    pc.stop().await;
    phone.stop().await;
}

#[tokio::test]
async fn a_refusal_reaches_the_app_as_a_typed_error() {
    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    pc.add_capabilities(
        vec![clipboard_spec()],
        Arc::new(Clipboard(Mutex::default())),
    );
    pc.set_approval_prompter(Arc::new(Sheet(false, Mutex::default())));
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();

    let invite = pc.invite(5, false).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    phone
        .join(invite.link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();
    phone
        .add_peer_address("PC".into(), pc.addresses().await.unwrap().remove(0))
        .await
        .unwrap();

    match phone
        .call("PC".into(), "clipboard.read".into(), "{}".into())
        .await
    {
        Err(PasserError::Refused { code, .. }) => assert_eq!(code, "denied"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(matches!(
        phone
            .call("Nobody".into(), "device.info".into(), String::new())
            .await,
        Err(PasserError::Invalid { .. })
    ));
    pc.stop().await;
    phone.stop().await;
}

#[tokio::test]
async fn calls_before_start_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    assert!(matches!(
        pc.invite(5, false).await,
        Err(PasserError::NotStarted)
    ));
    assert!(matches!(
        pc.create_group("Again".into(), "PC".into()),
        Err(PasserError::AlreadyInGroup)
    ));
}

struct Admissions(Mutex<Vec<(String, String)>>);

impl passer_ffi::AdmissionListener for Admissions {
    fn admitted(&self, _device_id: String, device_name: String, sas: String) {
        self.0.lock().unwrap().push((device_name, sas));
    }
}

#[tokio::test]
async fn the_inviting_app_is_told_who_joined_with_the_same_code() {
    let dir = tempfile::tempdir().unwrap();
    let pc = PasserDevice::open_on_desktop(dir.path().join("pc")).unwrap();
    pc.create_group("Home".into(), "PC".into()).unwrap();
    let seen = Arc::new(Admissions(Mutex::default()));
    pc.set_admission_listener(seen.clone());
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();
    assert!(pc.is_running().await);
    assert_eq!(pc.group_name().as_deref(), Some("Home"));

    let invite = pc.invite(5, false).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    let joined = phone
        .join(invite.link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    assert_eq!(
        *seen.0.lock().unwrap(),
        vec![("iPhone".to_owned(), joined.sas)]
    );
    pc.stop().await;
}

#[tokio::test]
async fn members_describe_themselves_and_both_sides_keep_a_journal() {
    use passer_ffi::DeviceKind;

    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    pc.set_device_details(
        DeviceKind::Laptop,
        Some("10.0.26100".into()),
        Some("1.4.0".into()),
    );
    pc.add_capabilities(
        vec![clipboard_spec()],
        Arc::new(Clipboard(Mutex::default())),
    );
    let sheet = Arc::new(Sheet(true, Mutex::default()));
    pc.set_approval_prompter(sheet.clone());
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();

    let invite = pc.invite(5, false).await.unwrap();
    let phone_vault = Arc::new(MemoryVault::default());
    let phone = device(&dir, "phone", phone_vault.clone());
    phone
        .join(invite.link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    phone.set_device_details(DeviceKind::Phone, Some("17.4".into()), None);
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();
    phone
        .add_peer_address("PC".into(), pc.addresses().await.unwrap().remove(0))
        .await
        .unwrap();

    // Before any answer, the PC is known only by the log.
    let me = phone.members().unwrap();
    let mine = me.iter().find(|m| m.this_device).unwrap();
    assert_eq!(mine.kind, DeviceKind::Phone);
    assert_eq!(mine.os_version.as_deref(), Some("17.4"));

    assert_eq!(phone.refresh_members().await.unwrap(), 1);
    let members = phone.members().unwrap();
    let the_pc = members.iter().find(|m| m.name == "PC").unwrap();
    assert_eq!(the_pc.kind, DeviceKind::Laptop);
    assert_eq!(the_pc.os_version.as_deref(), Some("10.0.26100"));
    assert_eq!(the_pc.app_version.as_deref(), Some("1.4.0"));
    assert!(the_pc.answered_at.is_some());

    // What the PC offers, and which of it needs the PC user's approval.
    let offered = phone.member_capabilities("PC".into()).unwrap();
    let info = offered.iter().find(|c| c.name == "device.info").unwrap();
    assert!(!info.needs_approval);
    let clip = offered.iter().find(|c| c.name == "clipboard.read").unwrap();
    assert!(clip.needs_approval);
    assert_eq!(clip.effect, EffectKind::Sensitive);
    // Refreshing never makes the PC ask its user anything.
    assert!(sheet.1.lock().unwrap().is_empty());

    // A call shows on both sides: outgoing on the phone, received on the PC.
    phone
        .call("PC".into(), "clipboard.read".into(), "{}".into())
        .await
        .unwrap();
    let sent = phone.journal_recent(10, Some("PC".into())).await.unwrap();
    assert_eq!(sent[0].capability, "clipboard.read");
    assert!(sent[0].outgoing);
    assert_eq!(sent[0].peer_name, "PC");
    assert_eq!(sent[0].outcome, "ok");
    let received = pc.journal_recent(10, Some("iPhone".into())).await.unwrap();
    let read = received
        .iter()
        .find(|e| e.capability == "clipboard.read")
        .unwrap();
    assert!(!read.outgoing);
    assert_eq!(read.decision, "ask");
    assert_eq!(read.approved, Some(true));

    // What the PC said survives a restart of the app, before any new answer.
    phone.stop().await;
    let again = device(&dir, "phone", phone_vault);
    let cached = again.members().unwrap();
    let the_pc = cached.iter().find(|m| m.name == "PC").unwrap();
    assert_eq!(the_pc.kind, DeviceKind::Laptop);
    assert_eq!(
        again.member_capabilities("PC".into()).unwrap().len(),
        offered.len()
    );
    assert!(!again.journal_recent(5, None).await.unwrap().is_empty());
    pc.stop().await;
}

/// Stands in for the app's file code: keeps what it receives, serves one file.
struct Drop {
    kept: std::path::PathBuf,
    served: std::path::PathBuf,
}

#[async_trait]
impl CapabilityHandler for Drop {
    async fn invoke(
        &self,
        _: String,
        _: Option<String>,
        _: String,
        _: CallerInfo,
    ) -> Result<String, PasserError> {
        unreachable!()
    }

    async fn receive_file(
        &self,
        capability: String,
        _: Option<String>,
        input_json: String,
        caller: CallerInfo,
        path: String,
    ) -> Result<String, PasserError> {
        assert_eq!(capability, "file.put");
        assert_eq!(caller.device_name, "iPhone");
        let name: serde_json::Value = serde_json::from_str(&input_json).unwrap();
        assert_eq!(name["name"], "video.mp4");
        std::fs::rename(&path, &self.kept).unwrap();
        Ok(r#"{"saved":true}"#.into())
    }

    async fn provide_file(
        &self,
        capability: String,
        _: Option<String>,
        _: String,
        _: CallerInfo,
    ) -> Result<String, PasserError> {
        assert_eq!(capability, "file.get");
        Ok(self.served.to_string_lossy().into_owned())
    }
}

#[derive(Default)]
struct Seen(Mutex<Vec<(u64, Option<u64>)>>);

impl passer_ffi::TransferProgress for Seen {
    fn progress(&self, done: u64, total: Option<u64>) {
        self.0.lock().unwrap().push((done, total));
    }
}

fn file_spec(name: &str, kind: passer_ffi::StreamKind, max: Option<u64>) -> CapabilitySpec {
    CapabilitySpec {
        name: name.into(),
        title: name.into(),
        description: name.into(),
        input_schema_json: r#"{"type":"object"}"#.into(),
        effect: EffectKind::Write,
        target_kind: None,
        indicator_required: false,
        stream: Some(kind),
        max_bytes: max,
    }
}

#[tokio::test]
async fn files_go_both_ways_whole_or_not_at_all() {
    use passer_ffi::StreamKind;

    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..6 * 1024 * 1024 + 5).map(|i| (i % 253) as u8).collect();
    let source = dir.path().join("source.bin");
    std::fs::write(&source, &data).unwrap();

    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    let kept = dir.path().join("kept.mp4");
    pc.add_capabilities(
        vec![
            file_spec("file.put", StreamKind::Upload, None),
            file_spec("file.small", StreamKind::Upload, Some(1024)),
            file_spec("file.get", StreamKind::Download, None),
        ],
        Arc::new(Drop {
            kept: kept.clone(),
            served: source.clone(),
        }),
    );
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();
    let invite = pc.invite(5, false).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    phone
        .join(invite.link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();
    phone
        .add_peer_address("PC".into(), pc.addresses().await.unwrap().remove(0))
        .await
        .unwrap();

    // Phone to PC, with progress.
    let seen = Arc::new(Seen::default());
    let out = phone
        .send_file(
            "PC".into(),
            "file.put".into(),
            r#"{"name":"video.mp4"}"#.into(),
            source.to_string_lossy().into(),
            Some(seen.clone()),
        )
        .await
        .unwrap();
    assert_eq!(out, r#"{"saved":true}"#);
    assert_eq!(std::fs::read(&kept).unwrap(), data);
    let seen = seen.0.lock().unwrap().clone();
    assert!(seen.len() >= 6, "progress along the way: {seen:?}");
    assert_eq!(
        *seen.last().unwrap(),
        (data.len() as u64, Some(data.len() as u64))
    );

    // Too large for the capability: refused, and nothing is left on the PC.
    match phone
        .send_file(
            "PC".into(),
            "file.small".into(),
            "{}".into(),
            source.to_string_lossy().into(),
            None,
        )
        .await
    {
        Err(PasserError::Refused { code, .. }) => assert_eq!(code, "module_error"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let incoming = dir.path().join("pc").join("incoming");
    assert_eq!(std::fs::read_dir(&incoming).unwrap().count(), 0);

    // PC to phone.
    let destination = dir.path().join("fetched.bin");
    let out = phone
        .fetch_file(
            "PC".into(),
            "file.get".into(),
            "{}".into(),
            destination.to_string_lossy().into(),
            None,
        )
        .await
        .unwrap();
    assert!(out.contains(&format!("\"bytes\":{}", data.len())), "{out}");
    assert_eq!(std::fs::read(&destination).unwrap(), data);

    // Both transfers show in the phone's journal.
    let lines = phone.journal_recent(10, Some("PC".into())).await.unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.capability == "file.get" && l.outgoing && l.outcome == "ok")
    );
    assert!(
        lines
            .iter()
            .any(|l| l.capability == "file.small" && l.outcome != "ok")
    );

    pc.stop().await;
    phone.stop().await;
}

/// A Rust host's own stream module: sends back what it receives.
struct Echo;

#[async_trait]
impl passer_ffi::passer_bus::Module for Echo {
    fn manifest(&self) -> passer_ffi::passer_bus::Manifest {
        let mut cap = passer_ffi::passer_bus::Capability::call(
            "test.echo",
            "Echo",
            "Sends back what it receives.",
            passer_ffi::passer_bus::Effect::Read,
            serde_json::json!({ "type": "object" }),
        );
        cap.mode = passer_ffi::passer_bus::Mode::Stream;
        cap.indicator = passer_ffi::passer_bus::IndicatorRequirement::Required;
        passer_ffi::passer_bus::Manifest {
            module: "echo".into(),
            version: "1".into(),
            capabilities: vec![cap],
        }
    }

    async fn invoke(
        &self,
        _: passer_ffi::passer_bus::Ctx,
        c: &str,
        _: serde_json::Value,
    ) -> Result<serde_json::Value, passer_ffi::passer_bus::ModuleError> {
        Err(passer_ffi::passer_bus::ModuleError::Unsupported(c.into()))
    }

    async fn invoke_stream(
        &self,
        _: passer_ffi::passer_bus::Ctx,
        _: &str,
        _: serde_json::Value,
        mut io: passer_ffi::passer_bus::StreamIo,
    ) -> Result<serde_json::Value, passer_ffi::passer_bus::ModuleError> {
        while let Ok(Some(bytes)) = io.incoming.next().await {
            let _ = io.outgoing.send(&bytes).await;
        }
        Ok(serde_json::json!({ "echoed": true }))
    }
}

#[derive(Default)]
struct Hud(Mutex<u32>);

impl passer_ffi::passer_bus::Indicator for Hud {
    fn show(&self, _: &passer_ffi::passer_bus::LeaseInfo) {
        *self.0.lock().unwrap() += 1;
    }
    fn hide(&self, _: u64) {}
}

#[tokio::test]
async fn rust_hosts_add_stream_modules_and_open_streams() {
    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    pc.add_module(Arc::new(Echo));
    let hud = Arc::new(Hud::default());
    pc.set_indicator(hud.clone());
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();

    let invite = pc.invite(5, false).await.unwrap();
    let viewer = device(&dir, "viewer", Arc::default());
    viewer
        .join(invite.link, "Viewer".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    viewer.start(NetworkKind::LocalOnly, None).await.unwrap();
    viewer
        .add_peer_address("PC".into(), pc.addresses().await.unwrap().remove(0))
        .await
        .unwrap();
    assert_eq!(
        pc.member_name(&viewer.device_id()).as_deref(),
        Some("Viewer")
    );

    let mut open = viewer
        .open_stream("PC".into(), "test.echo".into(), "{}".into())
        .await
        .unwrap();
    open.io.outgoing.send(b"frame 1").await.unwrap();
    assert_eq!(open.io.incoming.next().await.unwrap().unwrap(), b"frame 1");
    drop(open.io);
    let result = open.done.await.unwrap().unwrap();
    assert!(
        matches!(result, passer_ffi::passer_bus::Response::Ok { .. }),
        "{result:?}"
    );
    assert_eq!(*hud.0.lock().unwrap(), 1, "the PC showed its indicator");

    // Without an indicator, a capability that requires one is refused.
    let bare = device(&dir, "bare", Arc::default());
    bare.create_group("Other".into(), "PC2".into()).unwrap();
    bare.add_module(Arc::new(Echo));
    bare.start(NetworkKind::LocalOnly, None).await.unwrap();
    let invite = bare.invite(5, false).await.unwrap();
    let other = device(&dir, "other", Arc::default());
    other
        .join(invite.link, "Viewer".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    other.start(NetworkKind::LocalOnly, None).await.unwrap();
    other
        .add_peer_address("PC2".into(), bare.addresses().await.unwrap().remove(0))
        .await
        .unwrap();
    match other
        .open_stream("PC2".into(), "test.echo".into(), "{}".into())
        .await
    {
        Err(PasserError::Refused { code, .. }) => assert_eq!(code, "no_indicator"),
        Err(e) => panic!("unexpected {e:?}"),
        Ok(_) => panic!("must be refused"),
    }

    for d in [pc, viewer, bare, other] {
        d.stop().await;
    }
}

#[tokio::test]
async fn a_rule_change_applies_without_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();
    let invite = pc.invite(5, false).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    phone
        .join(invite.link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();
    phone
        .add_peer_address("PC".into(), pc.addresses().await.unwrap().remove(0))
        .await
        .unwrap();
    assert!(
        phone
            .call("PC".into(), "device.info".into(), "{}".into())
            .await
            .is_ok()
    );

    // The app forbids device.info, then reloads: the next call is refused at once.
    let deny = serde_json::json!({ "rules": [
        { "who": { "kind": "any_device" }, "capability": "device.info", "decision": "deny" }
    ]});
    std::fs::write(dir.path().join("pc").join("policy.json"), deny.to_string()).unwrap();
    pc.reload_policy().await.unwrap();
    match phone
        .call("PC".into(), "device.info".into(), "{}".into())
        .await
    {
        Err(PasserError::Refused { code, .. }) => assert_eq!(code, "denied"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    pc.stop().await;
    phone.stop().await;
}

/// Stands in for the app's stream callback (Swift or Kotlin).
#[derive(Default)]
struct Collect {
    bytes: Mutex<Vec<u8>>,
    closed: Mutex<Option<Option<String>>>,
}

impl passer_ffi::StreamSink for Collect {
    fn on_data(&self, bytes: Vec<u8>) {
        self.bytes.lock().unwrap().extend(bytes);
    }
    fn on_closed(&self, error: Option<String>) {
        *self.closed.lock().unwrap() = Some(error);
    }
}

#[tokio::test]
async fn apps_stream_bytes_both_ways_through_callbacks() {
    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    pc.add_module(Arc::new(Echo));
    pc.set_indicator(Arc::new(Hud::default()));
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();
    let invite = pc.invite(5, false).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    phone
        .join(invite.link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();
    phone
        .add_peer_address("PC".into(), pc.addresses().await.unwrap().remove(0))
        .await
        .unwrap();

    let sink = Arc::new(Collect::default());
    let stream = phone
        .connect_stream("PC".into(), "test.echo".into(), "{}".into(), sink.clone())
        .await
        .unwrap();
    let data: Vec<u8> = (0..1024 * 1024).map(|i| (i % 249) as u8).collect();
    for piece in data.chunks(10_000) {
        stream.send(piece.to_vec()).await.unwrap();
    }
    stream.close().await;
    let result = stream.result().await.unwrap();
    assert_eq!(result, r#"{"echoed":true}"#);
    // Everything came back, in order, then the stream closed cleanly.
    for _ in 0..50 {
        if sink.closed.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(*sink.bytes.lock().unwrap(), data);
    assert_eq!(*sink.closed.lock().unwrap(), Some(None));
    assert!(stream.send(vec![1]).await.is_err(), "closed for sending");
    assert!(stream.result().await.is_err(), "the result is taken once");

    pc.stop().await;
    phone.stop().await;
}

/// Stands in for an app that serves its screen (Swift or Kotlin). Keeps the stream after
/// its session, as a careless app would.
#[derive(Default)]
struct Screen {
    kept: Mutex<Option<Arc<passer_ffi::ServedStream>>>,
}

#[async_trait]
impl passer_ffi::StreamServer for Screen {
    async fn serve(
        &self,
        capability: String,
        _: Option<String>,
        input_json: String,
        caller: CallerInfo,
        stream: Arc<passer_ffi::ServedStream>,
    ) -> Result<String, PasserError> {
        assert_eq!(caller.device_name, "PC");
        *self.kept.lock().unwrap() = Some(stream.clone());
        stream.send(input_json.into_bytes()).await?;
        if capability == "screen.forever" {
            std::future::pending::<()>().await;
        }
        while let Some(bytes) = stream.next().await? {
            stream.send(bytes).await?;
        }
        Ok(r#"{"served":true}"#.into())
    }
}

#[derive(Default)]
struct Bar(Mutex<Vec<String>>);

impl passer_ffi::AppIndicator for Bar {
    fn show(&self, s: passer_ffi::IndicatedSession) {
        self.0
            .lock()
            .unwrap()
            .push(format!("show {} {}", s.id, s.capability));
    }
    fn hide(&self, id: u64) {
        self.0.lock().unwrap().push(format!("hide {id}"));
    }
}

#[tokio::test]
async fn apps_serve_their_own_streams_until_the_session_ends() {
    let dir = tempfile::tempdir().unwrap();
    let tablet = device(&dir, "tablet", Arc::default());
    tablet.create_group("Home".into(), "Tablet".into()).unwrap();
    let spec = |name: &str| CapabilitySpec {
        name: name.into(),
        indicator_required: true,
        effect: EffectKind::Read,
        ..file_spec(name, passer_ffi::StreamKind::Download, None)
    };
    let screen = Arc::new(Screen::default());
    tablet.add_stream_capabilities(
        vec![spec("screen.view"), spec("screen.forever")],
        screen.clone(),
    );
    let bar = Arc::new(Bar::default());
    tablet.set_app_indicator(bar.clone());
    tablet.start(NetworkKind::LocalOnly, None).await.unwrap();
    let invite = tablet.invite(5, false).await.unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.join(invite.link, "PC".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();
    pc.add_peer_address("Tablet".into(), tablet.addresses().await.unwrap().remove(0))
        .await
        .unwrap();

    // Both ways, then a clean end with the app's answer.
    let sink = Arc::new(Collect::default());
    let stream = pc
        .connect_stream(
            "Tablet".into(),
            "screen.view".into(),
            "{}".into(),
            sink.clone(),
        )
        .await
        .unwrap();
    stream.send(b"keyframe".to_vec()).await.unwrap();
    stream.close().await;
    assert_eq!(stream.result().await.unwrap(), r#"{"served":true}"#);
    assert_eq!(*sink.bytes.lock().unwrap(), b"{}keyframe");

    // Stopped on the tablet while the app is still at it: the caller learns it at once,
    // and the stream the app kept no longer works.
    let sink = Arc::new(Collect::default());
    let stream = pc
        .connect_stream(
            "Tablet".into(),
            "screen.forever".into(),
            "{}".into(),
            sink.clone(),
        )
        .await
        .unwrap();
    while sink.bytes.lock().unwrap().is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    tablet.stop_all_sessions().await.unwrap();
    match tokio::time::timeout(std::time::Duration::from_secs(5), stream.result())
        .await
        .expect("the caller is told")
    {
        Err(PasserError::Refused { code, .. }) => assert_eq!(code, "interrupted"),
        other => panic!("unexpected {other:?}"),
    }
    let kept = screen.kept.lock().unwrap().take().unwrap();
    assert!(kept.send(vec![1]).await.is_err());
    assert!(kept.next().await.is_err());
    // Each session showed its sign, and took it back with the same id.
    let bar = bar.0.lock().unwrap().join(", ");
    let ids: Vec<&str> = bar
        .split(", ")
        .map(|e| e.split(' ').nth(1).unwrap())
        .collect();
    assert_eq!(ids[0], ids[1]);
    assert_eq!(ids[2], ids[3]);
    assert_eq!(
        bar,
        format!(
            "show {0} screen.view, hide {0}, show {1} screen.forever, hide {1}",
            ids[0], ids[2]
        )
    );

    tablet.stop().await;
    pc.stop().await;
}

/// Two approvers each add a device while they don't talk: their logs fork. The first
/// refresh on each side brings them back to one family with every device in it.
#[tokio::test]
async fn approvers_adding_devices_on_their_own_end_up_in_one_family() {
    let local = || NetworkKind::LocalOnly;
    let names = |d: &PasserDevice| {
        let mut v: Vec<String> = d.members().unwrap().into_iter().map(|m| m.name).collect();
        v.sort();
        v
    };
    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    pc.start(local(), None).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    let link = pc.invite(5, true).await.unwrap().link;
    phone.join(link, "iPhone".into(), local()).await.unwrap();
    phone.start(local(), None).await.unwrap();

    // The PC adds a tablet; the phone, on its own, adds the laptop.
    let tablet = device(&dir, "tablet", Arc::default());
    let link = pc.invite(5, false).await.unwrap().link;
    tablet
        .join(link, "Android tablet".into(), local())
        .await
        .unwrap();
    let laptop = device(&dir, "laptop", Arc::default());
    let link = phone.invite(5, false).await.unwrap().link;
    laptop.join(link, "Laptop".into(), local()).await.unwrap();
    assert_eq!(
        names(&pc),
        ["Android tablet", "PC", "iPhone"],
        "the PC never heard of the laptop"
    );
    assert_eq!(
        names(&phone),
        ["Laptop", "PC", "iPhone"],
        "the phone never heard of the tablet"
    );

    let pc_addr = pc.addresses().await.unwrap().remove(0);
    let phone_addr = phone.addresses().await.unwrap().remove(0);
    pc.add_peer_address("iPhone".into(), phone_addr.clone())
        .await
        .unwrap();
    phone.add_peer_address("PC".into(), pc_addr).await.unwrap();

    // The phone's app opens: it takes the PC's branch (the senior one) and adds the
    // laptop again on it. Then the PC refreshes and learns about the laptop.
    phone.refresh_members().await.unwrap();
    pc.refresh_members().await.unwrap();
    let all = ["Android tablet", "Laptop", "PC", "iPhone"];
    assert_eq!(names(&phone), all);
    assert_eq!(names(&pc), all);

    // The laptop, still on the losing branch, converges from the phone.
    laptop.start(local(), None).await.unwrap();
    laptop
        .add_peer_address("iPhone".into(), phone_addr)
        .await
        .unwrap();
    laptop.refresh_members().await.unwrap();
    assert_eq!(names(&laptop), all);

    for d in [pc, phone, laptop] {
        d.stop().await;
    }
}

/// A phone whose app sleeps rarely answers the PC, but it calls the PC: that counts as
/// seen, so the PC does not show it as gone for days.
#[tokio::test]
async fn a_member_that_calls_counts_as_seen() {
    let dir = tempfile::tempdir().unwrap();
    let pc = device(&dir, "pc", Arc::default());
    pc.create_group("Home".into(), "PC".into()).unwrap();
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();
    let phone = device(&dir, "phone", Arc::default());
    let link = pc.invite(5, false).await.unwrap().link;
    phone
        .join(link, "iPhone".into(), NetworkKind::LocalOnly)
        .await
        .unwrap();
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();
    phone
        .add_peer_address("PC".into(), pc.addresses().await.unwrap().remove(0))
        .await
        .unwrap();
    let seen = |pc: &PasserDevice| {
        pc.members()
            .unwrap()
            .into_iter()
            .find(|m| m.name == "iPhone")
            .and_then(|m| m.answered_at)
    };
    assert_eq!(seen(&pc), None, "the PC never reached it");

    phone
        .call("PC".into(), "device.info".into(), "{}".into())
        .await
        .unwrap();
    assert!(seen(&pc).is_some(), "it called: it is around");

    pc.stop().await;
    phone.stop().await;
}

/// Keeps the codes an approver shows.
#[derive(Default)]
struct Codes(Mutex<Vec<String>>);

impl passer_ffi::AdmissionListener for Codes {
    fn admitted(&self, _: String, name: String, sas: String) {
        self.0.lock().unwrap().push(format!("{name} {sas}"));
    }
}

#[tokio::test]
async fn a_pc_that_cannot_scan_shows_a_code() {
    let dir = tempfile::tempdir().unwrap();
    let phone = device(&dir, "phone", Arc::default());
    let codes = Arc::new(Codes::default());
    phone.create_group("Home".into(), "iPhone".into()).unwrap();
    phone.set_admission_listener(codes.clone());
    phone.start(NetworkKind::LocalOnly, None).await.unwrap();

    let pc = device(&dir, "pc", Arc::default());
    // Closed before anyone scanned it.
    let cancelled = pc.offer_to_join(5, NetworkKind::LocalOnly).await.unwrap();
    let (waited, ()) = tokio::join!(cancelled.wait("PC".into()), cancelled.cancel());
    assert!(matches!(waited, Err(PasserError::Cancelled)));
    assert!(!pc.has_group());

    let offer = pc.offer_to_join(5, NetworkKind::LocalOnly).await.unwrap();
    let (joined, answered) = tokio::join!(
        offer.wait("PC".into()),
        phone.answer_offer(offer.link(), false)
    );
    answered.unwrap();
    let joined = joined.unwrap();
    assert_eq!(joined.group_name, "Home");
    assert_eq!(*codes.0.lock().unwrap(), [format!("PC {}", joined.sas)]);
    assert!(pc.has_group());
    // It remembers where the approver was: nobody had to give it an address.
    pc.start(NetworkKind::LocalOnly, None).await.unwrap();
    let described = pc.call("iPhone".into(), "device.info".into(), "{}".into());
    assert!(described.await.unwrap().contains("iPhone"));
    assert!(matches!(
        pc.offer_to_join(5, NetworkKind::LocalOnly).await,
        Err(PasserError::AlreadyInGroup)
    ));
}
