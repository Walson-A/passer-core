//! An ability of your own: the PC can show a note, the laptop asks it to.
//!
//! ```text
//! cargo run -p passer-ffi --example notes                      # the PC: prints a link and an address
//! cargo run -p passer-ffi --example notes '<link>' <address>   # the laptop, in another terminal
//! ```
//!
//! The devices live in temporary folders: every run starts from nothing.

use std::sync::Arc;

use async_trait::async_trait;
use passer_bus::{Capability, Ctx, Effect, Manifest, Module, ModuleError};
use passer_ffi::{NetworkKind, PasserDevice};
use serde_json::{Value, json};

/// What this device offers to the others: showing a note.
struct Notes;

#[async_trait]
impl Module for Notes {
    fn manifest(&self) -> Manifest {
        let input = json!({
            "type": "object",
            "properties": { "text": { "type": "string", "maxLength": 200 } },
            "required": ["text"]
        });
        Manifest {
            module: "notes".into(),
            version: "0.1.0".into(),
            capabilities: vec![Capability::call(
                "note.show",
                "Show a note",
                "Shows a short note on the screen.",
                Effect::Write,
                input,
            )],
        }
    }

    // Runs only once the caller, the input and the rules have been checked.
    async fn invoke(
        &self,
        _ctx: Ctx,
        _capability: &str,
        input: Value,
    ) -> Result<Value, ModuleError> {
        println!("Note: {}", input["text"]);
        Ok(json!({ "shown": true }))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let mut args = std::env::args().skip(1);
    match (args.next(), args.next()) {
        (Some(link), Some(address)) => {
            let laptop = PasserDevice::open_on_desktop(dir.path())?;
            let joined = laptop
                .join(link, "Laptop".into(), NetworkKind::LocalOnly)
                .await?;
            println!("Joined {}, code {}", joined.group_name, joined.sas);
            laptop.start(NetworkKind::LocalOnly, None).await?;
            // A coordination server does this for you: see docs/self-hosting.md.
            laptop.add_peer_address("PC".into(), address).await?;
            let input = json!({ "text": "Dinner is ready" }).to_string();
            let answer = laptop.call("PC".into(), "note.show".into(), input).await?;
            println!("The PC answered {answer}");
            laptop.stop().await;
        }
        _ => {
            let pc = PasserDevice::open_on_desktop(dir.path())?;
            pc.create_group("Home".into(), "PC".into())?;
            pc.add_module(Arc::new(Notes));
            pc.start(NetworkKind::LocalOnly, None).await?;
            println!("Link: {}", pc.invite(10, false).await?.link);
            println!("Address: {}", pc.addresses().await?.join(" or "));
            tokio::signal::ctrl_c().await?;
            pc.stop().await;
        }
    }
    Ok(())
}
