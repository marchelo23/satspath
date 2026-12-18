//! Run an on-chain mainnet preflight check for a payment alias.
//!
//! Usage
//! `cargo run --quiet -p satspath-sdk --example mainnet_preflight -- <alias> <continuity-directory>`
//!
//! Use a test alias. Command arguments can appear in process listings and shell history.

use std::{env, path::Path, process::ExitCode};

use satspath_sdk::{
    alias_handoffs::{resolve_mainnet_preflight, AliasHandoffRequest},
    Bip353Resolver, SenderCapabilities,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (Some(raw_alias), Some(state_dir), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage mainnet_preflight <alias> <continuity-directory>");
        return ExitCode::FAILURE;
    };
    let Ok(alias) = raw_alias.into_string() else {
        eprintln!("alias must be valid UTF-8");
        return ExitCode::FAILURE;
    };

    let resolver = Bip353Resolver::new(Path::new(&state_dir));
    let sender = SenderCapabilities {
        ark_server: None,
        has_lightning: false,
        has_onchain: true,
    };
    let request = AliasHandoffRequest {
        recipient: &alias,
        network: "mainnet",
        amount_sats: 1_000,
        sender: &sender,
        sender_ark_operator: None,
    };

    let Ok(bundle) = resolve_mainnet_preflight(&resolver, &request).await else {
        eprintln!("preflight resolution failed");
        return ExitCode::FAILURE;
    };

    println!(
        "candidates {} rejected {}",
        bundle.candidates.len(),
        bundle.rejected.len()
    );
    if bundle.candidates.is_empty() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
