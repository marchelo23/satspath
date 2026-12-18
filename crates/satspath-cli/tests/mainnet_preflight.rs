use std::fs;
use std::process::Command;

#[test]
fn mainnet_preflight_cli_validation_and_help() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let bin = env!("CARGO_BIN_EXE_satspath");
    let sender = dir.path().join("sender.json");
    let sender_str = sender.to_str().expect("utf8 path");

    let run = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .env("SATSPATH_DIR", dir.path())
            .env("HOME", dir.path())
            .output()
            .expect("run satspath")
    };

    for (args, needles, ci) in [
        (&["--help"][..], &["mainnet-preflight"][..], false),
        (
            &["mainnet-preflight", "--help"],
            &["lightning", "payment"],
            true,
        ),
        (&["attach-proof", "--help"], &["BIP-340 Schnorr"], false),
    ] {
        let out = run(args);
        assert!(out.status.success(), "help failed: {args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let text = if ci {
            stdout.to_lowercase()
        } else {
            stdout.into_owned()
        };
        for needle in needles {
            assert!(text.contains(needle), "{args:?} missing {needle:?}: {text}");
        }
    }

    let cases: &[(&str, &[&str], &str, bool)] = &[
        (
            r#"{"onchain":true}"#,
            &["--amount-sats", "1000", "--network", "testnet"],
            "unexpected argument",
            false,
        ),
        (
            r#"{"onchain":true,"unknown_field":1}"#,
            &["--amount-sats", "1000"],
            "unknown field",
            false,
        ),
        (
            r#"{"onchain":true,"onchain":true}"#,
            &["--amount-sats", "1000"],
            "duplicate field",
            false,
        ),
        (r#"{}"#, &["--amount-sats", "1000"], "at least one", false),
        (
            r#"{"ark_server":"https://asp.example.com"}"#,
            &["--amount-sats", "1000"],
            "ASP origin and operator key",
            false,
        ),
        (
            r#"{"ark_server":"http://asp.example.com","ark_operator":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}"#,
            &["--amount-sats", "1000"],
            "https",
            true,
        ),
        (
            r#"{"onchain":true}"#,
            &["--amount-sats", "0"],
            "amount must be positive",
            false,
        ),
    ];

    for &(body, extra, expected_err, ci) in cases {
        fs::write(&sender, body).expect("write sender file");
        let mut args = vec![
            "mainnet-preflight",
            sender_str,
            "--recipient",
            "not-an-alias",
        ];
        args.extend_from_slice(extra);
        let out = run(&args);
        assert!(!out.status.success(), "expected failure for {args:?}");
        assert!(
            out.stdout.is_empty(),
            "expected empty stdout for {args:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let haystack = if ci {
            stderr.to_lowercase()
        } else {
            stderr.into_owned()
        };
        assert!(
            haystack.contains(expected_err),
            "expected {expected_err:?} in stderr for {args:?}, got: {haystack}"
        );
    }
}
