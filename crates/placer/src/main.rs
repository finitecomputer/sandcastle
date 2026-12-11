//! `sandcastle-placer serve --config <path>`: several engines as one, on
//! `<listen>/engine.sock` and `<listen>/ports.sock`, for celld on this
//! machine (docs/placer.md). Run as celld's user, never root.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = match (args.first().map(String::as_str), args.get(1).map(String::as_str), args.get(2)) {
        (Some("serve"), Some("--config"), Some(path)) if args.len() == 3 => path.clone(),
        _ => {
            eprintln!("usage: sandcastle-placer serve --config <path>");
            return ExitCode::from(2);
        }
    };
    let config: sandcastle_placer::PlacerConfig = match std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sandcastle-placer: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let placer = match sandcastle_placer::Placer::new(config) {
        Ok(p) => std::sync::Arc::new(p),
        Err(e) => {
            eprintln!("sandcastle-placer: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("sandcastle-placer: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async move {
        let listen = placer.config.listen.clone();
        if let Err(e) = std::fs::create_dir_all(&listen) {
            eprintln!("sandcastle-placer: {}: {e}", listen.display());
            return ExitCode::FAILURE;
        }
        let (api, ports) = match (sandcastle_placer::bind_private(&listen.join("engine.sock")), sandcastle_placer::bind_private(&listen.join("ports.sock"))) {
            (Ok(a), Ok(p)) => (a, p),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("sandcastle-placer: {}: {e}", listen.display());
                return ExitCode::FAILURE;
            }
        };
        let egress = match tokio::net::TcpListener::bind(placer.config.egress_listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("sandcastle-placer: {}: {e}", placer.config.egress_listen);
                return ExitCode::FAILURE;
            }
        };
        eprintln!(
            "sandcastle-placer: serving {} for {} engines ({}); intercepts on {}",
            listen.display(),
            placer.engines.len(),
            placer.engines.iter().map(|e| e.id.as_str()).collect::<Vec<_>>().join(", "),
            placer.config.egress_listen
        );
        sandcastle_placer::serve(placer, api, ports, egress).await;
        ExitCode::SUCCESS
    })
}
