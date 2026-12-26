use std::env;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use pnb_server::backend::ServerBackend;
use pnb_server::db::PostgresBackend;
use pnb_server::http::router_with_backend;
use pnb_server::{ServerConfig, ServerCore, ServerLogger};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pnb-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().nth(1).as_deref() == Some("--generate-setup") {
        let setup = PostgresBackend::generate_server_setup()?;
        let bytes = setup.serialize();
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(&mut encoded, "{byte:02x}")?;
        }
        println!("{encoded}");
        return Ok(());
    }
    if env::args().nth(1).as_deref() == Some("--generate-setup-raw") {
        let setup = PostgresBackend::generate_server_setup()?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&setup.serialize())?;
        stdout.flush()?;
        return Ok(());
    }

    let bind: SocketAddr = env::var("PNB_SERVER_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()?;
    let logger = ServerLogger::from_env()?;
    let database_url = env::var("PNB_SERVER_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .ok();
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let local_addr = listener.local_addr()?;
    let backend: Arc<dyn ServerBackend> = match database_url {
        Some(database_url) => {
            let backend = PostgresBackend::connect(
                &database_url,
                ServerConfig::default(),
                logger,
                pnb_server::db::load_server_setup_from_env()?,
            )
            .await?;
            let backend = Arc::new(backend);
            eprintln!("pnb-server listening on http://{local_addr} (TLS is terminated by the reverse proxy; PostgreSQL backend)");
            backend
        }
        None => {
            let core = ServerCore::with_config_and_logger(ServerConfig::default(), logger)?;
            eprintln!("pnb-server listening on http://{local_addr} (TLS is terminated by the reverse proxy; in-memory backend)");
            Arc::new(pnb_server::backend::MemoryBackend::new(core))
        }
    };
    let shutdown_hub = backend.notification_hub();
    let app = router_with_backend(backend.clone());
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        shutdown_hub.close();
    })
    .await?;
    backend.shutdown().await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

