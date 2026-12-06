mod app;

use app::{AppState, Config, router};
use argon2::{Argon2, PasswordHasher};
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("--hash-password") {
        let password = rpassword::prompt_password("Hasło: ")?;
        if password.is_empty() {
            return Err("password must not be empty".into());
        }
        println!(
            "{}",
            Argon2::default()
                .hash_password(password.as_bytes())
                .map_err(|e| format!("password hashing failed: {e}"))?
        );
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let config = Config::from_env()?;
    let address: SocketAddr = config.listen.parse()?;
    let state = AppState::new(config).await?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!("listening on {address}");
    let shutdown_state = state.clone();
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown_state.shutdown();
        })
        .await?;
    Ok(())
}
