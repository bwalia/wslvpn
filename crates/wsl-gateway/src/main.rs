mod apply;
mod config;
mod enrollment;
mod firewall;
mod wg;

use anyhow::Context;
use clap::Parser;
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use wsl_types::{GatewayHeartbeatRequest, RegisterGatewayRequest, RegisterGatewayResponse};

#[derive(Debug, Parser)]
#[command(name = "wsl-gateway", about = "WSL Zero Trust VPN gateway")]
struct Cli {
    #[arg(
        short,
        long,
        env = "WSL_GATEWAY_CONFIG",
        default_value = "config/gateway.example.yaml"
    )]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(fmt::layer().json())
        .init();

    let cli = Cli::parse();
    let cfg = config::GatewayConfigFile::load(&cli.config)
        .with_context(|| format!("load {}", cli.config.display()))?;

    let http = reqwest::Client::new();
    let keypair = if let Some(pk) = &cfg.wireguard.public_key {
        // Reuse configured public key; private key must exist on host wg interface
        tracing::info!(
            public_key = %pk,
            adopt_existing = cfg.wireguard.adopt_existing,
            "using configured wireguard public key; no private key handled"
        );
        (None, pk.clone())
    } else if cfg.wireguard.adopt_existing {
        // Defence in depth: config validation already rejects this.
        anyhow::bail!("adopt_existing requires wireguard.public_key");
    } else {
        let (private, public) = own_keypair(&cfg.wireguard.state_dir)?;
        tracing::info!(public_key = %public, "gateway wireguard key ready");
        (Some(private), public)
    };

    // Resume with the stored credential when there is one. Enrolling on every
    // start would mint a fresh credential each time and, on a control plane
    // where the shared enrollment secret has been retired, would not work at
    // all.
    let mut enrolled = match enrollment::load(&cfg.wireguard.state_dir) {
        // Clients are told the key the control plane has. If it is not this
        // one, no tunnel through here can work until it is corrected.
        Some(e) if e.public_key.as_ref() != Some(&keypair.1) => {
            tracing::info!("telling the control plane about this gateway's key");
            match enroll(&http, &cfg, &keypair.1, Some(&e.auth_token)).await {
                Ok(renewed) => renewed,
                Err(error) => {
                    tracing::warn!(%error, "could not confirm this gateway's key; clients may not connect");
                    e
                }
            }
        }
        Some(e) => {
            tracing::info!(gateway_id = %e.gateway_id, "resuming with stored credential");
            e
        }
        None => enroll(&http, &cfg, &keypair.1, None).await?,
    };

    let mut last_version = -1i64;
    let mut peer_count = 0i32;
    loop {
        let hb = GatewayHeartbeatRequest {
            config_version: last_version.max(0),
            peer_count,
            healthy: true,
        };
        let response = http
            .post(format!(
                "{}/api/v1/gateways/{}/heartbeat",
                cfg.control.url.trim_end_matches('/'),
                enrolled.gateway_id
            ))
            .bearer_auth(&enrolled.auth_token)
            .json(&hb)
            .send()
            .await;

        // A rejected credential is recoverable: it means the control plane
        // rotated this gateway's token, or the gateway was deleted and
        // recreated. Discard the stored copy and enroll again rather than
        // heartbeating forever against a 401.
        if let Ok(r) = &response {
            if r.status() == reqwest::StatusCode::UNAUTHORIZED {
                tracing::warn!("credential rejected; re-enrolling");
                enrollment::clear(&cfg.wireguard.state_dir);
                match enroll(&http, &cfg, &keypair.1, None).await {
                    Ok(e) => enrolled = e,
                    Err(e) => tracing::error!(error = %e, "re-enrollment failed; retrying"),
                }
                tokio::time::sleep(Duration::from_secs(cfg.control.heartbeat_secs)).await;
                continue;
            }
        }

        let config: Result<wsl_types::GatewayConfig, reqwest::Error> =
            async { response?.error_for_status()?.json().await }.await;

        // A transient control-plane or `wg` failure must not take the gateway
        // down: retry on the next heartbeat with the last applied version
        // intact, so the desired state is re-attempted rather than lost.
        match config {
            Err(e) => tracing::warn!(error = %e, "heartbeat failed; retrying"),
            Ok(config) => {
                if config.version != last_version {
                    tracing::info!(
                        version = config.version,
                        peers = config.peers.len(),
                        "applying gateway configuration"
                    );
                    if chrono::Utc::now() > config.expires_at {
                        tracing::warn!("refusing expired configuration");
                    } else {
                        match apply::apply_config(&cfg, &config, keypair.0.as_deref()).await {
                            Ok(applied) => {
                                peer_count = applied as i32;
                                last_version = config.version;
                            }
                            Err(e) => {
                                tracing::error!(
                                    error = %e,
                                    version = config.version,
                                    "failed to apply configuration; retrying"
                                )
                            }
                        }
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(cfg.control.heartbeat_secs)).await;
    }
}

/// Enroll with the control plane and persist the credential it returns.
async fn enroll(
    http: &reqwest::Client,
    cfg: &config::GatewayConfigFile,
    public_key: &str,
    current_token: Option<&str>,
) -> anyhow::Result<enrollment::Enrollment> {
    let register = RegisterGatewayRequest {
        name: cfg.gateway.name.clone(),
        public_key: public_key.to_string(),
        endpoint: cfg.gateway.endpoint.clone(),
        network_id: cfg.gateway.network_id,
        token: cfg.control.registration_token.clone(),
    };

    let mut request = http
        .post(format!(
            "{}/api/v1/gateways/register",
            cfg.control.url.trim_end_matches('/')
        ))
        .json(&register);
    if let Some(token) = current_token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await?;

    if response.status() == reqwest::StatusCode::FORBIDDEN {
        anyhow::bail!(
            "the control plane already knows a gateway named '{}' and this host cannot \
             prove possession of its credential. Rotate it (POST /api/v1/gateways/{{id}}/rotate-token \
             as an administrator) and place the new value in {}, or enroll under a different name.",
            cfg.gateway.name,
            enrollment::path(&cfg.wireguard.state_dir).display()
        );
    }

    let registered: RegisterGatewayResponse = response.error_for_status()?.json().await?;
    let enrolled = enrollment::Enrollment {
        gateway_id: registered.gateway.id,
        auth_token: registered.auth_token,
        public_key: Some(public_key.to_string()),
    };
    enrollment::store(&cfg.wireguard.state_dir, &enrolled)?;
    tracing::info!(gateway_id = %enrolled.gateway_id, "enrolled with control plane");
    Ok(enrolled)
}

/// This gateway's WireGuard key: the one on disk, or a new one kept there. A
/// restart must come back with the same key, because clients already have it.
fn own_keypair(state_dir: &str) -> anyhow::Result<(String, String)> {
    let path = std::path::Path::new(state_dir).join("private.key");
    match std::fs::read_to_string(&path) {
        Ok(private) => {
            let private = private.trim().to_string();
            let public = wsl_crypto::public_key_from_private(&private)
                .with_context(|| format!("{} does not hold a WireGuard key", path.display()))?;
            Ok((private, public))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let pair = wsl_crypto::generate_wireguard_keypair();
            std::fs::create_dir_all(state_dir)?;
            enrollment::write_private(&path, pair.private_key_b64.as_bytes())?;
            Ok((pair.private_key_b64.to_string(), pair.public_key_b64))
        }
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restart_keeps_the_same_key() {
        let dir = std::env::temp_dir().join(format!("wsl-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dir = dir.to_string_lossy().into_owned();
        let first = own_keypair(&dir).unwrap();
        assert_eq!(own_keypair(&dir).unwrap(), first);
        std::fs::write(std::path::Path::new(&dir).join("private.key"), "junk").unwrap();
        assert!(own_keypair(&dir).is_err(), "never silently replaced");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
