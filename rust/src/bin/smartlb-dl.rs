//! Thin authenticated client for the daemon's download engine.
use clap::Parser;
use reqwest::{Client, StatusCode};
use smartlb::download::{DownloadRequest, JobStatus};
use std::{net::IpAddr, path::PathBuf, time::Duration};
use url::Url;

#[derive(Debug, Parser)]
#[command(
    name = "smartlb-dl-rust",
    version,
    about = "Download through the running SmartLB daemon"
)]
struct Args {
    /// Artifact URL (HTTPS in normal operation).
    positional_url: Option<String>,
    #[arg(long, conflicts_with = "positional_url")]
    url: Option<String>,
    #[arg(short = 'o', long = "out", alias = "output")]
    output: Option<PathBuf>,
    /// Parallel streams; zero selects the default (8).
    #[arg(long, default_value_t = 8)]
    streams: usize,
    #[arg(long)]
    sha256: Option<String>,
    #[arg(long, default_value = "http://127.0.0.1:8473", alias = "status")]
    api: String,
    #[arg(long)]
    config_dir: Option<PathBuf>,
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Return the job identifier immediately; the daemon continues the download.
    #[arg(long)]
    detach: bool,
    /// Print each observed job status as JSON.
    #[arg(long)]
    json: bool,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run(Args::parse()).await {
        eprintln!("smartlb-dl-rust: {error}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), String> {
    let url = args
        .url
        .or(args.positional_url)
        .ok_or("supply an artifact URL")?;
    let parsed = Url::parse(&url).map_err(|_| "invalid artifact URL")?;
    let mut api = Url::parse(&args.api).map_err(|_| "invalid daemon API URL")?;
    let loopback = api
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if !loopback
        || api.scheme() != "http"
        || !api.username().is_empty()
        || api.password().is_some()
        || api.query().is_some()
        || api.fragment().is_some()
    {
        return Err("daemon API must be an HTTP URL with a literal loopback address".into());
    }
    if !matches!(api.path(), "" | "/" | "/status") {
        return Err("daemon API URL must refer to its root or /status".into());
    }
    api.set_path("/");
    let streams = if args.streams == 0 { 8 } else { args.streams };
    if !(1..=16).contains(&streams) {
        return Err("streams must be between 1 and 16 (or 0 for automatic)".into());
    }
    let output = args
        .output
        .unwrap_or_else(|| sanitize_output_filename(&parsed));
    let output = if output.is_absolute() {
        output
    } else {
        std::env::current_dir()
            .map_err(|_| "cannot resolve output directory")?
            .join(output)
    };
    let token_file = match args.token_file {
        Some(path) => path,
        None => args
            .config_dir
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config/smartlb"))
            })
            .ok_or("supply --config-dir or --token-file")?
            .join("api-token"),
    };
    let token = std::fs::read_to_string(token_file)
        .map_err(|_| "cannot read daemon API token; start SmartLB or select --config-dir")?;
    let token = token.trim();
    if token.len() < 32 || token.contains(['\r', '\n']) {
        return Err("invalid daemon API token".into());
    }
    let client = Client::builder()
        .no_proxy()
        // This client is restricted above to literal loopback HTTP with no
        // redirects; it never fetches the HTTPS artifact itself.
        .tls_built_in_root_certs(false)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| "cannot create daemon API client")?;
    let response = client
        .post(api.join("downloads").unwrap())
        .bearer_auth(token)
        .json(&DownloadRequest {
            url,
            output: output.to_string_lossy().into(),
            streams,
            sha256: args.sha256,
            expected_representation: None,
        })
        .send()
        .await
        .map_err(|_| "cannot reach SmartLB daemon; no standalone download was started")?;
    if response.status() != StatusCode::ACCEPTED {
        return Err(api_error(response).await);
    }
    let mut job: JobStatus = response
        .json()
        .await
        .map_err(|_| "daemon returned an invalid job status")?;
    if args.detach {
        if args.json {
            println!("{}", serde_json::to_string(&job).unwrap());
        } else {
            println!("{}", job.id);
        }
        return Ok(());
    }
    let status_url = api
        .join(&format!("downloads/{}", job.id))
        .map_err(|_| "invalid daemon job identifier")?;
    let cancel_url = api
        .join(&format!("downloads/{}/cancel", job.id))
        .map_err(|_| "invalid daemon job identifier")?;
    let mut interrupt = Box::pin(tokio::signal::ctrl_c());
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot install termination signal handler")?;
    let mut cancelling = false;
    loop {
        if args.json {
            println!("{}", serde_json::to_string(&job).unwrap());
        } else {
            eprint!(
                "\r{}: {:.1}/{:.1} MiB · {:.1} Mbps · rete {:.1} MiB · retry {:.1} MiB    ",
                job.state,
                job.completed_bytes as f64 / 1048576.0,
                job.total_bytes as f64 / 1048576.0,
                job.speed_mbps,
                job.network_bytes as f64 / 1048576.0,
                job.retry_bytes as f64 / 1048576.0
            );
        }
        match job.state.as_str() {
            "completed" => {
                if !args.json {
                    eprintln!();
                    println!(
                        "{}\nSHA-256 {}",
                        job.output,
                        job.sha256.as_deref().unwrap_or("unavailable")
                    );
                }
                return Ok(());
            }
            "failed" | "cancelled" => {
                if !args.json {
                    eprintln!();
                }
                return Err(job.error.unwrap_or_else(|| job.state.clone()));
            }
            _ => {}
        }
        tokio::select! {
            _ = &mut interrupt, if !cancelling => {
                cancelling = true;
                let response = client.post(cancel_url.clone()).bearer_auth(token).send().await.map_err(|_| format!("cancellation delivery uncertain; inspect job {} in SmartLB", job.id))?;
                if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND { return Err(api_error(response).await); }
            }
            _ = term.recv(), if !cancelling => {
                cancelling = true;
                let response = client.post(cancel_url.clone()).bearer_auth(token).send().await.map_err(|_| format!("cancellation delivery uncertain; inspect job {} in SmartLB", job.id))?;
                if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND { return Err(api_error(response).await); }
            }
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
        let response = client
            .get(status_url.clone())
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| format!("daemon unavailable; inspect job {} in SmartLB", job.id))?;
        if !response.status().is_success() {
            return Err(api_error(response).await);
        }
        job = response
            .json()
            .await
            .map_err(|_| "daemon returned an invalid job status")?;
    }
}

fn percent_decode_lossy(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
fn sanitize_output_filename(parsed: &Url) -> PathBuf {
    let raw = parsed
        .path_segments()
        .and_then(|mut segments| segments.rfind(|s| !s.is_empty()))
        .unwrap_or("");
    let decoded = percent_decode_lossy(raw);
    let base = decoded.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .trim()
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | '\0') && !c.is_control())
        .collect();
    let name = if cleaned.is_empty() || cleaned.chars().all(|c| c == '.') {
        "download.bin".to_string()
    } else {
        cleaned
    };
    PathBuf::from(name)
}

async fn api_error(response: reqwest::Response) -> String {
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED {
        return "daemon API rejected authentication; check the token/configuration directory"
            .into();
    }
    let message = response
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        });
    message.unwrap_or_else(|| format!("daemon API returned HTTP {status}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_filename_decodes_and_rejects_traversal_and_special_names() {
        assert_eq!(
            sanitize_output_filename(
                &Url::parse("https://example.test/files/my%20archive.zip").unwrap()
            ),
            PathBuf::from("my archive.zip")
        );
        assert_eq!(
            sanitize_output_filename(&Url::parse("https://example.test/files/..").unwrap()),
            PathBuf::from("download.bin")
        );
        assert_eq!(
            sanitize_output_filename(&Url::parse("https://example.test/files/.%2F..").unwrap()),
            PathBuf::from("download.bin")
        );
        assert_eq!(
            sanitize_output_filename(&Url::parse("https://example.test/").unwrap()),
            PathBuf::from("download.bin")
        );
    }
}
