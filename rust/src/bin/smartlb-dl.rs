//! Thin authenticated client for the daemon's download engine.
use clap::Parser;
use reqwest::{Client, StatusCode};
use smartlb::{
    download::{DownloadRequest, JobStatus},
    model::NetworkConfig,
    network::Network,
    upload::{
        MultipartUploadRequest, TusUploadRequest, UploadReport, upload_multipart, upload_tus,
    },
};
use std::{net::IpAddr, os::unix::fs::DirBuilderExt, path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;
use url::Url;

#[derive(Debug, Parser)]
#[command(
    name = "smartlb-dl-rust",
    version,
    about = "Download or upload through the running SmartLB daemon"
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
    /// Persist .part and sidecar manifest so interrupted/paused downloads can resume.
    #[arg(long)]
    resumable: bool,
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

#[derive(Debug, Parser)]
#[command(
    name = "smartlb-dl pause",
    about = "Pause an active SmartLB download job"
)]
struct PauseArgs {
    job_id: String,
    #[arg(long, default_value = "http://127.0.0.1:8473", alias = "status")]
    api: String,
    #[arg(long)]
    config_dir: Option<PathBuf>,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "smartlb-dl resume",
    about = "Resume a paused SmartLB download job"
)]
struct ResumeArgs {
    job_id: String,
    #[arg(long, default_value = "http://127.0.0.1:8473", alias = "status")]
    api: String,
    #[arg(long)]
    config_dir: Option<PathBuf>,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "smartlb-dl upload",
    about = "Parallel multipart or resumable tus upload across admitted SmartLB links"
)]
struct UploadArgs {
    #[arg(long)]
    file: PathBuf,
    #[arg(long, conflicts_with_all = ["part_url", "part_urls_file"])]
    tus: Option<String>,
    #[arg(long)]
    part_urls_file: Option<PathBuf>,
    #[arg(long)]
    part_url: Vec<String>,
    #[arg(long, default_value_t = 4)]
    streams: usize,
    #[arg(long)]
    part_size_mib: Option<u64>,
    #[arg(long, default_value_t = 4)]
    chunk_mib: u64,
    #[arg(long = "iface")]
    ifaces: Vec<String>,
    #[arg(long, default_value = "http://127.0.0.1:8473", alias = "status")]
    api: String,
    #[arg(long)]
    allow_loopback_http: bool,
    #[arg(long)]
    json: bool,
}

struct TempStateDir {
    path: PathBuf,
}

impl TempStateDir {
    fn create() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("smartlb-upload-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("cannot create temporary state dir: {e}"))?;
        Ok(Self { path })
    }
}

impl Drop for TempStateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[tokio::main]
async fn main() {
    let outcome = match std::env::args().nth(1).as_deref() {
        Some("pause") => {
            let args = PauseArgs::parse_from(
                std::iter::once("smartlb-dl pause".to_string()).chain(std::env::args().skip(2)),
            );
            run_pause(args).await
        }
        Some("resume") => {
            let args = ResumeArgs::parse_from(
                std::iter::once("smartlb-dl resume".to_string()).chain(std::env::args().skip(2)),
            );
            run_resume(args).await
        }
        Some("upload") => {
            let args = UploadArgs::parse_from(
                std::iter::once("smartlb-dl upload".to_string()).chain(std::env::args().skip(2)),
            );
            run_upload(args).await
        }
        _ => run(Args::parse()).await,
    };
    if let Err(error) = outcome {
        eprintln!("smartlb-dl-rust: {error}");
        std::process::exit(1);
    }
}

fn validate_loopback_api(raw: &str) -> Result<Url, String> {
    let mut api = Url::parse(raw).map_err(|_| "invalid daemon API URL".to_string())?;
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
    Ok(api)
}

fn read_api_token(
    config_dir: Option<PathBuf>,
    token_file: Option<PathBuf>,
) -> Result<String, String> {
    let token_file = match token_file {
        Some(path) => path,
        None => config_dir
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
    Ok(token.to_string())
}

fn build_api_client(timeout: Duration) -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        // This client is restricted to literal loopback HTTP with no
        // redirects; it never fetches remote artifacts itself.
        .tls_built_in_root_certs(false)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(timeout)
        .build()
        .map_err(|_| "cannot create daemon API client".into())
}

async fn run_pause(args: PauseArgs) -> Result<(), String> {
    let api = validate_loopback_api(&args.api)?;
    let token = read_api_token(args.config_dir, args.token_file)?;
    let client = build_api_client(Duration::from_secs(10))?;
    let url = api
        .join(&format!("downloads/{}/pause", args.job_id))
        .map_err(|_| "invalid daemon job identifier")?;
    let response = client
        .post(url)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|_| "cannot reach SmartLB daemon")?;
    if !response.status().is_success() {
        return Err(api_error(response).await);
    }
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|_| "daemon returned invalid JSON response")?;
    if args.json {
        println!("{}", serde_json::to_string(&body).unwrap());
    } else {
        println!("paused {}", args.job_id);
    }
    Ok(())
}

async fn run_resume(args: ResumeArgs) -> Result<(), String> {
    let api = validate_loopback_api(&args.api)?;
    let token = read_api_token(args.config_dir, args.token_file)?;
    let client = build_api_client(Duration::from_secs(10))?;
    let url = api
        .join(&format!("downloads/{}/resume", args.job_id))
        .map_err(|_| "invalid daemon job identifier")?;
    let response = client
        .post(url)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|_| "cannot reach SmartLB daemon")?;
    if !response.status().is_success() {
        return Err(api_error(response).await);
    }
    let job: JobStatus = response
        .json()
        .await
        .map_err(|_| "daemon returned invalid job status")?;
    if args.json {
        println!("{}", serde_json::to_string(&job).unwrap());
    } else {
        println!(
            "resumed {} (resumed {:.1} MiB)",
            job.id,
            job.resumed_bytes as f64 / 1048576.0
        );
    }
    Ok(())
}

fn parse_part_urls_file(contents: &str) -> Result<Vec<String>, String> {
    let trimmed = contents.trim();
    let urls: Vec<String> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed)
            .map_err(|e| format!("invalid JSON part-urls list: {e}"))?
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        contents
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_string)
            .collect()
    };
    if urls.is_empty() {
        return Err("part-urls file contains no URLs".into());
    }
    Ok(urls)
}

async fn fetch_daemon_eligible_ifaces(api: &Url) -> Option<Vec<String>> {
    let client = build_api_client(Duration::from_millis(500)).ok()?;
    let resp = client.get(api.join("status").ok()?).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let status: serde_json::Value = resp.json().await.ok()?;
    let ifaces = status.get("ifaces")?.as_array()?;
    let names: Vec<String> = ifaces
        .iter()
        .filter(|item| {
            item.get("bulk_eligible").and_then(|v| v.as_bool()) == Some(true)
                || item.get("eligible").and_then(|v| v.as_bool()) == Some(true)
        })
        .filter_map(|item| {
            item.get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect();
    Some(names)
}

async fn run_upload(args: UploadArgs) -> Result<(), String> {
    enum Mode {
        Tus(String),
        Multipart(Vec<String>),
    }
    let mode = if let Some(tus_url) = args.tus {
        Mode::Tus(tus_url)
    } else {
        let mut urls = args.part_url;
        if let Some(path) = &args.part_urls_file {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read part URLs file {}: {e}", path.display()))?;
            urls.extend(parse_part_urls_file(&text)?);
        }
        if urls.is_empty() {
            return Err("supply --tus <URL> or --part-url / --part-urls-file".into());
        }
        Mode::Multipart(urls)
    };
    let api = validate_loopback_api(&args.api)?;
    let discovered = smartlb::platform::discover()
        .await
        .map_err(|e| format!("cannot discover network interfaces: {e}"))?;
    let selected: Vec<_> = if !args.ifaces.is_empty() {
        let matching: Vec<_> = discovered
            .into_iter()
            .filter(|iface| args.ifaces.iter().any(|name| name == &iface.name))
            .collect();
        if matching.is_empty() {
            return Err("none of the requested interfaces are currently active".into());
        }
        matching
    } else {
        let eligible = fetch_daemon_eligible_ifaces(&api).await.ok_or(
            "cannot query running SmartLB daemon for eligible interfaces; start smartlbd or pass --iface <name>",
        )?;
        let matching: Vec<_> = discovered
            .into_iter()
            .filter(|iface| eligible.iter().any(|name| name == &iface.name))
            .collect();
        if matching.is_empty() {
            return Err(
                "no eligible SmartLB interfaces reported by daemon; pass --iface <name> to override"
                    .into(),
            );
        }
        matching
    };
    let temp = TempStateDir::create()?;
    let mut cfg = NetworkConfig::new(temp.path.clone());
    cfg.fixed_interfaces = Some(selected);
    cfg.allow_loopback_tests = args.allow_loopback_http;
    let network =
        Network::new(cfg).map_err(|e| format!("cannot initialize upload network: {e}"))?;
    let health_cancel = CancellationToken::new();
    let upload_cancel = CancellationToken::new();
    let mut health_task = tokio::spawn(network.clone().run(health_cancel.child_token()));

    let sig_cancel = upload_cancel.clone();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot install termination signal handler")?;
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => sig_cancel.cancel(),
            _ = term.recv() => sig_cancel.cancel(),
        }
    });

    let report_res: Result<UploadReport, String> = match mode {
        Mode::Tus(url) => {
            upload_tus(
                &network,
                TusUploadRequest {
                    file: args.file,
                    url,
                    chunk_bytes: args.chunk_mib.saturating_mul(1024 * 1024),
                    allow_loopback_http: args.allow_loopback_http,
                },
                upload_cancel,
            )
            .await
        }
        Mode::Multipart(part_urls) => {
            upload_multipart(
                &network,
                MultipartUploadRequest {
                    file: args.file,
                    part_urls,
                    part_size_bytes: args.part_size_mib.map(|m| m.saturating_mul(1024 * 1024)),
                    streams: args.streams,
                    allow_loopback_http: args.allow_loopback_http,
                },
                upload_cancel,
            )
            .await
        }
    };

    health_cancel.cancel();
    if tokio::time::timeout(Duration::from_millis(500), &mut health_task)
        .await
        .is_err()
    {
        health_task.abort();
        let _ = health_task.await;
    }
    drop(network);
    drop(temp);

    let report = report_res?;
    if args.json {
        println!("{}", serde_json::to_string(&report).unwrap());
    } else {
        println!(
            "uploaded {} ({:.2} MiB, {:.1} Mbps, {})\nSHA-256 {}",
            report.file,
            report.total_bytes as f64 / 1048576.0,
            report.speed_mbps,
            report.protocol,
            report.sha256
        );
        for (iface, bytes) in &report.per_interface_bytes {
            println!("  {iface}: {:.2} MiB", *bytes as f64 / 1048576.0);
        }
        if report.protocol == "multipart" {
            for part in &report.parts {
                if !part.etag.is_empty() {
                    println!(
                        "  part {}: etag={} iface={}",
                        part.part_number, part.etag, part.iface
                    );
                }
            }
        }
    }
    Ok(())
}

async fn run(args: Args) -> Result<(), String> {
    let url = args
        .url
        .or(args.positional_url)
        .ok_or("supply an artifact URL")?;
    let parsed = Url::parse(&url).map_err(|_| "invalid artifact URL")?;
    let api = validate_loopback_api(&args.api)?;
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
    let token = read_api_token(args.config_dir, args.token_file)?;
    let client = build_api_client(Duration::from_secs(10))?;
    let response = client
        .post(api.join("downloads").unwrap())
        .bearer_auth(&token)
        .json(&DownloadRequest {
            url,
            output: output.to_string_lossy().into(),
            streams,
            sha256: args.sha256,
            expected_representation: None,
            resumable: args.resumable,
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
                let response = client.post(cancel_url.clone()).bearer_auth(&token).send().await.map_err(|_| format!("cancellation delivery uncertain; inspect job {} in SmartLB", job.id))?;
                if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND { return Err(api_error(response).await); }
            }
            _ = term.recv(), if !cancelling => {
                cancelling = true;
                let response = client.post(cancel_url.clone()).bearer_auth(&token).send().await.map_err(|_| format!("cancellation delivery uncertain; inspect job {} in SmartLB", job.id))?;
                if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND { return Err(api_error(response).await); }
            }
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
        let response = client
            .get(status_url.clone())
            .bearer_auth(&token)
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

    #[test]
    fn part_urls_file_parses_newlines_comments_and_json_arrays() {
        let lines = "\n# comment\nhttps://s3.example/p1\n\n  https://s3.example/p2  \n";
        assert_eq!(
            parse_part_urls_file(lines).unwrap(),
            vec!["https://s3.example/p1", "https://s3.example/p2"]
        );

        let json_list = r#"["https://s3.example/a", " https://s3.example/b "]"#;
        assert_eq!(
            parse_part_urls_file(json_list).unwrap(),
            vec!["https://s3.example/a", "https://s3.example/b"]
        );

        assert!(parse_part_urls_file("# empty\n\n").is_err());
        assert!(parse_part_urls_file("[]").is_err());
    }
}
