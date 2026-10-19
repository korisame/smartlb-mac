use clap::Parser;
use std::path::PathBuf;
#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "http://127.0.0.1:8473/status")]
    status: String,
    #[arg(long)]
    config_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 0)]
    parent_pid: u32,
    #[arg(long)]
    apply: bool,
}
#[tokio::main]
async fn main() {
    let args = Args::parse();
    let dir = args.config_dir.unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config/smartlb")
    });
    if let Err(e) =
        smartlb::native::supervisor::run(&args.status, dir, args.parent_pid, args.apply).await
    {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
