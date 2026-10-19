use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(long)]
    interface: String,
}
#[tokio::main]
async fn main() {
    let args = Args::parse();
    if smartlb::native::portaltransport::run_proxy(&args.interface)
        .await
        .is_err()
    {
        eprintln!("portal transport unavailable");
        std::process::exit(1);
    }
}
