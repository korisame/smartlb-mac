use clap::Parser;
use std::ffi::OsString;
#[derive(Parser)]
struct Args {
    #[arg(long)]
    uid: u32,
}
fn normalized_args(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    args.into_iter()
        .map(|arg| match arg.to_str() {
            Some("-uid") => "--uid".into(),
            Some(flag) if flag.starts_with("-uid=") => format!("--uid={}", &flag[5..]).into(),
            _ => arg,
        })
        .collect()
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let _log_guard = smartlb::control::logfile::install_stderr_rotation_from_env();
    let args = Args::parse_from(normalized_args(std::env::args_os()));
    if let Err(e) = smartlb::native::routeassert::serve(args.uid).await {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_go_and_standard_long_uid_flags_are_accepted() {
        for args in [
            vec!["helper", "-uid", "501"],
            vec!["helper", "-uid=501"],
            vec!["helper", "--uid", "501"],
            vec!["helper", "--uid=501"],
        ] {
            assert_eq!(
                Args::try_parse_from(normalized_args(args.into_iter().map(OsString::from)))
                    .unwrap()
                    .uid,
                501
            );
        }
        assert!(
            Args::try_parse_from(normalized_args(
                ["helper", "-uid501"].into_iter().map(OsString::from)
            ))
            .is_err()
        );
    }
}
