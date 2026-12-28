//! Reproducible Rust build, bundle and service preparation. No proxy mutation.
use std::{
    env, fs, io,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const BINARIES: &[(&str, &str)] = &[
    ("smartlbd-rust", "smartlbd"),
    ("smartlb-dl-rust", "smartlb-dl"),
    ("smartlbctl", "smartlbctl"),
    ("smartlb-guard", "smartlb-guard"),
    ("smartlb-native-supervisor", "smartlb-native-supervisor"),
    ("smartlb-route-helper", "smartlb-route-helper"),
    ("smartlb-portal-proxy", "smartlb-portal-proxy"),
    ("smartlb-service-launcher", "smartlb-service-launcher"),
    ("smartlb-maintenance", "smartlb-maintenance"),
];

fn is_bundle_root(base: &Path) -> bool {
    base.join("bin/smartlbctl").is_file() && base.join("bin/smartlb-service-launcher").is_file()
}

fn is_source_or_bundle_root(base: &Path) -> bool {
    base.join("rust/Cargo.toml").is_file() || is_bundle_root(base)
}

fn resolve_root_from(
    env_override: Option<PathBuf>,
    executable: Option<&Path>,
    current: Option<&Path>,
) -> PathBuf {
    if let Some(base) = env_override
        && !base.as_os_str().is_empty()
    {
        return base;
    }
    if let Some(executable) = executable
        && let Some(directory) = executable.parent()
        && directory.file_name().is_some_and(|name| name == "bin")
        && let Some(base) = directory.parent()
        && is_source_or_bundle_root(base)
    {
        return base.into();
    }
    if let Some(current) = current
        && is_source_or_bundle_root(current)
    {
        return current.into();
    }
    if let Some(executable) = executable
        && let Some(base) = executable.ancestors().find(|p| is_source_or_bundle_root(p))
    {
        return base.into();
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .into()
}

fn root() -> PathBuf {
    resolve_root_from(
        env::var_os("SMARTLB_BASE_DIR").map(PathBuf::from),
        env::current_exe().ok().as_deref(),
        env::current_dir().ok().as_deref(),
    )
}

fn run(program: &str, args: &[&str], dir: &Path) -> Result<()> {
    let status = Command::new(program).args(args).current_dir(dir).status()?;
    if !status.success() {
        return Err(format!("{program} failed: {status}").into());
    }
    Ok(())
}

fn target() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                root().join(path)
            }
        })
        .unwrap_or_else(|| root().join("rust/target"))
}

fn atomic_copy(source: &Path, destination: &Path, mode: u32) -> Result<()> {
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source)?;
    copy_open_file(&mut input, destination, mode)
}

fn copy_open_file(input: &mut fs::File, destination: &Path, mode: u32) -> Result<()> {
    let parent = destination.parent().ok_or("destination has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".smartlb-{}-stage", uuid::Uuid::new_v4()));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        io::copy(input, &mut output)?;
        output.set_permissions(fs::Permissions::from_mode(mode))?;
        output.sync_all()?;
        fs::rename(&temporary, destination)?;
        Ok(())
    })();
    if temporary.exists() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn write_file(path: &Path, value: &str) -> Result<()> {
    use std::io::Write;
    let parent = path.parent().ok_or("missing file parent")?;
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("smartlb");
    let temporary = parent.join(format!(".{name}-{}.stage", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(value.as_bytes())?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    let _ = fs::remove_file(temporary);
    result
}

fn codesign_identity() -> String {
    env::var("CODESIGN_IDENTITY")
        .or_else(|_| env::var("SMARTLB_CODESIGN_IDENTITY"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_owned())
}

fn sign_path(path: &Path, deep: bool, base: &Path) -> Result<()> {
    let path_str = path.to_str().ok_or("path is not UTF-8")?;
    let _ = Command::new("/usr/bin/xattr")
        .args(["-cr", path_str])
        .status();
    let identity = codesign_identity();
    let mut sign_args = vec!["--force"];
    if deep {
        sign_args.push("--deep");
    }
    if identity != "-" {
        sign_args.push("--options");
        sign_args.push("runtime");
        sign_args.push("--timestamp");
    }
    sign_args.push("--sign");
    sign_args.push(&identity);
    sign_args.push(path_str);
    run("/usr/bin/codesign", &sign_args, base)?;
    let mut verify_args = vec!["--verify", "--strict"];
    if deep {
        verify_args.push("--deep");
    }
    verify_args.push(path_str);
    run("/usr/bin/codesign", &verify_args, base)?;
    Ok(())
}

fn bundle() -> Result<()> {
    let base = root();
    let release = target().join("release");
    for (source, destination) in BINARIES {
        let dest = base.join("bin").join(destination);
        atomic_copy(&release.join(source), &dest, 0o755)?;
        sign_path(&dest, false, &base)?;
    }
    let app = base.join("SmartLB.app");
    atomic_copy(
        &release.join("smartlb-ui"),
        &app.join("Contents/MacOS/SmartLB"),
        0o755,
    )?;
    atomic_copy(
        &base.join("menubar/Info.plist"),
        &app.join("Contents/Info.plist"),
        0o644,
    )?;
    atomic_copy(
        &base.join("menubar/SmartLB.icns"),
        &app.join("Contents/Resources/SmartLB.icns"),
        0o644,
    )?;
    sign_path(&app, true, &base)?;
    println!(
        "SmartLB {} Rust binaries and signed native app bundled",
        env!("CARGO_PKG_VERSION")
    );
    Ok(())
}

const USER_DAEMON_LABEL: &str = "io.github.korisame.smartlbd";
const USER_GUARD_LABEL: &str = "io.github.korisame.smartlb-guard";
const USER_MENUBAR_LABEL: &str = "io.github.korisame.smartlb-menubar";
const ROUTE_HELPER_LABEL: &str = "io.github.korisame.smartlb-route-helper";
const LEGACY_ROUTE_HELPER_LABEL: &str = "com.shaun.smartlb-route-helper";
const LEGACY_USER_LABELS: &[&str] = &[
    "com.shaun.smartlb-menubar",
    "com.shaun.smartlb-guard",
    "com.shaun.smartlb",
    "com.shaun.smartlbd",
];

fn render_agent_plist(
    label: &str,
    arguments: &[String],
    keep_alive: bool,
    exit_timeout: u32,
    stdout: &str,
    stderr: &str,
    rotation: Option<(&str, bool)>,
) -> String {
    let arguments_xml: String = arguments
        .iter()
        .map(|a| format!("<string>{}</string>", xml(a)))
        .collect();
    let keep = if keep_alive {
        "<true/>"
    } else {
        "<dict><key>SuccessfulExit</key><false/></dict>"
    };
    let env_xml = match rotation {
        Some((path, true)) => format!(
            "<key>EnvironmentVariables</key><dict><key>SMARTLB_ROTATE_STDERR</key><string>{}</string><key>SMARTLB_ROTATE_STDOUT</key><string>1</string></dict>",
            xml(path)
        ),
        Some((path, false)) => format!(
            "<key>EnvironmentVariables</key><dict><key>SMARTLB_ROTATE_STDERR</key><string>{}</string></dict>",
            xml(path)
        ),
        None => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>AssociatedBundleIdentifiers</key><array><string>{label}.named</string></array><key>ProgramArguments</key><array>{arguments_xml}</array><key>RunAtLoad</key><true/><key>KeepAlive</key>{keep}<key>ThrottleInterval</key><integer>5</integer><key>ExitTimeOut</key><integer>{exit_timeout}</integer>{env_xml}<key>StandardOutPath</key><string>{}</string><key>StandardErrorPath</key><string>{}</string></dict></plist>\n",
        xml(stdout),
        xml(stderr),
    )
}

fn prepare_services(base: &Path, applications: &Path, agents: &Path) -> Result<()> {
    if !base.is_absolute() || !applications.is_absolute() || !agents.is_absolute() {
        return Err("service preparation requires absolute paths".into());
    }
    let logs_dir = agents.parent().unwrap_or(agents).join("Logs/smartlb");
    fs::create_dir_all(&logs_dir)?;
    fs::set_permissions(&logs_dir, fs::Permissions::from_mode(0o700))?;
    let smartlbd_out = logs_dir.join("smartlbd.out.log").display().to_string();
    let smartlbd_err = logs_dir.join("smartlbd.err.log").display().to_string();
    let guard_boot_log = logs_dir
        .join("smartlb-guard.boot.log")
        .display()
        .to_string();
    let menubar_log = logs_dir.join("smartlb-menubar.log").display().to_string();
    let services = [
        (
            USER_DAEMON_LABEL,
            "SmartLB - Network Engine",
            vec![
                base.join("bin/smartlbd").display().to_string(),
                "-print".into(),
                "0".into(),
                "--native-supervisor".into(),
                base.join("bin/smartlb-native-supervisor")
                    .display()
                    .to_string(),
            ],
            smartlbd_out,
            smartlbd_err,
            true,
        ),
        (
            USER_GUARD_LABEL,
            "SmartLB - Connection Guard",
            vec![base.join("bin/smartlb-guard").display().to_string()],
            guard_boot_log.clone(),
            guard_boot_log,
            true,
        ),
        (
            USER_MENUBAR_LABEL,
            "SmartLB - Menu Bar",
            vec![
                base.join("SmartLB.app/Contents/MacOS/SmartLB")
                    .display()
                    .to_string(),
            ],
            menubar_log.clone(),
            menubar_log,
            false,
        ),
    ];
    for (label, name, mut arguments, stdout, stderr, keep_alive) in services {
        let app = applications.join(format!("{name}.app"));
        let executable = app.join("Contents/MacOS").join(name);
        atomic_copy(
            &base.join("bin/smartlb-service-launcher"),
            &executable,
            0o755,
        )?;
        let icon = app.join("Contents/Resources/AppIcon.icns");
        atomic_copy(&base.join("menubar/SmartLB.icns"), &icon, 0o644)?;
        let name_xml = xml(name);
        write_file(
            &app.join("Contents/Info.plist"),
            &format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleDisplayName</key><string>{name_xml}</string><key>CFBundleName</key><string>{name_xml}</string><key>CFBundleExecutable</key><string>{name_xml}</string><key>CFBundleIdentifier</key><string>{label}.named</string><key>CFBundleIconFile</key><string>AppIcon.icns</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleVersion</key><string>{}</string><key>LSUIElement</key><true/></dict></plist>\n",
                env!("CARGO_PKG_VERSION")
            ),
        )?;
        sign_path(&app, true, base)?;
        arguments.insert(0, executable.display().to_string());
        // Both guard and menubar may run an emergency/quit proxy rollback on exit:
        // lock 8s + mutation 30s + teardown margin.
        let exit_timeout = if matches!(label, USER_GUARD_LABEL | USER_MENUBAR_LABEL) {
            45
        } else {
            20
        };
        let rotation = matches!(label, USER_DAEMON_LABEL | USER_MENUBAR_LABEL)
            .then_some((stderr.as_str(), label == USER_MENUBAR_LABEL));
        write_file(
            &agents.join(format!("{label}.plist")),
            &render_agent_plist(
                label,
                &arguments,
                keep_alive,
                exit_timeout,
                &stdout,
                &stderr,
                rotation,
            ),
        )?;
    }
    println!(
        "Prepared three named SmartLB Rust service bundles and launchd definitions; jobs were not started"
    );
    Ok(())
}

fn verify() -> Result<()> {
    let base = root();
    for args in [
        vec![
            "fmt",
            "--manifest-path",
            "rust/Cargo.toml",
            "--all",
            "--",
            "--check",
        ],
        vec![
            "clippy",
            "--manifest-path",
            "rust/Cargo.toml",
            "--locked",
            "--all-targets",
            "--features",
            "native-ui",
            "--",
            "-D",
            "warnings",
        ],
        vec![
            "test",
            "--manifest-path",
            "rust/Cargo.toml",
            "--locked",
            "--features",
            "native-ui",
            "--lib",
            "ui::",
        ],
        vec![
            "test",
            "--manifest-path",
            "rust/Cargo.toml",
            "--locked",
            "--all-targets",
        ],
        vec![
            "build",
            "--manifest-path",
            "rust/Cargo.toml",
            "--release",
            "--locked",
            "--bins",
        ],
        vec![
            "build",
            "--manifest-path",
            "rust/Cargo.toml",
            "--release",
            "--locked",
            "--features",
            "native-ui",
            "--bin",
            "smartlb-ui",
        ],
    ] {
        run("cargo", &args, &base)?;
    }
    let app = target().join("release/smartlb-ui");
    for flag in [
        "--self-test-network-decision",
        "--self-test-login",
        "--self-test-downloads",
        "--self-test-heartbeat",
        "--self-test-monitor-activity",
        "--self-test-portal-forms",
        "--self-test-portal-coordinator",
        "--self-test-ui-actions",
    ] {
        run(app.to_str().ok_or("app path is not UTF-8")?, &[flag], &base)?;
    }
    println!("SmartLB Rust verification passed; host network unchanged");
    Ok(())
}

fn icon() -> Result<()> {
    let base = root();
    let directory = base.join("build/SmartLB.iconset");
    fs::create_dir_all(&directory)?;
    let artwork = base.join("menubar/SmartLB-art.png");
    for size in [16, 32, 128, 256, 512] {
        for scale in [1, 2] {
            let pixels = (size * scale).to_string();
            let suffix = if scale == 2 { "@2x" } else { "" };
            let destination = directory.join(format!("icon_{size}x{size}{suffix}.png"));
            run(
                "/usr/bin/sips",
                &[
                    "-z",
                    &pixels,
                    &pixels,
                    artwork.to_str().ok_or("icon path is not UTF-8")?,
                    "--out",
                    destination
                        .to_str()
                        .ok_or("icon destination is not UTF-8")?,
                ],
                &base,
            )?;
        }
    }
    run(
        "/usr/bin/iconutil",
        &[
            "-c",
            "icns",
            directory.to_str().ok_or("iconset path is not UTF-8")?,
            "-o",
            base.join("menubar/SmartLB.icns")
                .to_str()
                .ok_or("icns path is not UTF-8")?,
        ],
        &base,
    )?;
    Ok(())
}

fn helper_job_absent(success: bool, stdout: &[u8], stderr: &[u8], label: &str) -> bool {
    if success {
        return false;
    }
    // A failed query alone is not absence: launchctl can also report a
    // transient manager/permission error. Require its explicit missing-job
    // verdict for this exact service before permitting replacement.
    let diagnostic = format!(
        "{}\n{}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    )
    .to_ascii_lowercase();
    diagnostic.contains(&format!("could not find service \"{label}\""))
}

fn helper_replacement_ready(job_absent: bool, old_pid_absent: bool, socket_absent: bool) -> bool {
    job_absent && old_pid_absent && socket_absent
}

fn install_route_helper(source: &Path, uid: u32) -> Result<()> {
    // SAFETY: geteuid has no pointer arguments and only reads this process ID.
    if unsafe { libc::geteuid() } != 0 || uid < 501 || !source.is_absolute() {
        return Err(
            "route-helper installation requires root, an absolute binary and a regular user UID"
                .into(),
        );
    }
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source)?;
    let metadata = input.metadata()?;
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o022 != 0 {
        return Err(
            "route-helper source must be a regular file without group/world write permission"
                .into(),
        );
    }
    if metadata.uid() != 0 && metadata.uid() != uid {
        return Err("route-helper source must be owned by root or the target user UID".into());
    }
    for ancestor in source.ancestors().skip(1) {
        let am = fs::metadata(ancestor)?;
        if am.permissions().mode() & 0o002 != 0 {
            return Err(format!(
                "route-helper ancestor directory is world-writable: {}",
                ancestor.display()
            )
            .into());
        }
    }
    if !check_codesign_valid(source) {
        return Err("route-helper source failed codesign --verify --strict verification".into());
    }
    let label = ROUTE_HELPER_LABEL;
    let binary =
        Path::new("/Library/PrivilegedHelperTools/io.github.korisame.smartlb-route-helper");
    let plist = Path::new("/Library/LaunchDaemons/io.github.korisame.smartlb-route-helper.plist");
    let socket = PathBuf::from(format!(
        "/var/run/io.github.korisame.smartlb-route-{uid}.sock"
    ));
    // Unload any legacy route-helper installation first so migrating to the
    // public namespace cannot leave two root daemons racing.
    let legacy_domain = format!("system/{LEGACY_ROUTE_HELPER_LABEL}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &legacy_domain])
        .status();
    let _ = fs::remove_file("/Library/LaunchDaemons/com.shaun.smartlb-route-helper.plist");
    let _ = fs::remove_file("/Library/PrivilegedHelperTools/com.shaun.smartlb-route-helper");
    let legacy_socket = PathBuf::from(format!("/var/run/com.shaun.smartlb-route-{uid}.sock"));
    let _ = fs::remove_file(&legacy_socket);
    // Installation must remain fail-open with no owned rank lease. The core
    // may remain active only with a compatible native supervisor that tolerates
    // helper replacement without acquiring a lease during this operation.
    // Otherwise stop the core/direct first. Wait for the old job, process and
    // socket to disappear before replacing its executable or launchd settings.
    let domain = format!("system/{label}");
    let old = Command::new("/bin/launchctl")
        .args(["print", &domain])
        .output()?;
    let old_pid = old
        .status
        .success()
        .then(|| {
            String::from_utf8_lossy(&old.stdout)
                .lines()
                .find_map(|line| {
                    line.trim()
                        .strip_prefix("pid = ")
                        .and_then(|s| s.parse::<i32>().ok())
                })
        })
        .flatten();
    let stopped = Command::new("/bin/launchctl")
        .args(["bootout", &format!("system/{label}")])
        .status()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let job = Command::new("/bin/launchctl")
            .args(["print", &domain])
            .output()?;
        let job_absent = helper_job_absent(job.status.success(), &job.stdout, &job.stderr, label);
        let old_pid_absent = old_pid.is_none_or(|pid| {
            // SAFETY: signal zero checks existence of the recorded owned PID;
            // no signal is delivered and no unrelated process is changed.
            let result = unsafe { libc::kill(pid, 0) };
            result != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        });
        let socket_absent = std::os::unix::net::UnixStream::connect(&socket).is_err_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            )
        });
        // bootout's status is advisory: it may return nonzero after actually
        // unloading the service. Only these independent live proofs authorize
        // replacement; a transient print result is retried within the budget.
        if helper_replacement_ready(job_absent, old_pid_absent, socket_absent) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("old privileged helper shutdown not confirmed (bootout={stopped}, job_absent={job_absent}, old_pid_absent={old_pid_absent}, socket_absent={socket_absent}); replacement cancelled").into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    copy_open_file(&mut input, binary, 0o755)?;
    if !check_codesign_valid(binary) {
        let _ = fs::remove_file(binary);
        return Err("installed route-helper failed codesign verification".into());
    }
    write_file(
        plist,
        &format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array><string>{}</string><string>--uid</string><string>{uid}</string></array><key>EnvironmentVariables</key><dict><key>SMARTLB_ROTATE_STDERR</key><string>/var/log/smartlb-route-helper.log</string><key>SMARTLB_ROTATE_MAX_BYTES</key><string>4194304</string></dict><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ProcessType</key><string>Background</string><key>ThrottleInterval</key><integer>10</integer><key>StandardOutPath</key><string>/var/log/smartlb-route-helper.log</string><key>StandardErrorPath</key><string>/var/log/smartlb-route-helper.log</string></dict></plist>\n",
            binary.display()
        ),
    )?;
    fs::set_permissions(plist, fs::Permissions::from_mode(0o644))?;
    run(
        "/bin/launchctl",
        &["bootstrap", "system", plist.to_str().unwrap()],
        Path::new("/"),
    )?;
    println!("Installed and started the SmartLB Rust privileged route helper for UID {uid}");
    Ok(())
}

fn uninstall_route_helper(uid: u32) -> Result<()> {
    // SAFETY: geteuid has no pointer arguments and only reads this process ID.
    if unsafe { libc::geteuid() } != 0 || uid < 501 {
        return Err("route-helper removal requires root and a regular user UID".into());
    }
    let domain = format!("system/{ROUTE_HELPER_LABEL}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &domain])
        .status();
    let _ = fs::remove_file("/Library/LaunchDaemons/io.github.korisame.smartlb-route-helper.plist");
    let _ =
        fs::remove_file("/Library/PrivilegedHelperTools/io.github.korisame.smartlb-route-helper");
    let _ = fs::remove_file(format!(
        "/var/run/io.github.korisame.smartlb-route-{uid}.sock"
    ));
    println!("Removed SmartLB privileged route helper for UID {uid}");
    Ok(())
}

fn check_codesign_valid(path: &Path) -> bool {
    Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(path)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn check_daemon_healthz(addr: &str) -> bool {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    let Ok(sock) = addr.parse::<SocketAddr>() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&sock, Duration::from_secs(1)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let reply = String::from_utf8_lossy(&buf[..n]);
    reply.contains("200") && reply.contains("\"ok\":true")
}

fn plist_exit_timeout(contents: &str) -> Option<u32> {
    let key = "<key>ExitTimeOut</key>";
    let (_, after) = contents.split_once(key)?;
    let (_, num_start) = after.split_once("<integer>")?;
    let (num, _) = num_start.split_once("</integer>")?;
    num.trim().parse().ok()
}

fn doctor() -> Result<()> {
    let base = root();
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME unavailable")?;
    let mut issues = Vec::new();
    for (_, destination) in BINARIES {
        let p = base.join("bin").join(destination);
        if !p.is_file() {
            issues.push(format!("missing binary: {}", p.display()));
        } else if !check_codesign_valid(&p) {
            issues.push(format!(
                "unsigned or invalid binary signature: {}",
                p.display()
            ));
        } else {
            println!("ok codesign {}", p.display());
        }
    }
    let app = base.join("SmartLB.app");
    if !app.is_dir() || !check_codesign_valid(&app) {
        issues.push(format!(
            "invalid or missing SmartLB.app signature: {}",
            app.display()
        ));
    } else {
        println!("ok codesign {}", app.display());
    }
    let agents = home.join("Library/LaunchAgents");
    for label in [USER_DAEMON_LABEL, USER_GUARD_LABEL, USER_MENUBAR_LABEL] {
        let plist = agents.join(format!("{label}.plist"));
        match fs::read_to_string(&plist) {
            Ok(raw) => {
                let timeout = plist_exit_timeout(&raw);
                if matches!(label, USER_GUARD_LABEL | USER_MENUBAR_LABEL)
                    && timeout.is_none_or(|t| t < 45)
                {
                    issues.push(format!(
                        "{}: ExitTimeOut={timeout:?} (<45s)",
                        plist.display()
                    ));
                } else {
                    println!("ok plist {} ExitTimeOut={timeout:?}", plist.display());
                }
            }
            Err(e) => issues.push(format!("missing plist {}: {e}", plist.display())),
        }
    }
    // SAFETY: getuid reads current user ID with no side effects.
    let uid = unsafe { libc::getuid() };
    let helper_bin =
        Path::new("/Library/PrivilegedHelperTools/io.github.korisame.smartlb-route-helper");
    let helper_plist =
        Path::new("/Library/LaunchDaemons/io.github.korisame.smartlb-route-helper.plist");
    let helper_sock = PathBuf::from(format!(
        "/var/run/io.github.korisame.smartlb-route-{uid}.sock"
    ));
    let legacy_sock = PathBuf::from(format!("/var/run/com.shaun.smartlb-route-{uid}.sock"));
    if helper_bin.is_file() && helper_plist.is_file() && helper_sock.exists() {
        let sock_mode = fs::metadata(&helper_sock)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        println!(
            "ok route-helper socket={} mode={sock_mode:03o}",
            helper_sock.display()
        );
    } else if legacy_sock.exists() {
        println!(
            "warn route-helper using legacy socket {} (optional update: sudo {} install-route-helper {} {uid})",
            legacy_sock.display(),
            base.join("bin/smartlb-maintenance").display(),
            base.join("bin/smartlb-route-helper").display(),
        );
    } else {
        println!(
            "warn route-helper not active (bin={}, plist={}, sock={})",
            helper_bin.is_file(),
            helper_plist.is_file(),
            helper_sock.exists()
        );
    }
    let logs = home.join("Library/Logs/smartlb");
    if logs.is_dir() {
        let mode = fs::metadata(&logs)?.permissions().mode() & 0o777;
        let entries = fs::read_dir(&logs)?;
        let mut total = 0u64;
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
        println!(
            "ok logs {} mode={mode:03o} total_bytes={total}",
            logs.display()
        );
    } else {
        println!("warn logs dir missing: {}", logs.display());
    }
    if check_daemon_healthz("127.0.0.1:8473") {
        println!("ok daemon /healthz reachable on 127.0.0.1:8473");
    } else {
        println!("warn daemon /healthz not reachable on 127.0.0.1:8473");
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues.join("; ").into())
    }
}

fn install() -> Result<()> {
    let base = root();
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME unavailable")?;
    let applications = env::var_os("SMARTLB_APPLICATIONS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("Applications"));
    let agents = home.join("Library/LaunchAgents");
    // SAFETY: getuid reads current user ID with no side effects.
    let uid = unsafe { libc::getuid() };

    let ctl = base.join("bin/smartlbctl");
    if ctl.is_file() {
        let _ = Command::new(&ctl)
            .args(["sysproxy-off", "--mode", "auto", "--reason", "install"])
            .status();
    }
    for label in [USER_MENUBAR_LABEL, USER_GUARD_LABEL, USER_DAEMON_LABEL] {
        let domain = format!("gui/{uid}/{label}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain])
            .status();
    }
    for label in LEGACY_USER_LABELS {
        let domain = format!("gui/{uid}/{label}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain])
            .status();
        let _ = fs::remove_file(agents.join(format!("{label}.plist")));
    }

    prepare_services(&base, &applications, &agents)?;
    let gui_domain = format!("gui/{uid}");
    for label in [USER_DAEMON_LABEL, USER_GUARD_LABEL, USER_MENUBAR_LABEL] {
        let plist = agents.join(format!("{label}.plist"));
        run(
            "/bin/launchctl",
            &[
                "bootstrap",
                &gui_domain,
                plist.to_str().ok_or("invalid plist path")?,
            ],
            &base,
        )?;
    }
    println!(
        "SmartLB {} installed and started",
        env!("CARGO_PKG_VERSION")
    );
    Ok(())
}

fn uninstall() -> Result<()> {
    let base = root();
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME unavailable")?;
    let applications = env::var_os("SMARTLB_APPLICATIONS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("Applications"));
    let agents = home.join("Library/LaunchAgents");
    // SAFETY: getuid reads current user ID with no side effects.
    let uid = unsafe { libc::getuid() };

    let ctl = base.join("bin/smartlbctl");
    if ctl.is_file() {
        let _ = Command::new(&ctl)
            .args(["sysproxy-off", "--mode", "auto", "--reason", "uninstall"])
            .status();
    }
    for label in [USER_MENUBAR_LABEL, USER_GUARD_LABEL, USER_DAEMON_LABEL] {
        let domain = format!("gui/{uid}/{label}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain])
            .status();
        let _ = fs::remove_file(agents.join(format!("{label}.plist")));
    }
    for label in LEGACY_USER_LABELS {
        let domain = format!("gui/{uid}/{label}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain])
            .status();
        let _ = fs::remove_file(agents.join(format!("{label}.plist")));
    }
    for wrapper in [
        "SmartLB - Network Engine.app",
        "SmartLB - Connection Guard.app",
        "SmartLB - Menu Bar.app",
    ] {
        let path = applications.join(wrapper);
        if path.exists() {
            let _ = fs::remove_dir_all(path);
        }
    }
    println!("SmartLB user services removed; direct Internet preserved (~/.config/smartlb kept)");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("bundle") if args.len() == 1 => bundle(),
        Some("verify") if args.len() == 1 => verify(),
        Some("icon") if args.len() == 1 => icon(),
        Some("doctor") if args.len() == 1 => doctor(),
        Some("install") if args.len() == 1 => install(),
        Some("uninstall") if args.len() == 1 => uninstall(),
        Some("--version" | "-V" | "version") if args.len() == 1 => {
            println!("smartlb-maintenance {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("prepare-services") if args.len() == 4 => prepare_services(Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3])),
        Some("install-route-helper") if args.len() == 3 => args[2].parse::<u32>().map_err(Into::into).and_then(|uid| install_route_helper(Path::new(&args[1]), uid)),
        Some("uninstall-route-helper") if args.len() == 2 => args[1].parse::<u32>().map_err(Into::into).and_then(uninstall_route_helper),
        _ => Err("usage: smartlb-maintenance bundle | verify | icon | doctor | install | uninstall | prepare-services ABSOLUTE_BASE ABSOLUTE_APPLICATIONS ABSOLUTE_AGENTS | install-route-helper ABSOLUTE_BINARY UID (root) | uninstall-route-helper UID (root)".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("SmartLB maintenance: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helper_shutdown_requires_all_live_proofs_regardless_of_bootout_status() {
        // An initial registered/transient sample cannot authorize replacement;
        // the next complete absence sample can, even after nonzero bootout.
        let observed = [
            (false, true, true),
            (true, false, true),
            (true, true, false),
            (true, true, true),
        ];
        assert_eq!(
            observed
                .into_iter()
                .position(|(job, pid, socket)| helper_replacement_ready(job, pid, socket)),
            Some(3)
        );
    }
    #[test]
    fn helper_job_absence_requires_explicit_missing_service_diagnostic() {
        let label = ROUTE_HELPER_LABEL;
        let absent = b"Bad request.\nCould not find service \"io.github.korisame.smartlb-route-helper\" in domain for system\n";
        assert!(helper_job_absent(false, b"", absent, label));
        assert!(!helper_job_absent(true, absent, b"", label));
        assert!(!helper_job_absent(
            false,
            b"",
            b"Could not find service \"io.github.korisame.smartlb-route-helper-other\" in domain for system",
            label
        ));
        assert!(!helper_job_absent(
            false,
            b"",
            b"Could not find service \"unrelated\" in domain for system",
            label
        ));
        assert!(!helper_job_absent(
            false,
            b"",
            b"Operation not permitted",
            label
        ));
        assert!(!helper_job_absent(
            false,
            b"",
            b"Could not connect to service manager",
            label
        ));
        assert!(!helper_job_absent(false, b"", b"", label));
    }
    #[test]
    fn source_symlinks_cannot_replace_an_existing_installation() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let alias = directory.path().join("alias");
        let destination = directory.path().join("installed");
        fs::write(&source, b"new").unwrap();
        fs::write(&destination, b"verified prior binary").unwrap();
        std::os::unix::fs::symlink(&source, &alias).unwrap();
        assert!(atomic_copy(&alias, &destination, 0o755).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"verified prior binary");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 3);
    }

    #[test]
    fn owned_destination_replacement_does_not_follow_its_old_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let external = directory.path().join("unrelated");
        let destination = directory.path().join("installed");
        fs::write(&source, b"new binary").unwrap();
        fs::write(&external, b"keep unrelated data").unwrap();
        std::os::unix::fs::symlink(&external, &destination).unwrap();
        atomic_copy(&source, &destination, 0o755).unwrap();
        assert_eq!(fs::read(&external).unwrap(), b"keep unrelated data");
        assert_eq!(fs::read(&destination).unwrap(), b"new binary");
        assert!(
            !fs::symlink_metadata(&destination)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 3);
    }
    #[test]
    fn write_file_uses_hidden_stage_name_and_parses_plist_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("io.github.korisame.test.plist");
        write_file(
            &target,
            "<dict><key>ExitTimeOut</key><integer>45</integer></dict>",
        )
        .unwrap();
        assert_eq!(
            plist_exit_timeout(&fs::read_to_string(&target).unwrap()),
            Some(45)
        );
        let visible_files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert_eq!(visible_files.len(), 1);
    }

    #[test]
    fn render_agent_plist_adds_stderr_rotation_only_when_requested() {
        let with_env = render_agent_plist(
            USER_DAEMON_LABEL,
            &["/opt/smartlb/bin/smartlbd".into()],
            true,
            20,
            "/tmp/out.log",
            "/tmp/err&1.log",
            Some(("/tmp/err&1.log", false)),
        );
        assert!(with_env.contains("<key>EnvironmentVariables</key><dict><key>SMARTLB_ROTATE_STDERR</key><string>/tmp/err&amp;1.log</string></dict>"));
        assert_eq!(plist_exit_timeout(&with_env), Some(20));

        let with_stdout = render_agent_plist(
            USER_MENUBAR_LABEL,
            &["/opt/smartlb/SmartLB.app/Contents/MacOS/SmartLB".into()],
            false,
            45,
            "/tmp/menu.log",
            "/tmp/menu.log",
            Some(("/tmp/menu.log", true)),
        );
        assert!(with_stdout.contains("<key>SMARTLB_ROTATE_STDOUT</key><string>1</string>"));

        let without_env = render_agent_plist(
            USER_GUARD_LABEL,
            &["/opt/smartlb/bin/smartlb-guard".into()],
            true,
            45,
            "/tmp/guard.boot.log",
            "/tmp/guard.boot.log",
            None,
        );
        assert!(!without_env.contains("SMARTLB_ROTATE_STDERR"));
        assert_eq!(plist_exit_timeout(&without_env), Some(45));
    }

    #[test]
    fn resolve_root_finds_release_bundle_without_rust_cargo_toml() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let ctl = bin_dir.join("smartlbctl");
        let launcher = bin_dir.join("smartlb-service-launcher");
        let maint = bin_dir.join("smartlb-maintenance");
        fs::write(&ctl, b"").unwrap();
        fs::write(&launcher, b"").unwrap();
        fs::write(&maint, b"").unwrap();
        assert!(!dir.path().join("rust/Cargo.toml").exists());
        assert_eq!(
            resolve_root_from(None, Some(&maint), None),
            dir.path().to_path_buf()
        );
        let override_dir = dir.path().join("override");
        assert_eq!(
            resolve_root_from(Some(override_dir.clone()), Some(&maint), None),
            override_dir
        );
    }
}
