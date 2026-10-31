use std::{
    ffi::CString,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};

unsafe extern "C" {
    fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
}

fn handle(
    mut stream: TcpStream,
    body: Arc<Vec<u8>>,
    filename: Arc<String>,
    log: Arc<Mutex<std::fs::File>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut request = Vec::new();
    let mut buf = [0u8; 2048];
    while request.len() < 32768 && !request.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&buf[..n]),
        }
    }
    let request = String::from_utf8_lossy(&request);
    if !request
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("GET /fixture.bin "))
    {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    let range = request.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("range")
            .then(|| value.trim().to_owned())
    });
    let (start, end) = match range.as_deref() {
        None => (0, body.len() - 1),
        Some(value) => {
            let Some((start, end)) = value.strip_prefix("bytes=").and_then(|s| s.split_once('-'))
            else {
                return;
            };
            let Ok(start) = start.parse::<usize>() else {
                return;
            };
            let end = if end.is_empty() {
                body.len() - 1
            } else {
                end.parse::<usize>()
                    .unwrap_or(body.len() - 1)
                    .min(body.len() - 1)
            };
            if start > end || start >= body.len() {
                return;
            }
            (start, end)
        }
    };
    let _ = writeln!(
        log.lock().unwrap(),
        "range={}",
        range.as_deref().unwrap_or("none")
    );
    let status = if range.is_some() {
        "206 Partial Content"
    } else {
        "200 OK"
    };
    let content_range = if range.is_some() {
        format!("Content-Range: bytes {start}-{end}/{}\r\n", body.len())
    } else {
        String::new()
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{content_range}Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename={filename}\r\nAccept-Ranges: bytes\r\nETag: \"smartlb-fixture-v1\"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        end - start + 1
    );
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }
    for chunk in body[start..=end].chunks(16384) {
        if stream.write_all(chunk).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn main() {
    let dir = std::env::args().nth(1).unwrap();
    let filename = Arc::new(std::env::args().nth(2).unwrap());
    let body: Vec<u8> = (0..12 * 1024 * 1024)
        .map(|i| ((i * 17 + 29) % 251) as u8)
        .collect();
    fs::write(format!("{dir}/expected.bin"), &body).unwrap();
    let body = Arc::new(body);
    let log = Arc::new(Mutex::new(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("{dir}/requests.log"))
            .unwrap(),
    ));
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let ports: Vec<_> = (0..4)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let index = unsafe { if_nametoindex(CString::new("lo0").unwrap().as_ptr()) };
    assert_ne!(index, 0);
    println!(
        "{} {} {} {} {} {}",
        server.local_addr().unwrap().port(),
        ports[0].local_addr().unwrap().port(),
        ports[1].local_addr().unwrap().port(),
        ports[2].local_addr().unwrap().port(),
        ports[3].local_addr().unwrap().port(),
        index
    );
    std::io::stdout().flush().unwrap();
    drop(ports);
    for stream in server.incoming().flatten() {
        let body = body.clone();
        let filename = filename.clone();
        let log = log.clone();
        std::thread::spawn(move || handle(stream, body, filename, log));
    }
}
