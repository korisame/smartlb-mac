use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

fn handle(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut input = Vec::new();
    while input.len() < 8192 && !input.windows(4).any(|value| value == b"\r\n\r\n") {
        let mut buffer = [0; 1024];
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(count) => input.extend_from_slice(&buffer[..count]),
        }
    }
    let request = String::from_utf8_lossy(&input);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    println!("{path}");
    let _ = std::io::stdout().flush();
    let (status, content_type, disposition, body) = match path {
        "/file" => (
            "200 OK",
            "application/octet-stream",
            "Content-Disposition: attachment; filename=fixture.bin\r\n",
            "file",
        ),
        "/page" => ("200 OK", "text/html", "", "<html>page</html>"),
        "/gateway" => (
            "200 OK",
            "application/octet-stream",
            "Content-Disposition: attachment; filename=fixture.bin\r\n",
            "gateway",
        ),
        _ => ("404 Not Found", "text/plain", "", "unexpected"),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{disposition}Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    eprintln!("{}", listener.local_addr().unwrap().port());
    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || handle(stream));
    }
}
