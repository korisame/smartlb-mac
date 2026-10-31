use std::{
    io::{Read, Write},
    net::{Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream},
};

fn reject(client: &mut TcpStream) {
    let _ = client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
}
fn handle(mut client: TcpStream, upstream: u16, allowed_port: u16) -> std::io::Result<()> {
    let mut hello = [0; 2];
    client.read_exact(&mut hello)?;
    if hello[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0; hello[1] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xff])?;
        return Ok(());
    }
    client.write_all(&[5, 0])?;
    let mut header = [0; 4];
    client.read_exact(&mut header)?;
    if header[0] != 5 || header[1] != 1 {
        reject(&mut client);
        return Ok(());
    }
    let mut req = header.to_vec();
    let local = match header[3] {
        1 => {
            let mut ip = [0; 4];
            client.read_exact(&mut ip)?;
            req.extend_from_slice(&ip);
            Ipv4Addr::from(ip).is_loopback()
        }
        4 => {
            let mut ip = [0; 16];
            client.read_exact(&mut ip)?;
            req.extend_from_slice(&ip);
            Ipv6Addr::from(ip).is_loopback()
        }
        3 => {
            let mut n = [0; 1];
            client.read_exact(&mut n)?;
            let mut name = vec![0; n[0] as usize];
            client.read_exact(&mut name)?;
            req.extend_from_slice(&n);
            req.extend_from_slice(&name);
            name.eq_ignore_ascii_case(b"localhost")
        }
        _ => {
            reject(&mut client);
            return Ok(());
        }
    };
    let mut port = [0; 2];
    client.read_exact(&mut port)?;
    req.extend_from_slice(&port);
    if !local || u16::from_be_bytes(port) != allowed_port {
        reject(&mut client);
        return Ok(());
    }
    let mut remote = TcpStream::connect((Ipv4Addr::LOCALHOST, upstream))?;
    remote.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    remote.read_exact(&mut greeting)?;
    if greeting != [5, 0] {
        reject(&mut client);
        return Ok(());
    }
    remote.write_all(&req)?;
    let mut reply = [0; 4];
    remote.read_exact(&mut reply)?;
    let len = match reply[3] {
        1 => 6,
        4 => 18,
        _ => {
            reject(&mut client);
            return Ok(());
        }
    };
    let mut tail = vec![0; len];
    remote.read_exact(&mut tail)?;
    client.write_all(&reply)?;
    client.write_all(&tail)?;
    if reply[1] != 0 {
        return Ok(());
    }
    let mut client_read = client.try_clone()?;
    let mut remote_write = remote.try_clone()?;
    let upload = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut remote_write);
        let _ = remote_write.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut remote, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = upload.join();
    Ok(())
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let upstream: u16 = args[1].parse().unwrap();
    let allowed_port: u16 = args[2].parse().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    println!("{}", listener.local_addr().unwrap().port());
    std::io::stdout().flush().unwrap();
    for client in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let _ = handle(client, upstream, allowed_port);
        });
    }
}
