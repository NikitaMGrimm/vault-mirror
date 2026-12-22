//! A proxy that breaks one request on its way to a sandbox server.

use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::Result;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Drop the response to a request the server carried out, as a lost
    /// connection does.
    LoseAnswer,
    /// Answer with a server error without forwarding the request.
    Refuse,
}

/// Forwards requests to a server, one connection each, and breaks one of
/// those that match.
pub struct Proxy {
    pub url: String,
    rule: Arc<Rule>,
}

struct Rule {
    address: String,
    fault: Fault,
    /// Which of the matching requests to break, from 1.
    nth: usize,
    matches: fn(&str) -> bool,
    matched: AtomicUsize,
}

impl Proxy {
    /// `matches` gets each request's head, such as `GET /api/config HTTP/1.1`
    /// and its headers.
    pub fn start(
        server: &str,
        fault: Fault,
        nth: usize,
        matches: fn(&str) -> bool,
    ) -> Result<Self> {
        let server = reqwest::Url::parse(server)?;
        let rule = Arc::new(Rule {
            address: format!(
                "{}:{}",
                server.host_str().unwrap(),
                server.port_or_known_default().unwrap()
            ),
            fault,
            nth,
            matches,
            matched: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}", listener.local_addr()?);
        let shared = rule.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let rule = shared.clone();
                std::thread::spawn(move || forward(client, &rule));
            }
        });
        Ok(Self { url, rule })
    }

    /// How many matching requests came in.
    pub fn matched(&self) -> usize {
        self.rule.matched.load(Ordering::SeqCst)
    }
}

/// The header block of an HTTP message, without its blank line, and what
/// follows it, reading from `stream` until the block is complete.
fn read_head(stream: &mut TcpStream, mut data: Vec<u8>) -> std::io::Result<(String, Vec<u8>)> {
    let mut buffer = [0; 8192];
    loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..end]).into_owned();
            return Ok((head, data[end + 4..].to_vec()));
        }
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        data.extend_from_slice(&buffer[..read]);
    }
}

/// `head` with `Connection: close`, and the other headers `replace` names
/// with their new values.
fn closing(head: &str, replace: &[(&str, &str)]) -> String {
    let mut lines: Vec<String> = (head.split("\r\n"))
        .filter(|line| {
            let name = line.split(':').next().unwrap_or("").trim();
            !name.eq_ignore_ascii_case("connection")
                && !replace.iter().any(|(n, _)| name.eq_ignore_ascii_case(n))
        })
        .map(str::to_string)
        .collect();
    lines.extend(
        replace
            .iter()
            .map(|(name, value)| format!("{name}: {value}")),
    );
    lines.push("Connection: close".into());
    lines.join("\r\n") + "\r\n\r\n"
}

fn forward(mut client: TcpStream, rule: &Rule) -> std::io::Result<()> {
    let (head, mut body) = read_head(&mut client, Vec::new())?;
    let length: usize = (head.split("\r\n"))
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse().unwrap());
    while body.len() < length {
        let mut buffer = vec![0; length - body.len()];
        let read = client.read(&mut buffer)?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        body.extend_from_slice(&buffer[..read]);
    }
    let broken =
        (rule.matches)(&head) && rule.matched.fetch_add(1, Ordering::SeqCst) + 1 == rule.nth;
    if broken && rule.fault == Fault::Refuse {
        client.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return client.shutdown(Shutdown::Both);
    }
    let mut server = TcpStream::connect(&rule.address)?;
    server.write_all(closing(&head, &[("Host", &rule.address)]).as_bytes())?;
    server.write_all(&body)?;
    let mut response = Vec::new();
    server.read_to_end(&mut response)?;
    let (response_head, response_body) = read_head(&mut server, response)?;
    let applied = response_head
        .split(' ')
        .nth(1)
        .is_some_and(|status| status.starts_with('2'));
    if broken && applied {
        return client.shutdown(Shutdown::Both);
    }
    client.write_all(closing(&response_head, &[]).as_bytes())?;
    client.write_all(&response_body)?;
    client.shutdown(Shutdown::Both)
}
