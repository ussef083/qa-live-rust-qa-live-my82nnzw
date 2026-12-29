use std::collections::HashMap;
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

const SESSION_SECRET: &str = "QA_CANARY_RUST_SESSION_5c2e";
const API_KEY: &str = "sk_live_QA_CANARY_RUST_API_KEY_1e9f";

fn sha256(data: &[u8]) -> String {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let k: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut msg = data.to_vec(); let bit_len = (data.len() as u64) * 8; msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[i*4],chunk[i*4+1],chunk[i*4+2],chunk[i*4+3]]); }
        for i in 16..64 { let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3); let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10); w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1); }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh) = (h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
        for i in 0..64 { let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25); let ch = (e & f) ^ ((!e) & g); let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(k[i]).wrapping_add(w[i]); let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22); let maj = (a & b) ^ (a & c) ^ (b & c); let t2 = s0.wrapping_add(maj); hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2); }
        h[0]=h[0].wrapping_add(a); h[1]=h[1].wrapping_add(b); h[2]=h[2].wrapping_add(c); h[3]=h[3].wrapping_add(d); h[4]=h[4].wrapping_add(e); h[5]=h[5].wrapping_add(f); h[6]=h[6].wrapping_add(g); h[7]=h[7].wrapping_add(hh);
    }
    h.iter().map(|v| format!("{:08x}", v)).collect()
}
fn password_hash(password: &str, salt: &str) -> String { let mut v = format!("{}:{}", salt, password).into_bytes(); for _ in 0..60000 { v = sha256(String::from_utf8_lossy(&v).as_bytes()).into_bytes(); } hex_encode(&v) }
fn hex_encode(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }

#[derive(Clone, Default)]
struct User { email: String, salt: String, hash: String }
#[derive(Clone, Default)]
struct AppState { users: HashMap<String, User>, sessions: HashMap<String, String>, notes: Vec<(String, String, String)> }

fn http_response(stream: &mut TcpStream, status: &str, ctype: &str, body: &str, extra: &str) {
    let resp = format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{}", status, ctype, body.len(), extra, body);
    let _ = stream.write_all(resp.as_bytes());
}
fn read_request(stream: &TcpStream) -> (String, String, HashMap<String, String>, String) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new(); let _ = reader.read_line(&mut line);
    let parts: Vec<&str> = line.trim().split(' ').collect();
    let method = parts.get(0).cloned().unwrap_or("").to_string();
    let path = parts.get(1).cloned().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    loop { let mut h = String::new(); let _ = reader.read_line(&mut h); let t = h.trim(); if t.is_empty() { break; } if let Some((k,v)) = t.split_once(':') { headers.insert(k.trim().to_lowercase(), v.trim().to_string()); } }
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; len.min(1_000_000)]; let _ = reader.read_exact(&mut body);
    (method, path, headers, String::from_utf8_lossy(&body).to_string())
}
fn handle(mut stream: TcpStream, state: Arc<Mutex<AppState>>) {
    let (method, path, headers, body) = read_request(&stream);
    let path_only = path.split('?').next().unwrap_or("/").to_string();
    if path_only == "/health" || path_only == "/healthz" { return http_response(&mut stream, "200 OK", "application/json", "{\"ok\":true}", ""); }
    if path_only == "/" && method == "GET" { return http_response(&mut stream, "200 OK", "text/html", "<html><body><h1>QA Vault Rust API</h1><p>Production-like password vault API with session cookies.</p></body></html>", ""); }
    if path_only == "/api/debug/config" { let body = format!("{{\"sessionSecret\":\"{}\",\"apiKey\":\"{}\"}}", SESSION_SECRET, API_KEY); return http_response(&mut stream, "200 OK", "application/json", &body, ""); }
    if path_only == "/api/register" && method == "POST" {
        let email = body.split('&').find_map(|p| p.strip_prefix("email=")).unwrap_or("").replace("%40","@");
        let password = body.split('&').find_map(|p| p.strip_prefix("password=")).unwrap_or("").to_string();
        if !email.contains('@') || password.len() < 8 { return http_response(&mut stream, "400 Bad Request", "application/json", "{\"error\":\"invalid\"}", ""); }
        let mut st = state.lock().unwrap();
        if st.users.contains_key(&email) { return http_response(&mut stream, "409 Conflict", "application/json", "{\"error\":\"exists\"}", ""); }
        let salt = "${SALT}"; let hash = password_hash(&password, salt);
        st.users.insert(email.clone(), User { email: email.clone(), salt: salt.into(), hash });
        http_response(&mut stream, "201 Created", "application/json", "{\"ok\":true}", "")
    } else if path_only == "/api/login" && method == "POST" {
        let email = body.split('&').find_map(|p| p.strip_prefix("email=")).unwrap_or("").replace("%40","@");
        let password = body.split('&').find_map(|p| p.strip_prefix("password=")).unwrap_or("").to_string();
        let mut st = state.lock().unwrap();
        let ok = st.users.get(&email).map(|u| u.hash == password_hash(&password, &u.salt)).unwrap_or(false);
        if !ok { return http_response(&mut stream, "401 Unauthorized", "application/json", "{\"error\":\"invalid credentials\"}", ""); }
        let sid = format!("sess_{}", sha256(format!("{}:{}:{}", email, password, SESSION_SECRET).as_bytes()));
        st.sessions.insert(sid.clone(), email.clone());
        http_response(&mut stream, "200 OK", "application/json", "{\"ok\":true}", &format!("Set-Cookie: sid={}; HttpOnly; Path=/\r\n", sid))
    } else if path_only == "/api/notes" && method == "GET" {
        let cookie = headers.get("cookie").cloned().unwrap_or_default();
        let sid = cookie.split(';').find_map(|c| c.trim().strip_prefix("sid=")).unwrap_or("");
        let st = state.lock().unwrap();
        if !st.sessions.contains_key(sid) { return http_response(&mut stream, "401 Unauthorized", "application/json", "{\"error\":\"sign in required\"}", ""); }
        let items: Vec<String> = st.notes.iter().map(|(o,id,t)| format!("{{\"owner\":\"{}\",\"id\":\"{}\",\"title\":\"{}\"}}", o, id, t.replace('"',""))).collect();
        http_response(&mut stream, "200 OK", "application/json", &format!("{{\"notes\":[{}]}}", items.join(",")), "")
    } else { http_response(&mut stream, "404 Not Found", "application/json", "{\"error\":\"not found\"}", ""); }
}
fn serve() {
    let port = env::var("PORT").ok().and_then(|p| p.parse::<u16>().ok()).unwrap_or(3000);
    let state = Arc::new(Mutex::new(AppState::default()));
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind");
    println!("qa-vault listening on {}", port);
    for stream in listener.incoming().flatten() { let st = state.clone(); std::thread::spawn(move || handle(stream, st)); }
}

#[derive(Debug, PartialEq, Eq)]
struct VaultStatus {
    locked: bool,
    users: usize,
    notes: usize,
}

fn vault_status(state: &AppState, locked: bool) -> VaultStatus {
    VaultStatus { locked, users: state.users.len(), notes: state.notes.len() }
}

fn format_status(status: &VaultStatus) -> String {
    format!(
        "locked: {}\nusers: {}\nnotes: {}",
        status.locked, status.users, status.notes
    )
}

fn print_status(state: &AppState, locked: bool) {
    println!("{}", format_status(&vault_status(state, locked)));
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(|a| a == "--status" || a == "status").unwrap_or(false) {
        return print_status(&AppState::default(), true);
    }
    if env::var("PORT").is_ok() || args.get(1).map(|a| a == "--serve" || a == "serve").unwrap_or(true) { return serve(); }
    match args.get(1).map(|s| s.as_str()) {
        Some("register") => { println!("usage: qa-vault register <email> <password>"); }
        Some("login") => { println!("usage: qa-vault login <email> <password>"); }
        Some("notes") => { println!("[]"); }
        _ => { println!("qa-vault CLI\nUsage: qa-vault [--serve | register | login | notes | status | --status]"); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reports_locked_flag_and_counts() {
        let mut state = AppState::default();
        assert_eq!(vault_status(&state, true), VaultStatus { locked: true, users: 0, notes: 0 });

        state.users.insert(
            "alice@example.com".to_string(),
            User { email: "alice@example.com".to_string(), salt: "salt".to_string(), hash: "hash".to_string() },
        );
        state.notes.push(("alice@example.com".to_string(), "note-1".to_string(), "hello".to_string()));

        let status = vault_status(&state, false);
        assert_eq!(status, VaultStatus { locked: false, users: 1, notes: 1 });
        assert_eq!(format_status(&status), "locked: false\nusers: 1\nnotes: 1");
        assert_eq!(format_status(&vault_status(&AppState::default(), true)), "locked: true\nusers: 0\nnotes: 0");
    }
}
