//! The IMAP4rev1 subset the bridge speaks. One thread per connection; the
//! server must be bound to loopback by the caller.

use crate::{Bridge, SealedMail};
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const CAPABILITY: &str = "IMAP4rev1";
const UIDVALIDITY: u32 = 1;
const MAX_LINE: usize = 64 * 1024;
const MAX_LITERAL: usize = 64 * 1024;

/// Accept connections until the listener fails.
pub fn serve(listener: TcpListener, bridge: Arc<Bridge>) -> io::Result<()> {
    for conn in listener.incoming() {
        let stream = conn?;
        let bridge = bridge.clone();
        std::thread::spawn(move || {
            let _ = Session {
                bridge,
                authed: false,
                selected: None,
            }
            .run(stream);
        });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Atom(String),
    Str(Vec<u8>),
    List(Vec<Tok>),
}

impl Tok {
    fn text(&self) -> Option<String> {
        match self {
            Tok::Atom(s) => Some(s.clone()),
            Tok::Str(b) => String::from_utf8(b.clone()).ok(),
            Tok::List(_) => None,
        }
    }
}

struct Selected {
    mails: Vec<SealedMail>,
    flags: Vec<BTreeSet<String>>,
    read_only: bool,
}

struct Session {
    bridge: Arc<Bridge>,
    authed: bool,
    selected: Option<Selected>,
}

enum Next {
    Continue,
    Close,
}

impl Session {
    fn run(mut self, stream: TcpStream) -> io::Result<()> {
        let mut out = stream.try_clone()?;
        let mut input = BufReader::new(stream);
        write!(
            out,
            "* OK [CAPABILITY {CAPABILITY}] Nido inbox bridge ready\r\n"
        )?;
        loop {
            let Some(line) = read_command(&mut input, &mut out)? else {
                return Ok(());
            };
            let toks = match tokenize(&line) {
                Ok(t) if t.len() >= 2 => t,
                _ => {
                    write!(out, "* BAD unparseable command\r\n")?;
                    continue;
                }
            };
            let tag = match &toks[0] {
                Tok::Atom(t) => t.clone(),
                _ => {
                    write!(out, "* BAD bad tag\r\n")?;
                    continue;
                }
            };
            match self.dispatch(&tag, &toks[1..], &mut out) {
                Ok(Next::Continue) => {}
                Ok(Next::Close) => return Ok(()),
                Err(Reply::Bad(m)) => write!(out, "{tag} BAD {m}\r\n")?,
                Err(Reply::No(m)) => write!(out, "{tag} NO {m}\r\n")?,
                Err(Reply::Io(e)) => return Err(e),
            }
            out.flush()?;
        }
    }

    fn dispatch(&mut self, tag: &str, args: &[Tok], out: &mut impl Write) -> Result<Next, Reply> {
        let cmd = args[0]
            .text()
            .ok_or(Reply::Bad("bad command"))?
            .to_ascii_uppercase();
        let rest = &args[1..];
        match cmd.as_str() {
            "CAPABILITY" => {
                write!(
                    out,
                    "* CAPABILITY {CAPABILITY}\r\n{tag} OK CAPABILITY completed\r\n"
                )?;
            }
            "NOOP" | "CHECK" => write!(out, "{tag} OK {cmd} completed\r\n")?,
            "LOGOUT" => {
                write!(
                    out,
                    "* BYE Nido inbox bridge closing\r\n{tag} OK LOGOUT completed\r\n"
                )?;
                return Ok(Next::Close);
            }
            "LOGIN" => {
                let [u, p] = rest else {
                    return Err(Reply::Bad("LOGIN takes a user and a password"));
                };
                let (u, p) = (u.text().unwrap_or_default(), p.text().unwrap_or_default());
                let ok = u.as_bytes().ct_eq(self.bridge.user.as_bytes())
                    & p.as_bytes().ct_eq(self.bridge.password.as_bytes());
                if bool::from(ok) {
                    self.authed = true;
                    write!(
                        out,
                        "{tag} OK [CAPABILITY {CAPABILITY}] LOGIN completed\r\n"
                    )?;
                } else {
                    write!(
                        out,
                        "{tag} NO [AUTHENTICATIONFAILED] invalid credentials\r\n"
                    )?;
                }
            }
            "AUTHENTICATE" | "STARTTLS" => {
                return Err(Reply::No("not supported; use LOGIN on loopback"))
            }
            _ if !self.authed => return Err(Reply::No("log in first")),
            "LIST" | "LSUB" => {
                let pattern = rest
                    .get(1)
                    .and_then(Tok::text)
                    .ok_or(Reply::Bad("LIST takes a reference and a pattern"))?;
                if pattern.is_empty() {
                    write!(out, "* {cmd} (\\Noselect) \"/\" \"\"\r\n")?;
                } else if matches!(pattern.to_ascii_uppercase().as_str(), "*" | "%" | "INBOX") {
                    write!(out, "* {cmd} (\\HasNoChildren) \"/\" INBOX\r\n")?;
                }
                write!(out, "{tag} OK {cmd} completed\r\n")?;
            }
            "STATUS" => {
                let mailbox = rest
                    .first()
                    .and_then(Tok::text)
                    .ok_or(Reply::Bad("STATUS takes a mailbox"))?;
                inbox_only(&mailbox)?;
                let n = self
                    .bridge
                    .source
                    .list()
                    .map_err(|_| Reply::No("relay unavailable"))?
                    .len();
                write!(out, "* STATUS INBOX (MESSAGES {n} RECENT 0 UIDNEXT {} UIDVALIDITY {UIDVALIDITY} UNSEEN {n})\r\n{tag} OK STATUS completed\r\n", n + 1)?;
            }
            "SELECT" | "EXAMINE" => {
                let mailbox = rest
                    .first()
                    .and_then(Tok::text)
                    .ok_or(Reply::Bad("SELECT takes a mailbox"))?;
                inbox_only(&mailbox)?;
                let mails = self
                    .bridge
                    .source
                    .list()
                    .map_err(|_| Reply::No("relay unavailable"))?;
                let n = mails.len();
                let read_only = cmd == "EXAMINE";
                write!(
                    out,
                    "* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n"
                )?;
                write!(
                    out,
                    "* OK [PERMANENTFLAGS ({})] flags last for this session\r\n",
                    if read_only { "" } else { "\\Seen \\Flagged" }
                )?;
                write!(out, "* {n} EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY {UIDVALIDITY}] UIDs valid\r\n* OK [UIDNEXT {}] predicted next UID\r\n", n + 1)?;
                write!(
                    out,
                    "{tag} OK [{}] {cmd} completed\r\n",
                    if read_only { "READ-ONLY" } else { "READ-WRITE" }
                )?;
                self.selected = Some(Selected {
                    flags: vec![BTreeSet::new(); n],
                    mails,
                    read_only,
                });
            }
            "CLOSE" => {
                self.selected
                    .take()
                    .ok_or(Reply::No("no mailbox selected"))?;
                write!(out, "{tag} OK CLOSE completed\r\n")?;
            }
            "EXPUNGE" => return Err(Reply::No("the bridge does not delete mail")),
            "FETCH" | "STORE" | "SEARCH" => self.selected_cmd(tag, &cmd, rest, false, out)?,
            "UID" => {
                let sub = rest
                    .first()
                    .and_then(Tok::text)
                    .ok_or(Reply::Bad("UID takes a command"))?
                    .to_ascii_uppercase();
                if !matches!(sub.as_str(), "FETCH" | "STORE" | "SEARCH") {
                    return Err(Reply::Bad("UID takes FETCH, STORE or SEARCH"));
                }
                self.selected_cmd(tag, &sub, &rest[1..], true, out)?;
            }
            _ => return Err(Reply::Bad("unknown or unsupported command")),
        }
        Ok(Next::Continue)
    }

    fn selected_cmd(
        &mut self,
        tag: &str,
        cmd: &str,
        args: &[Tok],
        uid: bool,
        out: &mut impl Write,
    ) -> Result<(), Reply> {
        let sel = self
            .selected
            .as_mut()
            .ok_or(Reply::No("no mailbox selected"))?;
        let n = sel.mails.len() as u32;
        let prefix = if uid { "UID " } else { "" };
        if cmd == "SEARCH" {
            let mut keys: Vec<String> = args
                .iter()
                .filter_map(Tok::text)
                .map(|s| s.to_ascii_uppercase())
                .collect();
            if keys.first().map(String::as_str) == Some("CHARSET") {
                keys.drain(..2.min(keys.len()));
            }
            let hits: Vec<u32> = (1..=n)
                .filter(|i| {
                    keys.iter().all(|k| match k.as_str() {
                        "ALL" => true,
                        "SEEN" => sel.flags[*i as usize - 1].contains("\\Seen"),
                        "UNSEEN" => !sel.flags[*i as usize - 1].contains("\\Seen"),
                        _ => false,
                    })
                })
                .collect();
            if keys
                .iter()
                .any(|k| !matches!(k.as_str(), "ALL" | "SEEN" | "UNSEEN"))
            {
                return Err(Reply::Bad("SEARCH supports ALL, SEEN and UNSEEN"));
            }
            let list: Vec<String> = hits.iter().map(u32::to_string).collect();
            write!(
                out,
                "* SEARCH{}{}\r\n{tag} OK {prefix}SEARCH completed\r\n",
                if list.is_empty() { "" } else { " " },
                list.join(" ")
            )?;
            return Ok(());
        }
        let set = args
            .first()
            .and_then(Tok::text)
            .ok_or(Reply::Bad("missing sequence set"))?;
        // UIDs are positions in this session's snapshot, so both forms map alike.
        let msgs = parse_set(&set, n).ok_or(Reply::Bad("bad sequence set"))?;
        if cmd == "STORE" {
            let op = args
                .get(1)
                .and_then(Tok::text)
                .ok_or(Reply::Bad("STORE takes an operation"))?
                .to_ascii_uppercase();
            let flags: Vec<String> = match args.get(2) {
                Some(Tok::List(l)) => l.iter().filter_map(Tok::text).collect(),
                Some(t) => t.text().into_iter().collect(),
                None => return Err(Reply::Bad("STORE takes flags")),
            };
            if sel.read_only {
                return Err(Reply::No("mailbox is read-only"));
            }
            for m in msgs {
                let f = &mut sel.flags[m as usize - 1];
                match op.trim_end_matches(".SILENT") {
                    "FLAGS" => *f = flags.iter().cloned().collect(),
                    "+FLAGS" => f.extend(flags.iter().cloned()),
                    "-FLAGS" => flags.iter().for_each(|x| {
                        f.remove(x);
                    }),
                    _ => return Err(Reply::Bad("STORE takes FLAGS, +FLAGS or -FLAGS")),
                }
                if !op.ends_with(".SILENT") {
                    let uid_part = if uid {
                        format!("UID {m} ")
                    } else {
                        String::new()
                    };
                    write!(out, "* {m} FETCH ({uid_part}FLAGS ({}))\r\n", join_flags(f))?;
                }
            }
            write!(out, "{tag} OK {prefix}STORE completed\r\n")?;
            return Ok(());
        }
        // FETCH
        let mut items = match args.get(1) {
            Some(Tok::List(l)) => l.iter().filter_map(Tok::text).collect::<Vec<_>>(),
            Some(t) => t.text().into_iter().collect(),
            None => return Err(Reply::Bad("FETCH takes items")),
        };
        items = items.into_iter().flat_map(expand_macro).collect();
        if uid && !items.iter().any(|i| i.eq_ignore_ascii_case("UID")) {
            items.insert(0, "UID".into());
        }
        let wanted: Vec<FetchItem> = items
            .iter()
            .map(|i| FetchItem::parse(i))
            .collect::<Result<_, _>>()?;
        let bridge = self.bridge.clone();
        for m in msgs {
            let i = m as usize - 1;
            let needs_body = wanted.iter().any(FetchItem::needs_body);
            let body = if needs_body {
                Some(
                    bridge
                        .opener
                        .open(&sel.mails[i])
                        .map_err(|_| Reply::No("could not open a message"))?,
                )
            } else {
                None
            };
            let mut resp = Zeroizing::new(format!("* {m} FETCH (").into_bytes());
            let mut first = true;
            let mut marks_seen = false;
            for item in &wanted {
                if !first {
                    resp.push(b' ');
                }
                first = false;
                item.render(
                    m,
                    &sel.mails[i],
                    &sel.flags[i],
                    body.as_deref().map(|v| v.as_slice()),
                    &mut resp,
                );
                marks_seen |= item.marks_seen();
            }
            if marks_seen && !sel.read_only && sel.flags[i].insert("\\Seen".into()) {
                resp.extend_from_slice(
                    format!(" FLAGS ({})", join_flags(&sel.flags[i])).as_bytes(),
                );
            }
            resp.extend_from_slice(b")\r\n");
            out.write_all(&resp)?;
        }
        write!(out, "{tag} OK {prefix}FETCH completed\r\n")?;
        Ok(())
    }
}

enum Reply {
    Bad(&'static str),
    No(&'static str),
    Io(io::Error),
}

impl From<io::Error> for Reply {
    fn from(e: io::Error) -> Self {
        Reply::Io(e)
    }
}

fn inbox_only(mailbox: &str) -> Result<(), Reply> {
    if mailbox.eq_ignore_ascii_case("INBOX") {
        Ok(())
    } else {
        Err(Reply::No("only INBOX exists"))
    }
}

fn join_flags(f: &BTreeSet<String>) -> String {
    f.iter().cloned().collect::<Vec<_>>().join(" ")
}

fn expand_macro(i: String) -> Vec<String> {
    match i.to_ascii_uppercase().as_str() {
        "FAST" => vec!["FLAGS".into(), "INTERNALDATE".into(), "RFC822.SIZE".into()],
        "ALL" => vec![
            "FLAGS".into(),
            "INTERNALDATE".into(),
            "RFC822.SIZE".into(),
            "ENVELOPE".into(),
        ],
        "FULL" => vec![
            "FLAGS".into(),
            "INTERNALDATE".into(),
            "RFC822.SIZE".into(),
            "ENVELOPE".into(),
            "BODY".into(),
        ],
        _ => vec![i],
    }
}

#[derive(Debug)]
enum Section {
    Full,
    Header,
    Text,
    Fields { names: Vec<String>, not: bool },
}

#[derive(Debug)]
enum FetchItem {
    Uid,
    Flags,
    InternalDate,
    Size,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    Body {
        peek: bool,
        section: Section,
        label: String,
        partial: Option<(usize, usize)>,
    },
}

impl FetchItem {
    fn parse(item: &str) -> Result<Self, Reply> {
        let up = item.to_ascii_uppercase();
        Ok(match up.as_str() {
            "UID" => FetchItem::Uid,
            "FLAGS" => FetchItem::Flags,
            "INTERNALDATE" => FetchItem::InternalDate,
            "RFC822.SIZE" => FetchItem::Size,
            "RFC822" => FetchItem::Rfc822,
            "RFC822.HEADER" => FetchItem::Rfc822Header,
            "RFC822.TEXT" => FetchItem::Rfc822Text,
            "ENVELOPE" | "BODYSTRUCTURE" | "BODY" => {
                return Err(Reply::Bad(
                    "ENVELOPE and BODYSTRUCTURE are not supported by this bridge",
                ))
            }
            _ if up.starts_with("BODY[") || up.starts_with("BODY.PEEK[") => {
                let peek = up.starts_with("BODY.PEEK[");
                let open = up.find('[').unwrap();
                let close = up.rfind(']').ok_or(Reply::Bad("unclosed section"))?;
                let spec = &up[open + 1..close];
                let partial = match &up[close + 1..] {
                    "" => None,
                    p => {
                        let inner = p
                            .strip_prefix('<')
                            .and_then(|p| p.strip_suffix('>'))
                            .ok_or(Reply::Bad("bad partial"))?;
                        let (s, c) = inner.split_once('.').ok_or(Reply::Bad("bad partial"))?;
                        Some((
                            s.parse().map_err(|_| Reply::Bad("bad partial"))?,
                            c.parse().map_err(|_| Reply::Bad("bad partial"))?,
                        ))
                    }
                };
                let section = match spec {
                    "" => Section::Full,
                    "HEADER" => Section::Header,
                    "TEXT" => Section::Text,
                    s if s.starts_with("HEADER.FIELDS") => {
                        let not = s.starts_with("HEADER.FIELDS.NOT");
                        let list = s
                            .split_once('(')
                            .and_then(|(_, r)| r.strip_suffix(')'))
                            .ok_or(Reply::Bad("bad HEADER.FIELDS"))?;
                        Section::Fields {
                            names: list.split_whitespace().map(str::to_string).collect(),
                            not,
                        }
                    }
                    _ => {
                        return Err(Reply::Bad(
                            "only whole-message, HEADER, TEXT and HEADER.FIELDS sections",
                        ))
                    }
                };
                let label = match partial {
                    Some((s, _)) => format!("BODY[{spec}]<{s}>"),
                    None => format!("BODY[{spec}]"),
                };
                FetchItem::Body {
                    peek,
                    section,
                    label,
                    partial,
                }
            }
            _ => return Err(Reply::Bad("unsupported FETCH item")),
        })
    }

    fn needs_body(&self) -> bool {
        !matches!(
            self,
            FetchItem::Uid | FetchItem::Flags | FetchItem::InternalDate
        )
    }

    fn marks_seen(&self) -> bool {
        matches!(
            self,
            FetchItem::Rfc822 | FetchItem::Rfc822Text | FetchItem::Body { peek: false, .. }
        )
    }

    fn render(
        &self,
        seq: u32,
        mail: &SealedMail,
        flags: &BTreeSet<String>,
        body: Option<&[u8]>,
        out: &mut Vec<u8>,
    ) {
        let body = body.unwrap_or_default();
        let (head, text) = split_message(body);
        match self {
            FetchItem::Uid => out.extend_from_slice(format!("UID {seq}").as_bytes()),
            FetchItem::Flags => {
                out.extend_from_slice(format!("FLAGS ({})", join_flags(flags)).as_bytes())
            }
            FetchItem::InternalDate => out.extend_from_slice(
                format!("INTERNALDATE \"{}\"", internal_date(mail.received_at)).as_bytes(),
            ),
            FetchItem::Size => {
                out.extend_from_slice(format!("RFC822.SIZE {}", body.len()).as_bytes())
            }
            FetchItem::Rfc822 => literal(out, "RFC822", body),
            FetchItem::Rfc822Header => literal(out, "RFC822.HEADER", head),
            FetchItem::Rfc822Text => literal(out, "RFC822.TEXT", text),
            FetchItem::Body {
                section,
                label,
                partial,
                ..
            } => {
                let filtered;
                let part: &[u8] = match section {
                    Section::Full => body,
                    Section::Header => head,
                    Section::Text => text,
                    Section::Fields { names, not } => {
                        filtered = Zeroizing::new(header_fields(head, names, *not));
                        &filtered
                    }
                };
                let part = match partial {
                    Some((s, c)) => &part[(*s).min(part.len())..(*s + *c).min(part.len())],
                    None => part,
                };
                literal(out, label, part);
            }
        }
    }
}

fn literal(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.extend_from_slice(format!("{name} {{{}}}\r\n", bytes.len()).as_bytes());
    out.extend_from_slice(bytes);
}

/// Header block (with its terminating blank line) and text.
fn split_message(m: &[u8]) -> (&[u8], &[u8]) {
    match m.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&m[..i + 4], &m[i + 4..]),
        None => (m, &[]),
    }
}

fn header_fields(head: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keep = false;
    for line in head.split_inclusive(|b| *b == b'\n') {
        if line == b"\r\n" {
            break;
        }
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            let name = line.split(|b| *b == b':').next().unwrap_or_default();
            let name = String::from_utf8_lossy(name).to_ascii_uppercase();
            keep = names.contains(&name) != not;
        }
        if keep {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn parse_set(set: &str, n: u32) -> Option<Vec<u32>> {
    let mut out = BTreeSet::new();
    let num = |s: &str| {
        if s == "*" {
            Some(n)
        } else {
            s.parse::<u32>().ok()
        }
    };
    for part in set.split(',') {
        let (a, b) = match part.split_once(':') {
            Some((a, b)) => (num(a)?, num(b)?),
            None => (num(part)?, num(part)?),
        };
        let (lo, hi) = (a.min(b), a.max(b));
        out.extend((lo.max(1)..=hi.min(n)).collect::<Vec<_>>());
    }
    Some(out.into_iter().collect())
}

/// RFC 3501 date-time, e.g. `17-Dec-2026 06:00:00 +0000`.
fn internal_date(unix: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Days to civil date (proleptic Gregorian), after H. Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{d:02}-{}-{y} {:02}:{:02}:{:02} +0000",
        MONTHS[(m - 1) as usize],
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Read one command line, answering `+` for each synchronising literal. A
/// literal's bytes come back as a quoted string so one tokenizer handles both.
fn read_command(input: &mut impl BufRead, out: &mut impl Write) -> io::Result<Option<Vec<u8>>> {
    let mut cmd = Vec::new();
    loop {
        let mut line = Vec::new();
        if input
            .by_ref()
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(None);
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        let lit = literal_suffix(&line);
        match lit {
            None => {
                cmd.extend_from_slice(&line);
                return Ok(Some(cmd));
            }
            Some((start, len, sync)) => {
                if len > MAX_LITERAL {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "literal too large",
                    ));
                }
                cmd.extend_from_slice(&line[..start]);
                if sync {
                    out.write_all(b"+ Ready\r\n")?;
                    out.flush()?;
                }
                let mut bytes = vec![0; len];
                input.read_exact(&mut bytes)?;
                cmd.push(b'"');
                for b in bytes {
                    if b == b'"' || b == b'\\' {
                        cmd.push(b'\\');
                    }
                    cmd.push(b);
                }
                cmd.push(b'"');
            }
        }
    }
}

/// `{n}` or `{n+}` at the end of a line: (where it starts, n, synchronising).
fn literal_suffix(line: &[u8]) -> Option<(usize, usize, bool)> {
    if line.last() != Some(&b'}') {
        return None;
    }
    let start = line.iter().rposition(|b| *b == b'{')?;
    let inner = std::str::from_utf8(&line[start + 1..line.len() - 1]).ok()?;
    let (num, sync) = match inner.strip_suffix('+') {
        Some(n) => (n, false),
        None => (inner, true),
    };
    Some((start, num.parse().ok()?, sync))
}

fn tokenize(b: &[u8]) -> Result<Vec<Tok>, ()> {
    let mut i = 0;
    let toks = parse_list(b, &mut i)?;
    if i < b.len() {
        Err(())
    } else {
        Ok(toks)
    }
}

fn parse_list(b: &[u8], i: &mut usize) -> Result<Vec<Tok>, ()> {
    let mut out = Vec::new();
    while *i < b.len() {
        match b[*i] {
            b' ' => *i += 1,
            b')' => return Ok(out),
            b'(' => {
                *i += 1;
                let inner = parse_list(b, i)?;
                if b.get(*i) != Some(&b')') {
                    return Err(());
                }
                *i += 1;
                out.push(Tok::List(inner));
            }
            b'"' => {
                *i += 1;
                let mut s = Vec::new();
                loop {
                    match b.get(*i) {
                        None => return Err(()),
                        Some(b'\\') => {
                            s.push(*b.get(*i + 1).ok_or(())?);
                            *i += 2;
                        }
                        Some(b'"') => {
                            *i += 1;
                            break;
                        }
                        Some(c) => {
                            s.push(*c);
                            *i += 1;
                        }
                    }
                }
                out.push(Tok::Str(s));
            }
            _ => {
                // An atom; a [section] inside it may hold spaces and parentheses.
                let start = *i;
                let mut depth = 0;
                while *i < b.len() {
                    match b[*i] {
                        b'[' => depth += 1,
                        b']' => depth -= 1,
                        b' ' | b'(' | b')' if depth == 0 => break,
                        _ => {}
                    }
                    *i += 1;
                }
                out.push(Tok::Atom(
                    String::from_utf8(b[start..*i].to_vec()).map_err(|_| ())?,
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_sections_with_spaces() {
        let t =
            tokenize(b"a1 FETCH 1:* (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.100>)").unwrap();
        assert_eq!(
            t[3],
            Tok::List(vec![
                Tok::Atom("UID".into()),
                Tok::Atom("BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.100>".into())
            ])
        );
    }

    #[test]
    fn quoted_strings_unescape() {
        assert_eq!(
            tokenize(br#"a LOGIN "me" "p\"w""#).unwrap()[3],
            Tok::Str(b"p\"w".to_vec())
        );
    }

    #[test]
    fn sets_and_dates() {
        assert_eq!(parse_set("1:*", 3), Some(vec![1, 2, 3]));
        assert_eq!(parse_set("2,5:4", 5), Some(vec![2, 4, 5]));
        assert_eq!(internal_date(1_797_487_200), "17-Dec-2026 06:00:00 +0000");
        assert_eq!(internal_date(0), "01-Jan-1970 00:00:00 +0000");
    }

    #[test]
    fn header_fields_keep_continuations() {
        let head = b"From: a\r\nSubject: one\r\n two\r\nTo: b\r\n\r\n";
        assert_eq!(
            header_fields(head, &["SUBJECT".into()], false),
            b"Subject: one\r\n two\r\n\r\n"
        );
        assert_eq!(
            header_fields(head, &["SUBJECT".into()], true),
            b"From: a\r\nTo: b\r\n\r\n"
        );
    }
}
