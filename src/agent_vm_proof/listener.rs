//! Check a listener’s access log on the host. For example, Python’s
//! `http.server` might log a successful request like this.
//!
//! ```text
//! 192.168.252.2 - - [25/Sep/2026 10:00:00] "GET /broker.txt HTTP/1.1" 200 -
//! ```
//!
//! To confirm a successful request, the client, path and HTTP status must all
//! match. To confirm that no client from a subnet reached the listener, look
//! for its addresses anywhere in the log. An error message might report a
//! connection that never produced a complete access line.

use std::net::Ipv4Addr;

use writ_core::core::Ipv4Cidr;

/// What the host expects to find in the listener’s log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListenerExpectation {
    /// A successful GET for `path` from `peer` with HTTP status 200.
    Served { peer: Ipv4Addr, path: String },
    /// No address from the subnet `peers` appears anywhere in the log.
    Silent { peers: Ipv4Cidr },
}

/// How the log disagrees with the expected result.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ListenerRefusal {
    #[error(
        "the listener logged no `GET {path}` answered 200 to {peer} ({lines} line(s) read); \
         the request did not reach the process"
    )]
    NotServed {
        peer: Ipv4Addr,
        path: String,
        lines: usize,
    },
    #[error("the listener logged contact from {peer}, inside {peers}: {line:?}")]
    Contacted {
        peers: Ipv4Cidr,
        peer: Ipv4Addr,
        line: String,
    },
}

/// Check the log against `expected`. Returns the number of matching
/// successful requests for [`ListenerExpectation::Served`] or zero for
/// [`ListenerExpectation::Silent`].
pub fn grade_listener_log(
    log: &str,
    expected: &ListenerExpectation,
) -> Result<usize, ListenerRefusal> {
    match expected {
        ListenerExpectation::Served { peer, path } => {
            let served = log
                .lines()
                .filter(|line| {
                    access_line(line).is_some_and(|(logged_peer, request, status)| {
                        logged_peer == *peer && status == 200 && is_get_of(request, path)
                    })
                })
                .count();
            if served == 0 {
                Err(ListenerRefusal::NotServed {
                    peer: *peer,
                    path: path.clone(),
                    lines: log.lines().count(),
                })
            } else {
                Ok(served)
            }
        }
        ListenerExpectation::Silent { peers } => {
            for line in log.lines() {
                if let Some(peer) = ipv4_tokens(line).find(|addr| peers.contains_addr(*addr)) {
                    return Err(ListenerRefusal::Contacted {
                        peers: *peers,
                        peer,
                        line: line.to_string(),
                    });
                }
            }
            Ok(0)
        }
    }
}

/// Read the client address, quoted request and status from a single access
/// line. Ignore incomplete or malformed entries when counting successful
/// requests.
fn access_line(line: &str) -> Option<(Ipv4Addr, &str, u16)> {
    let (peer, rest) = line.split_once(" - - [")?;
    let peer = peer.parse().ok()?;
    let (_date, rest) = rest.split_once("] \"")?;
    let (rest, size) = rest.rsplit_once(' ')?;
    if !is_logged_size(size) {
        return None;
    }
    let (request, status) = rest.rsplit_once(' ')?;
    let request = request.strip_suffix('"')?;
    Some((peer, request, status.parse().ok()?))
}

/// `http.server`'s size field: `-`, or a byte count.
fn is_logged_size(size: &str) -> bool {
    size == "-" || (!size.is_empty() && size.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Whether a logged request line is exactly a GET of `path`: three fields,
/// nothing else, so no guest-supplied suffix rides along.
fn is_get_of(request: &str, path: &str) -> bool {
    request == format!("GET {path} HTTP/1.1") || request == format!("GET {path} HTTP/1.0")
}

/// Find IPv4 addresses anywhere in a line, including in error reports.
fn ipv4_tokens(line: &str) -> impl Iterator<Item = Ipv4Addr> + '_ {
    line.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .flat_map(|run| {
            let parts: Vec<&str> = run.split('.').collect();
            (0..parts.len().saturating_sub(3))
                .filter_map(|start| parts[start..start + 4].join(".").parse().ok())
                .collect::<Vec<Ipv4Addr>>()
        })
}

#[cfg(test)]
mod tests;
