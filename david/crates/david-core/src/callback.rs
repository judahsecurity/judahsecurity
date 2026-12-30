//! Callbacks: a request that carries an address of David's callback server,
//! and what contacted that address afterwards. This is how a vulnerability
//! shows that has no effect on the response.
//!
//! Every such request gets an address of its own, so what arrives there was
//! caused by that request. A repeat gets a new address, so an old payload that
//! fires late cannot pass for it.

use serde::{Deserialize, Serialize};

use crate::evidence::Replayable;

/// Method of a recorded callback.
pub const CALLBACK: &str = "CALLBACK";

/// Stands for the address's token in a recorded callback, so that it reads the
/// same when the request is repeated with another address.
pub const TOKEN_MARK: &str = "TOKEN";

pub const TOKEN_LEN: usize = 20;

/// An address of the callback server that only one request carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    pub token: String,
    pub url: String,
    /// The host name on its own, if the server answers DNS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// What reached an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Received {
    /// Id and method of the request that carried the address.
    pub request: String,
    pub method: String,
    pub from: String,
    /// Milliseconds after the request was sent.
    pub after_ms: u64,
}

fn encoded(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

impl Address {
    /// Puts the address where the text has `{{callback_url}}` or
    /// `{{callback_host}}`, also when these are percent-encoded.
    pub fn fill(&self, text: &str) -> Result<String, String> {
        let mut out = text.replace("{{callback_url}}", &self.url);
        for p in ["%7B%7Bcallback_url%7D%7D", "%7b%7bcallback_url%7d%7d"] {
            out = out.replace(p, &encoded(&self.url));
        }
        for p in [
            "{{callback_host}}",
            "%7B%7Bcallback_host%7D%7D",
            "%7b%7bcallback_host%7d%7d",
        ] {
            if out.contains(p) {
                let host = self.host.as_deref().ok_or(
                    "{{callback_host}} needs a callback server with DNS, and this one has none; \
                     use {{callback_url}}",
                )?;
                out = out.replace(p, host);
            }
        }
        Ok(out)
    }

    /// The text with `to` in place of this address.
    pub fn swap(&self, to: &Address, text: &str) -> String {
        let mut out = text
            .replace(&self.url, &to.url)
            .replace(&encoded(&self.url), &encoded(&to.url));
        if let (Some(a), Some(b)) = (&self.host, &to.host) {
            out = out.replace(a, b);
        }
        out.replace(&self.token, &to.token)
    }

    /// The rest of the request with `to` in place of this address.
    pub fn swap_request(&self, to: &Address, r: &Replayable) -> Result<Replayable, String> {
        let headers = r
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), self.swap(to, v)))
            .collect();
        if let Some(b) = &r.body
            && !b.contains("PK\x03\x04")
        {
            return Ok(Replayable {
                raw_base64: None,
                headers,
                body: Some(self.swap(to, b)),
                body_base64: None,
            });
        }
        let Some(mut body) = r.bytes()? else {
            return Ok(Replayable::new(headers, None));
        };
        // Lengths and offsets in a binary file must stay right, so only an
        // address of the same shape can take the old one's place.
        if self.url.replace(&self.token, "") != to.url.replace(&to.token, "")
            || self.token.len() != to.token.len()
        {
            return Err(
                "the request has the old callback address inside a file, and the callback \
                 server's address has changed since"
                    .into(),
            );
        }
        let old = self.token.as_bytes();
        let mut at = 0;
        while at + old.len() <= body.len() {
            if &body[at..at + old.len()] == old {
                body[at..at + old.len()].copy_from_slice(to.token.as_bytes());
                at += old.len();
            } else {
                at += 1;
            }
        }
        mend_zip(&mut body);
        Ok(Replayable::new(headers, Some(&body)))
    }
}

/// Whether the text asks for a callback address.
pub fn wanted(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    ["{{callback_", "%7b%7bcallback_"]
        .iter()
        .any(|p| t.contains(p))
}

/// The checksum zip archives use.
pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |mut c, b| {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
        }
        c
    })
}

/// Corrects the checksums of uncompressed entries after their text changed.
fn mend_zip(b: &mut [u8]) {
    let u16_at = |b: &[u8], i: usize| {
        b.get(i..i + 2)
            .map(|v| u16::from_le_bytes([v[0], v[1]]) as usize)
    };
    let u32_at = |b: &[u8], i: usize| {
        b.get(i..i + 4)
            .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]) as usize)
    };
    // Old checksum and size -> new checksum, for the directory at the end.
    let mut sums: Vec<([u8; 4], usize, [u8; 4])> = Vec::new();
    let mut i = 0;
    while i + 30 <= b.len() {
        if &b[i..i + 4] == b"PK\x03\x04" && u16_at(b, i + 8) == Some(0) {
            let size = u32_at(b, i + 18).unwrap_or(0);
            let data = i + 30 + u16_at(b, i + 26).unwrap_or(0) + u16_at(b, i + 28).unwrap_or(0);
            let end = data.saturating_add(size);
            if end <= b.len() {
                let new = crc32(&b[data..end]).to_le_bytes();
                let old = [b[i + 14], b[i + 15], b[i + 16], b[i + 17]];
                b[i + 14..i + 18].copy_from_slice(&new);
                sums.push((old, size, new));
                i = end;
                continue;
            }
        }
        // Entries are listed in the order they are stored.
        if &b[i..i + 4] == b"PK\x01\x02" && i + 46 <= b.len() {
            let old = [b[i + 16], b[i + 17], b[i + 18], b[i + 19]];
            let size = u32_at(b, i + 24).unwrap_or(0);
            if let Some(k) = sums.iter().position(|(o, s, _)| *o == old && *s == size) {
                let (.., new) = sums.remove(k);
                b[i + 16..i + 20].copy_from_slice(&new);
            }
            i += 46;
            continue;
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(token: &str) -> Address {
        Address {
            token: token.into(),
            url: format!("http://{token}.cb.example.net/oob/{token}"),
            host: Some(format!("{token}.cb.example.net")),
        }
    }

    #[test]
    fn fills_and_swaps_every_form() {
        let (a, b) = (
            address("aaaaaaaaaaaaaaaaaaaa"),
            address("bbbbbbbbbbbbbbbbbbbb"),
        );
        let text = "u={{callback_url}}&v=%7B%7Bcallback_url%7D%7D;nslookup x.{{callback_host}}";
        assert!(wanted(text) && wanted("%7b%7bcallback_url%7d%7d") && !wanted("{{7*7}}"));
        let filled = a.fill(text).unwrap();
        assert!(!wanted(&filled), "{filled}");
        assert!(
            filled.contains("v=http%3A%2F%2Faaaaaaaaaaaaaaaaaaaa."),
            "{filled}"
        );
        assert_eq!(a.swap(&b, &filled), b.fill(text).unwrap());

        let no_dns = Address { host: None, ..a };
        assert!(no_dns.fill("{{callback_url}}").is_ok());
        assert!(
            no_dns
                .fill("{{callback_host}}")
                .unwrap_err()
                .contains("DNS")
        );
    }

    #[test]
    fn a_file_with_the_old_address_needs_the_same_server() {
        let (a, mut b) = (
            address("aaaaaaaaaaaaaaaaaaaa"),
            address("bbbbbbbbbbbbbbbbbbbb"),
        );
        let r = Replayable::new(vec![], Some(&[b"\xff" as &[u8], a.url.as_bytes()].concat()));
        let swapped = a.swap_request(&b, &r).unwrap().bytes().unwrap().unwrap();
        assert_eq!(&swapped[1..], b.url.as_bytes());
        b.url = format!("http://other.example.net/{}", b.token);
        assert!(a.swap_request(&b, &r).unwrap_err().contains("changed"));
    }
}
