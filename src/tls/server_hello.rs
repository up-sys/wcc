use super::Protocol;

const MAX_HELLO_BYTES: usize = 131_072;

/// Schannel exposes ALPN but not the TLS version. Observe ServerHello on the
/// underlying socket and publish its result only after Schannel validates the handshake.
#[derive(Default)]
pub struct ServerHello {
    pub protocol: Option<Protocol>,
    pending: Vec<u8>,
    handshake: Vec<u8>,
    stopped: bool,
}

impl ServerHello {
    pub fn observe(&mut self, data: &[u8]) {
        if self.stopped {
            return;
        }
        if self.pending.len() + self.handshake.len() + data.len() > MAX_HELLO_BYTES {
            self.stop(None);
            return;
        }
        self.pending.extend_from_slice(data);
        while self.pending.len() >= 5 {
            let record_len = usize::from(u16::from_be_bytes([self.pending[3], self.pending[4]]));
            let end = 5 + record_len;
            if self.pending.len() < end {
                return;
            }
            if self.pending[0] != 22 {
                self.stop(None);
                return;
            }
            self.handshake.extend_from_slice(&self.pending[5..end]);
            self.pending.drain(..end);
            if let [kind, high, mid, low, ..] = self.handshake.as_slice() {
                let size = usize::from(*high) << 16 | usize::from(*mid) << 8 | usize::from(*low);
                if *kind != 2 || size > MAX_HELLO_BYTES - 4 {
                    self.stop(None);
                    return;
                }
                if let Some(hello) = self.handshake.get(4..4 + size) {
                    self.stop(selected_version(hello));
                    return;
                }
            }
        }
    }

    fn stop(&mut self, version: Option<Protocol>) {
        self.protocol = version;
        self.stopped = true;
        self.pending.clear();
        self.handshake.clear();
    }
}

fn selected_version(hello: &[u8]) -> Option<Protocol> {
    let legacy = hello.get(..2)?;
    // Version (2), random (32), session ID length and value, cipher (2), compression (1).
    let remaining = hello.get(38 + usize::from(*hello.get(34)?)..)?;
    if !remaining.is_empty() {
        let size = usize::from(read_u16(remaining)?);
        let mut extensions = remaining.get(2..2 + size)?;
        while !extensions.is_empty() {
            let kind = read_u16(extensions)?;
            let len = usize::from(read_u16(extensions.get(2..)?)?);
            let value = extensions.get(4..4 + len)?;
            if kind == 43 {
                return from_wire_version(value);
            }
            extensions = extensions.get(4 + len..)?;
        }
    }
    from_wire_version(legacy)
}

fn read_u16(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?))
}

fn from_wire_version(version: &[u8]) -> Option<Protocol> {
    Protocol::from_label(match version {
        [3, 0] => "SSLv3",
        [3, 1] => "TLSv1",
        [3, 2] => "TLSv1.1",
        [3, 3] => "TLSv1.2",
        [3, 4] => "TLSv1.3",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_legacy_and_extended_server_hello_versions_across_read_boundaries() {
        for (extensions, protocol) in [
            (&[][..], Protocol::Tls12),
            (&[0, 6, 0, 43, 0, 2, 3, 4][..], Protocol::Tls13),
        ] {
            let mut hello = vec![3, 3];
            hello.extend_from_slice(&[0; 32]);
            hello.extend_from_slice(&[0, 0xc0, 0x2f, 0]);
            hello.extend_from_slice(extensions);
            let mut message = vec![2, 0, 0, hello.len() as u8];
            message.extend_from_slice(&hello);
            let mut observed = ServerHello::default();
            for part in message.chunks(23) {
                let mut record = vec![22, 3, 3, 0, part.len() as u8];
                record.extend_from_slice(part);
                for fragment in record.chunks(3) {
                    observed.observe(fragment);
                }
            }
            assert_eq!(observed.protocol, Some(protocol));
        }
    }
}
