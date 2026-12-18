use std::{
    io::{self, Write},
    time::Duration,
};

use chrono::{DateTime, Local, NaiveDate};
use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};

use crate::{
    cli::Target,
    http_checks::{Dnssec, Hsts},
    tls::{Certificate, Check, Protocol},
};

pub struct ResultRow {
    pub target: Target,
    pub primary: Check,
    pub ipv6: Option<Check>,
    pub dnssec: Dnssec,
    pub hsts: Hsts,
}

impl ResultRow {
    fn earliest_certificate(&self) -> Option<&Certificate> {
        self.primary
            .certificate
            .iter()
            .chain(
                self.ipv6
                    .as_ref()
                    .and_then(|check| check.certificate.as_ref()),
            )
            .min_by_key(|certificate| certificate.expires_unix)
    }

    pub fn expiration(&self) -> Option<chrono::NaiveDateTime> {
        let expires = self.earliest_certificate()?.expires_unix;
        DateTime::from_timestamp(expires, 0).map(|date| date.with_timezone(&Local).naive_local())
    }

    pub fn has_failure(&self) -> bool {
        let checks = || std::iter::once(&self.primary).chain(self.ipv6.as_ref());
        self.dnssec == Dnssec::Invalid
            || checks().all(|check| check.protocol.is_none())
            || checks().any(|check| check.failure.is_some() && !check.address_unavailable)
    }

    fn remaining(&self, today: NaiveDate) -> Option<i64> {
        self.expiration()
            .map(|expiration| (expiration.date() - today).num_days())
    }

    pub fn visible(&self, today: NaiveDate, limit: Option<i32>, fail_on_error: bool) -> bool {
        (fail_on_error && self.has_failure())
            || limit
                .zip(self.remaining(today))
                .is_none_or(|(limit, days)| days <= i64::from(limit))
    }

    fn cells(&self, today: NaiveDate) -> Vec<Cell> {
        let mut cells = vec![vec![plain(&self.target.original)]];
        let days = self.remaining(today);
        let color = expiration_color(days);
        cells.push(vec![
            plain("Expiration date: "),
            colored(
                self.expiration()
                    .map_or_else(|| "N/A".into(), |date| date.format("%Y-%m-%d").to_string()),
                color,
            ),
        ]);
        cells.push(days.map_or_else(Vec::new, |days| {
            vec![plain("Remaining days: "), colored(days.to_string(), color)]
        }));
        cells.push(
            self.earliest_certificate()
                .map_or_else(Vec::new, |certificate| {
                    let issuer = if certificate.untrusted {
                        colored(format!("NOT TRUSTED {}", certificate.issuer), Color::Red)
                    } else {
                        plain(&certificate.issuer)
                    };
                    vec![plain("Issuer: "), issuer]
                }),
        );
        if let Some(ipv6) = &self.ipv6 {
            cells.push(format_check("IPv4", &self.primary));
            let mut cell = format_check("IPv6", ipv6);
            if self
                .primary
                .certificate
                .as_ref()
                .zip(ipv6.certificate.as_ref())
                .is_some_and(|(v4, v6)| v4.fingerprint != v6.fingerprint)
            {
                cell.push(plain(" "));
                cell.push(colored("Certificates differ", Color::Red));
            }
            cells.push(cell);
        } else {
            cells.push(self.primary.protocol.map_or_else(
                || format_check("TLS", &self.primary),
                |protocol| vec![format_protocol(protocol)],
            ));
        }
        let (dns, dns_color) = match self.dnssec {
            Dnssec::Valid => ("DNSSEC valid", Color::Green),
            Dnssec::Invalid => ("DNSSEC invalid", Color::Red),
            Dnssec::Unsigned => ("DNSSEC unsigned", Color::White),
            Dnssec::Unknown => ("DNSSEC unknown", Color::Yellow),
        };
        let (hsts, hsts_color) = match self.hsts {
            Hsts::On => ("HSTS on", Color::Green),
            Hsts::Off => ("HSTS off", Color::Red),
            Hsts::Preload => ("HSTS preload", Color::Green),
            Hsts::Unknown => ("HSTS unknown", Color::Yellow),
        };
        cells.push(vec![colored(dns, dns_color)]);
        cells.push(vec![colored(hsts, hsts_color)]);
        cells
    }
}

fn expiration_color(days: Option<i64>) -> Color {
    match days {
        None | Some(..7) => Color::Red,
        Some(7..14) => Color::Yellow,
        Some(_) => Color::Green,
    }
}

type Cell = Vec<Fragment>;

struct Fragment {
    value: String,
    color: Option<Color>,
}

fn plain(value: impl Into<String>) -> Fragment {
    Fragment {
        value: value.into(),
        color: None,
    }
}

fn colored(value: impl Into<String>, color: Color) -> Fragment {
    Fragment {
        value: value.into(),
        color: Some(color),
    }
}

fn format_protocol(protocol: Protocol) -> Fragment {
    let (version, color) = match protocol {
        Protocol::Ssl2 => ("SSL 2.0", Color::Red),
        Protocol::Ssl3 => ("SSL 3.0", Color::Red),
        Protocol::Tls10 => ("TLS 1.0", Color::Red),
        Protocol::Tls11 => ("TLS 1.1", Color::Red),
        Protocol::Tls12 => ("TLS 1.2", Color::Yellow),
        Protocol::Tls13 => ("TLS 1.3", Color::Green),
    };
    colored(version, color)
}

fn format_check(label: &str, check: &Check) -> Cell {
    if let Some(protocol) = check.protocol {
        vec![
            colored(label, Color::Green),
            plain(" "),
            format_protocol(protocol),
        ]
    } else {
        vec![colored(
            format!(
                "{label} {}",
                check.failure.as_deref().unwrap_or("TLS failed")
            ),
            Color::Red,
        )]
    }
}

fn cell_length(cell: &Cell) -> usize {
    cell.iter()
        .map(|fragment| fragment.value.encode_utf16().count())
        .sum()
}

pub fn write_table(
    results: &[ResultRow],
    today: NaiveDate,
    elapsed: Option<Duration>,
) -> io::Result<()> {
    use std::io::IsTerminal;
    let choice = if io::stdout().is_terminal() {
        ColorChoice::Always
    } else {
        ColorChoice::Never
    };
    let stdout = StandardStream::stdout(choice);
    let mut out = stdout.lock();
    let rows: Vec<_> = results.iter().map(|result| result.cells(today)).collect();
    let mut widths = Vec::new();
    for row in &rows {
        widths.resize(widths.len().max(row.len()), 0);
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell_length(cell));
        }
    }
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            for fragment in cell {
                if let Some(color) = fragment.color {
                    let mut style = ColorSpec::new();
                    style.set_fg(Some(color));
                    // ConsoleColor uses the bright variants for these three colors.
                    style.set_intense(color != Color::White);
                    out.set_color(&style)?;
                    write!(out, "{}", fragment.value)?;
                    out.reset()?;
                } else {
                    write!(out, "{}", fragment.value)?;
                }
            }
            if index + 1 != row.len() {
                write!(
                    out,
                    "{:width$}",
                    "",
                    width = widths[index] - cell_length(cell) + 2
                )?;
            }
        }
        writeln!(out)?;
    }
    if let Some(elapsed) = elapsed {
        writeln!(
            out,
            "Time elapsed: {}s {}ms",
            elapsed.as_secs(),
            elapsed.subsec_millis()
        )?;
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiration_color_boundaries() {
        for (days, expected) in [
            (None, Color::Red),
            (Some(-1), Color::Red),
            (Some(6), Color::Red),
            (Some(7), Color::Yellow),
            (Some(13), Color::Yellow),
            (Some(14), Color::Green),
        ] {
            assert_eq!(expiration_color(days), expected);
        }
    }

    #[test]
    fn automation_failures_can_bypass_date_filter() {
        let today = Local::now().date_naive();
        let certificate = Certificate {
            issuer: "Test CA".into(),
            expires_unix: chrono::Utc::now().timestamp() + 30 * 86400,
            fingerprint: [0; 32],
            untrusted: false,
        };
        let mut result = ResultRow {
            target: Target::parse("test.example").unwrap(),
            primary: Check {
                certificate: Some(certificate),
                protocol: Some(Protocol::Tls12),
                ..Check::default()
            },
            ipv6: Some(Check::no_address()),
            dnssec: Dnssec::Unknown,
            hsts: Hsts::Unknown,
        };
        assert!(!result.has_failure());
        assert!(!result.visible(today, Some(0), true));
        result.dnssec = Dnssec::Invalid;
        assert!(result.has_failure());
        assert!(result.visible(today, Some(0), true));
        assert!(!result.visible(today, Some(0), false));
        result.primary.certificate = None;
        assert!(result.visible(today, Some(i32::MIN), false));
    }
}
