use std::{
    collections::HashSet,
    ffi::OsString,
    fs, io,
    net::{Ipv6Addr, SocketAddrV6},
    path::{Component, Path, PathBuf},
};

use http::Uri;
use url::{Host, Url};

pub const HELP: &str = "Description:
  Website Certificate Checker

Usage:
  wcc [<urls>...] [options]

Arguments:
  <urls>

Options:
  -f, --file <file>                      Get URLs from file
  -t, --elapsed-time                     Show elapsed time
  -d, --remaining-days <remaining-days>  Show certificates expiring within this many calendar days
  --fail-on-error                        Exit with a nonzero code on TLS failures or invalid DNSSEC
  -?, -h, --help                         Show help and usage information
  --version                              Show version information

";

#[derive(Clone, Debug)]
pub struct Target {
    pub original: String,
    pub url: Uri,
    pub host: String,
    pub port: u16,
    pub scoped_ip: Option<SocketAddrV6>,
}

impl Target {
    pub fn parse(input: &str) -> Option<Self> {
        let input = input.trim();
        if input.is_empty() || input.contains('\\') || input.chars().any(char::is_control) {
            return None;
        }
        let original = if starts_with_ignore_case(input, "http://") {
            format!("https://{}", &input[7..])
        } else if starts_with_ignore_case(input, "https://") {
            input.to_owned()
        } else {
            format!("https://{input}")
        };

        let (authority, suffix) = original[8..]
            .find(['/', '?', '#'])
            .map_or((&original[8..], ""), |end| original[8..].split_at(end));
        if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
            return None;
        }
        let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
            let (ip, rest) = ip.split_once(']')?;
            let port = if rest.is_empty() {
                443
            } else {
                parse_port(rest.strip_prefix(':')?)?
            };
            (format!("[{ip}]"), port)
        } else if let Some((host, port)) = authority.split_once(':') {
            (host.to_owned(), parse_port(port)?)
        } else {
            (authority.to_owned(), 443)
        };

        let (url, host, scoped_ip) = if let Some(ip) = host.strip_prefix('[') {
            let (ip, scope) = ip
                .strip_suffix(']')?
                .split_once('%')
                .map_or((ip.strip_suffix(']')?, None), |(address, scope)| {
                    (address, Some(scope))
                });
            let ip: Ipv6Addr = ip.parse().ok()?;
            let url = Url::parse(&format!("https://[{ip}]:{port}{suffix}")).ok()?;
            // System.Uri preserves the numeric zone ID for socket resolution.
            let scoped_ip = scope
                .map(|scope| SocketAddrV6::new(ip, port, 0, scope.parse().unwrap_or_default()));
            (into_http_uri(url)?, ip.to_string(), scoped_ip)
        } else {
            if !valid_dns_name(&host) {
                return None;
            }
            if let Ok(url) = Url::parse(&original) {
                let host = match url.host()? {
                    Host::Domain(name) => name.to_owned(),
                    Host::Ipv4(ip) => ip.to_string(),
                    Host::Ipv6(_) => return None,
                };
                if !valid_dns_name(&host) {
                    return None;
                }
                (into_http_uri(url)?, host, None)
            } else {
                // WHATWG rejects dotted numeric names that System.Uri treats as DNS names.
                let host = idna::domain_to_ascii(&host).ok()?;
                if !valid_dns_name(&host) {
                    return None;
                }
                let host = host.to_ascii_lowercase();
                let path = Url::parse(&format!("https://example.invalid{suffix}")).ok()?;
                let authority = if port == 443 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
                let uri = Uri::builder()
                    .scheme("https")
                    .authority(authority)
                    .path_and_query(&path[url::Position::BeforePath..url::Position::AfterQuery])
                    .build()
                    .ok()?;
                (uri, host, None)
            }
        };

        Some(Self {
            original,
            url,
            host,
            port,
            scoped_ip,
        })
    }
}

fn into_http_uri(mut url: Url) -> Option<Uri> {
    url.set_fragment(None);
    url.as_str().parse().ok()
}

fn starts_with_ignore_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn parse_port(value: &str) -> Option<u16> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|port| *port > 0)
}

fn valid_dns_name(host: &str) -> bool {
    let labels = host.strip_suffix('.').unwrap_or(host);
    labels.split('.').all(|label| {
        label
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric() || !first.is_ascii())
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') || !ch.is_ascii())
    })
}

#[derive(Debug)]
pub struct Config {
    pub targets: Vec<Target>,
    pub remaining_days: Option<i32>,
    pub elapsed_time: bool,
    pub fail_on_error: bool,
}

pub enum Action {
    Check(Config),
    Help,
    Version,
}

#[derive(Debug)]
pub struct Error {
    pub message: String,
    pub show_help: bool,
}

impl Error {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            show_help: false,
        }
    }

    fn option(message: String) -> Self {
        Self {
            message,
            show_help: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptionKind {
    File,
    Days,
    Elapsed,
    Fail,
    Help,
    Version,
}

impl OptionKind {
    fn from_alias(alias: &str) -> Option<Self> {
        Some(match alias {
            "-f" | "--file" => Self::File,
            "-d" | "--remaining-days" => Self::Days,
            "-t" | "--elapsed-time" => Self::Elapsed,
            "--fail-on-error" => Self::Fail,
            "-?" | "-h" | "--help" => Self::Help,
            "--version" => Self::Version,
            _ => return None,
        })
    }

    fn value_required(self) -> bool {
        matches!(self, Self::File | Self::Days)
    }
}

struct Argument {
    kind: OptionKind,
    alias: String,
    attached: Option<OsString>,
}

fn options(token: &OsString) -> Option<Vec<Argument>> {
    let text = token.to_str()?;
    let (alias, attached) = text
        .split_once(['=', ':'])
        .map_or((text, None), |(a, v)| (a, Some(v)));
    if let Some(kind) = OptionKind::from_alias(alias) {
        return Some(vec![Argument {
            kind,
            alias: alias.into(),
            attached: attached.filter(|value| !value.is_empty()).map(Into::into),
        }]);
    }

    let short = text.strip_prefix('-')?;
    if short.len() < 2 || short.starts_with('-') {
        return None;
    }
    let mut bundle = Vec::new();
    for (index, letter) in short.char_indices() {
        let alias = format!("-{letter}");
        let kind = OptionKind::from_alias(&alias)?;
        let rest = &short[index + letter.len_utf8()..];
        let attached = if kind.value_required() || rest.starts_with(['=', ':']) {
            let rest = rest.strip_prefix(['=', ':']).unwrap_or(rest);
            (!rest.is_empty()).then(|| OsString::from(rest))
        } else {
            None
        };
        let last = kind.value_required() || attached.is_some();
        bundle.push(Argument {
            kind,
            alias,
            attached,
        });
        if last {
            break;
        }
    }
    Some(bundle)
}

pub fn parse(args: Vec<OsString>) -> Result<Action, Error> {
    if args.is_empty() {
        return Err(Error::new(
            "Nothing to do. Try to use -h or --help for help.",
        ));
    }

    let mut file = None;
    let mut days = None;
    let mut elapsed = (false, false);
    let mut fail = (false, false);
    let mut explicit_action = None;
    let (args, mut first_error) = response_arguments(args);
    let mut positionals = Vec::new();
    let mut args = args.into_iter().peekable();
    while let Some(token) = args.next() {
        if token == "--" {
            positionals.extend(args);
            break;
        }
        let Some(options) = options(&token) else {
            positionals.push(token);
            continue;
        };
        let count = options.len();
        for (
            index,
            Argument {
                kind,
                alias,
                attached,
            },
        ) in options.into_iter().enumerate()
        {
            if matches!(kind, OptionKind::Help | OptionKind::Version) {
                explicit_action = Some(if kind == OptionKind::Help {
                    Action::Help
                } else {
                    Action::Version
                });
                continue;
            }

            let result = if kind.value_required() {
                let value = attached.or_else(|| args.next_if(|next| next != "--"));
                match value {
                    Some(value) => {
                        if kind == OptionKind::Days {
                            let parsed = value
                                .to_str()
                                .and_then(|value| value.trim().parse::<i32>().ok());
                            set_single(
                                &mut days,
                                parsed.ok_or_else(|| {
                                    cannot_parse(
                                        &value,
                                        "--remaining-days",
                                        "System.Nullable\x601[System.Int32]",
                                    )
                                }),
                                &alias,
                            )
                        } else {
                            let parsed = (!value.is_empty()).then(|| PathBuf::from(&value));
                            set_single(
                                &mut file,
                                parsed.ok_or_else(|| {
                                    cannot_parse(&value, "--file", "System.IO.FileInfo")
                                }),
                                &alias,
                            )
                        }
                    }
                    None => Err(Error::option(format!(
                        "Required argument missing for option: '{alias}'."
                    ))),
                }
            } else {
                let value = attached.or_else(|| {
                    if index + 1 == count {
                        args.next_if(|value| parse_bool(value).is_some())
                    } else {
                        None
                    }
                });
                let setting = if kind == OptionKind::Elapsed {
                    &mut elapsed
                } else {
                    &mut fail
                };
                match value {
                    Some(value) => match parse_bool(&value) {
                        Some(value) if !setting.1 => {
                            *setting = (value, true);
                            Ok(())
                        }
                        Some(_) => Err(duplicate(&alias)),
                        None => {
                            positionals.push(value);
                            setting.0 = true;
                            Ok(())
                        }
                    },
                    None => {
                        if !setting.1 {
                            setting.0 = true;
                        }
                        Ok(())
                    }
                }
            };
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
    }

    if let Some(action) = explicit_action {
        return Ok(action);
    }
    if let Some(error) = first_error {
        return Err(error);
    }

    let mut targets = Vec::new();
    for (index, value) in positionals.into_iter().enumerate() {
        let target = value
            .to_str()
            .and_then(Target::parse)
            .ok_or_else(|| Error::new(format!("Invalid URL in argument {}.", index + 1)))?;
        targets.push(target);
    }
    if let Some(path) = file {
        targets.extend(read_targets(&path)?);
    }
    if targets.is_empty() {
        return Err(Error::new("No valid URL found."));
    }
    Ok(Action::Check(Config {
        targets,
        remaining_days: days,
        elapsed_time: elapsed.0,
        fail_on_error: fail.0,
    }))
}

fn response_arguments(args: Vec<OsString>) -> (Vec<OsString>, Option<Error>) {
    let mut expanded = Vec::new();
    let mut active = HashSet::new();
    let mut positional = false;
    let mut error = None;
    for arg in args {
        let response = arg
            .to_str()
            .and_then(|value| value.strip_prefix('@'))
            .filter(|value| !value.is_empty() && !positional);
        if let Some(response) = response {
            if let Err(cause) = expand_response(
                Path::new(response),
                &mut active,
                &mut positional,
                &mut expanded,
            ) {
                let message = if matches!(
                    cause.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) {
                    format!("Response file not found '{response}'.")
                } else {
                    format!("Could not read response file '{response}'.")
                };
                error.get_or_insert_with(|| Error::option(message));
            }
        } else {
            positional |= arg == "--";
            expanded.push(arg);
        }
    }
    (expanded, error)
}

fn expand_response(
    path: &Path,
    active: &mut HashSet<PathBuf>,
    positional: &mut bool,
    expanded: &mut Vec<OsString>,
) -> io::Result<()> {
    let key = path.canonicalize()?;
    if active.len() == 64 || !active.insert(key.clone()) {
        return Err(io::Error::other("Recursive response file"));
    }
    let result = (|| {
        for token in response_tokens(&decode_text(&fs::read(path)?)) {
            if let Some(nested) = token
                .strip_prefix('@')
                .filter(|value| !value.is_empty() && !*positional)
            {
                expand_response(Path::new(nested), active, positional, expanded)?;
            } else {
                *positional |= token == "--";
                expanded.push(token.into());
            }
        }
        Ok(())
    })();
    active.remove(&key);
    result
}

fn response_tokens(contents: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for line in contents.split(['\r', '\n']) {
        let mut token = String::new();
        let mut quoted = false;
        let mut started = false;
        for ch in line.chars() {
            match ch {
                '#' if !quoted => break,
                '"' => {
                    quoted = !quoted;
                    started = true;
                }
                ch if ch.is_whitespace() && !quoted => {
                    if started {
                        tokens.push(std::mem::take(&mut token));
                        started = false;
                    }
                }
                ch => {
                    token.push(ch);
                    started = true;
                }
            }
        }
        if started {
            tokens.push(token);
        }
    }
    tokens
}

fn parse_bool(value: &OsString) -> Option<bool> {
    let value = value.to_str()?.trim();
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn duplicate(alias: &str) -> Error {
    Error::option(format!(
        "Option '{alias}' expects a single argument but 2 were provided."
    ))
}

fn cannot_parse(value: &OsString, alias: &str, kind: &str) -> Error {
    Error::option(format!(
        "Cannot parse argument '{}' for option '{alias}' as expected type '{kind}'.",
        value.to_string_lossy()
    ))
}

fn set_single<T>(slot: &mut Option<T>, value: Result<T, Error>, alias: &str) -> Result<(), Error> {
    if slot.is_some() {
        return Err(duplicate(alias));
    }
    *slot = Some(value?);
    Ok(())
}

fn read_targets(path: &Path) -> Result<Vec<Target>, Error> {
    let path = absolute_path(path);
    let bytes = fs::read(&path).map_err(|error| {
        let message = match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => "URL file not found",
            io::ErrorKind::PermissionDenied | io::ErrorKind::IsADirectory => {
                "Access denied to URL file"
            }
            _ => "Could not read URL file",
        };
        Error::new(format!("{message}: '{}'.", path.display()))
    })?;
    let content = decode_text(&bytes);
    content
        .replace("\r\n", "\n")
        .split(['\n', '\r'])
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            Target::parse(line).ok_or_else(|| {
                Error::new(format!(
                    "Invalid URL in '{}' at line {}.",
                    path.display(),
                    index + 1
                ))
            })
        })
        .collect()
}

fn absolute_path(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let mut absolute = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir && absolute.has_root() {
            absolute.pop();
        } else {
            absolute.push(component);
        }
    }
    absolute
}

fn decode_text(bytes: &[u8]) -> String {
    if let Some((data, little_endian)) = bytes
        .strip_prefix(&[0xFF, 0xFE, 0, 0])
        .map(|b| (b, true))
        .or_else(|| bytes.strip_prefix(&[0, 0, 0xFE, 0xFF]).map(|b| (b, false)))
    {
        return data
            .chunks(4)
            .map(|part| {
                let Ok(part) = <[u8; 4]>::try_from(part) else {
                    return char::REPLACEMENT_CHARACTER;
                };
                let code = if little_endian {
                    u32::from_le_bytes(part)
                } else {
                    u32::from_be_bytes(part)
                };
                char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect();
    }
    if let Some((data, little_endian)) = bytes
        .strip_prefix(&[0xFF, 0xFE])
        .map(|b| (b, true))
        .or_else(|| bytes.strip_prefix(&[0xFE, 0xFF]).map(|b| (b, false)))
    {
        let (units, remainder) = data.as_chunks::<2>();
        let mut text: String = char::decode_utf16(units.iter().copied().map(|unit| {
            if little_endian {
                u16::from_le_bytes(unit)
            } else {
                u16::from_be_bytes(unit)
            }
        }))
        .map(|ch| ch.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
        if !remainder.is_empty() {
            text.push(char::REPLACEMENT_CHARACTER);
        }
        return text;
    }
    String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_preserves_original_display_text() {
        for (input, display, host, port, path) in [
            (
                " Example.COM:8443/KeepCase ",
                "https://Example.COM:8443/KeepCase",
                "example.com",
                8443,
                "/KeepCase",
            ),
            (
                "HTTP://Example.COM:80/KeepCase",
                "https://Example.COM:80/KeepCase",
                "example.com",
                80,
                "/KeepCase",
            ),
            (
                "http://example.com",
                "https://example.com",
                "example.com",
                443,
                "/",
            ),
            (
                "https://münich.example",
                "https://münich.example",
                "xn--mnich-kva.example",
                443,
                "/",
            ),
            ("[::1]:8443", "https://[::1]:8443", "::1", 8443, "/"),
            ("localhost", "https://localhost", "localhost", 443, "/"),
            (
                "https://a.123:8443/path",
                "https://a.123:8443/path",
                "a.123",
                8443,
                "/path",
            ),
            (
                "example.com/redirect?next=https://example.net",
                "https://example.com/redirect?next=https://example.net",
                "example.com",
                443,
                "/redirect",
            ),
        ] {
            let target = Target::parse(input).unwrap();
            assert_eq!(target.original, display);
            assert_eq!(target.host, host);
            assert_eq!(target.port, port);
            assert_eq!(target.url.path(), path);
        }
    }

    #[test]
    fn rejects_invalid_targets() {
        for input in [
            "",
            "file:///tmp/test",
            "ftp://example.com",
            "https:///example.com",
            "https://my host",
            "https://user@example.com",
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:65536",
        ] {
            assert!(Target::parse(input).is_none(), "{input}");
        }
    }

    #[test]
    fn accepts_the_full_signed_day_range_and_option_bundles() {
        for days in [i32::MIN, i32::MAX] {
            let args = [
                "localhost".into(),
                format!("-td{days}").into(),
                "--fail-on-error".into(),
            ];
            let Ok(Action::Check(config)) = parse(args.to_vec()) else {
                panic!("failed to parse {days}")
            };
            assert_eq!(config.remaining_days, Some(days));
            assert!(config.elapsed_time && config.fail_on_error);
        }
    }

    #[test]
    fn decodes_file_boms_and_quoted_response_tokens() {
        let input = "https://münich.example\r\n";
        let bytes: Vec<_> = [0xff, 0xfe]
            .into_iter()
            .chain(input.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode_text(&bytes), input);
        assert_eq!(
            response_tokens("# comment\r\n-t --file \"url list.txt\" # comment\n-d -1"),
            ["-t", "--file", "url list.txt", "-d", "-1"],
        );
    }
}
