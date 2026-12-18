mod cli;
mod http_checks;
mod https;
mod output;
#[cfg(test)]
mod test_support;
mod tls;

use std::{
    io,
    process::ExitCode,
    time::{Duration, Instant},
};

use chrono::Local;
use futures_util::{StreamExt, stream};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TARGETS: usize = 20;

// Ring builds across the release matrix and supplies TLS 1.2 and 1.3.
#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let config = match cli::parse(args) {
        Ok(cli::Action::Check(config)) => config,
        Ok(cli::Action::Help) => {
            print!("{}", cli::HELP);
            return ExitCode::SUCCESS;
        }
        Ok(cli::Action::Version) => {
            println!("{}", env!("WCC_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("{}", error.message);
            if error.show_help {
                eprintln!();
                print!("{}", cli::HELP);
            }
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(config));
    // A native DNS lookup can outlive its deadline. Don't hold up the CLI
    // while the OS resolver unwinds after checks have returned.
    runtime.shutdown_background();
    result
}

async fn run(config: cli::Config) -> ExitCode {
    let today = Local::now().date_naive();
    let start = Instant::now();
    let ipv6 = tls::has_usable_ipv6();
    let http = http_checks::Clients::new();
    let tls = tls::Client::new();
    let mut results: Vec<_> = stream::iter(config.targets)
        .map(|target| {
            let http = &http;
            let tls = &tls;
            async move {
                let (primary, secondary, dnssec, hsts) = tokio::join!(
                    tls.check(&target, ipv6.then_some(tls::Family::Ipv4)),
                    async {
                        if ipv6 {
                            Some(tls.check(&target, Some(tls::Family::Ipv6)).await)
                        } else {
                            None
                        }
                    },
                    http.dnssec(&target.host),
                    http.hsts(target.url.clone()),
                );
                output::ResultRow {
                    target,
                    primary,
                    ipv6: secondary,
                    dnssec,
                    hsts,
                }
            }
        })
        .buffer_unordered(MAX_TARGETS)
        .collect()
        .await;
    let elapsed = start.elapsed();

    let fail = config.fail_on_error && results.iter().any(output::ResultRow::has_failure);
    results.retain(|row| row.visible(today, config.remaining_days, config.fail_on_error));
    results.sort_by(|left, right| {
        right.expiration().cmp(&left.expiration()).then_with(|| {
            left.target
                .original
                .encode_utf16()
                .cmp(right.target.original.encode_utf16())
        })
    });

    match output::write_table(&results, today, config.elapsed_time.then_some(elapsed)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::from(u8::from(fail))
}
