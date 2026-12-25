use better_auth_cli::{Cli, Exit, run};
use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("create Tokio runtime");
    let code = runtime.block_on(main_async());
    // Ctrl-C must not wait for a pending blocking stdin read.
    runtime.shutdown_background();
    code
}
async fn main_async() -> ExitCode {
    let mut args = std::env::args_os().collect::<Vec<_>>();
    // The info command historically uses -c for --copy.
    if args.get(1).is_some_and(|arg| arg == "info") {
        for arg in &mut args[2..] {
            if arg == "-c" {
                *arg = "--copy".into()
            }
        }
    }
    let cli = Cli::parse_from(args);
    tokio::select! {
        _ = tokio::signal::ctrl_c() => ExitCode::from(130),
        result = run(cli) => match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(e.downcast_ref::<Exit>().map_or(1, |e|e.code))
            }
        }
    }
}
