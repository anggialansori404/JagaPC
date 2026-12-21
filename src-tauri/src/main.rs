#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|a| a == "scan").unwrap_or(false) {
        std::process::exit(jagapc_lib::cli_run(&args[2..]));
    }
    jagapc_lib::run()
}
