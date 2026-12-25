//! `crabeye-sec-helper` (no arguments: one JSON request on stdin) or
//! `crabeye-sec-helper --sweep` (root timer: restore expired pending changes).

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(crabeye_sec_helper::main_with_args(&args));
}
