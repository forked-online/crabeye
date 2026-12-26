fn main() {
    println!(
        "crabeye-agent v{} (proto v{})",
        env!("CARGO_PKG_VERSION"),
        crabeye_agent::PROTOCOL_VERSION
    );
}
