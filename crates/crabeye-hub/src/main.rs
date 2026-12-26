fn main() {
    println!(
        "crabeye-hub v{} (proto v{})",
        env!("CARGO_PKG_VERSION"),
        crabeye_hub::PROTOCOL_VERSION
    );
}
