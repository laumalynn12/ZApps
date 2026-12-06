//! Debug helper: demangle symbols given on argv, one per line output.
use r2sr::binary::demangle::demangle_symbol;
use std::env;

fn main() {
    for arg in env::args().skip(1) {
        println!("{}\t{}", arg, demangle_symbol(&arg));
    }
}
