//! Compact memory-efficient string scanner for ELF data sections.

use crate::binary::elf::ElfBinary;


mod ascii;
mod scan;
mod types;
mod utf16;

#[cfg(test)]
mod tests;

pub use scan::scan_strings;
pub use types::{StringEncoding, StringEntry};

use ascii::*;
use scan::*;
use utf16::*;
