//! DWARF v2-v5 parser: compile units, subprograms (name, address range,
//! declaration file:line) and line programs (address -> source file/line/col).
//!
//! Compressed sections (.zdebug_*, SHF_COMPRESSED zlib via the built-in
//! `inflate.rs`, ELFCOMPRESS_ZSTD via the pinned `ruzstd` decoder) are
//! decompressed.
//! Parsing is total on malformed input: every read is bounds-checked and a
//! failing compile unit is skipped instead of aborting the whole parse.

use crate::binary::elf::ElfBinary;
use std::collections::HashMap;

const AT_NAME: u16 = 0x03;
const AT_LOW_PC: u16 = 0x11;
const AT_HIGH_PC: u16 = 0x12;
const AT_STMT_LIST: u16 = 0x10;
const AT_COMP_DIR: u16 = 0x1b;
const AT_PRODUCER: u16 = 0x25;
const AT_DECL_LINE: u16 = 0x3b;
const AT_DECL_FILE: u16 = 0x3a;
const AT_ABSTRACT_ORIGIN: u16 = 0x31;
const AT_SPECIFICATION: u16 = 0x47;
const AT_ENTRY_PC: u16 = 0x52;
const AT_RANGES: u16 = 0x55;
const AT_LINKAGE_NAME: u16 = 0x6e;
const AT_STR_OFFSETS_BASE: u16 = 0x72;
const AT_ADDR_BASE: u16 = 0x73;
const AT_RNGLISTS_BASE: u16 = 0x74;
const AT_DWO_NAME: u16 = 0x76;
const AT_GNU_DWO_NAME: u16 = 0x2131;

const TAG_SUBPROGRAM: u16 = 0x2e;
const TAG_NAMESPACE: u16 = 0x39;
const TAG_CLASS_TYPE: u16 = 0x02;
const TAG_STRUCTURE_TYPE: u16 = 0x13;
const TAG_UNION_TYPE: u16 = 0x17;


mod attrs;
mod cu;
mod forms;
mod inflate;
mod lineprog;
mod ranges;
mod reader;
mod types;
mod zstd;

#[cfg(test)]
mod tests;

pub use types::{CuInfo, DwarfFunction, DwarfInfo, DwarfSections};

use attrs::*;
use cu::*;
use forms::*;
use inflate::zlib_decompress;
use zstd::zstd_decompress;
use lineprog::*;
use ranges::*;
use reader::*;
use types::*;
