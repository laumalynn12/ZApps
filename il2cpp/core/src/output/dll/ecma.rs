//! ECMA-335 heaps, coded indexes and metadata table rows.

use std::collections::HashMap;

#[derive(Default)]
pub struct StringsHeap {
    pub buf: Vec<u8>,
    map: HashMap<String, u32>,
}

impl StringsHeap {
    pub fn new() -> StringsHeap {
        let mut h = StringsHeap::default();
        h.buf.push(0);
        h
    }

    /// Add a string (deduped); returns its heap index. "" maps to 0.
    pub fn add(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        if let Some(idx) = self.map.get(s) {
            return *idx;
        }
        let idx = self.buf.len() as u32;
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        self.map.insert(s.to_string(), idx);
        idx
    }
}

#[derive(Default)]
pub struct BlobHeap {
    pub buf: Vec<u8>,
    map: HashMap<Vec<u8>, u32>,
}

impl BlobHeap {
    pub fn new() -> BlobHeap {
        let mut h = BlobHeap::default();
        h.buf.push(0);
        h
    }

    /// Add a blob (deduped); returns its heap index. Empty blob maps to 0.
    pub fn add(&mut self, blob: &[u8]) -> u32 {
        if blob.is_empty() {
            return 0;
        }
        if let Some(idx) = self.map.get(blob) {
            return *idx;
        }
        let idx = self.buf.len() as u32;
        write_compressed_u32(&mut self.buf, blob.len() as u32);
        self.buf.extend_from_slice(blob);
        self.map.insert(blob.to_vec(), idx);
        idx
    }
}

// Compressed integers (ECMA-335 II.23.2)

pub fn write_compressed_u32(out: &mut Vec<u8>, v: u32) {
    if v < 0x80 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.push(0x80 | ((v >> 8) as u8));
        out.push((v & 0xff) as u8);
    } else {
        out.push(0xC0 | ((v >> 24) as u8));
        out.push(((v >> 16) & 0xff) as u8);
        out.push(((v >> 8) & 0xff) as u8);
        out.push((v & 0xff) as u8);
    }
}

/// SerString: 0xFF for null, otherwise compressed length + UTF-8 bytes.
pub fn write_ser_string(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        None => out.push(0xFF),
        Some(s) => {
            write_compressed_u32(out, s.len() as u32);
            out.extend_from_slice(s.as_bytes());
        }
    }
}

// CLI types (signature-level)

/// A type as it appears in a signature blob.
// The writer only constructs a subset of the coded-index tags; the
// encoding tables cover the full tag space.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum CliType {
    Void,
    Bool,
    Char,
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    R4,
    R8,
    String,
    IntPtr,
    UIntPtr,
    Object,
    TypedReference,
    /// (TypeDef row, is_value_type)
    TypeDef(u32, bool),
    /// (TypeRef row, is_value_type)
    TypeRef(u32, bool),
    /// (TypeSpec row, is_value_type)
    TypeSpec(u32, bool),
    Var(u32),
    MVar(u32),
    Ptr(Box<CliType>),
    ByRef(Box<CliType>),
    SzArray(Box<CliType>),
    Array(Box<CliType>, u32),
    GenericInst {
        element: Box<CliType>,
        is_value_type: bool,
        args: Vec<CliType>,
    },
}

impl CliType {
    /// Is this type a value type (for method-body generation)?
    ///
    /// The primitive value types (Boolean, Char, the integer/float
    /// primitives, IntPtr and UIntPtr) are value types; only `void`,
    /// `string` and `object` among the primitives are not.
    /// `TypedReference` is the exception: although it is a runtime value
    /// type, it is NOT treated as one for body generation — a method
    /// returning it gets the `ldnull/ret` body, not the
    /// `ldloca.s/initobj/ldloc.0/ret` body. A method returning one of the
    /// value types below gets that body (with a StandAloneSig) rather than
    /// the `ldnull/ret` body used for reference-type returns.
    pub fn is_value_type(&self) -> bool {
        match self {
            CliType::TypeDef(_, v) | CliType::TypeRef(_, v) | CliType::TypeSpec(_, v) => *v,
            CliType::GenericInst { is_value_type, .. } => *is_value_type,
            CliType::Bool
            | CliType::Char
            | CliType::I1
            | CliType::U1
            | CliType::I2
            | CliType::U2
            | CliType::I4
            | CliType::U4
            | CliType::I8
            | CliType::U8
            | CliType::R4
            | CliType::R8
            | CliType::IntPtr
            | CliType::UIntPtr => true,
            _ => false,
        }
    }
}

// Coded indices

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
/// TypeDefOrRef coded index (ECMA-335 II.24.2.6): the variant names are the
/// table names from the spec, so the shared `Type` prefix is intentional.
#[allow(clippy::enum_variant_names)]
pub enum TypeDefOrRef {
    TypeDef(u32),
    TypeRef(u32),
    TypeSpec(u32),
}

// The writer only constructs a subset of the coded-index tags; the
// encoding tables cover the full tag space.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionScope {
    Module,
    ModuleRef(u32),
    AssemblyRef(u32),
    TypeRef(u32),
}

// The writer only constructs a subset of the coded-index tags; the
// encoding tables cover the full tag space.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemberRefParent {
    TypeDef(u32),
    TypeRef(u32),
    ModuleRef(u32),
    MethodDef(u32),
    TypeSpec(u32),
}

// The writer only constructs a subset of the coded-index tags; the
// encoding tables cover the full tag space.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HasConstant {
    Field(u32),
    Param(u32),
    Property(u32),
}

// The writer only constructs a subset of the coded-index tags; the
// encoding tables cover the full tag space.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HasCustomAttribute {
    MethodDef(u32),
    Field(u32),
    TypeRef(u32),
    TypeDef(u32),
    Param(u32),
    InterfaceImpl(u32),
    MemberRef(u32),
    Module,
    Property(u32),
    Event(u32),
    StandAloneSig(u32),
    ModuleRef(u32),
    TypeSpec(u32),
    Assembly,
    AssemblyRef(u32),
    GenericParam(u32),
    GenericParamConstraint(u32),
    MethodSpec(u32),
}

// The writer only constructs a subset of the coded-index tags; the
// encoding tables cover the full tag space.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustomAttributeType {
    MethodDef(u32),
    MemberRef(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HasSemantics {
    Event(u32),
    Property(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeOrMethodDef {
    TypeDef(u32),
    MethodDef(u32),
}

// Table rows

#[derive(Debug, Clone)]
pub struct TypeRefRow {
    pub scope: ResolutionScope,
    pub name: u32,
    pub namespace: u32,
}

#[derive(Debug, Clone)]
pub struct TypeDefRow {
    pub flags: u32,
    pub name: u32,
    pub namespace: u32,
    pub extends: Option<TypeDefOrRef>,
    pub field_list: u32,
    pub method_list: u32,
}

#[derive(Debug, Clone)]
pub struct FieldRow {
    pub flags: u16,
    pub name: u32,
    pub signature: u32,
}

#[derive(Debug, Clone)]
pub struct MethodRow {
    pub rva: u32,
    pub impl_flags: u16,
    pub flags: u16,
    pub name: u32,
    pub signature: u32,
    pub param_list: u32,
}

#[derive(Debug, Clone)]
pub struct ParamRow {
    pub flags: u16,
    pub sequence: u16,
    pub name: u32,
}

#[derive(Debug, Clone)]
pub struct InterfaceImplRow {
    pub class: u32,
    pub interface: TypeDefOrRef,
}

#[derive(Debug, Clone)]
pub struct MemberRefRow {
    pub class: MemberRefParent,
    pub name: u32,
    pub signature: u32,
}

#[derive(Debug, Clone)]
pub struct ConstantRow {
    pub ty: u8,
    pub parent: HasConstant,
    pub value: u32,
}

#[derive(Debug, Clone)]
pub struct CustomAttributeRow {
    pub parent: HasCustomAttribute,
    pub ty: CustomAttributeType,
    pub value: u32,
}

#[derive(Debug, Clone)]
pub struct StandAloneSigRow {
    pub signature: u32,
}

#[derive(Debug, Clone)]
pub struct EventMapRow {
    pub ty: u32,
    pub event_list: u32,
}

#[derive(Debug, Clone)]
pub struct EventRow {
    pub flags: u16,
    pub name: u32,
    pub event_type: TypeDefOrRef,
}

#[derive(Debug, Clone)]
pub struct PropertyMapRow {
    pub ty: u32,
    pub property_list: u32,
}

#[derive(Debug, Clone)]
pub struct PropertyRow {
    pub flags: u16,
    pub name: u32,
    pub ty: u32,
}

#[derive(Debug, Clone)]
pub struct MethodSemanticsRow {
    pub semantics: u16,
    pub method: u32,
    pub association: HasSemantics,
}

#[derive(Debug, Clone)]
pub struct TypeSpecRow {
    pub signature: u32,
}

#[derive(Debug, Clone)]
pub struct AssemblyRefRow {
    pub major: u16,
    pub minor: u16,
    pub build: u16,
    pub revision: u16,
    pub flags: u32,
    pub public_key_or_token: u32,
    pub name: u32,
    pub culture: u32,
    pub hash_value: u32,
}

#[derive(Debug, Clone)]
pub struct NestedClassRow {
    pub nested: u32,
    pub enclosing: u32,
}

#[derive(Debug, Clone)]
pub struct GenericParamRow {
    pub number: u16,
    pub flags: u16,
    pub owner: TypeOrMethodDef,
    pub name: u32,
}

#[derive(Debug, Clone)]
pub struct GenericParamConstraintRow {
    pub owner: u32,
    pub constraint: TypeDefOrRef,
}

/// A complete IL method body (header + code), ready to be placed in .text.
#[derive(Debug, Clone)]
pub struct MethodBody {
    pub bytes: Vec<u8>,
}

// The assembly writer
