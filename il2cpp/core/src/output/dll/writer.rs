//! ECMA-335 assembly writer.

use super::ecma::*;
use std::collections::HashMap;

pub struct AssemblyWriter {
    pub module_name: String,
    pub assembly_name: String,
    pub assembly_version: (u16, u16, u16, u16),
    module_name_idx: u32,
    assembly_name_idx: u32,
    pub strings: StringsHeap,
    pub blobs: BlobHeap,
    pub type_refs: Vec<TypeRefRow>,
    pub type_defs: Vec<TypeDefRow>,
    pub fields: Vec<FieldRow>,
    pub methods: Vec<MethodRow>,
    pub params: Vec<ParamRow>,
    pub interface_impls: Vec<InterfaceImplRow>,
    pub member_refs: Vec<MemberRefRow>,
    pub constants: Vec<ConstantRow>,
    pub custom_attributes: Vec<CustomAttributeRow>,
    pub standalone_sigs: Vec<StandAloneSigRow>,
    pub event_maps: Vec<EventMapRow>,
    pub events: Vec<EventRow>,
    pub property_maps: Vec<PropertyMapRow>,
    pub properties: Vec<PropertyRow>,
    pub method_semantics: Vec<MethodSemanticsRow>,
    pub type_specs: Vec<TypeSpecRow>,
    pub assembly_refs: Vec<AssemblyRefRow>,
    pub nested_classes: Vec<NestedClassRow>,
    pub generic_params: Vec<GenericParamRow>,
    pub generic_param_constraints: Vec<GenericParamConstraintRow>,
    /// Method bodies, indexed by (method row - 1); None = no body.
    pub method_bodies: Vec<Option<MethodBody>>,
    type_ref_cache: HashMap<(u32, String, String), u32>,
    assembly_ref_cache: HashMap<AssemblyRefKey, u32>,
    member_ref_cache: HashMap<(u64, String, u32), u32>,
    type_spec_cache: HashMap<Vec<u8>, u32>,
    standalone_sig_cache: HashMap<Vec<u8>, u32>,
}

/// Key of `assembly_ref_cache`: (assembly name, version, public-key-token
/// flags, public key).
type AssemblyRefKey = (String, (u16, u16, u16, u16), u32, Vec<u8>);

const TABLE_MODULE: u32 = 0;
const TABLE_TYPEREF: u32 = 1;
const TABLE_TYPEDEF: u32 = 2;
const TABLE_FIELD: u32 = 4;
const TABLE_METHODDEF: u32 = 6;
const TABLE_PARAM: u32 = 8;
const TABLE_INTERFACEIMPL: u32 = 9;
const TABLE_MEMBERREF: u32 = 10;
const TABLE_CONSTANT: u32 = 11;
const TABLE_CUSTOMATTRIBUTE: u32 = 12;
const TABLE_STANDALONESIG: u32 = 17;
const TABLE_EVENTMAP: u32 = 18;
const TABLE_EVENT: u32 = 20;
const TABLE_PROPERTYMAP: u32 = 21;
const TABLE_PROPERTY: u32 = 23;
const TABLE_METHODSEMANTICS: u32 = 24;
const TABLE_TYPESPEC: u32 = 27;
const TABLE_ASSEMBLY: u32 = 32;
const TABLE_ASSEMBLYREF: u32 = 35;
const TABLE_NESTEDCLASS: u32 = 41; // 0x29
const TABLE_GENERICPARAM: u32 = 42; // 0x2A
const TABLE_GENERICPARAMCONSTRAINT: u32 = 44; // 0x2C

/// mscorlib's well-known public key token (b77a5c561934e089), used for the
/// mscorlib AssemblyRef.
const MSCORLIB_PUBLIC_KEY_TOKEN: [u8; 8] = [0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89];

fn simple_size(count: usize) -> usize {
    if count < 65536 {
        2
    } else {
        4
    }
}

fn coded_size(tag_bits: u32, counts: &[usize]) -> usize {
    let max = counts.iter().copied().max().unwrap_or(0);
    if max < (65536usize >> tag_bits) {
        2
    } else {
        4
    }
}

impl AssemblyWriter {
    pub fn new(
        module_name: &str,
        assembly_name: &str,
        assembly_version: (u16, u16, u16, u16),
    ) -> AssemblyWriter {
        let mut strings = StringsHeap::new();
        let module_name_idx = strings.add(module_name);
        let assembly_name_idx = strings.add(assembly_name);
        AssemblyWriter {
            module_name: module_name.to_string(),
            assembly_name: assembly_name.to_string(),
            assembly_version,
            module_name_idx,
            assembly_name_idx,
            strings,
            blobs: BlobHeap::new(),
            type_refs: Vec::new(),
            type_defs: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            params: Vec::new(),
            interface_impls: Vec::new(),
            member_refs: Vec::new(),
            constants: Vec::new(),
            custom_attributes: Vec::new(),
            standalone_sigs: Vec::new(),
            event_maps: Vec::new(),
            events: Vec::new(),
            property_maps: Vec::new(),
            properties: Vec::new(),
            method_semantics: Vec::new(),
            type_specs: Vec::new(),
            assembly_refs: Vec::new(),
            nested_classes: Vec::new(),
            generic_params: Vec::new(),
            generic_param_constraints: Vec::new(),
            method_bodies: Vec::new(),
            type_ref_cache: HashMap::new(),
            assembly_ref_cache: HashMap::new(),
            member_ref_cache: HashMap::new(),
            type_spec_cache: HashMap::new(),
            standalone_sig_cache: HashMap::new(),
        }
    }

    pub fn add_string(&mut self, s: &str) -> u32 {
        self.strings.add(s)
    }

    pub fn add_blob(&mut self, blob: &[u8]) -> u32 {
        self.blobs.add(blob)
    }

    fn scope_key(scope: &ResolutionScope) -> u32 {
        match scope {
            ResolutionScope::Module => 0,
            ResolutionScope::ModuleRef(r) => 0x10000000 | r,
            ResolutionScope::AssemblyRef(r) => 0x20000000 | r,
            ResolutionScope::TypeRef(r) => 0x30000000 | r,
        }
    }

    /// Add a TypeRef (deduped). Returns 1-based row.
    pub fn add_type_ref(&mut self, scope: ResolutionScope, namespace: &str, name: &str) -> u32 {
        let key = (
            Self::scope_key(&scope),
            namespace.to_string(),
            name.to_string(),
        );
        if let Some(row) = self.type_ref_cache.get(&key) {
            return *row;
        }
        let name_idx = self.strings.add(name);
        let ns_idx = self.strings.add(namespace);
        self.type_refs.push(TypeRefRow {
            scope,
            name: name_idx,
            namespace: ns_idx,
        });
        let row = self.type_refs.len() as u32;
        self.type_ref_cache.insert(key, row);
        row
    }

    /// Add an AssemblyRef (deduped by full identity: name, version, flags
    /// and public-key-or-token). Returns 1-based row.
    ///
    /// AssemblyRefs are NOT deduped by name alone: most assemblies carry
    /// two mscorlib rows — one with the strong-name token
    /// `b77a5c561934e089` (the core-library imports, e.g.
    /// `System.Object`/`System.Int32`, resolved through the embedded
    /// Il2CppDummyDll's own mscorlib reference) and one with an empty
    /// token (the metadata-constructed `System.*` references, e.g.
    /// `System.Attribute`/`System.Action`, whose scope is the generated
    /// module's token-less CoreLibrary). Callers must therefore pass the
    /// token they mean; an empty token is a distinct, real reference.
    pub fn add_assembly_ref(
        &mut self,
        name: &str,
        version: (u16, u16, u16, u16),
        flags: u32,
        public_key_or_token: &[u8],
    ) -> u32 {
        let key = (
            name.to_string(),
            version,
            flags,
            public_key_or_token.to_vec(),
        );
        if let Some(row) = self.assembly_ref_cache.get(&key) {
            return *row;
        }
        let pk_idx = self.blobs.add(public_key_or_token);
        let name_idx = self.strings.add(name);
        let culture_idx = self.strings.add("");
        self.assembly_refs.push(AssemblyRefRow {
            major: version.0,
            minor: version.1,
            build: version.2,
            revision: version.3,
            flags,
            public_key_or_token: pk_idx,
            name: name_idx,
            culture: culture_idx,
            hash_value: 0,
        });
        let row = self.assembly_refs.len() as u32;
        self.assembly_ref_cache.insert(key, row);
        row
    }

    /// Add a MemberRef (deduped). Returns 1-based row.
    pub fn add_member_ref(
        &mut self,
        class: MemberRefParent,
        name: &str,
        signature_blob: &[u8],
    ) -> u32 {
        let class_key: u64 = match class {
            MemberRefParent::TypeDef(r) => 0x02000000 | r as u64,
            MemberRefParent::TypeRef(r) => 0x01000000 | r as u64,
            MemberRefParent::ModuleRef(r) => 0x1A000000 | r as u64,
            MemberRefParent::MethodDef(r) => 0x06000000 | r as u64,
            MemberRefParent::TypeSpec(r) => 0x1B000000 | r as u64,
        };
        let sig_idx = self.blobs.add(signature_blob);
        let key = (class_key, name.to_string(), sig_idx);
        if let Some(row) = self.member_ref_cache.get(&key) {
            return *row;
        }
        let name_idx = self.strings.add(name);
        self.member_refs.push(MemberRefRow {
            class,
            name: name_idx,
            signature: sig_idx,
        });
        let row = self.member_refs.len() as u32;
        self.member_ref_cache.insert(key, row);
        row
    }

    /// Add a TypeSpec row for a signature blob (deduped). Returns 1-based row.
    pub fn add_type_spec(&mut self, signature_blob: &[u8]) -> u32 {
        if let Some(row) = self.type_spec_cache.get(signature_blob) {
            return *row;
        }
        let sig_idx = self.blobs.add(signature_blob);
        self.type_specs.push(TypeSpecRow { signature: sig_idx });
        let row = self.type_specs.len() as u32;
        self.type_spec_cache.insert(signature_blob.to_vec(), row);
        row
    }

    /// Encode a CliType into a signature blob (inline encoding).
    pub fn encode_type(&mut self, ty: &CliType, out: &mut Vec<u8>) {
        match ty {
            CliType::Void => out.push(0x01),
            CliType::Bool => out.push(0x02),
            CliType::Char => out.push(0x03),
            CliType::I1 => out.push(0x04),
            CliType::U1 => out.push(0x05),
            CliType::I2 => out.push(0x06),
            CliType::U2 => out.push(0x07),
            CliType::I4 => out.push(0x08),
            CliType::U4 => out.push(0x09),
            CliType::I8 => out.push(0x0a),
            CliType::U8 => out.push(0x0b),
            CliType::R4 => out.push(0x0c),
            CliType::R8 => out.push(0x0d),
            CliType::String => out.push(0x0e),
            CliType::IntPtr => out.push(0x18),
            CliType::UIntPtr => out.push(0x19),
            CliType::Object => out.push(0x1c),
            CliType::TypedReference => out.push(0x16),
            CliType::TypeDef(row, is_vt)
            | CliType::TypeRef(row, is_vt)
            | CliType::TypeSpec(row, is_vt) => {
                out.push(if *is_vt { 0x11 } else { 0x12 });
                let tor = match ty {
                    CliType::TypeDef(_, _) => TypeDefOrRef::TypeDef(*row),
                    CliType::TypeRef(_, _) => TypeDefOrRef::TypeRef(*row),
                    _ => TypeDefOrRef::TypeSpec(*row),
                };
                let coded = self.encode_typedef_or_ref(&tor);
                write_compressed_u32(out, coded);
            }
            CliType::Var(n) => {
                out.push(0x13);
                write_compressed_u32(out, *n);
            }
            CliType::MVar(n) => {
                out.push(0x1e);
                write_compressed_u32(out, *n);
            }
            CliType::Ptr(inner) => {
                out.push(0x0f);
                self.encode_type(inner, out);
            }
            CliType::ByRef(inner) => {
                out.push(0x10);
                self.encode_type(inner, out);
            }
            CliType::SzArray(inner) => {
                out.push(0x1d);
                self.encode_type(inner, out);
            }
            CliType::Array(inner, rank) => {
                out.push(0x14);
                self.encode_type(inner, out);
                write_compressed_u32(out, *rank);
                write_compressed_u32(out, 0); // sizes count
                write_compressed_u32(out, 0); // lo-bounds count
            }
            CliType::GenericInst {
                element,
                is_value_type,
                args,
            } => {
                out.push(0x15);
                out.push(if *is_value_type { 0x11 } else { 0x12 });
                let tor = match element.as_ref() {
                    CliType::TypeDef(r, _) => TypeDefOrRef::TypeDef(*r),
                    CliType::TypeRef(r, _) => TypeDefOrRef::TypeRef(*r),
                    CliType::TypeSpec(r, _) => TypeDefOrRef::TypeSpec(*r),
                    _ => TypeDefOrRef::TypeDef(0),
                };
                let coded = self.encode_typedef_or_ref(&tor);
                write_compressed_u32(out, coded);
                write_compressed_u32(out, args.len() as u32);
                for arg in args {
                    self.encode_type(arg, out);
                }
            }
        }
    }

    /// Encode a TypeDefOrRef as a coded index value (needs row counts).
    pub fn encode_typedef_or_ref(&self, tor: &TypeDefOrRef) -> u32 {
        match tor {
            TypeDefOrRef::TypeDef(r) => r << 2,
            TypeDefOrRef::TypeRef(r) => (r << 2) | 1,
            TypeDefOrRef::TypeSpec(r) => (r << 2) | 2,
        }
    }

    /// Resolve a corlib primitive CliType to a TypeRef (`System.<Name>` in
    /// mscorlib). Used for
    /// TypeDefOrRef slots (base types, interfaces, constraints, initobj,
    /// event types, Type constants): a bare `System.Object` base type must
    /// be a TypeRef, not a TypeSpec holding the `OBJECT` signature byte.
    /// (Signatures still encode primitives inline via `encode_type`.)
    pub fn corlib_type_ref(&mut self, name: &str) -> TypeDefOrRef {
        let asm = self.add_assembly_ref("mscorlib", (4, 0, 0, 0), 0, &MSCORLIB_PUBLIC_KEY_TOKEN);
        let row = self.add_type_ref(ResolutionScope::AssemblyRef(asm), "System", name);
        TypeDefOrRef::TypeRef(row)
    }

    /// Convert a CliType to a TypeDefOrRef, creating a TypeSpec row when needed.
    pub fn resolve_typedef_or_ref(&mut self, ty: &CliType) -> TypeDefOrRef {
        match ty {
            CliType::TypeDef(r, _) => TypeDefOrRef::TypeDef(*r),
            CliType::TypeRef(r, _) => TypeDefOrRef::TypeRef(*r),
            CliType::TypeSpec(r, _) => TypeDefOrRef::TypeSpec(*r),
            CliType::Void => self.corlib_type_ref("Void"),
            CliType::Bool => self.corlib_type_ref("Boolean"),
            CliType::Char => self.corlib_type_ref("Char"),
            CliType::I1 => self.corlib_type_ref("SByte"),
            CliType::U1 => self.corlib_type_ref("Byte"),
            CliType::I2 => self.corlib_type_ref("Int16"),
            CliType::U2 => self.corlib_type_ref("UInt16"),
            CliType::I4 => self.corlib_type_ref("Int32"),
            CliType::U4 => self.corlib_type_ref("UInt32"),
            CliType::I8 => self.corlib_type_ref("Int64"),
            CliType::U8 => self.corlib_type_ref("UInt64"),
            CliType::R4 => self.corlib_type_ref("Single"),
            CliType::R8 => self.corlib_type_ref("Double"),
            CliType::String => self.corlib_type_ref("String"),
            CliType::Object => self.corlib_type_ref("Object"),
            CliType::TypedReference => self.corlib_type_ref("TypedReference"),
            CliType::IntPtr => self.corlib_type_ref("IntPtr"),
            CliType::UIntPtr => self.corlib_type_ref("UIntPtr"),
            _ => {
                let mut blob = Vec::new();
                self.encode_type(ty, &mut blob);
                let row = self.add_type_spec(&blob);
                TypeDefOrRef::TypeSpec(row)
            }
        }
    }

    /// Build a custom-attribute blob: prolog + fixed args (none here) +
    /// named string-field arguments.
    pub fn custom_attribute_blob_string_fields(named: &[(&str, &str)]) -> Vec<u8> {
        let mut blob = vec![0x01, 0x00];
        blob.extend_from_slice(&(named.len() as u16).to_le_bytes());
        for (name, value) in named {
            blob.push(0x53); // FIELD
            blob.push(0x0e); // ELEMENT_TYPE_STRING
            write_ser_string(&mut blob, Some(name));
            write_ser_string(&mut blob, Some(value));
        }
        blob
    }

    /// Build an IL method body for a dummy method.
    /// - None local sig: tiny header.
    /// - Some local type: fat header with a StandAloneSig row.
    pub fn make_body(&mut self, kind: BodyKind) -> Option<MethodBody> {
        match kind {
            BodyKind::None => None,
            BodyKind::Empty => Some(MethodBody { bytes: vec![0x02] }), // tiny header, code size 0
            BodyKind::Void => Some(MethodBody {
                bytes: vec![0x06, 0x2a],
            }), // tiny, ret
            BodyKind::Null => Some(MethodBody {
                bytes: vec![0x0a, 0x14, 0x2a],
            }), // tiny, ldnull; ret
            BodyKind::ValueType(local_ty, initobj_token) => {
                // Local signature blob, deduped: many methods share the
                // same value-type local, so one StandAloneSig row is kept
                // per distinct locals signature.
                let mut sig = vec![0x07];
                write_compressed_u32(&mut sig, 1);
                self.encode_type(&local_ty, &mut sig);
                let sig_row = if let Some(row) = self.standalone_sig_cache.get(&sig) {
                    *row
                } else {
                    let sig_idx = self.blobs.add(&sig);
                    self.standalone_sigs
                        .push(StandAloneSigRow { signature: sig_idx });
                    let row = self.standalone_sigs.len() as u32;
                    self.standalone_sig_cache.insert(sig, row);
                    row
                };
                // Code: ldloca.s 0; initobj <token>; ldloc.0; ret
                let mut code = vec![0x12, 0x00, 0xfe, 0x15];
                code.extend_from_slice(&initobj_token.to_le_bytes());
                code.push(0x06);
                code.push(0x2a);
                let mut bytes = Vec::new();
                // Fat header, first WORD: Size (4 bits, in DWORDs) in the
                // HIGH nibble, Flags (12 bits) in the low bits. The header
                // is 3 DWORDs (12 bytes) and the only flag is FatFormat
                // (0x3), so the header word is 0x3003 (no InitLocals).
                // A reader that honours the Size field (e.g. the .NET
                // runtime) finds the code at the offset Size implies, so
                // the nibbles must not be swapped.
                bytes.extend_from_slice(&0x3003u16.to_le_bytes()); // Size=3, FatFormat
                bytes.extend_from_slice(&1u16.to_le_bytes()); // max stack
                bytes.extend_from_slice(&(code.len() as u32).to_le_bytes());
                bytes.extend_from_slice(&(0x11000000u32 | sig_row).to_le_bytes());
                bytes.extend_from_slice(&code);
                Some(MethodBody { bytes })
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum BodyKind {
    /// No body (abstract / P/Invoke / internal call / runtime).
    None,
    /// Empty body (delegate methods: a body is created but no IL is added).
    Empty,
    /// `ret` (void return).
    Void,
    /// `ldnull; ret` (reference-type return).
    Null,
    /// `ldloca.s 0; initobj <token>; ldloc.0; ret` (value-type return).
    ValueType(CliType, u32),
}

// Serialization

struct IndexSizes {
    string: usize,
    guid: usize,
    blob: usize,
    type_def: usize,
    field: usize,
    method_def: usize,
    param: usize,
    event: usize,
    property: usize,
    generic_param: usize,
    typedef_or_ref: usize,
    resolution_scope: usize,
    member_ref_parent: usize,
    has_constant: usize,
    has_custom_attribute: usize,
    custom_attribute_type: usize,
    has_semantics: usize,
    type_or_method_def: usize,
}

fn w_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn w_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn w_idx(out: &mut Vec<u8>, size: usize, v: u32) {
    if size == 2 {
        w_u16(out, v as u16);
    } else {
        w_u32(out, v);
    }
}

impl AssemblyWriter {
    fn compute_sizes(&self) -> IndexSizes {
        let counts = |n: usize| n;
        IndexSizes {
            string: if self.strings.buf.len() < 65536 { 2 } else { 4 },
            guid: 2,
            blob: if self.blobs.buf.len() < 65536 { 2 } else { 4 },
            type_def: simple_size(counts(self.type_defs.len())),
            field: simple_size(counts(self.fields.len())),
            method_def: simple_size(counts(self.methods.len())),
            param: simple_size(counts(self.params.len())),
            event: simple_size(counts(self.events.len())),
            property: simple_size(counts(self.properties.len())),
            generic_param: simple_size(counts(self.generic_params.len())),
            typedef_or_ref: coded_size(
                2,
                &[
                    self.type_defs.len(),
                    self.type_refs.len(),
                    self.type_specs.len(),
                ],
            ),
            resolution_scope: coded_size(
                2,
                &[1, 0, self.assembly_refs.len(), self.type_refs.len()],
            ),
            member_ref_parent: coded_size(
                3,
                &[
                    self.type_defs.len(),
                    self.type_refs.len(),
                    0,
                    self.methods.len(),
                    self.type_specs.len(),
                ],
            ),
            has_constant: coded_size(
                2,
                &[self.fields.len(), self.params.len(), self.properties.len()],
            ),
            has_custom_attribute: coded_size(
                5,
                &[
                    self.methods.len(),
                    self.fields.len(),
                    self.type_refs.len(),
                    self.type_defs.len(),
                    self.params.len(),
                    self.interface_impls.len(),
                    self.member_refs.len(),
                    1,
                    0,
                    self.properties.len(),
                    self.events.len(),
                    self.standalone_sigs.len(),
                    0,
                    self.type_specs.len(),
                    1,
                    self.assembly_refs.len(),
                    0,
                    0,
                    0,
                    self.generic_params.len(),
                    self.generic_param_constraints.len(),
                    0,
                ],
            ),
            custom_attribute_type: coded_size(
                3,
                &[0, 0, self.methods.len(), self.member_refs.len(), 0],
            ),
            has_semantics: coded_size(1, &[self.events.len(), self.properties.len()]),
            type_or_method_def: coded_size(1, &[self.type_defs.len(), self.methods.len()]),
        }
    }

    fn write_tables_stream(&self, sizes: &IndexSizes) -> Vec<u8> {
        let mut out = Vec::new();
        w_u32(&mut out, 0); // reserved
        out.push(2); // major version
        out.push(0); // minor version
        let mut heap_sizes: u8 = 0;
        if sizes.string == 4 {
            heap_sizes |= 0x01;
        }
        if sizes.guid == 4 {
            heap_sizes |= 0x02;
        }
        if sizes.blob == 4 {
            heap_sizes |= 0x04;
        }
        out.push(heap_sizes);
        out.push(1); // reserved
                     // valid bitmask
        let mut valid: u64 = 0;
        let sorted: u64 = 0;
        let present: [(u32, usize); 22] = [
            (TABLE_MODULE, 1),
            (TABLE_TYPEREF, self.type_refs.len()),
            (TABLE_TYPEDEF, self.type_defs.len()),
            (TABLE_FIELD, self.fields.len()),
            (TABLE_METHODDEF, self.methods.len()),
            (TABLE_PARAM, self.params.len()),
            (TABLE_INTERFACEIMPL, self.interface_impls.len()),
            (TABLE_MEMBERREF, self.member_refs.len()),
            (TABLE_CONSTANT, self.constants.len()),
            (TABLE_CUSTOMATTRIBUTE, self.custom_attributes.len()),
            (TABLE_STANDALONESIG, self.standalone_sigs.len()),
            (TABLE_EVENTMAP, self.event_maps.len()),
            (TABLE_EVENT, self.events.len()),
            (TABLE_PROPERTYMAP, self.property_maps.len()),
            (TABLE_PROPERTY, self.properties.len()),
            (TABLE_METHODSEMANTICS, self.method_semantics.len()),
            (TABLE_TYPESPEC, self.type_specs.len()),
            (TABLE_ASSEMBLY, 1),
            (TABLE_ASSEMBLYREF, self.assembly_refs.len()),
            (TABLE_NESTEDCLASS, self.nested_classes.len()),
            (TABLE_GENERICPARAM, self.generic_params.len()),
            (
                TABLE_GENERICPARAMCONSTRAINT,
                self.generic_param_constraints.len(),
            ),
        ];
        for (id, count) in present {
            if count > 0 {
                valid |= 1u64 << id;
            }
        }
        out.extend_from_slice(&valid.to_le_bytes());
        out.extend_from_slice(&sorted.to_le_bytes());
        for (_, count) in present {
            if count > 0 {
                w_u32(&mut out, count as u32);
            }
        }
        // Rows, in table-id order.
        // Module (always 1 row)
        w_u16(&mut out, 0); // Generation
        w_idx(&mut out, sizes.string, self.module_name_idx);
        w_idx(&mut out, sizes.guid, 0); // Mvid
        w_idx(&mut out, sizes.guid, 0); // EncId
        w_idx(&mut out, sizes.guid, 0); // EncBaseId
                                        // TypeRef
        for r in &self.type_refs {
            let (tag, rid) = match r.scope {
                // Module scope names the one Module row (row 1), so the
                // coded index is (1 << 2) | 0 = 4 (e.g. mscorlib's own
                // System.Enum TypeRef). A coded value of 0 would be a
                // null scope.
                ResolutionScope::Module => (0u32, 1u32),
                ResolutionScope::ModuleRef(x) => (1u32, x),
                ResolutionScope::AssemblyRef(x) => (2u32, x),
                ResolutionScope::TypeRef(x) => (3u32, x),
            };
            w_idx(&mut out, sizes.resolution_scope, (rid << 2) | tag);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(&mut out, sizes.string, r.namespace);
        }
        // TypeDef
        for r in &self.type_defs {
            w_u32(&mut out, r.flags);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(&mut out, sizes.string, r.namespace);
            match &r.extends {
                None => w_idx(&mut out, sizes.typedef_or_ref, 0),
                Some(tor) => w_idx(
                    &mut out,
                    sizes.typedef_or_ref,
                    (tor_rid(tor) << 2) | tor_tag(tor),
                ),
            }
            w_idx(&mut out, sizes.field, r.field_list);
            w_idx(&mut out, sizes.method_def, r.method_list);
        }
        // Field
        for r in &self.fields {
            w_u16(&mut out, r.flags);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(&mut out, sizes.blob, r.signature);
        }
        // MethodDef
        for r in &self.methods {
            w_u32(&mut out, r.rva);
            w_u16(&mut out, r.impl_flags);
            w_u16(&mut out, r.flags);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(&mut out, sizes.blob, r.signature);
            w_idx(&mut out, sizes.param, r.param_list);
        }
        // Param
        for r in &self.params {
            w_u16(&mut out, r.flags);
            w_u16(&mut out, r.sequence);
            w_idx(&mut out, sizes.string, r.name);
        }
        // InterfaceImpl
        for r in &self.interface_impls {
            w_idx(&mut out, sizes.type_def, r.class);
            w_idx(
                &mut out,
                sizes.typedef_or_ref,
                (tor_rid(&r.interface) << 2) | tor_tag(&r.interface),
            );
        }
        // MemberRef
        for r in &self.member_refs {
            let (tag, rid) = match r.class {
                MemberRefParent::TypeDef(x) => (0u32, x),
                MemberRefParent::TypeRef(x) => (1u32, x),
                MemberRefParent::ModuleRef(x) => (2u32, x),
                MemberRefParent::MethodDef(x) => (3u32, x),
                MemberRefParent::TypeSpec(x) => (4u32, x),
            };
            w_idx(&mut out, sizes.member_ref_parent, (rid << 3) | tag);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(&mut out, sizes.blob, r.signature);
        }
        // Constant
        for r in &self.constants {
            out.push(r.ty);
            out.push(0);
            let (tag, rid) = match r.parent {
                HasConstant::Field(x) => (0u32, x),
                HasConstant::Param(x) => (1u32, x),
                HasConstant::Property(x) => (2u32, x),
            };
            w_idx(&mut out, sizes.has_constant, (rid << 2) | tag);
            w_idx(&mut out, sizes.blob, r.value);
        }
        // CustomAttribute
        for r in &self.custom_attributes {
            let (tag, rid) = match r.parent {
                HasCustomAttribute::MethodDef(x) => (0u32, x),
                HasCustomAttribute::Field(x) => (1u32, x),
                HasCustomAttribute::TypeRef(x) => (2u32, x),
                HasCustomAttribute::TypeDef(x) => (3u32, x),
                HasCustomAttribute::Param(x) => (4u32, x),
                HasCustomAttribute::InterfaceImpl(x) => (5u32, x),
                HasCustomAttribute::MemberRef(x) => (6u32, x),
                HasCustomAttribute::Module => (7u32, 0u32),
                HasCustomAttribute::Property(x) => (9u32, x),
                HasCustomAttribute::Event(x) => (10u32, x),
                HasCustomAttribute::StandAloneSig(x) => (11u32, x),
                HasCustomAttribute::ModuleRef(x) => (12u32, x),
                HasCustomAttribute::TypeSpec(x) => (13u32, x),
                HasCustomAttribute::Assembly => (14u32, 0u32),
                HasCustomAttribute::AssemblyRef(x) => (15u32, x),
                HasCustomAttribute::GenericParam(x) => (19u32, x),
                HasCustomAttribute::GenericParamConstraint(x) => (20u32, x),
                HasCustomAttribute::MethodSpec(x) => (21u32, x),
            };
            w_idx(&mut out, sizes.has_custom_attribute, (rid << 5) | tag);
            let (tag, rid) = match r.ty {
                CustomAttributeType::MethodDef(x) => (2u32, x),
                CustomAttributeType::MemberRef(x) => (3u32, x),
            };
            w_idx(&mut out, sizes.custom_attribute_type, (rid << 3) | tag);
            w_idx(&mut out, sizes.blob, r.value);
        }
        // StandAloneSig
        for r in &self.standalone_sigs {
            w_idx(&mut out, sizes.blob, r.signature);
        }
        // EventMap
        for r in &self.event_maps {
            w_idx(&mut out, sizes.type_def, r.ty);
            w_idx(&mut out, sizes.event, r.event_list);
        }
        // Event
        for r in &self.events {
            w_u16(&mut out, r.flags);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(
                &mut out,
                sizes.typedef_or_ref,
                (tor_rid(&r.event_type) << 2) | tor_tag(&r.event_type),
            );
        }
        // PropertyMap
        for r in &self.property_maps {
            w_idx(&mut out, sizes.type_def, r.ty);
            w_idx(&mut out, sizes.property, r.property_list);
        }
        // Property
        for r in &self.properties {
            w_u16(&mut out, r.flags);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(&mut out, sizes.blob, r.ty);
        }
        // MethodSemantics
        for r in &self.method_semantics {
            w_u16(&mut out, r.semantics);
            w_idx(&mut out, sizes.method_def, r.method);
            let (tag, rid) = match r.association {
                HasSemantics::Event(x) => (0u32, x),
                HasSemantics::Property(x) => (1u32, x),
            };
            w_idx(&mut out, sizes.has_semantics, (rid << 1) | tag);
        }
        // TypeSpec
        for r in &self.type_specs {
            w_idx(&mut out, sizes.blob, r.signature);
        }
        // Assembly (always 1 row)
        // HashAlgId: 0 (AssemblyHashAlgorithm.None) when the assembly
        // has no public key.
        w_u32(&mut out, 0);
        w_u16(&mut out, self.assembly_version.0);
        w_u16(&mut out, self.assembly_version.1);
        w_u16(&mut out, self.assembly_version.2);
        w_u16(&mut out, self.assembly_version.3);
        w_u32(&mut out, 0); // Flags
        w_idx(&mut out, sizes.blob, 0); // PublicKey (empty)
        w_idx(&mut out, sizes.string, self.assembly_name_idx);
        w_idx(&mut out, sizes.string, 0); // Culture
                                          // AssemblyRef
        for r in &self.assembly_refs {
            w_u16(&mut out, r.major);
            w_u16(&mut out, r.minor);
            w_u16(&mut out, r.build);
            w_u16(&mut out, r.revision);
            w_u32(&mut out, r.flags);
            w_idx(&mut out, sizes.blob, r.public_key_or_token);
            w_idx(&mut out, sizes.string, r.name);
            w_idx(&mut out, sizes.string, r.culture);
            w_idx(&mut out, sizes.blob, r.hash_value);
        }
        // NestedClass
        for r in &self.nested_classes {
            w_idx(&mut out, sizes.type_def, r.nested);
            w_idx(&mut out, sizes.type_def, r.enclosing);
        }
        // GenericParam
        for r in &self.generic_params {
            w_u16(&mut out, r.number);
            w_u16(&mut out, r.flags);
            let (tag, rid) = match r.owner {
                TypeOrMethodDef::TypeDef(x) => (0u32, x),
                TypeOrMethodDef::MethodDef(x) => (1u32, x),
            };
            w_idx(&mut out, sizes.type_or_method_def, (rid << 1) | tag);
            w_idx(&mut out, sizes.string, r.name);
        }
        // GenericParamConstraint
        for r in &self.generic_param_constraints {
            w_idx(&mut out, sizes.generic_param, r.owner);
            w_idx(
                &mut out,
                sizes.typedef_or_ref,
                (tor_rid(&r.constraint) << 2) | tor_tag(&r.constraint),
            );
        }
        out
    }

    /// Serialize the whole assembly to a PE32 file.
    pub fn write_pe(&mut self) -> Vec<u8> {
        let sizes = self.compute_sizes();
        // Lay out method bodies first: their RVAs are needed for MethodDef rows.
        // Metadata size is independent of RVAs, so compute the tables stream
        // once with placeholder RVAs to measure it.
        let tables_placeholder = self.write_tables_stream(&sizes);
        let metadata_size =
            metadata_root_size(&tables_placeholder, &self.strings.buf, &self.blobs.buf);
        // .text layout: CLI header (72), then method bodies, then the
        // metadata root/streams. Identical bodies share one RVA (deduped
        // by content: e.g. all 1418 `ret` bodies in Assembly-CSharp point
        // at a single `06 2a`). Fat bodies are 4-byte aligned, tiny
        // bodies are packed with no padding.
        let mut text_offset = 72usize;
        let mut rvas: Vec<u32> = vec![0; self.methods.len()];
        let mut body_blobs: Vec<(u32, Vec<u8>)> = Vec::new(); // (offset in .text, bytes)
        let mut seen_bodies: HashMap<Vec<u8>, u32> = HashMap::new();
        for (i, body) in self.method_bodies.iter().enumerate() {
            if let Some(b) = body {
                if let Some(rva) = seen_bodies.get(&b.bytes) {
                    rvas[i] = *rva;
                    continue;
                }
                let is_fat = b.bytes[0] & 0x3 == 0x3;
                if is_fat {
                    text_offset = align_up(text_offset, 4);
                }
                let rva = 0x2000 + text_offset as u32;
                seen_bodies.insert(b.bytes.clone(), rva);
                rvas[i] = rva;
                body_blobs.push((text_offset as u32, b.bytes.clone()));
                text_offset += b.bytes.len();
            }
        }
        for (i, rva) in rvas.iter().enumerate() {
            self.methods[i].rva = *rva;
        }
        let tables = self.write_tables_stream(&sizes);
        debug_assert_eq!(tables.len(), tables_placeholder.len());
        let metadata = build_metadata_root(&tables, &self.strings.buf, &self.blobs.buf);
        debug_assert_eq!(metadata.len(), metadata_size);
        let metadata_offset = align_up(text_offset, 4);
        let metadata_rva: u32 = 0x2000 + metadata_offset as u32;

        let text_size = metadata_offset + metadata.len();
        let text_raw_size = align_up(text_size, 0x200);
        let mut text = vec![0u8; text_raw_size];
        // CLI header at offset 0.
        let mut cli = [0u8; 72];
        cli[0..4].copy_from_slice(&72u32.to_le_bytes()); // cb
        cli[4..6].copy_from_slice(&2u16.to_le_bytes()); // MajorRuntimeVersion
        cli[6..8].copy_from_slice(&5u16.to_le_bytes()); // MinorRuntimeVersion
        cli[8..12].copy_from_slice(&metadata_rva.to_le_bytes());
        cli[12..16].copy_from_slice(&(metadata.len() as u32).to_le_bytes());
        cli[16..20].copy_from_slice(&1u32.to_le_bytes()); // Flags: ILONLY
        text[0..72].copy_from_slice(&cli);
        for (off, bytes) in body_blobs {
            text[off as usize..off as usize + bytes.len()].copy_from_slice(&bytes);
        }
        text[metadata_offset..metadata_offset + metadata.len()].copy_from_slice(&metadata);

        // PE headers.
        let size_of_image = 0x2000 + align_up(text_size, 0x2000);
        let mut file = vec![0u8; 0x200 + text_raw_size];
        file[0] = b'M';
        file[1] = b'Z';
        file[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        // PE signature + COFF header at 0x80.
        let mut p = 0x80usize;
        file[p..p + 4].copy_from_slice(b"PE\0\0");
        p += 4;
        file[p..p + 2].copy_from_slice(&0x014cu16.to_le_bytes()); // Machine i386
        p += 2;
        file[p..p + 2].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
        p += 2;
        file[p..p + 4].copy_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
        p += 4;
        file[p..p + 4].copy_from_slice(&0u32.to_le_bytes()); // PointerToSymbolTable
        p += 4;
        file[p..p + 4].copy_from_slice(&0u32.to_le_bytes()); // NumberOfSymbols
        p += 4;
        file[p..p + 2].copy_from_slice(&224u16.to_le_bytes()); // SizeOfOptionalHeader
        p += 2;
        file[p..p + 2].copy_from_slice(&0x0102u16.to_le_bytes()); // Characteristics
        p += 2;
        // Optional header (PE32), 224 bytes.
        let opt = p;
        file[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // Magic PE32
        file[opt + 4..opt + 8].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // SizeOfCode
        file[opt + 16..opt + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // BaseOfCode
        file[opt + 20..opt + 24].copy_from_slice(&0x4000u32.to_le_bytes()); // BaseOfData
        file[opt + 28..opt + 32].copy_from_slice(&0x400000u32.to_le_bytes()); // ImageBase
        file[opt + 32..opt + 36].copy_from_slice(&0x2000u32.to_le_bytes()); // SectionAlignment
        file[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        file[opt + 40..opt + 44].copy_from_slice(&4u32.to_le_bytes()); // MajorOperatingSystemVersion
        file[opt + 48..opt + 52].copy_from_slice(&4u32.to_le_bytes()); // MajorSubsystemVersion
        file[opt + 56..opt + 60].copy_from_slice(&(size_of_image as u32).to_le_bytes()); // SizeOfImage
        file[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        file[opt + 68..opt + 72].copy_from_slice(&3u32.to_le_bytes()); // Subsystem (CUI)
        file[opt + 70..opt + 72].copy_from_slice(&0x8140u16.to_le_bytes()); // DllCharacteristics
        file[opt + 72..opt + 76].copy_from_slice(&0x100000u32.to_le_bytes()); // SizeOfStackReserve
        file[opt + 76..opt + 80].copy_from_slice(&0x1000u32.to_le_bytes()); // SizeOfStackCommit
        file[opt + 80..opt + 84].copy_from_slice(&0x100000u32.to_le_bytes()); // SizeOfHeapReserve
        file[opt + 84..opt + 88].copy_from_slice(&0x1000u32.to_le_bytes()); // SizeOfHeapCommit
        file[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
                                                                        // DataDirectory[14] (COM descriptor) at opt+96+14*8.
        let dd = opt + 96 + 14 * 8;
        file[dd..dd + 4].copy_from_slice(&0x2000u32.to_le_bytes()); // CLI header RVA
        file[dd + 4..dd + 8].copy_from_slice(&72u32.to_le_bytes()); // CLI header size
                                                                    // Section header at opt+224.
        let sec = opt + 224;
        file[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        file[sec + 8..sec + 12].copy_from_slice(&(text_size as u32).to_le_bytes()); // VirtualSize
        file[sec + 12..sec + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualAddress
        file[sec + 16..sec + 20].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // SizeOfRawData
        file[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        file[sec + 36..sec + 40].copy_from_slice(&0x60000020u32.to_le_bytes()); // Characteristics
                                                                                // .text content.
        file[0x200..0x200 + text_raw_size].copy_from_slice(&text);
        file
    }
}

fn tor_tag(tor: &TypeDefOrRef) -> u32 {
    match tor {
        TypeDefOrRef::TypeDef(_) => 0,
        TypeDefOrRef::TypeRef(_) => 1,
        TypeDefOrRef::TypeSpec(_) => 2,
    }
}

fn tor_rid(tor: &TypeDefOrRef) -> u32 {
    match tor {
        TypeDefOrRef::TypeDef(r) | TypeDefOrRef::TypeRef(r) | TypeDefOrRef::TypeSpec(r) => *r,
    }
}

fn align_up(v: usize, align: usize) -> usize {
    v.div_ceil(align) * align
}

fn stream_header_size(name: &str) -> usize {
    // offset(4) + size(4) + name null-terminated padded to 4
    8 + align_up(name.len() + 1, 4)
}

fn metadata_root_size(tables: &[u8], strings: &[u8], blobs: &[u8]) -> usize {
    // Root header: sig(4) + major(2) + minor(2) + reserved(4) + version len(4)
    // + version string (12) + flags(2) + streams(2) = 32
    let mut size = 32usize;
    size += stream_header_size("#~");
    size += stream_header_size("#Strings");
    size += stream_header_size("#US");
    size += stream_header_size("#GUID");
    size += stream_header_size("#Blob");
    // Stream data, each 4-aligned.
    size += align_up(tables.len(), 4);
    size += align_up(strings.len(), 4);
    size += align_up(1, 4); // #US: one zero byte
    size += align_up(0, 4); // #GUID: empty
    size += align_up(blobs.len(), 4);
    size
}

fn build_metadata_root(tables: &[u8], strings: &[u8], blobs: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x424a5342u32.to_le_bytes()); // "BSJB"
    out.extend_from_slice(&1u16.to_le_bytes()); // MajorVersion
    out.extend_from_slice(&1u16.to_le_bytes()); // MinorVersion
    out.extend_from_slice(&0u32.to_le_bytes()); // Reserved
                                                // ECMA-335 II.24.2.1: the version string's LENGTH FIELD includes the
                                                // NUL padding to a 4-byte boundary. "v4.0.30319" is 10 chars, so the
                                                // stored string is 12 bytes (10 chars + 2 NULs) and the length field
                                                // must read 12. A reader takes exactly `length` bytes and then the
                                                // flags/stream-count fields with no further alignment, so writing 11
                                                // here (string + 1 NUL) and padding afterwards shifts every stream
                                                // header by one byte, and the reader then reads a garbage stream
                                                // count (0x0500) and stream offsets/sizes.
    let version = b"v4.0.30319\0\0";
    debug_assert_eq!(version.len() % 4, 0);
    out.extend_from_slice(&(version.len() as u32).to_le_bytes());
    out.extend_from_slice(version);
    out.extend_from_slice(&0u16.to_le_bytes()); // Flags
    out.extend_from_slice(&5u16.to_le_bytes()); // Streams
                                                // Stream headers: offsets are relative to the start of the metadata root.
    let headers_size = stream_header_size("#~")
        + stream_header_size("#Strings")
        + stream_header_size("#US")
        + stream_header_size("#GUID")
        + stream_header_size("#Blob");
    let data_start = 32 + headers_size;
    let mut offset = data_start;
    let write_header = |out: &mut Vec<u8>, name: &str, size: u32, off: &mut usize| {
        out.extend_from_slice(&(*off as u32).to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        *off += align_up(size as usize, 4);
    };
    write_header(&mut out, "#~", tables.len() as u32, &mut offset);
    write_header(&mut out, "#Strings", strings.len() as u32, &mut offset);
    write_header(&mut out, "#US", 1, &mut offset);
    write_header(&mut out, "#GUID", 0, &mut offset);
    write_header(&mut out, "#Blob", blobs.len() as u32, &mut offset);
    // Stream data.
    let pad_to_4 = |out: &mut Vec<u8>| {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    };
    out.extend_from_slice(tables);
    pad_to_4(&mut out);
    out.extend_from_slice(strings);
    pad_to_4(&mut out);
    out.push(0);
    pad_to_4(&mut out);
    // #GUID empty.
    out.extend_from_slice(blobs);
    pad_to_4(&mut out);
    out
}
