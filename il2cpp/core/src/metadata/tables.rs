//! Versioned metadata record types.

use crate::cursor::{in_version, Cursor};
use anyhow::Result;

pub const INDEX_KIND_COUNT: usize = 18;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum IndexKind {
    Type = 0,
    GenericParameter = 1,
    GenericContainer = 2,
    TypeDefinition = 3,
    Parameter = 4,
    Interfaces = 5,
    Event = 6,
    Property = 7,
    NestedType = 8,
    Field = 9,
    DefaultValueData = 10,
    Method = 11,
    GenericInst = 12,
    GenericMethod = 13,
    MethodPointerTable = 14,
    InvokerTable = 15,
    AdjustorThunk = 16,
}

pub type IndexSizes = [usize; INDEX_KIND_COUNT];

pub fn default_index_sizes() -> IndexSizes {
    [4; INDEX_KIND_COUNT]
}

fn idx(c: &Cursor, sizes: &IndexSizes, kind: IndexKind) -> Result<i32> {
    c.read_index(sizes[kind as usize])
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppAssemblyNameDefinition {
    pub name_index: u32,
    pub culture_index: u32,
    pub hash_value_index: i32,
    pub public_key_index: u32,
    pub hash_alg: u32,
    pub hash_len: i32,
    pub flags: u32,
    pub major: i32,
    pub minor: i32,
    pub build: i32,
    pub revision: i32,
    pub public_key_token: [u8; 8],
}

pub fn read_assembly_name(c: &Cursor, v: f64) -> Result<Il2CppAssemblyNameDefinition> {
    let mut a = Il2CppAssemblyNameDefinition {
        name_index: c.read_u32()?,
        culture_index: c.read_u32()?,
        ..Default::default()
    };
    if in_version(v, 0.0, 24.3) {
        a.hash_value_index = c.read_i32()?;
    }
    a.public_key_index = c.read_u32()?;
    a.hash_alg = c.read_u32()?;
    a.hash_len = c.read_i32()?;
    a.flags = c.read_u32()?;
    a.major = c.read_i32()?;
    a.minor = c.read_i32()?;
    a.build = c.read_i32()?;
    a.revision = c.read_i32()?;
    a.public_key_token = c.read_bytes(8)?.try_into().unwrap();
    Ok(a)
}
pub fn size_assembly_name(v: f64) -> usize {
    let mut s = 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 8; // name,culture,pubkey,hash_alg,hash_len,flags,major,minor,build,revision,token
    if in_version(v, 0.0, 24.3) {
        s += 4;
    }
    s
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppAssemblyDefinition {
    pub image_index: i32,
    pub token: u32,
    pub module_token: u32,
    pub custom_attribute_index: i32,
    pub referenced_assembly_start: i32,
    pub referenced_assembly_count: i32,
    pub aname: Il2CppAssemblyNameDefinition,
}

pub fn read_assembly_def(c: &Cursor, v: f64, _s: &IndexSizes) -> Result<Il2CppAssemblyDefinition> {
    let mut a = Il2CppAssemblyDefinition {
        image_index: c.read_i32()?,
        ..Default::default()
    };
    if in_version(v, 24.1, f64::MAX) {
        a.token = c.read_u32()?;
    }
    if in_version(v, 38.0, f64::MAX) {
        a.module_token = c.read_u32()?;
    }
    if in_version(v, 0.0, 24.0) {
        a.custom_attribute_index = c.read_i32()?;
    }
    if in_version(v, 20.0, f64::MAX) {
        a.referenced_assembly_start = c.read_i32()?;
        a.referenced_assembly_count = c.read_i32()?;
    }
    a.aname = read_assembly_name(c, v)?;
    Ok(a)
}
pub fn size_assembly_def(v: f64) -> usize {
    let mut s = 4 + size_assembly_name(v);
    if in_version(v, 24.1, f64::MAX) {
        s += 4;
    }
    if in_version(v, 38.0, f64::MAX) {
        s += 4;
    }
    if in_version(v, 0.0, 24.0) {
        s += 4;
    }
    if in_version(v, 20.0, f64::MAX) {
        s += 8;
    }
    s
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppImageDefinition {
    pub name_index: u32,
    pub assembly_index: i32,
    pub type_start: i32,
    pub type_count: u32,
    pub exported_type_start: i32,
    pub exported_type_count: u32,
    pub entry_point_index: i32,
    pub token: u32,
    pub custom_attribute_start: i32,
    pub custom_attribute_count: u32,
    pub invoker_indices_start: u32,
    pub rgctx_ranges_start: u32,
    pub rgctx_ranges_count: u32,
    pub static_constructor_start: i32,
    pub static_constructor_count: u32,
    pub field_start: i32,
    pub property_start: i32,
    pub event_start: i32,
    pub method_start: i32,
}

pub fn read_image_def(c: &Cursor, v: f64, s: &IndexSizes) -> Result<Il2CppImageDefinition> {
    let mut a = Il2CppImageDefinition {
        name_index: c.read_u32()?,
        assembly_index: c.read_i32()?,
        type_start: idx(c, s, IndexKind::TypeDefinition)?,
        type_count: c.read_u32()?,
        ..Default::default()
    };
    if in_version(v, 24.0, f64::MAX) {
        a.exported_type_start = idx(c, s, IndexKind::TypeDefinition)?;
        a.exported_type_count = c.read_u32()?;
    }
    a.entry_point_index = idx(c, s, IndexKind::Method)?;
    if in_version(v, 19.0, f64::MAX) {
        a.token = c.read_u32()?;
    }
    if in_version(v, 24.1, f64::MAX) {
        a.custom_attribute_start = c.read_i32()?;
        a.custom_attribute_count = c.read_u32()?;
    }
    if in_version(v, 108.0, f64::MAX) {
        a.invoker_indices_start = c.read_u32()?;
        a.rgctx_ranges_start = c.read_u32()?;
        a.rgctx_ranges_count = c.read_u32()?;
        a.static_constructor_start = idx(c, s, IndexKind::TypeDefinition)?;
        a.static_constructor_count = c.read_u32()?;
    }
    if in_version(v, 110.0, f64::MAX) {
        a.field_start = c.read_i32()?;
        a.property_start = c.read_i32()?;
        a.event_start = c.read_i32()?;
        a.method_start = idx(c, s, IndexKind::Method)?;
    }
    Ok(a)
}
pub fn size_image_def(v: f64, s: &IndexSizes) -> usize {
    let mut n = 4 + 4 + s[IndexKind::TypeDefinition as usize] + 4;
    if in_version(v, 24.0, f64::MAX) {
        n += s[IndexKind::TypeDefinition as usize] + 4;
    }
    n += s[IndexKind::Method as usize];
    if in_version(v, 19.0, f64::MAX) {
        n += 4;
    }
    if in_version(v, 24.1, f64::MAX) {
        n += 8;
    }
    if in_version(v, 108.0, f64::MAX) {
        n += 12 + s[IndexKind::TypeDefinition as usize] + 4;
    }
    if in_version(v, 110.0, f64::MAX) {
        n += 12 + s[IndexKind::Method as usize];
    }
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppTypeDefinition {
    pub name_index: u32,
    pub namespace_index: u32,
    pub custom_attribute_index: i32,
    pub byval_type_index: i32,
    pub byref_type_index: i32,
    pub declaring_type_index: i32,
    pub parent_index: i32,
    pub element_type_index: i32,
    pub rgctx_start_index: i32,
    pub rgctx_count: i32,
    pub generic_container_index: i32,
    pub delegate_wrapper_from_managed_to_native_index: i32,
    pub marshaling_functions_index: i32,
    pub ccw_function_index: i32,
    pub guid_index: i32,
    pub flags: u32,
    pub field_start: i32,
    pub method_start: i32,
    pub event_start: i32,
    pub property_start: i32,
    pub nested_types_start: i32,
    pub interfaces_start: i32,
    pub vtable_start: i32,
    pub interface_offsets_start: i32,
    pub method_count: u16,
    pub property_count: u16,
    pub field_count: u16,
    pub event_count: u16,
    pub nested_type_count: u16,
    pub vtable_count: u16,
    pub interfaces_count: u16,
    pub interface_offsets_count: u16,
    pub bitfield: u32,
    pub token: u32,
}

impl Il2CppTypeDefinition {
    pub fn is_value_type(&self) -> bool {
        self.bitfield & 0x1 == 1
    }
    pub fn is_enum(&self) -> bool {
        (self.bitfield >> 1) & 0x1 == 1
    }
    pub fn has_generated_methods(&self) -> bool {
        (self.bitfield >> 19) & 0x1 == 1
    }
    /// GetEnumElementTypeIndex: elementTypeIndex field exists only for v<=31;
    /// otherwise parentIndex is used.
    pub fn get_enum_element_type_index(&self, version: f64) -> i32 {
        if in_version(version, 0.0, 31.0) {
            self.element_type_index
        } else {
            self.parent_index
        }
    }
}

pub fn read_type_def(c: &Cursor, v: f64, s: &IndexSizes) -> Result<Il2CppTypeDefinition> {
    let mut a = Il2CppTypeDefinition {
        name_index: c.read_u32()?,
        namespace_index: c.read_u32()?,
        ..Default::default()
    };
    if in_version(v, 0.0, 24.0) {
        a.custom_attribute_index = c.read_i32()?;
    }
    a.byval_type_index = idx(c, s, IndexKind::Type)?;
    if in_version(v, 0.0, 24.5) {
        a.byref_type_index = c.read_i32()?;
    }
    a.declaring_type_index = idx(c, s, IndexKind::Type)?;
    a.parent_index = idx(c, s, IndexKind::Type)?;
    if in_version(v, 0.0, 31.0) {
        a.element_type_index = c.read_i32()?;
    }
    if in_version(v, 0.0, 24.1) {
        a.rgctx_start_index = c.read_i32()?;
        a.rgctx_count = c.read_i32()?;
    }
    a.generic_container_index = idx(c, s, IndexKind::GenericContainer)?;
    if in_version(v, 0.0, 22.0) {
        a.delegate_wrapper_from_managed_to_native_index = c.read_i32()?;
        a.marshaling_functions_index = c.read_i32()?;
    }
    if in_version(v, 21.0, 22.0) {
        a.ccw_function_index = c.read_i32()?;
        a.guid_index = c.read_i32()?;
    }
    a.flags = c.read_u32()?;
    a.field_start = idx(c, s, IndexKind::Field)?;
    a.method_start = idx(c, s, IndexKind::Method)?;
    a.event_start = idx(c, s, IndexKind::Event)?;
    a.property_start = idx(c, s, IndexKind::Property)?;
    a.nested_types_start = idx(c, s, IndexKind::NestedType)?;
    a.interfaces_start = idx(c, s, IndexKind::Interfaces)?;
    a.vtable_start = c.read_i32()?;
    a.interface_offsets_start = idx(c, s, IndexKind::Interfaces)?;
    a.method_count = c.read_u16()?;
    a.property_count = c.read_u16()?;
    a.field_count = c.read_u16()?;
    a.event_count = c.read_u16()?;
    a.nested_type_count = c.read_u16()?;
    a.vtable_count = c.read_u16()?;
    a.interfaces_count = c.read_u16()?;
    a.interface_offsets_count = c.read_u16()?;
    a.bitfield = c.read_u32()?;
    if in_version(v, 19.0, 108.0) {
        a.token = c.read_u32()?;
    }
    Ok(a)
}

pub fn size_type_def(v: f64, s: &IndexSizes) -> usize {
    let mut n = 4 + 4;
    if in_version(v, 0.0, 24.0) {
        n += 4;
    }
    n += s[IndexKind::Type as usize];
    if in_version(v, 0.0, 24.5) {
        n += 4;
    }
    n += s[IndexKind::Type as usize] * 2;
    if in_version(v, 0.0, 31.0) {
        n += 4;
    }
    if in_version(v, 0.0, 24.1) {
        n += 8;
    }
    n += s[IndexKind::GenericContainer as usize];
    if in_version(v, 0.0, 22.0) {
        n += 8;
    }
    if in_version(v, 21.0, 22.0) {
        n += 8;
    }
    n += 4; // flags
    n += s[IndexKind::Field as usize]
        + s[IndexKind::Method as usize]
        + s[IndexKind::Event as usize]
        + s[IndexKind::Property as usize]
        + s[IndexKind::NestedType as usize]
        + s[IndexKind::Interfaces as usize];
    n += 4; // vtableStart
    n += s[IndexKind::Interfaces as usize];
    n += 16; // 8 x u16
    n += 4; // bitfield
    if in_version(v, 19.0, 108.0) {
        n += 4;
    }
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMethodDefinition {
    pub name_index: u32,
    pub declaring_type: i32,
    pub return_type: i32,
    pub return_parameter_token: i32,
    pub parameter_start: i32,
    pub custom_attribute_index: i32,
    pub generic_container_index: i32,
    /// Extra i32 found in some metadata files (observed: version 31,
    /// 40-byte `Il2CppMethodDefinition` instead of the usual 36). It sits
    /// between `generic_container_index` and `token`. It is -1 for most
    /// methods and holds small non-negative values only for concrete,
    /// non-generic methods of the first image (the game's own assembly);
    /// its exact meaning is unknown (likely written by a protector that
    /// post-processed the metadata) and no output uses it. It is only
    /// read when `Metadata` detects the wider stride; otherwise -1.
    pub extra_method_index: i32,
    pub method_index: i32,
    pub invoker_index: i32,
    pub delegate_wrapper_index: i32,
    pub rgctx_start_index: i32,
    pub rgctx_count: i32,
    pub token: u32,
    pub flags: u16,
    pub iflags: u16,
    pub slot: u16,
    pub parameter_count: u16,
    pub method_sig_offset: i32,
}

pub fn read_method_def(
    c: &Cursor,
    v: f64,
    s: &IndexSizes,
    extra_field: bool,
) -> Result<Il2CppMethodDefinition> {
    let mut a = Il2CppMethodDefinition {
        name_index: c.read_u32()?,
        declaring_type: idx(c, s, IndexKind::TypeDefinition)?,
        ..Default::default()
    };
    if in_version(v, 0.0, 110.0) {
        a.return_type = idx(c, s, IndexKind::Type)?;
    }
    if in_version(v, 31.0, 110.0) {
        a.return_parameter_token = c.read_i32()?;
    }
    a.parameter_start = idx(c, s, IndexKind::Parameter)?;
    if in_version(v, 0.0, 24.0) {
        a.custom_attribute_index = c.read_i32()?;
    }
    a.generic_container_index = idx(c, s, IndexKind::GenericContainer)?;
    if in_version(v, 0.0, 24.1) {
        a.method_index = c.read_i32()?;
        a.invoker_index = c.read_i32()?;
        a.delegate_wrapper_index = c.read_i32()?;
        a.rgctx_start_index = c.read_i32()?;
        a.rgctx_count = c.read_i32()?;
    }
    if extra_field {
        a.extra_method_index = c.read_i32()?;
    }
    if in_version(v, 0.0, 108.0) {
        a.token = c.read_u32()?;
    }
    a.flags = c.read_u16()?;
    a.iflags = c.read_u16()?;
    a.slot = c.read_u16()?;
    if in_version(v, 0.0, 110.0) {
        a.parameter_count = c.read_u16()?;
    }
    if in_version(v, 111.0, f64::MAX) {
        a.method_sig_offset = c.read_i32()?;
    }
    Ok(a)
}
pub fn size_method_def(v: f64, s: &IndexSizes, extra_field: bool) -> usize {
    let mut n = 4 + s[IndexKind::TypeDefinition as usize];
    if in_version(v, 0.0, 110.0) {
        n += s[IndexKind::Type as usize];
    }
    if in_version(v, 31.0, 110.0) {
        n += 4;
    }
    n += s[IndexKind::Parameter as usize];
    if in_version(v, 0.0, 24.0) {
        n += 4;
    }
    n += s[IndexKind::GenericContainer as usize];
    if in_version(v, 0.0, 24.1) {
        n += 20;
    }
    if extra_field {
        n += 4;
    }
    if in_version(v, 0.0, 108.0) {
        n += 4;
    }
    n += 6;
    if in_version(v, 0.0, 110.0) {
        n += 2;
    }
    if in_version(v, 111.0, f64::MAX) {
        n += 4;
    }
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppParameterDefinition {
    pub name_index: u32,
    pub token: u32,
    pub custom_attribute_index: i32,
    pub type_index: i32,
}

pub fn read_parameter_def(c: &Cursor, v: f64, s: &IndexSizes) -> Result<Il2CppParameterDefinition> {
    let mut a = Il2CppParameterDefinition {
        name_index: c.read_u32()?,
        ..Default::default()
    };
    if in_version(v, 0.0, 110.0) {
        a.token = c.read_u32()?;
    }
    if in_version(v, 0.0, 24.0) {
        a.custom_attribute_index = c.read_i32()?;
    }
    if in_version(v, 0.0, 110.0) {
        a.type_index = idx(c, s, IndexKind::Type)?;
    }
    Ok(a)
}
pub fn size_parameter_def(v: f64, s: &IndexSizes) -> usize {
    let mut n = 4;
    if in_version(v, 0.0, 110.0) {
        n += 4 + s[IndexKind::Type as usize];
    }
    if in_version(v, 0.0, 24.0) {
        n += 4;
    }
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppFieldDefinition {
    pub name_index: u32,
    pub type_index: i32,
    pub custom_attribute_index: i32,
    pub token: u32,
}

pub fn read_field_def(c: &Cursor, v: f64, s: &IndexSizes) -> Result<Il2CppFieldDefinition> {
    let mut a = Il2CppFieldDefinition {
        name_index: c.read_u32()?,
        type_index: idx(c, s, IndexKind::Type)?,
        ..Default::default()
    };
    if in_version(v, 0.0, 24.0) {
        a.custom_attribute_index = c.read_i32()?;
    }
    if in_version(v, 19.0, 108.0) {
        a.token = c.read_u32()?;
    }
    Ok(a)
}
pub fn size_field_def(v: f64, s: &IndexSizes) -> usize {
    let mut n = 4 + s[IndexKind::Type as usize];
    if in_version(v, 0.0, 24.0) {
        n += 4;
    }
    if in_version(v, 19.0, 108.0) {
        n += 4;
    }
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppFieldDefaultValue {
    pub field_index: i32,
    pub type_index: i32,
    pub data_index: i32,
}
pub fn read_field_default_value(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppFieldDefaultValue> {
    Ok(Il2CppFieldDefaultValue {
        field_index: idx(c, s, IndexKind::Field)?,
        type_index: idx(c, s, IndexKind::Type)?,
        data_index: idx(c, s, IndexKind::DefaultValueData)?,
    })
}
pub fn size_field_default_value(s: &IndexSizes) -> usize {
    s[IndexKind::Field as usize]
        + s[IndexKind::Type as usize]
        + s[IndexKind::DefaultValueData as usize]
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppParameterDefaultValue {
    pub parameter_index: i32,
    pub type_index: i32,
    pub data_index: i32,
}
pub fn read_parameter_default_value(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppParameterDefaultValue> {
    Ok(Il2CppParameterDefaultValue {
        parameter_index: idx(c, s, IndexKind::Parameter)?,
        type_index: idx(c, s, IndexKind::Type)?,
        data_index: idx(c, s, IndexKind::DefaultValueData)?,
    })
}
pub fn size_parameter_default_value(s: &IndexSizes) -> usize {
    s[IndexKind::Parameter as usize]
        + s[IndexKind::Type as usize]
        + s[IndexKind::DefaultValueData as usize]
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppPropertyDefinition {
    pub name_index: u32,
    pub get: i32,
    pub set: i32,
    pub attrs: u32,
    pub custom_attribute_index: i32,
    pub token: u32,
}
pub fn read_property_def(c: &Cursor, v: f64, s: &IndexSizes) -> Result<Il2CppPropertyDefinition> {
    let mut a = Il2CppPropertyDefinition {
        name_index: c.read_u32()?,
        get: idx(c, s, IndexKind::Method)?,
        set: idx(c, s, IndexKind::Method)?,
        attrs: c.read_u32()?,
        ..Default::default()
    };
    if in_version(v, 0.0, 24.0) {
        a.custom_attribute_index = c.read_i32()?;
    }
    if in_version(v, 19.0, 108.0) {
        a.token = c.read_u32()?;
    }
    Ok(a)
}
pub fn size_property_def(v: f64, s: &IndexSizes) -> usize {
    let mut n = 4 + s[IndexKind::Method as usize] * 2 + 4;
    if in_version(v, 0.0, 24.0) {
        n += 4;
    }
    if in_version(v, 19.0, 108.0) {
        n += 4;
    }
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppInterfaceOffsetPair {
    pub interface_type_index: i32,
    pub offset: i32,
}
pub fn read_interface_offset_pair(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppInterfaceOffsetPair> {
    Ok(Il2CppInterfaceOffsetPair {
        interface_type_index: idx(c, s, IndexKind::Type)?,
        offset: c.read_i32()?,
    })
}
pub fn size_interface_offset_pair(s: &IndexSizes) -> usize {
    s[IndexKind::Type as usize] + 4
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppCustomAttributeTypeRange {
    pub token: u32,
    pub start: i32,
    pub count: i32,
}
pub fn read_custom_attribute_type_range(
    c: &Cursor,
    v: f64,
    _s: &IndexSizes,
) -> Result<Il2CppCustomAttributeTypeRange> {
    let mut a = Il2CppCustomAttributeTypeRange::default();
    if in_version(v, 24.1, f64::MAX) {
        a.token = c.read_u32()?;
    }
    a.start = c.read_i32()?;
    a.count = c.read_i32()?;
    Ok(a)
}
pub fn size_custom_attribute_type_range(v: f64) -> usize {
    if in_version(v, 24.1, f64::MAX) {
        12
    } else {
        8
    }
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMetadataUsageList {
    pub start: u32,
    pub count: u32,
}
pub fn read_metadata_usage_list(c: &Cursor) -> Result<Il2CppMetadataUsageList> {
    Ok(Il2CppMetadataUsageList {
        start: c.read_u32()?,
        count: c.read_u32()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMetadataUsagePair {
    pub destination_index: u32,
    pub encoded_source_index: u32,
}
pub fn read_metadata_usage_pair(c: &Cursor) -> Result<Il2CppMetadataUsagePair> {
    Ok(Il2CppMetadataUsagePair {
        destination_index: c.read_u32()?,
        encoded_source_index: c.read_u32()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppStringLiteral {
    pub length: u32,
    pub data_index: i32,
}
pub fn read_string_literal(c: &Cursor, v: f64, _s: &IndexSizes) -> Result<Il2CppStringLiteral> {
    let mut a = Il2CppStringLiteral::default();
    if in_version(v, 0.0, 31.0) {
        a.length = c.read_u32()?;
    }
    a.data_index = c.read_i32()?;
    Ok(a)
}
pub fn size_string_literal(v: f64) -> usize {
    if in_version(v, 0.0, 31.0) {
        8
    } else {
        4
    }
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppEventDefinition {
    pub name_index: u32,
    pub type_index: i32,
    pub add: i32,
    pub remove: i32,
    pub raise: i32,
    pub custom_attribute_index: i32,
    pub token: u32,
}
pub fn read_event_def(c: &Cursor, v: f64, s: &IndexSizes) -> Result<Il2CppEventDefinition> {
    let mut a = Il2CppEventDefinition {
        name_index: c.read_u32()?,
        type_index: idx(c, s, IndexKind::Type)?,
        add: idx(c, s, IndexKind::Method)?,
        remove: idx(c, s, IndexKind::Method)?,
        raise: idx(c, s, IndexKind::Method)?,
        ..Default::default()
    };
    if in_version(v, 0.0, 24.0) {
        a.custom_attribute_index = c.read_i32()?;
    }
    if in_version(v, 19.0, 108.0) {
        a.token = c.read_u32()?;
    }
    Ok(a)
}
pub fn size_event_def(v: f64, s: &IndexSizes) -> usize {
    let mut n = 4 + s[IndexKind::Type as usize] + s[IndexKind::Method as usize] * 3;
    if in_version(v, 0.0, 24.0) {
        n += 4;
    }
    if in_version(v, 19.0, 108.0) {
        n += 4;
    }
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericContainer {
    pub owner_index: i32,
    pub type_argc_v39: i32,
    pub type_argc_v106: u16,
    pub is_method: i32,
    pub is_method_v106: u8,
    pub generic_parameter_start: i32,
}
impl Il2CppGenericContainer {
    pub fn type_argc(&self) -> i32 {
        if self.type_argc_v106 != 0 {
            self.type_argc_v106 as i32
        } else {
            self.type_argc_v39
        }
    }
}
pub fn read_generic_container(
    c: &Cursor,
    v: f64,
    s: &IndexSizes,
) -> Result<Il2CppGenericContainer> {
    let mut a = Il2CppGenericContainer {
        owner_index: c.read_i32()?,
        ..Default::default()
    };
    if in_version(v, 0.0, 39.0) {
        a.type_argc_v39 = c.read_i32()?;
    }
    if in_version(v, 106.0, f64::MAX) {
        a.type_argc_v106 = c.read_u16()?;
    }
    if in_version(v, 0.0, 39.0) {
        a.is_method = c.read_i32()?;
    }
    if in_version(v, 106.0, f64::MAX) {
        a.is_method_v106 = c.read_u8()?;
    }
    a.generic_parameter_start = idx(c, s, IndexKind::GenericParameter)?;
    Ok(a)
}
pub fn size_generic_container(v: f64, s: &IndexSizes) -> usize {
    let mut n = 4;
    if in_version(v, 0.0, 39.0) {
        n += 8;
    }
    if in_version(v, 106.0, f64::MAX) {
        n += 3;
    }
    n += s[IndexKind::GenericParameter as usize];
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppFieldRef {
    pub type_index: i32,
    pub field_index: i32,
}
pub fn read_field_ref(c: &Cursor, _v: f64, s: &IndexSizes) -> Result<Il2CppFieldRef> {
    Ok(Il2CppFieldRef {
        type_index: idx(c, s, IndexKind::Type)?,
        field_index: idx(c, s, IndexKind::Field)?,
    })
}
pub fn size_field_ref(s: &IndexSizes) -> usize {
    s[IndexKind::Type as usize] + s[IndexKind::Field as usize]
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericParameter {
    pub owner_index: i32,
    pub name_index: u32,
    pub constraints_start: i16,
    pub constraints_count: i16,
    pub num: u16,
    pub flags: u16,
}
pub fn read_generic_parameter(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppGenericParameter> {
    Ok(Il2CppGenericParameter {
        owner_index: idx(c, s, IndexKind::GenericContainer)?,
        name_index: c.read_u32()?,
        constraints_start: c.read_i16()?,
        constraints_count: c.read_i16()?,
        num: c.read_u16()?,
        flags: c.read_u16()?,
    })
}
pub fn size_generic_parameter(s: &IndexSizes) -> usize {
    s[IndexKind::GenericContainer as usize] + 4 + 2 + 2 + 2 + 2
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppConstraintIndex {
    pub index: i32,
}
pub fn read_constraint_index(c: &Cursor, _v: f64, s: &IndexSizes) -> Result<Il2CppConstraintIndex> {
    Ok(Il2CppConstraintIndex {
        index: idx(c, s, IndexKind::Type)?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMethodSpecOnGenericType {
    pub method_definition_index: i32,
    pub class_index_index: i32,
}
pub fn read_method_spec_on_generic_type(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppMethodSpecOnGenericType> {
    Ok(Il2CppMethodSpecOnGenericType {
        method_definition_index: idx(c, s, IndexKind::Method)?,
        class_index_index: idx(c, s, IndexKind::GenericInst)?,
    })
}
pub fn size_method_spec_on_generic_type(s: &IndexSizes) -> usize {
    s[IndexKind::Method as usize] + s[IndexKind::GenericInst as usize]
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericMethodSpecOnType {
    pub method_definition_index: i32,
    pub method_index_index: i32,
}
pub fn read_generic_method_spec_on_type(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppGenericMethodSpecOnType> {
    Ok(Il2CppGenericMethodSpecOnType {
        method_definition_index: idx(c, s, IndexKind::Method)?,
        method_index_index: idx(c, s, IndexKind::GenericInst)?,
    })
}
pub fn size_generic_method_spec_on_type(s: &IndexSizes) -> usize {
    s[IndexKind::Method as usize] + s[IndexKind::GenericInst as usize]
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMetadataMethodSpec {
    pub method_definition_index: i32,
    pub class_index_index: i32,
    pub method_index_index: i32,
}
pub fn read_metadata_method_spec(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppMetadataMethodSpec> {
    Ok(Il2CppMetadataMethodSpec {
        method_definition_index: idx(c, s, IndexKind::Method)?,
        class_index_index: idx(c, s, IndexKind::GenericInst)?,
        method_index_index: idx(c, s, IndexKind::GenericInst)?,
    })
}
pub fn size_metadata_method_spec(s: &IndexSizes) -> usize {
    s[IndexKind::Method as usize] + s[IndexKind::GenericInst as usize] * 2
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMetadataGenericMethodFunctions {
    pub generic_method_index: i32,
    pub method_index: i32,
    pub invoker_index: i32,
}
pub fn read_generic_method_functions(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppMetadataGenericMethodFunctions> {
    Ok(Il2CppMetadataGenericMethodFunctions {
        generic_method_index: idx(c, s, IndexKind::GenericMethod)?,
        method_index: idx(c, s, IndexKind::MethodPointerTable)?,
        invoker_index: idx(c, s, IndexKind::InvokerTable)?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMetadataGenericMethodFunctionsWithAdjustor {
    pub generic_method_index: i32,
    pub method_index: i32,
    pub invoker_index: i32,
    pub adjustor_thunk_index: i32,
}
pub fn read_generic_method_functions_with_adjustor(
    c: &Cursor,
    _v: f64,
    s: &IndexSizes,
) -> Result<Il2CppMetadataGenericMethodFunctionsWithAdjustor> {
    Ok(Il2CppMetadataGenericMethodFunctionsWithAdjustor {
        generic_method_index: idx(c, s, IndexKind::GenericMethod)?,
        method_index: idx(c, s, IndexKind::MethodPointerTable)?,
        invoker_index: idx(c, s, IndexKind::InvokerTable)?,
        adjustor_thunk_index: idx(c, s, IndexKind::AdjustorThunk)?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGeneratedMethodTypeInfo {
    pub type_index: i32,
    pub generated_method_start: i32,
    pub generated_method_count: u32,
}
pub fn read_generated_method_type_info(c: &Cursor) -> Result<Il2CppGeneratedMethodTypeInfo> {
    Ok(Il2CppGeneratedMethodTypeInfo {
        type_index: c.read_i32()?,
        generated_method_start: c.read_i32()?,
        generated_method_count: c.read_u32()?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum Il2CppRGCTXDataType {
    #[default]
    Invalid = 0,
    Type = 1,
    Class = 2,
    Method = 3,
    Array = 4,
    Constrained = 5,
    ConstrainedCallMethod = 6,
    FieldOffsetType = 7,
    FieldOffsetField = 8,
}

impl Il2CppRGCTXDataType {
    pub fn from_u64(v: u64) -> Il2CppRGCTXDataType {
        match v {
            1 => Il2CppRGCTXDataType::Type,
            2 => Il2CppRGCTXDataType::Class,
            3 => Il2CppRGCTXDataType::Method,
            4 => Il2CppRGCTXDataType::Array,
            5 => Il2CppRGCTXDataType::Constrained,
            6 => Il2CppRGCTXDataType::ConstrainedCallMethod,
            7 => Il2CppRGCTXDataType::FieldOffsetType,
            8 => Il2CppRGCTXDataType::FieldOffsetField,
            _ => Il2CppRGCTXDataType::Invalid,
        }
    }
    pub fn short_name(&self) -> &'static str {
        match self {
            Il2CppRGCTXDataType::Invalid => "INVALID",
            Il2CppRGCTXDataType::Type => "TYPE",
            Il2CppRGCTXDataType::Class => "CLASS",
            Il2CppRGCTXDataType::Method => "METHOD",
            Il2CppRGCTXDataType::Array => "ARRAY",
            Il2CppRGCTXDataType::Constrained => "CONSTRAINED",
            Il2CppRGCTXDataType::ConstrainedCallMethod => "CONSTRAINED_CALL_METHOD",
            Il2CppRGCTXDataType::FieldOffsetType => "FIELD_OFFSET_TYPE",
            Il2CppRGCTXDataType::FieldOffsetField => "FIELD_OFFSET_FIELD",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppRGCTXDefinitionData {
    pub rgctx_data_dummy: i32,
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppRGCTXDefinition {
    /// Raw type field: pre-29 int, post-29 pointer-sized ulong.
    pub type_pre29: i32,
    pub type_post29: u64,
    /// Inline data for <=27.1 and for 108+ metadata values.
    pub data: Option<Il2CppRGCTXDefinitionData>,
    /// Pointer into the binary for 27.2..107.
    pub data_ptr: u64,
}

impl Il2CppRGCTXDefinition {
    pub fn rgctx_type(&self) -> Il2CppRGCTXDataType {
        if self.type_post29 == 0 {
            Il2CppRGCTXDataType::from_u64(self.type_pre29 as u64)
        } else {
            Il2CppRGCTXDataType::from_u64(self.type_post29)
        }
    }
}

pub fn read_rgctx_definition(c: &Cursor, v: f64, _s: &IndexSizes) -> Result<Il2CppRGCTXDefinition> {
    let mut a = Il2CppRGCTXDefinition::default();
    if in_version(v, 0.0, 27.1) {
        a.type_pre29 = c.read_i32()?;
    }
    if in_version(v, 29.0, f64::MAX) {
        a.type_post29 = c.read_uptr()?;
    }
    if in_version(v, 0.0, 27.1) {
        a.data = Some(Il2CppRGCTXDefinitionData {
            rgctx_data_dummy: c.read_i32()?,
        });
    }
    if in_version(v, 27.2, f64::MAX) {
        a.data_ptr = c.read_uptr()?;
    }
    Ok(a)
}
pub fn size_rgctx_definition(v: f64, is32: bool) -> usize {
    let ptr = if is32 { 4 } else { 8 };
    let mut n = 0;
    if in_version(v, 0.0, 27.1) {
        n += 4 + 4;
    }
    if in_version(v, 29.0, f64::MAX) {
        n += ptr;
    }
    if in_version(v, 27.2, f64::MAX) {
        n += ptr;
    }
    n
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Il2CppMetadataUsage {
    Invalid = 0,
    TypeInfo = 1,
    Il2CppType = 2,
    MethodDef = 3,
    FieldInfo = 4,
    StringLiteral = 5,
    MethodRef = 6,
    FieldRva = 7,
}

impl Il2CppMetadataUsage {
    pub fn from_u32(v: u32) -> Il2CppMetadataUsage {
        match v {
            1 => Il2CppMetadataUsage::TypeInfo,
            2 => Il2CppMetadataUsage::Il2CppType,
            3 => Il2CppMetadataUsage::MethodDef,
            4 => Il2CppMetadataUsage::FieldInfo,
            5 => Il2CppMetadataUsage::StringLiteral,
            6 => Il2CppMetadataUsage::MethodRef,
            7 => Il2CppMetadataUsage::FieldRva,
            _ => Il2CppMetadataUsage::Invalid,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppCustomAttributeDataRange {
    pub token: u32,
    pub start_offset: u32,
}
pub fn read_custom_attribute_data_range(c: &Cursor) -> Result<Il2CppCustomAttributeDataRange> {
    Ok(Il2CppCustomAttributeDataRange {
        token: c.read_u32()?,
        start_offset: c.read_u32()?,
    })
}
pub fn size_custom_attribute_data_range() -> usize {
    8
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppRange {
    pub start: i32,
    pub length: i32,
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppTokenRangePair {
    pub token: u32,
    pub range: Il2CppRange,
}
pub fn read_token_range_pair(c: &Cursor) -> Result<Il2CppTokenRangePair> {
    Ok(Il2CppTokenRangePair {
        token: c.read_u32()?,
        range: Il2CppRange {
            start: c.read_i32()?,
            length: c.read_i32()?,
        },
    })
}
