//! Il2Cpp binary-side type records.

use crate::cursor::{in_version, Cursor};
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Il2CppTypeEnum {
    #[default]
    End = 0x00,
    Void = 0x01,
    Boolean = 0x02,
    Char = 0x03,
    I1 = 0x04,
    U1 = 0x05,
    I2 = 0x06,
    U2 = 0x07,
    I4 = 0x08,
    U4 = 0x09,
    I8 = 0x0a,
    U8 = 0x0b,
    R4 = 0x0c,
    R8 = 0x0d,
    String = 0x0e,
    Ptr = 0x0f,
    ByRef = 0x10,
    ValueType = 0x11,
    Class = 0x12,
    Var = 0x13,
    Array = 0x14,
    GenericInst = 0x15,
    TypedByRef = 0x16,
    I = 0x18,
    U = 0x19,
    FnPtr = 0x1b,
    Object = 0x1c,
    SzArray = 0x1d,
    MVar = 0x1e,
    CModReqd = 0x1f,
    CModOpt = 0x20,
    Internal = 0x21,
    Modifier = 0x40,
    Sentinel = 0x41,
    Pinned = 0x45,
    Enum = 0x55,
    Il2CppTypeIndex = 0xff,
    Unknown = 0xfe,
}

impl Il2CppTypeEnum {
    pub fn from_u8(v: u8) -> Il2CppTypeEnum {
        match v {
            0x00 => Il2CppTypeEnum::End,
            0x01 => Il2CppTypeEnum::Void,
            0x02 => Il2CppTypeEnum::Boolean,
            0x03 => Il2CppTypeEnum::Char,
            0x04 => Il2CppTypeEnum::I1,
            0x05 => Il2CppTypeEnum::U1,
            0x06 => Il2CppTypeEnum::I2,
            0x07 => Il2CppTypeEnum::U2,
            0x08 => Il2CppTypeEnum::I4,
            0x09 => Il2CppTypeEnum::U4,
            0x0a => Il2CppTypeEnum::I8,
            0x0b => Il2CppTypeEnum::U8,
            0x0c => Il2CppTypeEnum::R4,
            0x0d => Il2CppTypeEnum::R8,
            0x0e => Il2CppTypeEnum::String,
            0x0f => Il2CppTypeEnum::Ptr,
            0x10 => Il2CppTypeEnum::ByRef,
            0x11 => Il2CppTypeEnum::ValueType,
            0x12 => Il2CppTypeEnum::Class,
            0x13 => Il2CppTypeEnum::Var,
            0x14 => Il2CppTypeEnum::Array,
            0x15 => Il2CppTypeEnum::GenericInst,
            0x16 => Il2CppTypeEnum::TypedByRef,
            0x18 => Il2CppTypeEnum::I,
            0x19 => Il2CppTypeEnum::U,
            0x1b => Il2CppTypeEnum::FnPtr,
            0x1c => Il2CppTypeEnum::Object,
            0x1d => Il2CppTypeEnum::SzArray,
            0x1e => Il2CppTypeEnum::MVar,
            0x1f => Il2CppTypeEnum::CModReqd,
            0x20 => Il2CppTypeEnum::CModOpt,
            0x21 => Il2CppTypeEnum::Internal,
            0x40 => Il2CppTypeEnum::Modifier,
            0x41 => Il2CppTypeEnum::Sentinel,
            0x45 => Il2CppTypeEnum::Pinned,
            0x55 => Il2CppTypeEnum::Enum,
            0xff => Il2CppTypeEnum::Il2CppTypeIndex,
            _ => Il2CppTypeEnum::Unknown,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppType {
    pub datapoint: u64,
    pub bits: u32,
    pub attrs: u32,
    pub ty: Il2CppTypeEnum,
    pub num_mods: u32,
    pub byref: u32,
    pub pinned: u32,
    pub valuetype: u32,
}

impl Il2CppType {
    pub fn init(&mut self, version: f64) {
        self.attrs = self.bits & 0xffff;
        self.ty = Il2CppTypeEnum::from_u8(((self.bits >> 16) & 0xff) as u8);
        if version >= 27.2 {
            self.num_mods = (self.bits >> 24) & 0x1f;
            self.byref = (self.bits >> 29) & 1;
            self.pinned = (self.bits >> 30) & 1;
            self.valuetype = self.bits >> 31;
        } else {
            self.num_mods = (self.bits >> 24) & 0x3f;
            self.byref = (self.bits >> 30) & 1;
            self.pinned = self.bits >> 31;
        }
    }
}

pub fn read_il2cpp_type(c: &Cursor, version: f64) -> Result<Il2CppType> {
    let datapoint = c.read_uptr()?;
    let bits = c.read_u32()?;
    let mut t = Il2CppType {
        datapoint,
        bits,
        ..Default::default()
    };
    t.init(version);
    Ok(t)
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericContext {
    pub class_inst: u64,
    pub method_inst: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericClass {
    pub type_definition_index: i64,
    pub ty: u64,
    pub context: Il2CppGenericContext,
    pub cached_class: u64,
}

pub fn read_generic_class(c: &Cursor, v: f64) -> Result<Il2CppGenericClass> {
    let mut a = Il2CppGenericClass::default();
    if in_version(v, 0.0, 24.5) {
        a.type_definition_index = c.read_iptr()?;
    }
    if in_version(v, 27.0, f64::MAX) {
        a.ty = c.read_uptr()?;
    }
    a.context.class_inst = c.read_uptr()?;
    if in_version(v, 0.0, 107.0) {
        a.context.method_inst = c.read_uptr()?;
    }
    a.cached_class = c.read_uptr()?;
    Ok(a)
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericInst {
    pub type_argc: i64,
    pub type_argv: u64,
}

pub fn read_generic_inst(c: &Cursor) -> Result<Il2CppGenericInst> {
    Ok(Il2CppGenericInst {
        type_argc: c.read_iptr()?,
        type_argv: c.read_uptr()?,
    })
}

// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct Il2CppArrayType {
    pub etype: u64,
    pub rank: u8,
    pub numsizes: u8,
    pub numlobounds: u8,
    pub sizes: u64,
    pub lobounds: u64,
}

pub fn read_array_type(c: &Cursor) -> Result<Il2CppArrayType> {
    // Fields are read sequentially with no padding.
    Ok(Il2CppArrayType {
        etype: c.read_uptr()?,
        rank: c.read_u8()?,
        numsizes: c.read_u8()?,
        numlobounds: c.read_u8()?,
        sizes: c.read_uptr()?,
        lobounds: c.read_uptr()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericMethodIndices {
    pub method_index: i32,
    pub invoker_index: i32,
    pub adjustor_thunk: i32,
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGenericMethodFunctionsDefinitions {
    pub generic_method_index: i32,
    pub indices: Il2CppGenericMethodIndices,
}

pub fn read_generic_method_functions_definitions(
    c: &Cursor,
    v: f64,
) -> Result<Il2CppGenericMethodFunctionsDefinitions> {
    let mut a = Il2CppGenericMethodFunctionsDefinitions {
        generic_method_index: c.read_i32()?,
        ..Default::default()
    };
    a.indices.method_index = c.read_i32()?;
    a.indices.invoker_index = c.read_i32()?;
    if in_version(v, 24.5, 24.5) || in_version(v, 27.1, f64::MAX) {
        a.indices.adjustor_thunk = c.read_i32()?;
    }
    Ok(a)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Il2CppMethodSpec {
    pub method_definition_index: i32,
    pub class_index_index: i32,
    pub method_index_index: i32,
}

pub fn read_method_spec(c: &Cursor, v: f64) -> Result<Il2CppMethodSpec> {
    // Il2CppMethodSpec in the binary is three ints; for v108+ the metadata
    // tables are read via Metadata.read_generic_tables instead.
    let _ = v;
    Ok(Il2CppMethodSpec {
        method_definition_index: c.read_i32()?,
        class_index_index: c.read_i32()?,
        method_index_index: c.read_i32()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppCodeGenModule {
    pub module_name: u64,
    pub method_pointer_count: i64,
    pub method_pointers: u64,
    pub adjustor_thunk_count: i64,
    pub adjustor_thunks: u64,
    pub invoker_indices: u64,
    pub reverse_pinvoke_wrapper_count: u64,
    pub reverse_pinvoke_wrapper_indices: u64,
    pub rgctx_ranges_count: i64,
    pub rgctx_ranges: u64,
    pub rgctxs_count: i64,
    pub rgctxs: u64,
    pub debugger_metadata: u64,
    pub custom_attribute_cache_generator: u64,
    pub module_initializer: u64,
    pub static_constructor_type_indices: u64,
    pub metadata_registration: u64,
    pub code_registaration: u64,
}

pub fn read_code_gen_module(c: &Cursor, v: f64) -> Result<Il2CppCodeGenModule> {
    let mut a = Il2CppCodeGenModule {
        module_name: c.read_uptr()?,
        method_pointer_count: c.read_iptr()?,
        method_pointers: c.read_uptr()?,
        ..Default::default()
    };
    if in_version(v, 24.5, 24.5) || in_version(v, 27.1, f64::MAX) {
        a.adjustor_thunk_count = c.read_iptr()?;
        a.adjustor_thunks = c.read_uptr()?;
    }
    if in_version(v, 0.0, 107.0) {
        a.invoker_indices = c.read_uptr()?;
    }
    a.reverse_pinvoke_wrapper_count = c.read_uptr()?;
    a.reverse_pinvoke_wrapper_indices = c.read_uptr()?;
    if in_version(v, 0.0, 107.0) {
        a.rgctx_ranges_count = c.read_iptr()?;
        a.rgctx_ranges = c.read_uptr()?;
        a.rgctxs_count = c.read_iptr()?;
        a.rgctxs = c.read_uptr()?;
    }
    a.debugger_metadata = c.read_uptr()?;
    if in_version(v, 27.0, 27.2) {
        a.custom_attribute_cache_generator = c.read_uptr()?;
    }
    if in_version(v, 27.0, f64::MAX) {
        a.module_initializer = c.read_uptr()?;
    }
    if in_version(v, 27.0, 107.0) {
        a.static_constructor_type_indices = c.read_uptr()?;
    }
    if in_version(v, 27.0, f64::MAX) {
        a.metadata_registration = c.read_uptr()?;
        a.code_registaration = c.read_uptr()?;
    }
    Ok(a)
}
