//! Il2Cpp binary-side registration records.

use crate::cursor::{in_version, Cursor};
use anyhow::Result;

#[derive(Debug, Clone, Default)]
pub struct Il2CppCodeRegistration {
    pub method_pointers_count: u64,
    pub method_pointers: u64,
    pub delegate_wrappers_from_native_to_managed_count: u64,
    pub delegate_wrappers_from_native_to_managed: u64,
    pub reverse_pinvoke_wrapper_count: u64,
    pub reverse_pinvoke_wrappers: u64,
    pub delegate_wrappers_from_managed_to_native_count: u64,
    pub delegate_wrappers_from_managed_to_native: u64,
    pub marshaling_functions_count: u64,
    pub marshaling_functions: u64,
    pub ccw_marshaling_functions_count: u64,
    pub ccw_marshaling_functions: u64,
    pub generic_method_pointers_count: u64,
    pub generic_method_pointers: u64,
    pub generic_adjustor_thunks: u64,
    pub invoker_pointers_count: u64,
    pub invoker_pointers: u64,
    pub custom_attribute_count: u64,
    pub custom_attribute_generators: u64,
    pub guid_count: u64,
    pub guids: u64,
    pub unresolved_virtual_call_count: u64,
    pub unresolved_virtual_call_pointers: u64,
    pub unresolved_instance_call_pointers: u64,
    pub unresolved_static_call_pointers: u64,
    pub interop_data_count: u64,
    pub interop_data: u64,
    pub windows_runtime_factory_count: u64,
    pub windows_runtime_factory_table: u64,
    pub code_gen_modules_count: u64,
    pub code_gen_modules: u64,
}

pub fn read_code_registration(c: &Cursor, v: f64) -> Result<Il2CppCodeRegistration> {
    let mut a = Il2CppCodeRegistration::default();
    if in_version(v, 0.0, 24.1) {
        a.method_pointers_count = c.read_uptr()?;
        a.method_pointers = c.read_uptr()?;
    }
    if in_version(v, 0.0, 21.0) {
        a.delegate_wrappers_from_native_to_managed_count = c.read_uptr()?;
        a.delegate_wrappers_from_native_to_managed = c.read_uptr()?;
    }
    if in_version(v, 22.0, f64::MAX) {
        a.reverse_pinvoke_wrapper_count = c.read_uptr()?;
        a.reverse_pinvoke_wrappers = c.read_uptr()?;
    }
    if in_version(v, 0.0, 22.0) {
        a.delegate_wrappers_from_managed_to_native_count = c.read_uptr()?;
        a.delegate_wrappers_from_managed_to_native = c.read_uptr()?;
        a.marshaling_functions_count = c.read_uptr()?;
        a.marshaling_functions = c.read_uptr()?;
    }
    if in_version(v, 21.0, 22.0) {
        a.ccw_marshaling_functions_count = c.read_uptr()?;
        a.ccw_marshaling_functions = c.read_uptr()?;
    }
    a.generic_method_pointers_count = c.read_uptr()?;
    a.generic_method_pointers = c.read_uptr()?;
    if in_version(v, 24.5, 24.5) || in_version(v, 27.1, f64::MAX) {
        a.generic_adjustor_thunks = c.read_uptr()?;
    }
    a.invoker_pointers_count = c.read_uptr()?;
    a.invoker_pointers = c.read_uptr()?;
    if in_version(v, 0.0, 24.5) {
        a.custom_attribute_count = c.read_uptr()?;
        a.custom_attribute_generators = c.read_uptr()?;
    }
    if in_version(v, 21.0, 22.0) {
        a.guid_count = c.read_uptr()?;
        a.guids = c.read_uptr()?;
    }
    if in_version(v, 22.0, f64::MAX) {
        a.unresolved_virtual_call_count = c.read_uptr()?;
        a.unresolved_virtual_call_pointers = c.read_uptr()?;
    }
    if in_version(v, 29.1, f64::MAX) {
        a.unresolved_instance_call_pointers = c.read_uptr()?;
        a.unresolved_static_call_pointers = c.read_uptr()?;
    }
    if in_version(v, 23.0, f64::MAX) {
        a.interop_data_count = c.read_uptr()?;
        a.interop_data = c.read_uptr()?;
    }
    if in_version(v, 24.3, f64::MAX) {
        a.windows_runtime_factory_count = c.read_uptr()?;
        a.windows_runtime_factory_table = c.read_uptr()?;
    }
    if in_version(v, 24.2, f64::MAX) {
        a.code_gen_modules_count = c.read_uptr()?;
        a.code_gen_modules = c.read_uptr()?;
    }
    Ok(a)
}

/// Il2CppCodeRegistration.Size: sum of pointer sizes of present fields.
pub fn size_code_registration(v: f64, is32: bool) -> u64 {
    let ptr = if is32 { 4u64 } else { 8u64 };
    let mut n = 0u64;
    macro_rules! add {
        ($cond:expr) => {
            if $cond {
                n += ptr;
            }
        };
    }
    add!(in_version(v, 0.0, 24.1));
    add!(in_version(v, 0.0, 24.1));
    add!(in_version(v, 0.0, 21.0));
    add!(in_version(v, 0.0, 21.0));
    add!(in_version(v, 22.0, f64::MAX));
    add!(in_version(v, 22.0, f64::MAX));
    add!(in_version(v, 0.0, 22.0));
    add!(in_version(v, 0.0, 22.0));
    add!(in_version(v, 0.0, 22.0));
    add!(in_version(v, 0.0, 22.0));
    add!(in_version(v, 21.0, 22.0));
    add!(in_version(v, 21.0, 22.0));
    n += ptr * 2; // genericMethodPointersCount + genericMethodPointers
    add!(in_version(v, 24.5, 24.5) || in_version(v, 27.1, f64::MAX));
    n += ptr * 2; // invokerPointersCount + invokerPointers
    add!(in_version(v, 0.0, 24.5));
    add!(in_version(v, 0.0, 24.5));
    add!(in_version(v, 21.0, 22.0));
    add!(in_version(v, 21.0, 22.0));
    add!(in_version(v, 22.0, f64::MAX));
    add!(in_version(v, 22.0, f64::MAX));
    add!(in_version(v, 29.1, f64::MAX));
    add!(in_version(v, 29.1, f64::MAX));
    add!(in_version(v, 23.0, f64::MAX));
    add!(in_version(v, 23.0, f64::MAX));
    add!(in_version(v, 24.3, f64::MAX));
    add!(in_version(v, 24.3, f64::MAX));
    add!(in_version(v, 24.2, f64::MAX));
    add!(in_version(v, 24.2, f64::MAX));
    n
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppMetadataRegistration {
    // Parsed for layout completeness (native registration layout); the
    // engine never reads these two fields.
    #[allow(dead_code)]
    pub generic_classes_count: i64,
    #[allow(dead_code)]
    pub generic_classes: u64,
    pub generic_insts_count: i64,
    pub generic_insts: u64,
    pub generic_method_table_count: i64,
    pub generic_method_table: u64,
    pub types_count: i64,
    pub types: u64,
    pub method_specs_count: i64,
    pub method_specs: u64,
    pub method_references_count: i64,
    pub method_references: u64,
    pub field_offsets_count: i64,
    pub field_offsets: u64,
    pub type_definitions_sizes_count: i64,
    pub type_definitions_sizes: u64,
    pub metadata_usages_count: u64,
    pub metadata_usages: u64,
    pub always_init_metadata_usages_count: u64,
    pub always_init_metadata_usages: u64,
}

pub fn read_metadata_registration(c: &Cursor, v: f64) -> Result<Il2CppMetadataRegistration> {
    let mut a = Il2CppMetadataRegistration {
        generic_classes_count: c.read_iptr()?,
        generic_classes: c.read_uptr()?,
        generic_insts_count: c.read_iptr()?,
        generic_insts: c.read_uptr()?,
        ..Default::default()
    };
    if in_version(v, 0.0, 107.0) {
        a.generic_method_table_count = c.read_iptr()?;
        a.generic_method_table = c.read_uptr()?;
    }
    a.types_count = c.read_iptr()?;
    a.types = c.read_uptr()?;
    if in_version(v, 0.0, 107.0) {
        a.method_specs_count = c.read_iptr()?;
        a.method_specs = c.read_uptr()?;
    }
    if in_version(v, 0.0, 16.0) {
        a.method_references_count = c.read_iptr()?;
        a.method_references = c.read_uptr()?;
    }
    a.field_offsets_count = c.read_iptr()?;
    a.field_offsets = c.read_uptr()?;
    a.type_definitions_sizes_count = c.read_iptr()?;
    a.type_definitions_sizes = c.read_uptr()?;
    if in_version(v, 19.0, f64::MAX) {
        a.metadata_usages_count = c.read_uptr()?;
        a.metadata_usages = c.read_uptr()?;
    }
    if in_version(v, 108.0, f64::MAX) {
        a.always_init_metadata_usages_count = c.read_uptr()?;
        a.always_init_metadata_usages = c.read_uptr()?;
    }
    Ok(a)
}
