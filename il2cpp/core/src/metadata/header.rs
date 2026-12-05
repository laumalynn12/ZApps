//! Global metadata header and section table.

use crate::cursor::{in_version, Cursor};
use anyhow::Result;

#[derive(Debug, Clone, Copy, Default)]
pub struct Il2CppSectionMetadata {
    pub offset: u32,
    pub size: u32,
    pub count: u32,
}

pub fn read_section(c: &Cursor) -> Result<Il2CppSectionMetadata> {
    Ok(Il2CppSectionMetadata {
        offset: c.read_u32()?,
        size: c.read_u32()?,
        count: c.read_u32()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Il2CppGlobalMetadataHeader {
    pub sanity: u32,
    pub version: i32,
    // pre-38 layout
    pub string_literal_offset: u32,
    pub string_literal_size: i32,
    pub string_literal_data_offset: u32,
    pub string_literal_data_size: i32,
    pub string_offset: u32,
    pub string_size: i32,
    pub events_offset: u32,
    pub events_size: i32,
    pub properties_offset: u32,
    pub properties_size: i32,
    pub methods_offset: u32,
    pub methods_size: i32,
    pub parameter_default_values_offset: u32,
    pub parameter_default_values_size: i32,
    pub field_default_values_offset: u32,
    pub field_default_values_size: i32,
    pub field_and_parameter_default_value_data_offset: u32,
    pub field_and_parameter_default_value_data_size: i32,
    pub field_marshaled_sizes_offset: i32,
    pub field_marshaled_sizes_size: i32,
    pub parameters_offset: u32,
    pub parameters_size: i32,
    pub fields_offset: u32,
    pub fields_size: i32,
    pub generic_parameters_offset: u32,
    pub generic_parameters_size: i32,
    pub generic_parameter_constraints_offset: u32,
    pub generic_parameter_constraints_size: i32,
    pub generic_containers_offset: u32,
    pub generic_containers_size: i32,
    pub nested_types_offset: u32,
    pub nested_types_size: i32,
    pub interfaces_offset: u32,
    pub interfaces_size: i32,
    pub vtable_methods_offset: u32,
    pub vtable_methods_size: i32,
    pub interface_offsets_offset: i32,
    pub interface_offsets_size: i32,
    pub type_definitions_offset: u32,
    pub type_definitions_size: i32,
    pub rgctx_entries_offset: u32,
    pub rgctx_entries_count: i32,
    pub images_offset: u32,
    pub images_size: i32,
    pub assemblies_offset: u32,
    pub assemblies_size: i32,
    pub metadata_usage_lists_offset: u32,
    pub metadata_usage_lists_count: i32,
    pub metadata_usage_pairs_offset: u32,
    pub metadata_usage_pairs_count: i32,
    pub field_refs_offset: u32,
    pub field_refs_size: i32,
    pub referenced_assemblies_offset: i32,
    pub referenced_assemblies_size: i32,
    pub attributes_info_offset: u32,
    pub attributes_info_count: i32,
    pub attribute_types_offset: u32,
    pub attribute_types_count: i32,
    pub attribute_data_offset: u32,
    pub attribute_data_size: i32,
    pub attribute_data_range_offset: u32,
    pub attribute_data_range_size: i32,
    pub unresolved_virtual_call_parameter_types_offset: i32,
    pub unresolved_virtual_call_parameter_types_size: i32,
    pub unresolved_virtual_call_parameter_ranges_offset: i32,
    pub unresolved_virtual_call_parameter_ranges_size: i32,
    pub windows_runtime_type_names_offset: i32,
    pub windows_runtime_type_names_size: i32,
    pub windows_runtime_strings_offset: i32,
    pub windows_runtime_strings_size: i32,
    pub exported_type_definitions_offset: i32,
    pub exported_type_definitions_size: i32,
    // v38+ layout
    pub string_literals: Il2CppSectionMetadata,
    pub string_literal_data: Il2CppSectionMetadata,
    pub strings: Il2CppSectionMetadata,
    pub events: Il2CppSectionMetadata,
    pub properties: Il2CppSectionMetadata,
    pub method_sigs: Il2CppSectionMetadata,
    pub methods: Il2CppSectionMetadata,
    pub parameter_default_values: Il2CppSectionMetadata,
    pub field_default_values: Il2CppSectionMetadata,
    pub field_and_parameter_default_value_data: Il2CppSectionMetadata,
    pub field_marshaled_sizes: Il2CppSectionMetadata,
    pub parameters: Il2CppSectionMetadata,
    pub fields: Il2CppSectionMetadata,
    pub generic_parameters: Il2CppSectionMetadata,
    pub generic_parameter_constraints: Il2CppSectionMetadata,
    pub generic_containers: Il2CppSectionMetadata,
    pub nested_types: Il2CppSectionMetadata,
    pub interfaces: Il2CppSectionMetadata,
    pub vtable_methods: Il2CppSectionMetadata,
    pub interface_offsets: Il2CppSectionMetadata,
    pub type_definitions: Il2CppSectionMetadata,
    pub type_inline_arrays: Il2CppSectionMetadata,
    pub images: Il2CppSectionMetadata,
    pub assemblies: Il2CppSectionMetadata,
    pub field_refs: Il2CppSectionMetadata,
    pub referenced_assemblies: Il2CppSectionMetadata,
    pub attribute_data: Il2CppSectionMetadata,
    pub attribute_data_ranges: Il2CppSectionMetadata,
    pub unresolved_indirect_call_parameter_types: Il2CppSectionMetadata,
    pub unresolved_indirect_call_parameter_ranges: Il2CppSectionMetadata,
    pub windows_runtime_type_names: Il2CppSectionMetadata,
    pub windows_runtime_strings: Il2CppSectionMetadata,
    pub exported_type_definitions: Il2CppSectionMetadata,
    pub method_specs_on_generic_type: Il2CppSectionMetadata,
    pub generic_method_specs_on_type: Il2CppSectionMetadata,
    pub method_specs: Il2CppSectionMetadata,
    pub generic_method_functions_definitions: Il2CppSectionMetadata,
    pub generic_method_functions_definitions_with_adjustor: Il2CppSectionMetadata,
    pub invoker_indices: Il2CppSectionMetadata,
    pub rgctx_ranges: Il2CppSectionMetadata,
    pub rgctx_values: Il2CppSectionMetadata,
    pub static_constructor_type_indices: Il2CppSectionMetadata,
    pub generated_method_type_infos: Il2CppSectionMetadata,
    pub generated_method_tokens: Il2CppSectionMetadata,
}

pub fn read_header(c: &Cursor, version: f64) -> Result<Il2CppGlobalMetadataHeader> {
    let mut h = Il2CppGlobalMetadataHeader {
        sanity: c.read_u32()?,
        version: c.read_i32()?,
        ..Default::default()
    };
    let pre = version < 38.0;
    if pre {
        h.string_literal_offset = c.read_u32()?;
        h.string_literal_size = c.read_i32()?;
        h.string_literal_data_offset = c.read_u32()?;
        h.string_literal_data_size = c.read_i32()?;
        h.string_offset = c.read_u32()?;
        h.string_size = c.read_i32()?;
        h.events_offset = c.read_u32()?;
        h.events_size = c.read_i32()?;
        h.properties_offset = c.read_u32()?;
        h.properties_size = c.read_i32()?;
        h.methods_offset = c.read_u32()?;
        h.methods_size = c.read_i32()?;
        h.parameter_default_values_offset = c.read_u32()?;
        h.parameter_default_values_size = c.read_i32()?;
        h.field_default_values_offset = c.read_u32()?;
        h.field_default_values_size = c.read_i32()?;
        h.field_and_parameter_default_value_data_offset = c.read_u32()?;
        h.field_and_parameter_default_value_data_size = c.read_i32()?;
        h.field_marshaled_sizes_offset = c.read_i32()?;
        h.field_marshaled_sizes_size = c.read_i32()?;
        h.parameters_offset = c.read_u32()?;
        h.parameters_size = c.read_i32()?;
        h.fields_offset = c.read_u32()?;
        h.fields_size = c.read_i32()?;
        h.generic_parameters_offset = c.read_u32()?;
        h.generic_parameters_size = c.read_i32()?;
        h.generic_parameter_constraints_offset = c.read_u32()?;
        h.generic_parameter_constraints_size = c.read_i32()?;
        h.generic_containers_offset = c.read_u32()?;
        h.generic_containers_size = c.read_i32()?;
        h.nested_types_offset = c.read_u32()?;
        h.nested_types_size = c.read_i32()?;
        h.interfaces_offset = c.read_u32()?;
        h.interfaces_size = c.read_i32()?;
        h.vtable_methods_offset = c.read_u32()?;
        h.vtable_methods_size = c.read_i32()?;
        h.interface_offsets_offset = c.read_i32()?;
        h.interface_offsets_size = c.read_i32()?;
        h.type_definitions_offset = c.read_u32()?;
        h.type_definitions_size = c.read_i32()?;
        if in_version(version, 0.0, 24.1) {
            h.rgctx_entries_offset = c.read_u32()?;
            h.rgctx_entries_count = c.read_i32()?;
        }
        h.images_offset = c.read_u32()?;
        h.images_size = c.read_i32()?;
        h.assemblies_offset = c.read_u32()?;
        h.assemblies_size = c.read_i32()?;
        if in_version(version, 19.0, 24.5) {
            h.metadata_usage_lists_offset = c.read_u32()?;
            h.metadata_usage_lists_count = c.read_i32()?;
            h.metadata_usage_pairs_offset = c.read_u32()?;
            h.metadata_usage_pairs_count = c.read_i32()?;
        }
        if in_version(version, 19.0, 35.0) {
            h.field_refs_offset = c.read_u32()?;
            h.field_refs_size = c.read_i32()?;
        }
        if in_version(version, 20.0, 35.0) {
            h.referenced_assemblies_offset = c.read_i32()?;
            h.referenced_assemblies_size = c.read_i32()?;
        }
        if in_version(version, 21.0, 27.2) {
            h.attributes_info_offset = c.read_u32()?;
            h.attributes_info_count = c.read_i32()?;
            h.attribute_types_offset = c.read_u32()?;
            h.attribute_types_count = c.read_i32()?;
        }
        if in_version(version, 29.0, 35.0) {
            h.attribute_data_offset = c.read_u32()?;
            h.attribute_data_size = c.read_i32()?;
            h.attribute_data_range_offset = c.read_u32()?;
            h.attribute_data_range_size = c.read_i32()?;
        }
        if in_version(version, 22.0, 35.0) {
            h.unresolved_virtual_call_parameter_types_offset = c.read_i32()?;
            h.unresolved_virtual_call_parameter_types_size = c.read_i32()?;
            h.unresolved_virtual_call_parameter_ranges_offset = c.read_i32()?;
            h.unresolved_virtual_call_parameter_ranges_size = c.read_i32()?;
        }
        if in_version(version, 23.0, 35.0) {
            h.windows_runtime_type_names_offset = c.read_i32()?;
            h.windows_runtime_type_names_size = c.read_i32()?;
        }
        if in_version(version, 27.0, 35.0) {
            h.windows_runtime_strings_offset = c.read_i32()?;
            h.windows_runtime_strings_size = c.read_i32()?;
        }
        if in_version(version, 24.0, 35.0) {
            h.exported_type_definitions_offset = c.read_i32()?;
            h.exported_type_definitions_size = c.read_i32()?;
        }
    } else {
        h.string_literals = read_section(c)?;
        h.string_literal_data = read_section(c)?;
        h.strings = read_section(c)?;
        h.events = read_section(c)?;
        h.properties = read_section(c)?;
        if in_version(version, 111.0, f64::MAX) {
            h.method_sigs = read_section(c)?;
        }
        h.methods = read_section(c)?;
        h.parameter_default_values = read_section(c)?;
        h.field_default_values = read_section(c)?;
        h.field_and_parameter_default_value_data = read_section(c)?;
        h.field_marshaled_sizes = read_section(c)?;
        h.parameters = read_section(c)?;
        h.fields = read_section(c)?;
        h.generic_parameters = read_section(c)?;
        h.generic_parameter_constraints = read_section(c)?;
        h.generic_containers = read_section(c)?;
        h.nested_types = read_section(c)?;
        h.interfaces = read_section(c)?;
        h.vtable_methods = read_section(c)?;
        h.interface_offsets = read_section(c)?;
        h.type_definitions = read_section(c)?;
        if in_version(version, 106.0, f64::MAX) {
            h.type_inline_arrays = read_section(c)?;
        }
        h.images = read_section(c)?;
        h.assemblies = read_section(c)?;
        h.field_refs = read_section(c)?;
        h.referenced_assemblies = read_section(c)?;
        h.attribute_data = read_section(c)?;
        h.attribute_data_ranges = read_section(c)?;
        h.unresolved_indirect_call_parameter_types = read_section(c)?;
        h.unresolved_indirect_call_parameter_ranges = read_section(c)?;
        h.windows_runtime_type_names = read_section(c)?;
        h.windows_runtime_strings = read_section(c)?;
        h.exported_type_definitions = read_section(c)?;
        if in_version(version, 108.0, f64::MAX) {
            h.method_specs_on_generic_type = read_section(c)?;
            h.generic_method_specs_on_type = read_section(c)?;
            h.method_specs = read_section(c)?;
            h.generic_method_functions_definitions = read_section(c)?;
            h.generic_method_functions_definitions_with_adjustor = read_section(c)?;
            h.invoker_indices = read_section(c)?;
            h.rgctx_ranges = read_section(c)?;
            h.rgctx_values = read_section(c)?;
            h.static_constructor_type_indices = read_section(c)?;
        }
        if in_version(version, 110.0, f64::MAX) {
            h.generated_method_type_infos = read_section(c)?;
            h.generated_method_tokens = read_section(c)?;
        }
    }
    Ok(h)
}

// Assembly / image / type / method / field / property / event definitions
