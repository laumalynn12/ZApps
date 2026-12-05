//! Metadata file parser.

pub(crate) mod attr;
pub(crate) mod header;
pub(crate) mod tables;

use self::{header::*, tables::*};
use crate::cursor::Cursor;
use anyhow::{anyhow, Result};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

pub const METADATA_MAGIC: u32 = 0xFAB11BAF;

pub fn get_index_size(count: i64) -> usize {
    if count <= 0xFF {
        1
    } else if count <= 0xFFFF {
        2
    } else {
        4
    }
}

pub fn get_encoded_index_type(index: u32) -> u32 {
    (index & 0xE0000000) >> 29
}

pub struct Metadata {
    pub data: Vec<u8>,
    pub version: f64,
    pub header: Il2CppGlobalMetadataHeader,
    pub index_sizes: IndexSizes,
    pub image_defs: Vec<Il2CppImageDefinition>,
    pub assembly_defs: Vec<Il2CppAssemblyDefinition>,
    pub type_defs: Vec<Il2CppTypeDefinition>,
    pub method_defs: Vec<Il2CppMethodDefinition>,
    pub parameter_defs: Vec<Il2CppParameterDefinition>,
    pub field_defs: Vec<Il2CppFieldDefinition>,
    pub property_defs: Vec<Il2CppPropertyDefinition>,
    pub attribute_type_ranges: Vec<Il2CppCustomAttributeTypeRange>,
    pub attribute_data_ranges: Vec<Il2CppCustomAttributeDataRange>,
    pub attribute_types: Vec<i32>,
    pub interface_indices: Vec<i32>,
    pub interface_offset_pairs: Vec<Il2CppInterfaceOffsetPair>,
    pub nested_type_indices: Vec<i32>,
    pub event_defs: Vec<Il2CppEventDefinition>,
    pub generic_containers: Vec<Il2CppGenericContainer>,
    pub field_refs: Vec<Il2CppFieldRef>,
    pub generic_parameters: Vec<Il2CppGenericParameter>,
    pub constraint_indices: Vec<Il2CppConstraintIndex>,
    pub vtable_methods: Vec<u32>,
    pub string_literals: Vec<Il2CppStringLiteral>,
    pub rgctx_entries: Vec<Il2CppRGCTXDefinition>,
    pub rgctx_ranges: Vec<Il2CppTokenRangePair>,
    pub rgctx_values: Vec<Il2CppRGCTXDefinition>,
    pub generated_method_tokens: Vec<u32>,
    pub metadata_usage_dic: HashMap<Il2CppMetadataUsage, BTreeMap<u32, u32>>,
    pub metadata_usages_count: i64,
    pub image_base: u64,
    /// True when this file's `Il2CppMethodDefinition` records carry the
    /// extra i32 (`extra_method_index`) between `generic_container_index`
    /// and `token`, making the stride 4 bytes wider than
    /// `size_method_def` would otherwise compute. Detected in `read_all`
    /// from `methods_size / sum(method_count)`; see the field docs on
    /// `Il2CppMethodDefinition::extra_method_index`.
    pub method_def_extra_field: bool,

    field_default_values_dic: HashMap<i32, Il2CppFieldDefaultValue>,
    parameter_default_values_dic: HashMap<i32, Il2CppParameterDefaultValue>,
    attribute_type_ranges_dic: HashMap<usize, HashMap<u32, i32>>,
    generated_method_type_info_dic: HashMap<i32, Il2CppGeneratedMethodTypeInfo>,
    generated_methods_start: usize,
    string_cache: RefCell<HashMap<u32, String>>,
}

fn read_array<T>(
    c: &Cursor,
    addr: u64,
    byte_size: i64,
    elem_size: usize,
    mut f: impl FnMut(&Cursor) -> Result<T>,
) -> Result<Vec<T>> {
    if elem_size == 0 || byte_size <= 0 {
        return Ok(Vec::new());
    }
    let count = (byte_size as usize) / elem_size;
    c.set_position(addr);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(f(c)?);
    }
    Ok(out)
}

fn read_array_count<T>(
    c: &Cursor,
    addr: u64,
    count: i64,
    mut f: impl FnMut(&Cursor) -> Result<T>,
) -> Result<Vec<T>> {
    if count <= 0 {
        return Ok(Vec::new());
    }
    c.set_position(addr);
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        out.push(f(c)?);
    }
    Ok(out)
}

impl Metadata {
    pub fn new(data: Vec<u8>) -> Result<Metadata> {
        let c = Cursor::new(&data, false);
        let sanity = c.read_u32()?;
        if sanity != METADATA_MAGIC {
            return Err(anyhow!(
                "ERROR: Metadata file supplied is not valid metadata file."
            ));
        }
        let version_i = c.read_i32()?;
        if !(0..=1000).contains(&version_i) {
            return Err(anyhow!(
                "ERROR: Metadata file supplied is not valid metadata file."
            ));
        }
        let mut version = version_i as f64;
        if version < 16.0
            || version > 111.0
            || (version > 39.0 && version < 106.0)
            || version == 109.0
        {
            return Err(anyhow!(
                "ERROR: Metadata file supplied is not a supported version[{version}]."
            ));
        }
        let mut header = read_header_at(&c, 0, version)?;
        let index_sizes = default_index_sizes();
        if version == 24.0 {
            if header.string_literal_offset == 264 {
                version = 24.2;
                header = read_header_at(&c, 0, version)?;
            } else {
                let sz = size_image_def(version, &index_sizes);
                let defs = read_array(
                    &c,
                    header.images_offset as u64,
                    header.images_size as i64,
                    sz,
                    |cc| read_image_def(cc, version, &index_sizes),
                )?;
                if defs.iter().any(|x| x.token != 1) {
                    version = 24.1;
                }
            }
        }

        let mut m = Metadata {
            data: data.clone(),
            version,
            header,
            index_sizes,
            image_defs: Vec::new(),
            assembly_defs: Vec::new(),
            type_defs: Vec::new(),
            method_defs: Vec::new(),
            parameter_defs: Vec::new(),
            field_defs: Vec::new(),
            property_defs: Vec::new(),
            attribute_type_ranges: Vec::new(),
            attribute_data_ranges: Vec::new(),
            attribute_types: Vec::new(),
            interface_indices: Vec::new(),
            interface_offset_pairs: Vec::new(),
            nested_type_indices: Vec::new(),
            event_defs: Vec::new(),
            generic_containers: Vec::new(),
            field_refs: Vec::new(),
            generic_parameters: Vec::new(),
            constraint_indices: Vec::new(),
            vtable_methods: Vec::new(),
            string_literals: Vec::new(),
            rgctx_entries: Vec::new(),
            rgctx_ranges: Vec::new(),
            rgctx_values: Vec::new(),
            generated_method_tokens: Vec::new(),
            metadata_usage_dic: HashMap::new(),
            metadata_usages_count: 0,
            image_base: 0,
            method_def_extra_field: false,
            field_default_values_dic: HashMap::new(),
            parameter_default_values_dic: HashMap::new(),
            attribute_type_ranges_dic: HashMap::new(),
            generated_method_type_info_dic: HashMap::new(),
            generated_methods_start: 0,
            string_cache: RefCell::new(HashMap::new()),
        };
        m.init_index_sizes();
        m.read_all(&c)?;
        Ok(m)
    }

    fn init_index_sizes(&mut self) {
        let v = self.version;
        if v < 38.0 {
            return;
        }
        let h = &self.header;
        let s = &mut self.index_sizes;
        if let Some(q) = h.interfaces.size.checked_div(h.interfaces.count) {
            s[IndexKind::Type as usize] = q as usize;
        } else if let Some(q) = h.fields.size.checked_div(h.fields.count) {
            s[IndexKind::Type as usize] = q as usize - if v >= 110.0 { 4 } else { 8 };
        }
        s[IndexKind::TypeDefinition as usize] = get_index_size(h.type_definitions.count as i64);
        s[IndexKind::GenericContainer as usize] = get_index_size(h.generic_containers.count as i64);
        if v >= 39.0 {
            s[IndexKind::Parameter as usize] = get_index_size(h.parameters.count as i64);
        }
        if v >= 106.0 {
            s[IndexKind::GenericParameter as usize] =
                get_index_size(h.generic_parameters.count as i64);
            s[IndexKind::Interfaces as usize] = get_index_size(h.interface_offsets.count as i64);
            s[IndexKind::Event as usize] = get_index_size(h.events.count as i64);
            s[IndexKind::Property as usize] = get_index_size(h.properties.count as i64);
            s[IndexKind::NestedType as usize] = get_index_size(h.nested_types.count as i64);
            s[IndexKind::Field as usize] = get_index_size(h.fields.count as i64);
            s[IndexKind::DefaultValueData as usize] =
                get_index_size(h.field_and_parameter_default_value_data.count as i64);
            s[IndexKind::Method as usize] = get_index_size(h.methods.count as i64);
        }
        if v >= 108.0 {
            let generic_method_count = h.method_specs_on_generic_type.count
                + h.generic_method_specs_on_type.count
                + h.method_specs.count;
            s[IndexKind::GenericMethod as usize] = get_index_size(generic_method_count as i64);
            s[IndexKind::AdjustorThunk as usize] =
                get_index_size(h.generic_method_functions_definitions_with_adjustor.count as i64);
            let method_width = s[IndexKind::Method as usize];
            if let Some(q) = h.method_specs.size.checked_div(h.method_specs.count) {
                s[IndexKind::GenericInst as usize] = (q as usize - method_width) / 2;
            } else if let Some(q) = h
                .generic_method_specs_on_type
                .size
                .checked_div(h.generic_method_specs_on_type.count)
            {
                s[IndexKind::GenericInst as usize] = q as usize - method_width;
            } else if let Some(q) = h
                .method_specs_on_generic_type
                .size
                .checked_div(h.method_specs_on_generic_type.count)
            {
                s[IndexKind::GenericInst as usize] = q as usize - method_width;
            }
        }
    }

    fn read_all(&mut self, c: &Cursor) -> Result<()> {
        let v = self.version;
        let s = self.index_sizes;
        let h = self.header.clone();
        let lt38 = v < 38.0;

        self.image_defs = if lt38 {
            read_array(
                c,
                h.images_offset as u64,
                h.images_size as i64,
                size_image_def(v, &s),
                |cc| read_image_def(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.images.offset as u64,
                h.images.size as i64,
                size_image_def(v, &s),
                |cc| read_image_def(cc, v, &s),
            )?
        };
        if v == 24.2 && (h.assemblies_size as i64) / 68 < self.image_defs.len() as i64 {
            self.version = 24.4;
        }
        let v = self.version;
        let mut v241_plus = false;
        if v == 24.1 && (h.assemblies_size as i64) / 64 == self.image_defs.len() as i64 {
            v241_plus = true;
        }
        if v241_plus {
            self.version = 24.4;
        }
        let v = self.version;
        self.assembly_defs = if lt38 {
            read_array(
                c,
                h.assemblies_offset as u64,
                h.assemblies_size as i64,
                size_assembly_def(v),
                |cc| read_assembly_def(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.assemblies.offset as u64,
                h.assemblies.size as i64,
                size_assembly_def(v),
                |cc| read_assembly_def(cc, v, &s),
            )?
        };
        if v241_plus {
            self.version = 24.1;
        }
        let v = self.version;
        let lt38 = v < 38.0;
        self.type_defs = if lt38 {
            read_array(
                c,
                h.type_definitions_offset as u64,
                h.type_definitions_size as i64,
                size_type_def(v, &s),
                |cc| read_type_def(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.type_definitions.offset as u64,
                h.type_definitions.size as i64,
                size_type_def(v, &s),
                |cc| read_type_def(cc, v, &s),
            )?
        };
        self.method_defs = {
            // The method-definition stride is normally `size_method_def`,
            // but some files (observed: a version-31 file whose records are
            // 40 bytes instead of 36) carry one extra i32 per record. The
            // ground truth for the record count is the sum of `method_count`
            // over the type definitions, so derive the stride from the
            // section size instead of trusting the computed size blindly;
            // a mismatch used to silently misread every method after the
            // first and panic later with a bogus `parameter_start`.
            let method_count: i64 = self.type_defs.iter().map(|t| t.method_count as i64).sum();
            let methods_size: i64 = if lt38 {
                h.methods_size as i64
            } else {
                h.methods.size as i64
            };
            let base = size_method_def(v, &s, false);
            let extra = if method_count > 0 && methods_size > 0 {
                if methods_size % method_count != 0 {
                    return Err(anyhow!(
                        "ERROR: methods section size {methods_size} is not a multiple of the method count {method_count}."
                    ));
                }
                let stride = (methods_size / method_count) as usize;
                if stride == base {
                    false
                } else if stride == base + 4 {
                    true
                } else {
                    return Err(anyhow!(
                        "ERROR: Unexpected Il2CppMethodDefinition stride {stride}, expected {base}."
                    ));
                }
            } else {
                false
            };
            self.method_def_extra_field = extra;
            if lt38 {
                read_array(
                    c,
                    h.methods_offset as u64,
                    h.methods_size as i64,
                    size_method_def(v, &s, extra),
                    |cc| read_method_def(cc, v, &s, extra),
                )?
            } else {
                read_array(
                    c,
                    h.methods.offset as u64,
                    h.methods.size as i64,
                    size_method_def(v, &s, extra),
                    |cc| read_method_def(cc, v, &s, extra),
                )?
            }
        };
        self.parameter_defs = if lt38 {
            read_array(
                c,
                h.parameters_offset as u64,
                h.parameters_size as i64,
                size_parameter_def(v, &s),
                |cc| read_parameter_def(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.parameters.offset as u64,
                h.parameters.size as i64,
                size_parameter_def(v, &s),
                |cc| read_parameter_def(cc, v, &s),
            )?
        };
        self.field_defs = if lt38 {
            read_array(
                c,
                h.fields_offset as u64,
                h.fields_size as i64,
                size_field_def(v, &s),
                |cc| read_field_def(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.fields.offset as u64,
                h.fields.size as i64,
                size_field_def(v, &s),
                |cc| read_field_def(cc, v, &s),
            )?
        };
        let field_default_values = if lt38 {
            read_array(
                c,
                h.field_default_values_offset as u64,
                h.field_default_values_size as i64,
                size_field_default_value(&s),
                |cc| read_field_default_value(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.field_default_values.offset as u64,
                h.field_default_values.size as i64,
                size_field_default_value(&s),
                |cc| read_field_default_value(cc, v, &s),
            )?
        };
        let parameter_default_values = if lt38 {
            read_array(
                c,
                h.parameter_default_values_offset as u64,
                h.parameter_default_values_size as i64,
                size_parameter_default_value(&s),
                |cc| read_parameter_default_value(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.parameter_default_values.offset as u64,
                h.parameter_default_values.size as i64,
                size_parameter_default_value(&s),
                |cc| read_parameter_default_value(cc, v, &s),
            )?
        };
        self.field_default_values_dic = field_default_values
            .into_iter()
            .map(|x| (x.field_index, x))
            .collect();
        self.parameter_default_values_dic = parameter_default_values
            .into_iter()
            .map(|x| (x.parameter_index, x))
            .collect();
        self.property_defs = if lt38 {
            read_array(
                c,
                h.properties_offset as u64,
                h.properties_size as i64,
                size_property_def(v, &s),
                |cc| read_property_def(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.properties.offset as u64,
                h.properties.size as i64,
                size_property_def(v, &s),
                |cc| read_property_def(cc, v, &s),
            )?
        };
        self.interface_indices = if lt38 {
            read_array_count(
                c,
                h.interfaces_offset as u64,
                h.interfaces_size as i64 / 4,
                |cc| cc.read_i32(),
            )?
        } else {
            let count = (h.interfaces.size as usize) / s[IndexKind::Type as usize];
            c.set_position(h.interfaces.offset as u64);
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(c.read_index(s[IndexKind::Type as usize])?);
            }
            out
        };
        self.interface_offset_pairs = if lt38 {
            read_array(
                c,
                h.interface_offsets_offset as u64,
                h.interface_offsets_size as i64,
                size_interface_offset_pair(&s),
                |cc| read_interface_offset_pair(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.interface_offsets.offset as u64,
                h.interface_offsets.size as i64,
                size_interface_offset_pair(&s),
                |cc| read_interface_offset_pair(cc, v, &s),
            )?
        };
        self.nested_type_indices = if lt38 {
            read_array_count(
                c,
                h.nested_types_offset as u64,
                h.nested_types_size as i64 / 4,
                |cc| cc.read_i32(),
            )?
        } else {
            read_array_count(
                c,
                h.nested_types.offset as u64,
                h.nested_types.size as i64 / 4,
                |cc| cc.read_i32(),
            )?
        };
        self.event_defs = if lt38 {
            read_array(
                c,
                h.events_offset as u64,
                h.events_size as i64,
                size_event_def(v, &s),
                |cc| read_event_def(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.events.offset as u64,
                h.events.size as i64,
                size_event_def(v, &s),
                |cc| read_event_def(cc, v, &s),
            )?
        };
        self.generic_containers = if lt38 {
            read_array(
                c,
                h.generic_containers_offset as u64,
                h.generic_containers_size as i64,
                size_generic_container(v, &s),
                |cc| read_generic_container(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.generic_containers.offset as u64,
                h.generic_containers.size as i64,
                size_generic_container(v, &s),
                |cc| read_generic_container(cc, v, &s),
            )?
        };
        self.generic_parameters = if lt38 {
            read_array(
                c,
                h.generic_parameters_offset as u64,
                h.generic_parameters_size as i64,
                size_generic_parameter(&s),
                |cc| read_generic_parameter(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.generic_parameters.offset as u64,
                h.generic_parameters.size as i64,
                size_generic_parameter(&s),
                |cc| read_generic_parameter(cc, v, &s),
            )?
        };
        self.constraint_indices = if lt38 {
            read_array(
                c,
                h.generic_parameter_constraints_offset as u64,
                h.generic_parameter_constraints_size as i64,
                s[IndexKind::Type as usize],
                |cc| read_constraint_index(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.generic_parameter_constraints.offset as u64,
                h.generic_parameter_constraints.size as i64,
                s[IndexKind::Type as usize],
                |cc| read_constraint_index(cc, v, &s),
            )?
        };
        self.vtable_methods = if lt38 {
            read_array_count(
                c,
                h.vtable_methods_offset as u64,
                h.vtable_methods_size as i64 / 4,
                |cc| cc.read_u32(),
            )?
        } else {
            read_array_count(
                c,
                h.vtable_methods.offset as u64,
                h.vtable_methods.size as i64 / 4,
                |cc| cc.read_u32(),
            )?
        };
        self.string_literals = if lt38 {
            read_array(
                c,
                h.string_literal_offset as u64,
                h.string_literal_size as i64,
                size_string_literal(v),
                |cc| read_string_literal(cc, v, &s),
            )?
        } else {
            read_array(
                c,
                h.string_literals.offset as u64,
                h.string_literals.size as i64,
                size_string_literal(v),
                |cc| read_string_literal(cc, v, &s),
            )?
        };
        if v > 16.0 {
            self.field_refs = if lt38 {
                read_array(
                    c,
                    h.field_refs_offset as u64,
                    h.field_refs_size as i64,
                    size_field_ref(&s),
                    |cc| read_field_ref(cc, v, &s),
                )?
            } else {
                read_array(
                    c,
                    h.field_refs.offset as u64,
                    h.field_refs.size as i64,
                    size_field_ref(&s),
                    |cc| read_field_ref(cc, v, &s),
                )?
            };
            if v < 27.0 {
                // These header values are BYTE SIZES, not element counts:
                // divide by the record size (8 bytes here). For this v24.2
                // file the lists "count" 119248 is bytes (14906 lists of
                // 8 bytes, ending exactly at the pairs offset), and reading
                // it as 119248 elements overruns EOF.
                let lists = read_array(
                    c,
                    h.metadata_usage_lists_offset as u64,
                    h.metadata_usage_lists_count as i64,
                    8,
                    read_metadata_usage_list,
                )?;
                let pairs = read_array(
                    c,
                    h.metadata_usage_pairs_offset as u64,
                    h.metadata_usage_pairs_count as i64,
                    8,
                    read_metadata_usage_pair,
                )?;
                self.process_metadata_usage(&lists, &pairs);
            }
        }
        if v > 20.0 && v < 29.0 {
            // Same byte-size convention as above: attributes_info_count
            // is bytes, divided by the record size (12 for v>=24.1, 8
            // otherwise). For this v24.2 file it is 86484 bytes = 7207
            // ranges, ending exactly at the attribute_types offset.
            self.attribute_type_ranges = read_array(
                c,
                h.attributes_info_offset as u64,
                h.attributes_info_count as i64,
                size_custom_attribute_type_range(v),
                |cc| read_custom_attribute_type_range(cc, v, &s),
            )?;
            self.attribute_types = read_array_count(
                c,
                h.attribute_types_offset as u64,
                h.attribute_types_count as i64 / 4,
                |cc| cc.read_i32(),
            )?;
        }
        if v >= 29.0 {
            self.attribute_data_ranges = if lt38 {
                read_array(
                    c,
                    h.attribute_data_range_offset as u64,
                    h.attribute_data_range_size as i64,
                    size_custom_attribute_data_range(),
                    read_custom_attribute_data_range,
                )?
            } else {
                read_array(
                    c,
                    h.attribute_data_ranges.offset as u64,
                    h.attribute_data_ranges.size as i64,
                    size_custom_attribute_data_range(),
                    read_custom_attribute_data_range,
                )?
            };
        }
        if v > 24.0 {
            for (img_idx, image_def) in self.image_defs.iter().enumerate() {
                let mut dic = HashMap::new();
                let end =
                    image_def.custom_attribute_start + image_def.custom_attribute_count as i32;
                for i in image_def.custom_attribute_start..end {
                    if i >= 0 {
                        if v >= 29.0 {
                            if let Some(r) = self.attribute_data_ranges.get(i as usize) {
                                dic.insert(r.token, i);
                            }
                        } else if let Some(r) = self.attribute_type_ranges.get(i as usize) {
                            dic.insert(r.token, i);
                        }
                    }
                }
                self.attribute_type_ranges_dic.insert(img_idx, dic);
            }
        }
        if v <= 24.1 {
            // Same byte-size convention: rgctx_entries_count is bytes,
            // divided by the record size — 8 bytes for v<=24.1 (type +
            // data, both i32) regardless of pointer size.
            self.rgctx_entries = read_array(
                c,
                h.rgctx_entries_offset as u64,
                h.rgctx_entries_count as i64,
                size_rgctx_definition(v, false),
                |cc| read_rgctx_definition(cc, v, &s),
            )?;
        }
        if v >= 108.0 {
            self.rgctx_ranges = read_array(
                c,
                h.rgctx_ranges.offset as u64,
                h.rgctx_ranges.size as i64,
                12,
                read_token_range_pair,
            )?;
            self.rgctx_values = self.read_rgctx_values(c)?;
        }
        if v >= 110.0 {
            let infos = read_array_count(
                c,
                h.generated_method_type_infos.offset as u64,
                h.generated_method_type_infos.count as i64,
                read_generated_method_type_info,
            )?;
            self.generated_method_tokens = read_array_count(
                c,
                h.generated_method_tokens.offset as u64,
                h.generated_method_tokens.size as i64 / 4,
                |cc| cc.read_u32(),
            )?;
            for info in infos {
                self.generated_method_type_info_dic
                    .insert(info.type_index, info);
            }
            self.generated_methods_start = self
                .method_defs
                .len()
                .saturating_sub(self.generated_method_tokens.len());
            self.synthesize_tokens();
        }
        if v >= 111.0 {
            self.read_method_sigs(c)?;
        }
        Ok(())
    }

    fn read_rgctx_values(&self, c: &Cursor) -> Result<Vec<Il2CppRGCTXDefinition>> {
        let count = self.header.rgctx_values.count as usize;
        let stride = if count > 0 {
            (self.header.rgctx_values.size / self.header.rgctx_values.count) as usize
        } else {
            5
        };
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            c.set_position(self.header.rgctx_values.offset as u64 + (i * stride) as u64);
            let ty = c.read_u8()?;
            let data = c.read_i32()?;
            out.push(Il2CppRGCTXDefinition {
                type_pre29: 0,
                type_post29: ty as u64,
                data: Some(Il2CppRGCTXDefinitionData {
                    rgctx_data_dummy: data,
                }),
                data_ptr: 0,
            });
        }
        Ok(out)
    }

    fn read_method_sigs(&mut self, c: &Cursor) -> Result<()> {
        let s = self.index_sizes;
        for mi in 0..self.method_defs.len() {
            let sig_off = self.method_defs[mi].method_sig_offset;
            c.set_position(self.header.method_sigs.offset as u64 + sig_off as u64);
            let return_type = c.read_index(s[IndexKind::Type as usize])?;
            let parameter_count = c.read_compressed_u32()?;
            self.method_defs[mi].return_type = return_type;
            self.method_defs[mi].parameter_count = parameter_count as u16;
            for j in 0..parameter_count as usize {
                let t = c.read_index(s[IndexKind::Type as usize])?;
                let pidx = self.method_defs[mi].parameter_start as usize + j;
                if let Some(p) = self.parameter_defs.get_mut(pidx) {
                    p.type_index = t;
                }
            }
        }
        Ok(())
    }

    fn synthesize_tokens(&mut self) {
        const TYPE_DEF: u32 = 0x02000000;
        const FIELD_DEF: u32 = 0x04000000;
        const METHOD_DEF: u32 = 0x06000000;
        const EVENT: u32 = 0x14000000;
        const PROPERTY: u32 = 0x17000000;
        for image_def in self.image_defs.clone() {
            let type_end = image_def.type_start + image_def.type_count as i32;
            for type_index in image_def.type_start..type_end {
                let type_def = self.type_defs[type_index as usize].clone();
                self.type_defs[type_index as usize].token =
                    TYPE_DEF | ((type_index - image_def.type_start + 1) as u32);
                for i in 0..type_def.field_count {
                    let fi = (type_def.field_start + i as i32) as usize;
                    if let Some(f) = self.field_defs.get_mut(fi) {
                        f.token = FIELD_DEF | ((fi as i32 - image_def.field_start + 1) as u32);
                    }
                }
                for i in 0..type_def.property_count {
                    let pi = (type_def.property_start + i as i32) as usize;
                    if let Some(p) = self.property_defs.get_mut(pi) {
                        p.token = PROPERTY | ((pi as i32 - image_def.property_start + 1) as u32);
                    }
                }
                for i in 0..type_def.event_count {
                    let ei = (type_def.event_start + i as i32) as usize;
                    if let Some(e) = self.event_defs.get_mut(ei) {
                        e.token = EVENT | ((ei as i32 - image_def.event_start + 1) as u32);
                    }
                }
                let generated_info = self
                    .generated_method_type_info_dic
                    .get(&type_index)
                    .cloned();
                for i in 0..type_def.method_count {
                    let method_index = self.get_type_method_index(&type_def, type_index, i as i32);
                    if let Some(md) = self.method_defs.get_mut(method_index as usize) {
                        if type_def.has_generated_methods()
                            && generated_info.is_some()
                            && method_index
                                >= generated_info.as_ref().unwrap().generated_method_start
                        {
                            md.token = self.generated_method_tokens
                                [(method_index as usize) - self.generated_methods_start];
                        } else {
                            md.token =
                                METHOD_DEF | ((method_index - image_def.method_start + 1) as u32);
                        }
                    }
                }
            }
        }
    }

    /// Version 110+: a type with generated methods has them in a second range.
    pub fn get_type_method_index(
        &self,
        type_def: &Il2CppTypeDefinition,
        type_def_index: i32,
        local_index: i32,
    ) -> i32 {
        if self.version < 110.0
            || !type_def.has_generated_methods()
            || !self
                .generated_method_type_info_dic
                .contains_key(&type_def_index)
        {
            return type_def.method_start + local_index;
        }
        let info = &self.generated_method_type_info_dic[&type_def_index];
        let non_generated = type_def.method_count as i32 - info.generated_method_count as i32;
        if local_index < non_generated {
            type_def.method_start + local_index
        } else {
            info.generated_method_start + (local_index - non_generated)
        }
    }

    /// Version 108+: read the three method-spec tables + generic method functions tables.
    pub fn read_generic_tables(
        &mut self,
        generic_method_pointers_count: i64,
        invoker_pointers_count: i64,
    ) -> Result<(
        Vec<crate::model::types::Il2CppMethodSpec>,
        Vec<crate::model::types::Il2CppGenericMethodFunctionsDefinitions>,
    )> {
        use crate::model::types::*;
        self.index_sizes[IndexKind::MethodPointerTable as usize] =
            get_index_size(generic_method_pointers_count);
        self.index_sizes[IndexKind::InvokerTable as usize] = get_index_size(invoker_pointers_count);
        let s = self.index_sizes;
        let expected_stride = s[IndexKind::GenericMethod as usize]
            + s[IndexKind::MethodPointerTable as usize]
            + s[IndexKind::InvokerTable as usize];
        check_stride(
            &self.header.generic_method_functions_definitions,
            expected_stride,
            "genericMethodFunctionsDefinitions",
        )?;
        check_stride(
            &self
                .header
                .generic_method_functions_definitions_with_adjustor,
            expected_stride + s[IndexKind::AdjustorThunk as usize],
            "genericMethodFunctionsDefinitionsWithAdjustor",
        )?;
        let c = Cursor::new(&self.data, false);
        let h = self.header.clone();
        let on_generic = read_array(
            &c,
            h.method_specs_on_generic_type.offset as u64,
            h.method_specs_on_generic_type.size as i64,
            size_method_spec_on_generic_type(&s),
            |cc| read_method_spec_on_generic_type(cc, self.version, &s),
        )?;
        let generic_on_type = read_array(
            &c,
            h.generic_method_specs_on_type.offset as u64,
            h.generic_method_specs_on_type.size as i64,
            size_generic_method_spec_on_type(&s),
            |cc| read_generic_method_spec_on_type(cc, self.version, &s),
        )?;
        let both = read_array(
            &c,
            h.method_specs.offset as u64,
            h.method_specs.size as i64,
            size_metadata_method_spec(&s),
            |cc| read_metadata_method_spec(cc, self.version, &s),
        )?;
        let mut method_specs =
            Vec::with_capacity(on_generic.len() + generic_on_type.len() + both.len());
        for spec in on_generic {
            method_specs.push(Il2CppMethodSpec {
                method_definition_index: spec.method_definition_index,
                class_index_index: spec.class_index_index,
                method_index_index: -1,
            });
        }
        for spec in generic_on_type {
            method_specs.push(Il2CppMethodSpec {
                method_definition_index: spec.method_definition_index,
                class_index_index: -1,
                method_index_index: spec.method_index_index,
            });
        }
        for spec in both {
            method_specs.push(Il2CppMethodSpec {
                method_definition_index: spec.method_definition_index,
                class_index_index: spec.class_index_index,
                method_index_index: spec.method_index_index,
            });
        }
        let plain = read_array(
            &c,
            h.generic_method_functions_definitions.offset as u64,
            h.generic_method_functions_definitions.size as i64,
            s[IndexKind::GenericMethod as usize]
                + s[IndexKind::MethodPointerTable as usize]
                + s[IndexKind::InvokerTable as usize],
            |cc| read_generic_method_functions(cc, self.version, &s),
        )?;
        let with_adjustor = read_array(
            &c,
            h.generic_method_functions_definitions_with_adjustor.offset as u64,
            h.generic_method_functions_definitions_with_adjustor.size as i64,
            s[IndexKind::GenericMethod as usize]
                + s[IndexKind::MethodPointerTable as usize]
                + s[IndexKind::InvokerTable as usize]
                + s[IndexKind::AdjustorThunk as usize],
            |cc| read_generic_method_functions_with_adjustor(cc, self.version, &s),
        )?;
        let mut table = Vec::with_capacity(plain.len() + with_adjustor.len());
        for e in plain {
            table.push(Il2CppGenericMethodFunctionsDefinitions {
                generic_method_index: e.generic_method_index,
                indices: Il2CppGenericMethodIndices {
                    method_index: e.method_index,
                    invoker_index: e.invoker_index,
                    adjustor_thunk: -1,
                },
            });
        }
        for e in with_adjustor {
            table.push(Il2CppGenericMethodFunctionsDefinitions {
                generic_method_index: e.generic_method_index,
                indices: Il2CppGenericMethodIndices {
                    method_index: e.method_index,
                    invoker_index: e.invoker_index,
                    adjustor_thunk: e.adjustor_thunk_index,
                },
            });
        }
        Ok((method_specs, table))
    }

    pub fn get_image_rgctxs(
        &self,
        image_def: &Il2CppImageDefinition,
    ) -> HashMap<u32, Vec<Il2CppRGCTXDefinition>> {
        let mut result = HashMap::new();
        let end = image_def.rgctx_ranges_start + image_def.rgctx_ranges_count;
        for i in image_def.rgctx_ranges_start..end {
            if let Some(range) = self.rgctx_ranges.get(i as usize) {
                let defs: Vec<Il2CppRGCTXDefinition> = self
                    .rgctx_values
                    .iter()
                    .skip(range.range.start as usize)
                    .take(range.range.length as usize)
                    .cloned()
                    .collect();
                result.insert(range.token, defs);
            }
        }
        result
    }

    pub fn get_field_default_value_from_index(
        &self,
        index: i32,
    ) -> Option<&Il2CppFieldDefaultValue> {
        self.field_default_values_dic.get(&index)
    }
    pub fn get_parameter_default_value_from_index(
        &self,
        index: i32,
    ) -> Option<&Il2CppParameterDefaultValue> {
        self.parameter_default_values_dic.get(&index)
    }

    pub fn get_default_value_from_index(&self, index: i32) -> u64 {
        (if self.version < 38.0 {
            self.header.field_and_parameter_default_value_data_offset
        } else {
            self.header.field_and_parameter_default_value_data.offset
        }) as u64
            + index as u64
    }

    pub fn get_string_from_index(&self, index: u32) -> String {
        if let Some(s) = self.string_cache.borrow().get(&index) {
            return s.clone();
        }
        let base = if self.version <= 35.0 {
            self.header.string_offset
        } else {
            self.header.strings.offset
        };
        let c = Cursor::new(&self.data, false);
        let result = c
            .read_string_to_null(base as u64 + index as u64)
            .unwrap_or_default();
        self.string_cache.borrow_mut().insert(index, result.clone());
        result
    }

    pub fn get_custom_attribute_index(
        &self,
        image_index: usize,
        custom_attribute_index: i32,
        token: u32,
    ) -> i32 {
        if self.version > 24.0 {
            if let Some(dic) = self.attribute_type_ranges_dic.get(&image_index) {
                if let Some(i) = dic.get(&token) {
                    return *i;
                }
                return -1;
            }
            -1
        } else {
            custom_attribute_index
        }
    }

    pub fn get_string_literal_from_index(&self, index: usize) -> String {
        let current = match self.string_literals.get(index) {
            Some(l) => l,
            None => return String::new(),
        };
        let string_length = if index < self.string_literals.len() - 1 {
            self.string_literals[index + 1].data_index - current.data_index
        } else {
            (if self.version < 38.0 {
                self.header.string_literal_data_size
            } else {
                self.header.string_literal_data.size as i32
            }) - current.data_index
        };
        let base = if self.version < 38.0 {
            self.header.string_literal_data_offset
        } else {
            self.header.string_literal_data.offset
        };
        let pos = base as u64 + current.data_index as u64;
        let c = Cursor::new(&self.data, false);
        c.set_position(pos);
        match c.read_bytes(string_length.max(0) as usize) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => String::new(),
        }
    }

    fn process_metadata_usage(
        &mut self,
        lists: &[Il2CppMetadataUsageList],
        pairs: &[Il2CppMetadataUsagePair],
    ) {
        let mut dic: HashMap<Il2CppMetadataUsage, BTreeMap<u32, u32>> = HashMap::new();
        for i in 1..=6u32 {
            dic.insert(Il2CppMetadataUsage::from_u32(i), BTreeMap::new());
        }
        for list in lists {
            for i in 0..list.count {
                let offset = (list.start + i) as usize;
                if offset >= pairs.len() {
                    continue;
                }
                let pair = &pairs[offset];
                let usage = Il2CppMetadataUsage::from_u32(get_encoded_index_type(
                    pair.encoded_source_index,
                ));
                let decoded =
                    Self::get_decoded_method_index(self.version, pair.encoded_source_index);
                dic.entry(usage)
                    .or_default()
                    .insert(pair.destination_index, decoded);
            }
        }
        let max_key = dic
            .values()
            .map(|v| v.keys().max().copied().unwrap_or(0))
            .max()
            .unwrap_or(0);
        self.metadata_usages_count = max_key as i64 + 1;
        self.metadata_usage_dic = dic;
    }

    /// Version 108 removed kIl2CppMetadataUsageIl2CppType; later kinds shift down by one.
    pub fn decode_usage(&self, encoded_index: u32) -> Il2CppMetadataUsage {
        let mut usage = get_encoded_index_type(encoded_index);
        if self.version >= 108.0 && usage >= 2 {
            usage += 1;
        }
        Il2CppMetadataUsage::from_u32(usage)
    }

    pub fn get_decoded_method_index(version: f64, index: u32) -> u32 {
        if version >= 27.0 {
            (index & 0x1FFFFFFE) >> 1
        } else {
            index & 0x1FFFFFFF
        }
    }

    /// Metadata.SizeOf for Il2CppTypeDefinition (used by the dumped-binary path).
    pub fn size_of_type_definition(&self) -> usize {
        size_type_def(self.version, &self.index_sizes)
    }
    pub fn size_of_generic_parameter(&self) -> usize {
        size_generic_parameter(&self.index_sizes)
    }
}

fn read_header_at(c: &Cursor, addr: u64, version: f64) -> Result<Il2CppGlobalMetadataHeader> {
    c.set_position(addr);
    read_header(c, version)
}

fn check_stride(section: &Il2CppSectionMetadata, expected: usize, name: &str) -> Result<()> {
    if section.count > 0 && (section.size / section.count) as usize != expected {
        return Err(anyhow!(
            "ERROR: Unexpected {name} stride {}, expected {expected}.",
            section.size / section.count
        ));
    }
    Ok(())
}
