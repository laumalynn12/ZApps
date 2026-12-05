//! Script output: script.json and stringliteral.json scanning.

use super::json::{
    get_method_type_signature, serialize_script_json, serialize_string_literals, ScriptJson,
    ScriptMetadata, ScriptMetadataMethod, ScriptMethod, ScriptString, StringLiteralEntry,
};
use super::structs::{fix_name, StructGenerator};
use crate::constants::*;
use crate::metadata::tables::Il2CppMetadataUsage;
use crate::metadata::Metadata;
use crate::model::types::{read_generic_class, Il2CppTypeEnum};
use crate::output::header as hc;
use anyhow::Result;

impl<'a> StructGenerator<'a> {
    pub fn write_script(&mut self, output_dir: &str) -> Result<()> {
        let metadata = self.executor.metadata;
        let mut json = ScriptJson::default();
        for image_def in &metadata.image_defs {
            let image_name = metadata.get_string_from_index(image_def.name_index);
            let type_end = image_def.type_start + image_def.type_count as i32;
            for type_index in image_def.type_start..type_end {
                let type_def = metadata.type_defs[type_index as usize].clone();
                self.type_def_image_names
                    .insert(type_index, image_name.clone());
                self.create_struct_name_dic(&type_def, type_index);
            }
        }
        for (type_idx, il2cpp_type) in self.il2cpp().types.iter().enumerate() {
            if il2cpp_type.ty != Il2CppTypeEnum::GenericInst {
                continue;
            }
            let generic_class = match self.il2cpp().map_vatr_read(il2cpp_type.datapoint, |c| {
                read_generic_class(c, self.il2cpp().version)
            }) {
                Ok(g) => g,
                Err(_) => continue,
            };
            let type_def_idx = match self
                .executor
                .get_generic_class_type_definition(&generic_class)
            {
                Some(i) => i,
                None => continue,
            };
            let type_def = metadata.type_defs[type_def_idx].clone();
            let type_base_name = self
                .struct_name_dic
                .get(&(type_def_idx as i32))
                .cloned()
                .unwrap_or_default();
            let type_to_replace_name =
                fix_name(&self.executor.get_type_def_name(&type_def, true, true));
            let type_replace_name =
                fix_name(&self.executor.get_type_name(il2cpp_type, true, false));
            let type_struct_name =
                type_base_name.replace(&type_to_replace_name, &type_replace_name);
            self.name_generic_class_dic
                .insert(type_struct_name.clone(), type_idx);
            self.generic_class_struct_name_dic
                .insert(il2cpp_type.datapoint, type_struct_name);
        }
        for image_def in &metadata.image_defs.clone() {
            let image_name = metadata.get_string_from_index(image_def.name_index);
            let type_end = image_def.type_start + image_def.type_count as i32;
            for type_index in image_def.type_start..type_end {
                let type_def = metadata.type_defs[type_index as usize].clone();
                self.add_struct(&type_def, type_index);
                let type_name = self.executor.get_type_def_name(&type_def, true, true);
                for local_method_index in 0..type_def.method_count {
                    let i = metadata.get_type_method_index(
                        &type_def,
                        type_index,
                        local_method_index as i32,
                    );
                    let method_def = metadata.method_defs[i as usize].clone();
                    let method_name = metadata.get_string_from_index(method_def.name_index);
                    let method_pointer = self.il2cpp().get_method_pointer(&image_name, &method_def);
                    if method_pointer > 0 {
                        let mut method_type_signature: Vec<Il2CppTypeEnum> = Vec::new();
                        let mut script_method = ScriptMethod {
                            address: self.il2cpp().get_rva(method_pointer),
                            ..Default::default()
                        };
                        let method_full_name = format!("{type_name}$${method_name}");
                        script_method.name = method_full_name.clone();
                        let method_return_type =
                            self.il2cpp().types[method_def.return_type as usize].clone();
                        let mut return_type = self.parse_type(&method_return_type, None);
                        if method_return_type.byref == 1 {
                            return_type += "*";
                        }
                        method_type_signature.push(if method_return_type.byref == 1 {
                            Il2CppTypeEnum::Ptr
                        } else {
                            method_return_type.ty
                        });
                        let mut signature =
                            format!("{return_type} {} (", fix_name(&method_full_name));
                        let mut parameter_strs: Vec<String> = Vec::new();
                        if (method_def.flags as u32 & METHOD_ATTRIBUTE_STATIC) == 0 {
                            let this_type = self.parse_type(
                                &self.il2cpp().types[type_def.byval_type_index as usize],
                                None,
                            );
                            method_type_signature
                                .push(self.il2cpp().types[type_def.byval_type_index as usize].ty);
                            parameter_strs.push(format!("{this_type} __this"));
                        } else if self.il2cpp().version <= 24.0 {
                            method_type_signature.push(Il2CppTypeEnum::Ptr);
                            parameter_strs.push("Il2CppObject* __this".to_string());
                        }
                        for j in 0..method_def.parameter_count {
                            let parameter_def = metadata.parameter_defs
                                [(method_def.parameter_start + j as i32) as usize]
                                .clone();
                            let parameter_name =
                                metadata.get_string_from_index(parameter_def.name_index);
                            let parameter_type =
                                self.il2cpp().types[parameter_def.type_index as usize].clone();
                            let mut parameter_c_type = self.parse_type(&parameter_type, None);
                            if parameter_type.byref == 1 {
                                parameter_c_type += "*";
                            }
                            method_type_signature.push(if parameter_type.byref == 1 {
                                Il2CppTypeEnum::Ptr
                            } else {
                                parameter_type.ty
                            });
                            parameter_strs
                                .push(format!("{parameter_c_type} {}", fix_name(&parameter_name)));
                        }
                        method_type_signature.push(Il2CppTypeEnum::Ptr);
                        parameter_strs.push("const MethodInfo* method".to_string());
                        signature += &parameter_strs.join(", ");
                        signature += ");";
                        script_method.signature = signature;
                        script_method.type_signature =
                            get_method_type_signature(&method_type_signature);
                        json.script_method.push(script_method);
                    }
                    if let Some(method_specs) = self
                        .il2cpp()
                        .method_definition_method_specs
                        .get(&i)
                        .cloned()
                    {
                        for method_spec in method_specs {
                            let generic_method_pointer = self
                                .il2cpp()
                                .method_spec_generic_method_pointers
                                .get(&method_spec)
                                .copied()
                                .unwrap_or(0);
                            if generic_method_pointer > 0 {
                                let mut method_type_signature: Vec<Il2CppTypeEnum> = Vec::new();
                                let mut script_method = ScriptMethod {
                                    address: self.il2cpp().get_rva(generic_method_pointer),
                                    ..Default::default()
                                };
                                let method_info_name =
                                    format!("MethodInfo_{:X}", script_method.address);
                                let struct_type_name = self
                                    .struct_name_dic
                                    .get(&type_index)
                                    .cloned()
                                    .unwrap_or_default();
                                let rgctxs = self.generate_rgctx(&image_name, &method_def);
                                if self.method_info_cache.insert(generic_method_pointer) {
                                    self.generate_method_info(
                                        &method_info_name,
                                        &struct_type_name,
                                        &rgctxs,
                                    );
                                }
                                let (spec_type_name, spec_method_name) =
                                    self.executor.get_method_spec_name(&method_spec, true);
                                let method_full_name =
                                    format!("{spec_type_name}$${spec_method_name}");
                                script_method.name = method_full_name.clone();
                                let generic_context =
                                    self.executor.get_method_spec_generic_context(&method_spec);
                                let method_return_type =
                                    self.il2cpp().types[method_def.return_type as usize].clone();
                                let mut return_type =
                                    self.parse_type(&method_return_type, Some(&generic_context));
                                if method_return_type.byref == 1 {
                                    return_type += "*";
                                }
                                method_type_signature.push(if method_return_type.byref == 1 {
                                    Il2CppTypeEnum::Ptr
                                } else {
                                    method_return_type.ty
                                });
                                let mut signature =
                                    format!("{return_type} {} (", fix_name(&method_full_name));
                                let mut parameter_strs: Vec<String> = Vec::new();
                                if (method_def.flags as u32 & METHOD_ATTRIBUTE_STATIC) == 0 {
                                    let this_type: String;
                                    if method_spec.class_index_index != -1 {
                                        let type_base_name = self
                                            .struct_name_dic
                                            .get(&type_index)
                                            .cloned()
                                            .unwrap_or_default();
                                        let type_to_replace_name = fix_name(&type_name);
                                        let type_replace_name = fix_name(&spec_type_name);
                                        let type_struct_name = type_base_name
                                            .replace(&type_to_replace_name, &type_replace_name);
                                        if let Some(il2cpp_type) =
                                            self.name_generic_class_dic.get(&type_struct_name)
                                        {
                                            let t = self.il2cpp().types[*il2cpp_type].clone();
                                            this_type = self.parse_type(&t, None);
                                            method_type_signature.push(t.ty);
                                        } else {
                                            this_type = self.parse_type(
                                                &self.il2cpp().types
                                                    [type_def.byval_type_index as usize],
                                                None,
                                            );
                                            method_type_signature.push(
                                                self.il2cpp().types
                                                    [type_def.byval_type_index as usize]
                                                    .ty,
                                            );
                                        }
                                    } else {
                                        this_type = self.parse_type(
                                            &self.il2cpp().types
                                                [type_def.byval_type_index as usize],
                                            None,
                                        );
                                        method_type_signature.push(
                                            self.il2cpp().types[type_def.byval_type_index as usize]
                                                .ty,
                                        );
                                    }
                                    parameter_strs.push(format!("{this_type} __this"));
                                } else if self.il2cpp().version <= 24.0 {
                                    method_type_signature.push(Il2CppTypeEnum::Ptr);
                                    parameter_strs.push("Il2CppObject* __this".to_string());
                                }
                                for j in 0..method_def.parameter_count {
                                    let parameter_def = metadata.parameter_defs
                                        [(method_def.parameter_start + j as i32) as usize]
                                        .clone();
                                    let parameter_name =
                                        metadata.get_string_from_index(parameter_def.name_index);
                                    let parameter_type = self.il2cpp().types
                                        [parameter_def.type_index as usize]
                                        .clone();
                                    let mut parameter_c_type =
                                        self.parse_type(&parameter_type, Some(&generic_context));
                                    if parameter_type.byref == 1 {
                                        parameter_c_type += "*";
                                    }
                                    method_type_signature.push(if parameter_type.byref == 1 {
                                        Il2CppTypeEnum::Ptr
                                    } else {
                                        parameter_type.ty
                                    });
                                    parameter_strs.push(format!(
                                        "{parameter_c_type} {}",
                                        fix_name(&parameter_name)
                                    ));
                                }
                                method_type_signature.push(Il2CppTypeEnum::Ptr);
                                parameter_strs.push(format!("const {method_info_name}* method"));
                                signature += &parameter_strs.join(", ");
                                signature += ");";
                                script_method.signature = signature;
                                script_method.type_signature =
                                    get_method_type_signature(&method_type_signature);
                                json.script_method.push(script_method);
                            }
                        }
                    }
                }
            }
        }
        let mut ordered_pointers: Vec<u64> = Vec::new();
        if self.il2cpp().version >= 24.2 {
            for pair in self.il2cpp().code_gen_module_method_pointers.values() {
                ordered_pointers.extend_from_slice(pair);
            }
        } else {
            ordered_pointers.extend_from_slice(&self.il2cpp().method_pointers);
        }
        ordered_pointers.extend_from_slice(&self.il2cpp().generic_method_pointers);
        ordered_pointers.extend_from_slice(&self.il2cpp().invoker_pointers);
        if self.il2cpp().version < 29.0 {
            ordered_pointers.extend_from_slice(&self.executor.custom_attribute_generators);
        }
        if self.il2cpp().version >= 22.0 {
            ordered_pointers.extend_from_slice(&self.il2cpp().reverse_pinvoke_wrappers);
            ordered_pointers.extend_from_slice(&self.il2cpp().unresolved_virtual_call_pointers);
        }
        ordered_pointers.sort_unstable();
        ordered_pointers.dedup();
        ordered_pointers.retain(|x| *x != 0);
        json.addresses = ordered_pointers
            .iter()
            .map(|p| self.il2cpp().get_rva(*p))
            .collect();
        if self.il2cpp().version >= 27.0 {
            self.scan_metadata_usage(&mut json);
        } else if self.il2cpp().version > 16.0 && self.il2cpp().version < 27.0 {
            self.scan_metadata_usage_old(&mut json);
        }
        let literals: Vec<StringLiteralEntry> = json
            .script_string
            .iter()
            .map(|x| StringLiteralEntry {
                value: x.value.clone(),
                address: format!("0x{:X}", x.address),
            })
            .collect();
        std::fs::write(
            format!("{output_dir}stringliteral.json"),
            serialize_string_literals(&literals),
        )?;
        std::fs::write(
            format!("{output_dir}script.json"),
            serialize_script_json(&json),
        )?;
        // il2cpp.h — index-based, not a snapshot: AddGenericClassStruct
        // queues further generic classes (via ParseType) that must also be
        // emitted, as in the `for (i = 0; i < Count; i++)` loop.
        let mut gi = 0;
        while gi < self.generic_class_list.len() {
            let pointer = self.generic_class_list[gi];
            self.add_generic_class_struct(pointer);
            gi += 1;
        }
        for (idx, info) in self.struct_info_list.iter().enumerate() {
            self.struct_info_with_struct_name
                .insert(format!("{}_o", info.type_name), idx);
        }
        let mut header_struct = String::new();
        for idx in 0..self.struct_info_list.len() {
            header_struct += &self.recursion_struct_info(idx);
        }
        let version = self.il2cpp().version;
        let version_header: String = match version {
            22.0 => hc::HeaderV22.to_string(),
            23.0 | 24.0 => hc::HeaderV240.to_string(),
            24.1 => hc::HeaderV241.to_string(),
            v if (24.2..=24.5).contains(&v) => hc::HeaderV242.to_string(),
            v if (27.0..=27.2).contains(&v) => hc::HeaderV27.to_string(),
            v if v == 29.0 || v == 29.1 || v == 31.0 || v == 35.0 || v == 38.0 || v == 39.0 => {
                format!("{}{}", hc::HeaderV29, hc::MethodInfoV29)
            }
            v if v == 106.0 || v == 107.0 => format!("{}{}", hc::HeaderV106, hc::MethodInfoV29),
            v if v == 108.0 || v == 110.0 || v == 111.0 => {
                format!("{}{}", hc::HeaderV108, hc::MethodInfoV29)
            }
            _ => {
                // Print a warning and return without writing il2cpp.h.
                eprintln!(
                    "WARNING: This il2cpp version [{version}] does not support generating .h files"
                );
                return Ok(());
            }
        };
        let mut sb = String::new();
        sb += hc::GenericHeader;
        sb += &version_header;
        sb += &header_struct;
        sb += &self.array_class_header;
        sb += &self.method_info_header;
        std::fs::write(format!("{output_dir}il2cpp.h"), sb)?;
        Ok(())
    }

    fn scan_metadata_usage(&mut self, json: &mut ScriptJson) {
        let il2cpp = self.il2cpp();
        let helper = il2cpp.get_section_helper(
            self.metadata().method_defs.len() as i32,
            self.metadata().type_defs.len() as i32,
            self.metadata().image_defs.len() as i32,
        );
        let ps = il2cpp.pointer_size() as usize;
        for sec in &helper.data {
            let start = sec.offset as usize;
            let end = ((sec.offset_end as usize).min(il2cpp.data.len())).saturating_sub(ps);
            let mut off = start;
            while off < end {
                let addr = sec.offset + (off - start) as u64;
                if off + ps > il2cpp.data.len() {
                    break;
                }
                let metadata_value = if il2cpp.is32 {
                    u32::from_le_bytes(il2cpp.data[off..off + 4].try_into().unwrap()) as u64
                } else {
                    u64::from_le_bytes(il2cpp.data[off..off + 8].try_into().unwrap())
                };
                if metadata_value < u32::MAX as u64 {
                    let encoded_token = metadata_value as u32;
                    let usage = crate::metadata::get_encoded_index_type(encoded_token);
                    if (1..=7).contains(&usage) {
                        let decoded_index = Metadata::get_decoded_method_index(
                            self.metadata().version,
                            encoded_token,
                        );
                        if metadata_value == (((usage << 29) | (decoded_index << 1)) + 1) as u64 {
                            let va = il2cpp.map_rtva(addr).unwrap_or(0);
                            if va > 0 {
                                match self.metadata().decode_usage(encoded_token) {
                                    Il2CppMetadataUsage::TypeInfo => {
                                        if (decoded_index as usize) < il2cpp.types.len() {
                                            self.add_metadata_usage_type_info(
                                                json,
                                                decoded_index,
                                                va,
                                            );
                                        }
                                    }
                                    Il2CppMetadataUsage::Il2CppType => {
                                        if (decoded_index as usize) < il2cpp.types.len() {
                                            self.add_metadata_usage_il2cpp_type(
                                                json,
                                                decoded_index,
                                                va,
                                            );
                                        }
                                    }
                                    Il2CppMetadataUsage::MethodDef => {
                                        if (decoded_index as usize)
                                            < self.metadata().method_defs.len()
                                        {
                                            self.add_metadata_usage_method_def(
                                                json,
                                                decoded_index,
                                                va,
                                            );
                                        }
                                    }
                                    Il2CppMetadataUsage::FieldInfo => {
                                        if (decoded_index as usize)
                                            < self.metadata().field_refs.len()
                                        {
                                            self.add_metadata_usage_field_info(
                                                json,
                                                decoded_index,
                                                va,
                                                "Field$",
                                            );
                                        }
                                    }
                                    Il2CppMetadataUsage::StringLiteral => {
                                        if (decoded_index as usize)
                                            < self.metadata().string_literals.len()
                                        {
                                            self.add_metadata_usage_string_literal(
                                                json,
                                                decoded_index,
                                                va,
                                            );
                                        }
                                    }
                                    Il2CppMetadataUsage::MethodRef => {
                                        if (decoded_index as usize) < il2cpp.method_specs.len() {
                                            self.add_metadata_usage_method_ref(
                                                json,
                                                decoded_index,
                                                va,
                                            );
                                        }
                                    }
                                    Il2CppMetadataUsage::FieldRva => {
                                        if (decoded_index as usize)
                                            < self.metadata().field_refs.len()
                                        {
                                            self.add_metadata_usage_field_info(
                                                json,
                                                decoded_index,
                                                va,
                                                "FieldRva$",
                                            );
                                        }
                                    }
                                    Il2CppMetadataUsage::Invalid => {}
                                }
                            }
                        }
                    }
                }
                off += ps;
            }
        }
    }

    fn scan_metadata_usage_old(&mut self, json: &mut ScriptJson) {
        let dic = self.metadata().metadata_usage_dic.clone();
        let usages = self.il2cpp().metadata_usages.clone();
        // The usage kinds are scanned in this fixed order (TypeInfo,
        // Il2CppType, MethodDef, FieldInfo, StringLiteral, MethodRef).
        // Iterating the HashMap directly gives a random order per process
        // (RandomState), so script.json came out in a different order on
        // every run even though the entry set was identical.
        let kinds = [
            Il2CppMetadataUsage::TypeInfo,
            Il2CppMetadataUsage::Il2CppType,
            Il2CppMetadataUsage::MethodDef,
            Il2CppMetadataUsage::FieldInfo,
            Il2CppMetadataUsage::StringLiteral,
            Il2CppMetadataUsage::MethodRef,
        ];
        for usage in kinds {
            let Some(map) = dic.get(&usage) else { continue };
            for (dest, decoded) in map {
                let addr = usages.get(*dest as usize).copied().unwrap_or(0);
                match usage {
                    Il2CppMetadataUsage::TypeInfo => {
                        self.add_metadata_usage_type_info(json, *decoded, addr)
                    }
                    Il2CppMetadataUsage::Il2CppType => {
                        self.add_metadata_usage_il2cpp_type(json, *decoded, addr)
                    }
                    Il2CppMetadataUsage::MethodDef => {
                        self.add_metadata_usage_method_def(json, *decoded, addr)
                    }
                    Il2CppMetadataUsage::FieldInfo => {
                        self.add_metadata_usage_field_info(json, *decoded, addr, "Field$")
                    }
                    Il2CppMetadataUsage::StringLiteral => {
                        self.add_metadata_usage_string_literal(json, *decoded, addr)
                    }
                    Il2CppMetadataUsage::MethodRef => {
                        self.add_metadata_usage_method_ref(json, *decoded, addr)
                    }
                    _ => {}
                }
            }
        }
    }

    fn add_metadata_usage_type_info(&mut self, json: &mut ScriptJson, index: u32, address: u64) {
        let ty = self.il2cpp().types[index as usize].clone();
        let type_name = self.executor.get_type_name(&ty, true, false);
        let mut m = ScriptMetadata {
            address: self.il2cpp().get_rva(address),
            name: format!("{type_name}_TypeInfo"),
            ..Default::default()
        };
        let signature = self.get_il2cpp_struct_name(&ty, None);
        if signature.ends_with("_array") {
            m.signature = Some("Il2CppClass*".to_string());
        } else {
            m.signature = Some(format!("{}_c*", fix_name(&signature)));
        }
        json.script_metadata.push(m);
    }

    fn add_metadata_usage_il2cpp_type(&mut self, json: &mut ScriptJson, index: u32, address: u64) {
        let ty = self.il2cpp().types[index as usize].clone();
        let type_name = self.executor.get_type_name(&ty, true, false);
        let m = ScriptMetadata {
            address: self.il2cpp().get_rva(address),
            name: format!("{type_name}_var"),
            signature: Some("Il2CppType*".to_string()),
        };
        json.script_metadata.push(m);
    }

    fn add_metadata_usage_method_def(&mut self, json: &mut ScriptJson, index: u32, address: u64) {
        let method_def = self.metadata().method_defs[index as usize].clone();
        let type_def = self.metadata().type_defs[method_def.declaring_type as usize].clone();
        let type_name = self.executor.get_type_def_name(&type_def, true, true);
        let method_name = format!(
            "{type_name}.{}()",
            self.metadata().get_string_from_index(method_def.name_index)
        );
        let mut m = ScriptMetadataMethod {
            address: self.il2cpp().get_rva(address),
            name: format!("Method${method_name}"),
            ..Default::default()
        };
        let image_name = self
            .type_def_image_names
            .get(&(method_def.declaring_type))
            .cloned()
            .unwrap_or_default();
        let method_pointer = self.il2cpp().get_method_pointer(&image_name, &method_def);
        if method_pointer > 0 {
            m.method_address = self.il2cpp().get_rva(method_pointer);
        }
        json.script_metadata_method.push(m);
    }

    fn add_metadata_usage_field_info(
        &mut self,
        json: &mut ScriptJson,
        index: u32,
        address: u64,
        prefix: &str,
    ) {
        let field_ref = self.metadata().field_refs[index as usize].clone();
        let ty = self.il2cpp().types[field_ref.type_index as usize].clone();
        let type_def_idx = match self.get_type_definition(&ty) {
            Some(i) => i,
            None => return,
        };
        let type_def = self.metadata().type_defs[type_def_idx].clone();
        let field_def = self.metadata().field_defs
            [(type_def.field_start + field_ref.field_index) as usize]
            .clone();
        let field_name = format!(
            "{}.{}",
            self.executor.get_type_name(&ty, true, false),
            self.metadata().get_string_from_index(field_def.name_index)
        );
        let m = ScriptMetadata {
            address: self.il2cpp().get_rva(address),
            name: format!("{prefix}{field_name}"),
            ..Default::default()
        };
        json.script_metadata.push(m);
    }

    fn add_metadata_usage_string_literal(
        &mut self,
        json: &mut ScriptJson,
        index: u32,
        address: u64,
    ) {
        let s = ScriptString {
            address: self.il2cpp().get_rva(address),
            value: self
                .metadata()
                .get_string_literal_from_index(index as usize),
        };
        json.script_string.push(s);
    }

    fn add_metadata_usage_method_ref(&mut self, json: &mut ScriptJson, index: u32, address: u64) {
        let method_spec = match self.il2cpp().method_specs.get(index as usize) {
            Some(s) => s.clone(),
            // Obfuscated/garbage method-spec index; skip the entry.
            None => return,
        };
        let mut m = ScriptMetadataMethod {
            address: self.il2cpp().get_rva(address),
            ..Default::default()
        };
        let (tn, mn) = self.executor.get_method_spec_name(&method_spec, true);
        m.name = format!("Method${tn}.{mn}()");
        if let Some(ptr) = self
            .il2cpp()
            .method_spec_generic_method_pointers
            .get(&method_spec)
        {
            if *ptr > 0 {
                m.method_address = self.il2cpp().get_rva(*ptr);
            }
        }
        json.script_metadata_method.push(m);
    }
}
