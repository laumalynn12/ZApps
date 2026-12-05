//! Struct/script generation.
//!
//! Produces script.json, stringliteral.json and il2cpp.h.

use crate::binary::engine::Engine;
use crate::constants::*;
use crate::executor::Executor;
use crate::metadata::{tables::*, Metadata};
use crate::model::types::*;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct StructFieldInfo {
    pub field_type_name: String,
    pub field_name: String,
    pub is_value_type: bool,
    pub is_custom_type: bool,
}

#[derive(Debug, Clone, Default)]
pub struct StructRGCTXInfo {
    pub ty: Il2CppRGCTXDataType,
    pub type_name: String,
    pub class_name: String,
    pub method_name: String,
}

#[derive(Debug, Clone, Default)]
pub struct StructInfo {
    pub type_name: String,
    pub is_value_type: bool,
    pub parent: Option<String>,
    pub fields: Vec<StructFieldInfo>,
    pub static_fields: Vec<StructFieldInfo>,
    /// VTable slots; None = unknown slot.
    pub vtable_method: Vec<Option<String>>,
    pub rgctxs: Vec<StructRGCTXInfo>,
}

const KEYWORDS: &[&str] = &[
    "klass",
    "monitor",
    "register",
    "_cs",
    "auto",
    "friend",
    "template",
    "flat",
    "default",
    "_ds",
    "interrupt",
    "unsigned",
    "signed",
    "asm",
    "if",
    "case",
    "break",
    "continue",
    "do",
    "new",
    "_",
    "short",
    "union",
    "class",
    "namespace",
];
const SPECIAL_KEYWORDS: &[&str] = &["inline", "near", "far"];

pub fn fix_name(s: &str) -> String {
    let mut s = s.to_string();
    if KEYWORDS.contains(&s.as_str()) {
        s = format!("_{s}");
    } else if SPECIAL_KEYWORDS.contains(&s.as_str()) {
        s = format!("_{s}_");
    }
    if s.chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
    {
        return format!("_{s}");
    }
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub struct StructGenerator<'a> {
    pub executor: &'a Executor<'a>,
    pub(crate) type_def_image_names: HashMap<i32, String>,
    pub(crate) struct_name_hash_set: HashSet<String>,
    pub(crate) struct_info_list: Vec<StructInfo>,
    pub(crate) struct_info_with_struct_name: HashMap<String, usize>,
    pub(crate) struct_cache: HashSet<usize>,
    pub(crate) struct_name_dic: HashMap<i32, String>,
    pub(crate) generic_class_struct_name_dic: HashMap<u64, String>,
    pub(crate) name_generic_class_dic: HashMap<String, usize>,
    pub(crate) generic_class_list: Vec<u64>,
    pub(crate) array_class_header: String,
    pub(crate) method_info_header: String,
    pub(crate) method_info_cache: HashSet<u64>,
}

impl<'a> StructGenerator<'a> {
    pub fn new(executor: &'a Executor<'a>) -> StructGenerator<'a> {
        StructGenerator {
            executor,
            type_def_image_names: HashMap::new(),
            struct_name_hash_set: HashSet::new(),
            struct_info_list: Vec::new(),
            struct_info_with_struct_name: HashMap::new(),
            struct_cache: HashSet::new(),
            struct_name_dic: HashMap::new(),
            generic_class_struct_name_dic: HashMap::new(),
            name_generic_class_dic: HashMap::new(),
            generic_class_list: Vec::new(),
            array_class_header: String::new(),
            method_info_header: String::new(),
            method_info_cache: HashSet::new(),
        }
    }

    pub(crate) fn metadata(&self) -> &'a Metadata {
        self.executor.metadata
    }
    pub(crate) fn il2cpp(&self) -> &'a Engine {
        self.executor.engine
    }
}

impl<'a> StructGenerator<'a> {
    pub(crate) fn get_type_definition(&self, il2cpp_type: &Il2CppType) -> Option<usize> {
        match il2cpp_type.ty {
            Il2CppTypeEnum::Void
            | Il2CppTypeEnum::Boolean
            | Il2CppTypeEnum::Char
            | Il2CppTypeEnum::I1
            | Il2CppTypeEnum::U1
            | Il2CppTypeEnum::I2
            | Il2CppTypeEnum::U2
            | Il2CppTypeEnum::I4
            | Il2CppTypeEnum::U4
            | Il2CppTypeEnum::I8
            | Il2CppTypeEnum::U8
            | Il2CppTypeEnum::R4
            | Il2CppTypeEnum::R8
            | Il2CppTypeEnum::String
            | Il2CppTypeEnum::TypedByRef
            | Il2CppTypeEnum::I
            | Il2CppTypeEnum::U
            | Il2CppTypeEnum::ValueType
            | Il2CppTypeEnum::Class
            | Il2CppTypeEnum::Object => Some(
                self.executor
                    .get_type_definition_from_il2cpp_type(il2cpp_type),
            ),
            Il2CppTypeEnum::GenericInst => {
                let gc = self
                    .il2cpp()
                    .map_vatr_read(il2cpp_type.datapoint, |c| {
                        read_generic_class(c, self.il2cpp().version)
                    })
                    .ok()?;
                self.executor.get_generic_class_type_definition(&gc)
            }
            _ => None,
        }
    }

    pub(crate) fn parse_type(
        &mut self,
        il2cpp_type: &Il2CppType,
        context: Option<&Il2CppGenericContext>,
    ) -> String {
        match il2cpp_type.ty {
            Il2CppTypeEnum::Void => "void".to_string(),
            Il2CppTypeEnum::Boolean => "bool".to_string(),
            Il2CppTypeEnum::Char => "uint16_t".to_string(),
            Il2CppTypeEnum::I1 => "int8_t".to_string(),
            Il2CppTypeEnum::U1 => "uint8_t".to_string(),
            Il2CppTypeEnum::I2 => "int16_t".to_string(),
            Il2CppTypeEnum::U2 => "uint16_t".to_string(),
            Il2CppTypeEnum::I4 => "int32_t".to_string(),
            Il2CppTypeEnum::U4 => "uint32_t".to_string(),
            Il2CppTypeEnum::I8 => "int64_t".to_string(),
            Il2CppTypeEnum::U8 => "uint64_t".to_string(),
            Il2CppTypeEnum::R4 => "float".to_string(),
            Il2CppTypeEnum::R8 => "double".to_string(),
            Il2CppTypeEnum::String => "System_String_o*".to_string(),
            Il2CppTypeEnum::Ptr => {
                if let Some(ori) = self.executor.type_index_of_ptr(il2cpp_type.datapoint) {
                    let ori_t = self.il2cpp().types[ori].clone();
                    format!("{}*", self.parse_type(&ori_t, None))
                } else {
                    "void*".to_string()
                }
            }
            Il2CppTypeEnum::ValueType => {
                let type_def_idx = self
                    .executor
                    .get_type_definition_from_il2cpp_type(il2cpp_type);
                let type_def = self.metadata().type_defs[type_def_idx].clone();
                if type_def.is_enum() {
                    let elem = self.il2cpp().types
                        [type_def.get_enum_element_type_index(self.il2cpp().version) as usize]
                        .clone();
                    return self.parse_type(&elem, None);
                }
                format!(
                    "{}_o",
                    self.struct_name_dic
                        .get(&(type_def_idx as i32))
                        .cloned()
                        .unwrap_or_default()
                )
            }
            Il2CppTypeEnum::Class => {
                let type_def_idx = self
                    .executor
                    .get_type_definition_from_il2cpp_type(il2cpp_type);
                format!(
                    "{}_o*",
                    self.struct_name_dic
                        .get(&(type_def_idx as i32))
                        .cloned()
                        .unwrap_or_default()
                )
            }
            Il2CppTypeEnum::Var => {
                if let Some(ctx) = context {
                    let generic_parameter = self
                        .executor
                        .get_generic_parameter_from_il2cpp_type(il2cpp_type);
                    if let Ok(generic_inst) = self
                        .il2cpp()
                        .map_vatr_read(ctx.class_inst, read_generic_inst)
                    {
                        if let Ok(pointers) = self.il2cpp().map_vatr_u64_array(
                            generic_inst.type_argv,
                            generic_inst.type_argc as u64,
                        ) {
                            let param =
                                self.metadata().generic_parameters[generic_parameter].clone();
                            if let Some(pointer) = pointers.get(param.num as usize) {
                                if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                    let ty = self.il2cpp().types[t].clone();
                                    return self.parse_type(&ty, None);
                                }
                            }
                        }
                    }
                }
                "Il2CppObject*".to_string()
            }
            Il2CppTypeEnum::Array => {
                if let Ok(array_type) = self
                    .il2cpp()
                    .map_vatr_read(il2cpp_type.datapoint, read_array_type)
                {
                    if let Some(element) = self.executor.type_index_of_ptr(array_type.etype) {
                        let elem = self.il2cpp().types[element].clone();
                        let element_struct_name = self.get_il2cpp_struct_name(&elem, context);
                        let type_struct_name = format!("{element_struct_name}_array");
                        if self.struct_name_hash_set.insert(type_struct_name.clone()) {
                            self.parse_array_class_struct(&elem, context);
                        }
                        return format!("{type_struct_name}*");
                    }
                }
                "Il2CppObject*".to_string()
            }
            Il2CppTypeEnum::GenericInst => {
                let generic_class = match self.il2cpp().map_vatr_read(il2cpp_type.datapoint, |c| {
                    read_generic_class(c, self.il2cpp().version)
                }) {
                    Ok(g) => g,
                    Err(_) => return "Il2CppObject*".to_string(),
                };
                let type_def_idx = match self
                    .executor
                    .get_generic_class_type_definition(&generic_class)
                {
                    Some(i) => i,
                    None => return "Il2CppObject*".to_string(),
                };
                let type_def = self.metadata().type_defs[type_def_idx].clone();
                let type_struct_name = self
                    .generic_class_struct_name_dic
                    .get(&il2cpp_type.datapoint)
                    .cloned()
                    .unwrap_or_default();
                if self.struct_name_hash_set.insert(type_struct_name.clone()) {
                    self.generic_class_list.push(il2cpp_type.datapoint);
                }
                if type_def.is_value_type() {
                    if type_def.is_enum() {
                        let elem = self.il2cpp().types
                            [type_def.get_enum_element_type_index(self.il2cpp().version) as usize]
                            .clone();
                        return self.parse_type(&elem, None);
                    }
                    return format!("{type_struct_name}_o");
                }
                format!("{type_struct_name}_o*")
            }
            Il2CppTypeEnum::TypedByRef => "Il2CppObject*".to_string(),
            Il2CppTypeEnum::I => "intptr_t".to_string(),
            Il2CppTypeEnum::U => "uintptr_t".to_string(),
            Il2CppTypeEnum::Object => "Il2CppObject*".to_string(),
            Il2CppTypeEnum::SzArray => {
                if let Some(element) = self.executor.type_index_of_ptr(il2cpp_type.datapoint) {
                    let elem = self.il2cpp().types[element].clone();
                    let element_struct_name = self.get_il2cpp_struct_name(&elem, context);
                    let type_struct_name = format!("{element_struct_name}_array");
                    if self.struct_name_hash_set.insert(type_struct_name.clone()) {
                        self.parse_array_class_struct(&elem, context);
                    }
                    return format!("{type_struct_name}*");
                }
                "Il2CppObject*".to_string()
            }
            Il2CppTypeEnum::MVar => {
                if let Some(ctx) = context {
                    let generic_parameter = self
                        .executor
                        .get_generic_parameter_from_il2cpp_type(il2cpp_type);
                    if ctx.method_inst == 0 && ctx.class_inst != 0 {
                        // VAR falls through to the same handling.
                        if let Ok(generic_inst) = self
                            .il2cpp()
                            .map_vatr_read(ctx.class_inst, read_generic_inst)
                        {
                            if let Ok(pointers) = self.il2cpp().map_vatr_u64_array(
                                generic_inst.type_argv,
                                generic_inst.type_argc as u64,
                            ) {
                                let param =
                                    self.metadata().generic_parameters[generic_parameter].clone();
                                if let Some(pointer) = pointers.get(param.num as usize) {
                                    if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                        let ty = self.il2cpp().types[t].clone();
                                        return self.parse_type(&ty, None);
                                    }
                                }
                            }
                        }
                        return "Il2CppObject*".to_string();
                    }
                    if let Ok(generic_inst) = self
                        .il2cpp()
                        .map_vatr_read(ctx.method_inst, read_generic_inst)
                    {
                        if let Ok(pointers) = self.il2cpp().map_vatr_u64_array(
                            generic_inst.type_argv,
                            generic_inst.type_argc as u64,
                        ) {
                            let param =
                                self.metadata().generic_parameters[generic_parameter].clone();
                            if let Some(pointer) = pointers.get(param.num as usize) {
                                if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                    let ty = self.il2cpp().types[t].clone();
                                    return self.parse_type(&ty, None);
                                }
                            }
                        }
                    }
                }
                "Il2CppObject*".to_string()
            }
            _ => "Il2CppObject*".to_string(),
        }
    }

    fn parse_array_class_struct(
        &mut self,
        il2cpp_type: &Il2CppType,
        context: Option<&Il2CppGenericContext>,
    ) {
        let struct_name = self.get_il2cpp_struct_name(il2cpp_type, context);
        let elem = self.parse_type(il2cpp_type, context);
        self.array_class_header += &format!(
            "struct {struct_name}_array {{\n\tIl2CppObject obj;\n\tIl2CppArrayBounds *bounds;\n\til2cpp_array_size_t max_length;\n\t{elem} m_Items[65535];\n}};\n"
        );
    }

    pub(crate) fn get_il2cpp_struct_name(
        &mut self,
        il2cpp_type: &Il2CppType,
        context: Option<&Il2CppGenericContext>,
    ) -> String {
        match il2cpp_type.ty {
            Il2CppTypeEnum::Void
            | Il2CppTypeEnum::Boolean
            | Il2CppTypeEnum::Char
            | Il2CppTypeEnum::I1
            | Il2CppTypeEnum::U1
            | Il2CppTypeEnum::I2
            | Il2CppTypeEnum::U2
            | Il2CppTypeEnum::I4
            | Il2CppTypeEnum::U4
            | Il2CppTypeEnum::I8
            | Il2CppTypeEnum::U8
            | Il2CppTypeEnum::R4
            | Il2CppTypeEnum::R8
            | Il2CppTypeEnum::String
            | Il2CppTypeEnum::TypedByRef
            | Il2CppTypeEnum::I
            | Il2CppTypeEnum::U
            | Il2CppTypeEnum::ValueType
            | Il2CppTypeEnum::Class
            | Il2CppTypeEnum::Object => {
                let type_def_idx = self
                    .executor
                    .get_type_definition_from_il2cpp_type(il2cpp_type);
                self.struct_name_dic
                    .get(&(type_def_idx as i32))
                    .cloned()
                    .unwrap_or_else(|| "System_Object".to_string())
            }
            Il2CppTypeEnum::Ptr => {
                if let Some(ori) = self.executor.type_index_of_ptr(il2cpp_type.datapoint) {
                    let ori_t = self.il2cpp().types[ori].clone();
                    self.get_il2cpp_struct_name(&ori_t, None)
                } else {
                    "System_Object".to_string()
                }
            }
            Il2CppTypeEnum::Array => {
                if let Ok(array_type) = self
                    .il2cpp()
                    .map_vatr_read(il2cpp_type.datapoint, read_array_type)
                {
                    if let Some(element) = self.executor.type_index_of_ptr(array_type.etype) {
                        let elem = self.il2cpp().types[element].clone();
                        let element_struct_name = self.get_il2cpp_struct_name(&elem, context);
                        let type_struct_name = format!("{element_struct_name}_array");
                        if self.struct_name_hash_set.insert(type_struct_name.clone()) {
                            self.parse_array_class_struct(&elem, context);
                        }
                        return type_struct_name;
                    }
                }
                "System_Object_array".to_string()
            }
            Il2CppTypeEnum::SzArray => {
                if let Some(element) = self.executor.type_index_of_ptr(il2cpp_type.datapoint) {
                    let elem = self.il2cpp().types[element].clone();
                    let element_struct_name = self.get_il2cpp_struct_name(&elem, context);
                    let type_struct_name = format!("{element_struct_name}_array");
                    if self.struct_name_hash_set.insert(type_struct_name.clone()) {
                        self.parse_array_class_struct(&elem, context);
                    }
                    return type_struct_name;
                }
                "System_Object_array".to_string()
            }
            Il2CppTypeEnum::GenericInst => {
                let type_struct_name = self
                    .generic_class_struct_name_dic
                    .get(&il2cpp_type.datapoint)
                    .cloned()
                    .unwrap_or_default();
                if self.struct_name_hash_set.insert(type_struct_name.clone()) {
                    self.generic_class_list.push(il2cpp_type.datapoint);
                }
                type_struct_name
            }
            Il2CppTypeEnum::Var => {
                if let Some(ctx) = context {
                    let generic_parameter = self
                        .executor
                        .get_generic_parameter_from_il2cpp_type(il2cpp_type);
                    if let Ok(generic_inst) = self
                        .il2cpp()
                        .map_vatr_read(ctx.class_inst, read_generic_inst)
                    {
                        if let Ok(pointers) = self.il2cpp().map_vatr_u64_array(
                            generic_inst.type_argv,
                            generic_inst.type_argc as u64,
                        ) {
                            let param =
                                self.metadata().generic_parameters[generic_parameter].clone();
                            if let Some(pointer) = pointers.get(param.num as usize) {
                                if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                    let ty = self.il2cpp().types[t].clone();
                                    return self.get_il2cpp_struct_name(&ty, None);
                                }
                            }
                        }
                    }
                }
                "System_Object".to_string()
            }
            Il2CppTypeEnum::MVar => {
                if let Some(ctx) = context {
                    let generic_parameter = self
                        .executor
                        .get_generic_parameter_from_il2cpp_type(il2cpp_type);
                    if let Ok(generic_inst) = self
                        .il2cpp()
                        .map_vatr_read(ctx.method_inst, read_generic_inst)
                    {
                        if let Ok(pointers) = self.il2cpp().map_vatr_u64_array(
                            generic_inst.type_argv,
                            generic_inst.type_argc as u64,
                        ) {
                            let param =
                                self.metadata().generic_parameters[generic_parameter].clone();
                            if let Some(pointer) = pointers.get(param.num as usize) {
                                if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                    let ty = self.il2cpp().types[t].clone();
                                    return self.get_il2cpp_struct_name(&ty, None);
                                }
                            }
                        }
                    }
                }
                "System_Object".to_string()
            }
            _ => "System_Object".to_string(),
        }
    }

    pub(crate) fn create_struct_name_dic(
        &mut self,
        type_def: &Il2CppTypeDefinition,
        type_index: i32,
    ) {
        let type_name = self.executor.get_type_def_name(type_def, true, true);
        let type_struct_name = fix_name(&type_name);
        let unique_name = self.get_unique_name(&type_struct_name);
        self.struct_name_dic.insert(type_index, unique_name);
    }

    fn get_unique_name(&mut self, name: &str) -> String {
        let mut fix = name.to_string();
        let mut i = 1;
        while !self.struct_name_hash_set.insert(fix.clone()) {
            fix = format!("{name}_{i}");
            i += 1;
        }
        fix
    }

    pub(crate) fn add_struct(&mut self, type_def: &Il2CppTypeDefinition, type_index: i32) {
        let mut struct_info = StructInfo {
            type_name: self
                .struct_name_dic
                .get(&type_index)
                .cloned()
                .unwrap_or_default(),
            is_value_type: type_def.is_value_type(),
            ..Default::default()
        };
        self.add_parents(type_def, &mut struct_info);
        self.add_fields(type_def, &mut struct_info, None);
        self.add_vtable_method(&mut struct_info, type_def);
        self.add_rgctx(&mut struct_info, type_def, type_index);
        self.struct_info_list.push(struct_info);
    }

    pub(crate) fn add_generic_class_struct(&mut self, pointer: u64) {
        let generic_class = match self
            .il2cpp()
            .map_vatr_read(pointer, |c| read_generic_class(c, self.il2cpp().version))
        {
            Ok(g) => g,
            Err(_) => return,
        };
        let type_def_idx = match self
            .executor
            .get_generic_class_type_definition(&generic_class)
        {
            Some(i) => i,
            None => return,
        };
        let type_def = self.metadata().type_defs[type_def_idx].clone();
        let mut struct_info = StructInfo {
            type_name: self
                .generic_class_struct_name_dic
                .get(&pointer)
                .cloned()
                .unwrap_or_default(),
            is_value_type: type_def.is_value_type(),
            ..Default::default()
        };
        self.add_parents(&type_def, &mut struct_info);
        self.add_fields(&type_def, &mut struct_info, Some(&generic_class.context));
        self.add_vtable_method(&mut struct_info, &type_def);
        self.struct_info_list.push(struct_info);
    }

    fn add_parents(&mut self, type_def: &Il2CppTypeDefinition, struct_info: &mut StructInfo) {
        if !type_def.is_value_type() && !type_def.is_enum() && type_def.parent_index >= 0 {
            let parent = self.il2cpp().types[type_def.parent_index as usize].clone();
            if parent.ty != Il2CppTypeEnum::Object {
                struct_info.parent = Some(self.get_il2cpp_struct_name(&parent, None));
            }
        }
    }

    fn add_fields(
        &mut self,
        type_def: &Il2CppTypeDefinition,
        struct_info: &mut StructInfo,
        context: Option<&Il2CppGenericContext>,
    ) {
        if type_def.field_count > 0 {
            let field_end = type_def.field_start + type_def.field_count as i32;
            let mut cache: HashSet<String> = HashSet::new();
            for i in type_def.field_start..field_end {
                let field_def = self.metadata().field_defs[i as usize].clone();
                let field_type = self.il2cpp().types[field_def.type_index as usize].clone();
                if (field_type.attrs & FIELD_ATTRIBUTE_LITERAL) != 0 {
                    continue;
                }
                let field_type_name = self.parse_type(&field_type, context);
                let mut field_name =
                    fix_name(&self.metadata().get_string_from_index(field_def.name_index));
                if !cache.insert(field_name.clone()) {
                    field_name = format!("_{}_{}", i - type_def.field_start, field_name);
                }
                let is_value_type = self.is_value_type(&field_type, context);
                let is_custom_type = self.is_custom_type(&field_type, context);
                let info = StructFieldInfo {
                    field_type_name,
                    field_name,
                    is_value_type,
                    is_custom_type,
                };
                if (field_type.attrs & FIELD_ATTRIBUTE_STATIC) != 0 {
                    struct_info.static_fields.push(info);
                } else {
                    struct_info.fields.push(info);
                }
            }
        }
    }

    fn add_vtable_method(&mut self, struct_info: &mut StructInfo, type_def: &Il2CppTypeDefinition) {
        let mut dic: std::collections::BTreeMap<i32, Il2CppMethodDefinition> =
            std::collections::BTreeMap::new();
        for i in 0..type_def.vtable_count {
            let vtable_index = (type_def.vtable_start + i as i32) as usize;
            let encoded = match self.metadata().vtable_methods.get(vtable_index) {
                Some(v) => *v,
                None => continue,
            };
            let usage = self.metadata().decode_usage(encoded);
            let index = Metadata::get_decoded_method_index(self.metadata().version, encoded);
            let method_def = if usage == Il2CppMetadataUsage::MethodRef {
                let spec = match self.il2cpp().method_specs.get(index as usize) {
                    Some(s) => s.clone(),
                    None => continue,
                };
                // The spec may be obfuscated garbage (see
                // Engine::build_generic_method_maps); skip it.
                match self
                    .metadata()
                    .method_defs
                    .get(spec.method_definition_index as usize)
                {
                    Some(m) => m.clone(),
                    None => continue,
                }
            } else {
                match self.metadata().method_defs.get(index as usize) {
                    Some(m) => m.clone(),
                    None => continue,
                }
            };
            if method_def.slot != u16::MAX {
                dic.insert(method_def.slot as i32, method_def);
            }
        }
        if !dic.is_empty() {
            let last_key = *dic.keys().last().unwrap();
            let mut arr: Vec<Option<String>> = vec![None; (last_key + 1) as usize];
            for (slot, method_def) in dic {
                arr[slot as usize] = Some(fix_name(
                    &self.metadata().get_string_from_index(method_def.name_index),
                ));
            }
            struct_info.vtable_method = arr;
        }
    }

    fn add_rgctx(
        &mut self,
        struct_info: &mut StructInfo,
        type_def: &Il2CppTypeDefinition,
        type_index: i32,
    ) {
        let image_name = match self.type_def_image_names.get(&type_index) {
            Some(n) => n.clone(),
            None => return,
        };
        let collection = match self
            .executor
            .get_rgctx_definition_for_type(&image_name, type_def)
        {
            Some(c) => c,
            None => return,
        };
        self.fill_rgctxs(&mut struct_info.rgctxs, collection);
    }

    fn fill_rgctxs(
        &mut self,
        out: &mut Vec<StructRGCTXInfo>,
        collection: Vec<Il2CppRGCTXDefinition>,
    ) {
        for definition_data in collection {
            let mut info = StructRGCTXInfo {
                ty: definition_data.rgctx_type(),
                ..Default::default()
            };
            let rgctx_def_data = if let Some(d) = &definition_data.data {
                d.clone()
            } else if let Ok(d) = self.il2cpp().map_vatr_read(definition_data.data_ptr, |c| {
                Ok(Il2CppRGCTXDefinitionData {
                    rgctx_data_dummy: c.read_i32()?,
                })
            }) {
                d
            } else {
                continue;
            };
            match definition_data.rgctx_type() {
                Il2CppRGCTXDataType::Type => {
                    let Some(t) = self
                        .il2cpp()
                        .types
                        .get(rgctx_def_data.rgctx_data_dummy as usize)
                    else {
                        continue;
                    };
                    let t = t.clone();
                    info.type_name = fix_name(&self.executor.get_type_name(&t, true, false));
                }
                Il2CppRGCTXDataType::Class => {
                    let Some(t) = self
                        .il2cpp()
                        .types
                        .get(rgctx_def_data.rgctx_data_dummy as usize)
                    else {
                        continue;
                    };
                    let t = t.clone();
                    info.class_name = fix_name(&self.executor.get_type_name(&t, true, false));
                }
                Il2CppRGCTXDataType::Method => {
                    let Some(spec) = self
                        .il2cpp()
                        .method_specs
                        .get(rgctx_def_data.rgctx_data_dummy as usize)
                    else {
                        continue;
                    };
                    let spec = spec.clone();
                    let (tn, mn) = self.executor.get_method_spec_name(&spec, true);
                    info.method_name = fix_name(&format!("{tn}.{mn}"));
                }
                _ => {}
            }
            out.push(info);
        }
    }

    pub(crate) fn generate_rgctx(
        &mut self,
        image_name: &str,
        method_def: &Il2CppMethodDefinition,
    ) -> Vec<StructRGCTXInfo> {
        let mut rgctxs = Vec::new();
        if let Some(collection) = self
            .executor
            .get_rgctx_definition_for_method(image_name, method_def)
        {
            self.fill_rgctxs(&mut rgctxs, collection);
        }
        rgctxs
    }

    pub(crate) fn recursion_struct_info(&mut self, idx: usize) -> String {
        if !self.struct_cache.insert(idx) {
            return String::new();
        }
        let info = self.struct_info_list[idx].clone();
        let mut sb = String::new();
        let mut pre = String::new();
        if let Some(parent) = &info.parent {
            let parent_struct_name = format!("{parent}_o");
            if let Some(parent_idx) = self
                .struct_info_with_struct_name
                .get(&parent_struct_name)
                .copied()
            {
                pre += &self.recursion_struct_info(parent_idx);
            }
            sb += &format!("struct {}_Fields : {}_Fields {{\n", info.type_name, parent);
        } else {
            if matches!(self.il2cpp().kind, crate::binary::engine::Kind::Pe(_))
                && !info.is_value_type
            {
                if self.il2cpp().is32 {
                    sb += &format!("struct __declspec(align(4)) {}_Fields {{\n", info.type_name);
                } else {
                    sb += &format!("struct __declspec(align(8)) {}_Fields {{\n", info.type_name);
                }
            } else {
                sb += &format!("struct {}_Fields {{\n", info.type_name);
            }
        }
        for field in &info.fields {
            if field.is_value_type {
                if let Some(fi) = self
                    .struct_info_with_struct_name
                    .get(&field.field_type_name)
                    .copied()
                {
                    pre += &self.recursion_struct_info(fi);
                }
            }
            if field.is_custom_type {
                sb += &format!("\tstruct {} {};\n", field.field_type_name, field.field_name);
            } else {
                sb += &format!("\t{} {};\n", field.field_type_name, field.field_name);
            }
        }
        sb += "};\n";
        if !info.rgctxs.is_empty() {
            sb += &format!("struct {}_RGCTXs {{\n", info.type_name);
            for (i, rgctx) in info.rgctxs.iter().enumerate() {
                match rgctx.ty {
                    Il2CppRGCTXDataType::Type => {
                        sb += &format!("\tIl2CppType* _{}_{};\n", i, rgctx.type_name);
                    }
                    Il2CppRGCTXDataType::Class => {
                        sb += &format!("\tIl2CppClass* _{}_{};\n", i, rgctx.class_name);
                    }
                    Il2CppRGCTXDataType::Method => {
                        sb += &format!("\tMethodInfo* _{}_{};\n", i, rgctx.method_name);
                    }
                    Il2CppRGCTXDataType::FieldOffsetType
                    | Il2CppRGCTXDataType::FieldOffsetField => {
                        sb += &format!("\tsize_t _{i}_FieldOffset;\n");
                    }
                    _ => {
                        sb += &format!("\tvoid* _{}_{};\n", i, rgctx.ty.short_name());
                    }
                }
            }
            sb += "};\n";
        }
        if !info.vtable_method.is_empty() {
            sb += &format!("struct {}_VTable {{\n", info.type_name);
            for (i, method) in info.vtable_method.iter().enumerate() {
                sb += &format!(
                    "\tVirtualInvokeData _{}_{};\n",
                    i,
                    method.clone().unwrap_or_else(|| "unknown".to_string())
                );
            }
            sb += "};\n";
        }
        sb += &format!("struct {}_c {{\n", info.type_name);
        sb += "\tIl2CppClass_1 _1;\n";
        if !info.static_fields.is_empty() {
            sb += &format!("\tstruct {}_StaticFields* static_fields;\n", info.type_name);
        } else {
            sb += "\tvoid* static_fields;\n";
        }
        if !info.rgctxs.is_empty() {
            sb += &format!("\t{}_RGCTXs* rgctx_data;\n", info.type_name);
        } else {
            sb += "\tIl2CppRGCTXData* rgctx_data;\n";
        }
        sb += "\tIl2CppClass_2 _2;\n";
        if !info.vtable_method.is_empty() {
            sb += &format!("\t{}_VTable vtable;\n", info.type_name);
        } else {
            sb += "\tVirtualInvokeData vtable[32];\n";
        }
        sb += "};\n";
        sb += &format!("struct {}_o {{\n", info.type_name);
        if !info.is_value_type {
            sb += &format!("\t{}_c *klass;\n", info.type_name);
            sb += "\tvoid *monitor;\n";
        }
        sb += &format!("\t{}_Fields fields;\n", info.type_name);
        sb += "};\n";
        if !info.static_fields.is_empty() {
            sb += &format!("struct {}_StaticFields {{\n", info.type_name);
            for field in &info.static_fields {
                if field.is_value_type {
                    if let Some(fi) = self
                        .struct_info_with_struct_name
                        .get(&field.field_type_name)
                        .copied()
                    {
                        pre += &self.recursion_struct_info(fi);
                    }
                }
                if field.is_custom_type {
                    sb += &format!("\tstruct {} {};\n", field.field_type_name, field.field_name);
                } else {
                    sb += &format!("\t{} {};\n", field.field_type_name, field.field_name);
                }
            }
            sb += "};\n";
        }
        pre + &sb
    }

    fn is_value_type(
        &mut self,
        il2cpp_type: &Il2CppType,
        context: Option<&Il2CppGenericContext>,
    ) -> bool {
        match il2cpp_type.ty {
            Il2CppTypeEnum::ValueType => {
                let type_def_idx = self
                    .executor
                    .get_type_definition_from_il2cpp_type(il2cpp_type);
                !self.metadata().type_defs[type_def_idx].is_enum()
            }
            Il2CppTypeEnum::GenericInst => {
                if let Ok(gc) = self.il2cpp().map_vatr_read(il2cpp_type.datapoint, |c| {
                    read_generic_class(c, self.il2cpp().version)
                }) {
                    if let Some(td) = self.executor.get_generic_class_type_definition(&gc) {
                        let type_def = &self.metadata().type_defs[td];
                        return type_def.is_value_type() && !type_def.is_enum();
                    }
                }
                false
            }
            Il2CppTypeEnum::Var => {
                if let Some(ctx) = context {
                    let gp = self
                        .executor
                        .get_generic_parameter_from_il2cpp_type(il2cpp_type);
                    if let Ok(gi) = self
                        .il2cpp()
                        .map_vatr_read(ctx.class_inst, read_generic_inst)
                    {
                        if let Ok(pointers) = self
                            .il2cpp()
                            .map_vatr_u64_array(gi.type_argv, gi.type_argc as u64)
                        {
                            let param = self.metadata().generic_parameters[gp].clone();
                            if let Some(pointer) = pointers.get(param.num as usize) {
                                if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                    let ty = self.il2cpp().types[t].clone();
                                    return self.is_value_type(&ty, None);
                                }
                            }
                        }
                    }
                }
                false
            }
            Il2CppTypeEnum::MVar => {
                if let Some(ctx) = context {
                    let gp = self
                        .executor
                        .get_generic_parameter_from_il2cpp_type(il2cpp_type);
                    if let Ok(gi) = self
                        .il2cpp()
                        .map_vatr_read(ctx.method_inst, read_generic_inst)
                    {
                        if let Ok(pointers) = self
                            .il2cpp()
                            .map_vatr_u64_array(gi.type_argv, gi.type_argc as u64)
                        {
                            let param = self.metadata().generic_parameters[gp].clone();
                            if let Some(pointer) = pointers.get(param.num as usize) {
                                if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                    let ty = self.il2cpp().types[t].clone();
                                    return self.is_value_type(&ty, None);
                                }
                            }
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn is_custom_type(
        &mut self,
        il2cpp_type: &Il2CppType,
        context: Option<&Il2CppGenericContext>,
    ) -> bool {
        match il2cpp_type.ty {
            Il2CppTypeEnum::Ptr => {
                if let Some(ori) = self.executor.type_index_of_ptr(il2cpp_type.datapoint) {
                    let ori_t = self.il2cpp().types[ori].clone();
                    return self.is_custom_type(&ori_t, context);
                }
                false
            }
            Il2CppTypeEnum::String
            | Il2CppTypeEnum::Class
            | Il2CppTypeEnum::Array
            | Il2CppTypeEnum::SzArray => true,
            Il2CppTypeEnum::ValueType => {
                let type_def_idx = self
                    .executor
                    .get_type_definition_from_il2cpp_type(il2cpp_type);
                let type_def = self.metadata().type_defs[type_def_idx].clone();
                if type_def.is_enum() {
                    let elem = self.il2cpp().types
                        [type_def.get_enum_element_type_index(self.il2cpp().version) as usize]
                        .clone();
                    return self.is_custom_type(&elem, context);
                }
                true
            }
            Il2CppTypeEnum::GenericInst => {
                if let Ok(gc) = self.il2cpp().map_vatr_read(il2cpp_type.datapoint, |c| {
                    read_generic_class(c, self.il2cpp().version)
                }) {
                    if let Some(td) = self.executor.get_generic_class_type_definition(&gc) {
                        let type_def = self.metadata().type_defs[td].clone();
                        if type_def.is_enum() {
                            let elem = self.il2cpp().types[type_def
                                .get_enum_element_type_index(self.il2cpp().version)
                                as usize]
                                .clone();
                            return self.is_custom_type(&elem, context);
                        }
                        return true;
                    }
                }
                false
            }
            Il2CppTypeEnum::Var | Il2CppTypeEnum::MVar => {
                if let Some(ctx) = context {
                    let gp = self
                        .executor
                        .get_generic_parameter_from_il2cpp_type(il2cpp_type);
                    if ctx.method_inst != 0 {
                        if let Ok(gi) = self
                            .il2cpp()
                            .map_vatr_read(ctx.method_inst, read_generic_inst)
                        {
                            if let Ok(pointers) = self
                                .il2cpp()
                                .map_vatr_u64_array(gi.type_argv, gi.type_argc as u64)
                            {
                                let param = self.metadata().generic_parameters[gp].clone();
                                if let Some(pointer) = pointers.get(param.num as usize) {
                                    if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                        let ty = self.il2cpp().types[t].clone();
                                        return self.is_custom_type(&ty, None);
                                    }
                                }
                            }
                        }
                    } else if ctx.class_inst != 0 {
                        if let Ok(gi) = self
                            .il2cpp()
                            .map_vatr_read(ctx.class_inst, read_generic_inst)
                        {
                            if let Ok(pointers) = self
                                .il2cpp()
                                .map_vatr_u64_array(gi.type_argv, gi.type_argc as u64)
                            {
                                let param = self.metadata().generic_parameters[gp].clone();
                                if let Some(pointer) = pointers.get(param.num as usize) {
                                    if let Some(t) = self.executor.type_index_of_ptr(*pointer) {
                                        let ty = self.il2cpp().types[t].clone();
                                        return self.is_custom_type(&ty, None);
                                    }
                                }
                            }
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }

    pub(crate) fn generate_method_info(
        &mut self,
        method_info_name: &str,
        struct_type_name: &str,
        rgctxs: &[StructRGCTXInfo],
    ) {
        let version = self.il2cpp().version;
        if !rgctxs.is_empty() {
            self.method_info_header += &format!("struct {method_info_name}_RGCTXs {{\n");
            for (i, rgctx) in rgctxs.iter().enumerate() {
                match rgctx.ty {
                    Il2CppRGCTXDataType::Type => {
                        self.method_info_header +=
                            &format!("\tIl2CppType* _{}_{};\n", i, rgctx.type_name);
                    }
                    Il2CppRGCTXDataType::Class => {
                        self.method_info_header +=
                            &format!("\tIl2CppClass* _{}_{};\n", i, rgctx.class_name);
                    }
                    Il2CppRGCTXDataType::Method => {
                        self.method_info_header +=
                            &format!("\tMethodInfo* _{}_{};\n", i, rgctx.method_name);
                    }
                    Il2CppRGCTXDataType::FieldOffsetType
                    | Il2CppRGCTXDataType::FieldOffsetField => {
                        self.method_info_header += &format!("\tsize_t _{i}_FieldOffset;\n");
                    }
                    _ => {
                        self.method_info_header +=
                            &format!("\tvoid* _{}_{};\n", i, rgctx.ty.short_name());
                    }
                }
            }
            self.method_info_header += "};\n";
        }
        self.method_info_header += &format!("struct {method_info_name} {{\n");
        self.method_info_header += "\tIl2CppMethodPointer methodPointer;\n";
        if version >= 29.0 {
            self.method_info_header += "\tIl2CppMethodPointer virtualMethodPointer;\n";
            self.method_info_header += "\tInvokerMethod invoker_method;\n";
        } else {
            self.method_info_header += "\tvoid* invoker_method;\n";
        }
        self.method_info_header += "\tconst char* name;\n";
        if version <= 24.0 {
            self.method_info_header += &format!("\t{struct_type_name}_c *declaring_type;\n");
        } else {
            self.method_info_header += &format!("\t{struct_type_name}_c *klass;\n");
        }
        self.method_info_header += "\tconst Il2CppType *return_type;\n";
        if version >= 29.0 {
            self.method_info_header += "\tconst Il2CppType** parameters;\n";
        } else {
            self.method_info_header += "\tconst void* parameters;\n";
        }
        if !rgctxs.is_empty() {
            self.method_info_header += &format!("\tconst {method_info_name}_RGCTXs* rgctx_data;\n");
        } else {
            self.method_info_header += "\tconst Il2CppRGCTXData* rgctx_data;\n";
        }
        self.method_info_header += "\tunion\n";
        self.method_info_header += "\t{\n";
        self.method_info_header += "\t\tconst void* genericMethod;\n";
        if version >= 27.0 {
            self.method_info_header += "\t\tconst void* genericContainerHandle;\n";
        } else {
            self.method_info_header += "\t\tconst void* genericContainer;\n";
        }
        self.method_info_header += "\t};\n";
        if version <= 24.0 {
            self.method_info_header += "\tint32_t customAttributeIndex;\n";
        }
        self.method_info_header += "\tuint32_t token;\n";
        self.method_info_header += "\tuint16_t flags;\n";
        self.method_info_header += "\tuint16_t iflags;\n";
        self.method_info_header += "\tuint16_t slot;\n";
        self.method_info_header += "\tuint8_t parameters_count;\n";
        self.method_info_header += "\tuint8_t bitflags;\n";
        self.method_info_header += "};\n";
    }
}
