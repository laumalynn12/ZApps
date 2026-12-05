//! Type-name resolution, generic instantiation, RGCTX lookup,
//! default-value blob decoding.

use crate::binary::engine::Engine;
use crate::cursor::Cursor;
use crate::metadata::tables::*;
use crate::metadata::Metadata;
use crate::model::types::*;

#[derive(Debug, Clone)]
pub enum BlobVal {
    Null,
    Bool(bool),
    I8(i8),
    U8(u8),
    Char(char),
    I16(i16),
    U16(u16),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    F32(f32),
    F64(f64),
    Str(Option<String>),
    Array(Vec<BlobValue>),
    /// Index into Engine.types.
    Type(usize),
}

#[derive(Debug, Clone)]
pub struct BlobValue {
    pub value: BlobVal,
    pub ty: Il2CppTypeEnum,
    /// Index into Engine.types when the value is an enum type.
    pub enum_type: Option<usize>,
}

/// Format a float with shortest round-trip ("G") formatting: fixed
/// notation when the decimal exponent is in [-4, threshold), otherwise
/// scientific notation with an uppercase `E`, an explicit sign and a
/// zero-padded two-digit exponent (`1.7976931348623157E+308`, `5E-324`,
/// `1E-07`); `Infinity`, `-Infinity` and `NaN` spelled out. Rust's `{}`
/// would expand the same values to hundreds of decimal digits and print
/// `inf`. `sci` / `fixed` are the value formatted with `{:e}` / `{}` at
/// its own precision. Threshold is 7 for f32 and 15 for f64.
fn format_shortest_float(v: f64, sci: &str, fixed: &str, sci_threshold: i32) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v > 0.0 {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        };
    }
    if v == 0.0 {
        return fixed.to_string(); // "0" or "-0"
    }
    // `sci` is the shortest round-trip mantissa/exponent at the value's own
    // precision (f32 must stay f32: casting to f64 first would lengthen the
    // digits, e.g. 0.1f32 -> 0.10000000149011612).
    let (mant, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    if exp < -4 || exp >= sci_threshold {
        let (sign, mant) = match mant.strip_prefix('-') {
            Some(m) => ("-", m),
            None => ("", mant),
        };
        let digits: String = mant.chars().filter(|c| *c != '.').collect();
        let mant_out = if digits.len() > 1 {
            format!("{sign}{}.{}", &digits[..1], &digits[1..])
        } else {
            format!("{sign}{digits}")
        };
        format!("{mant_out}E{exp:+03}")
    } else {
        fixed.to_string()
    }
}

impl BlobValue {
    /// Plain-text rendering used by dump.cs / custom attributes.
    pub fn to_display(&self) -> String {
        match &self.value {
            BlobVal::Null => "null".to_string(),
            BlobVal::Bool(v) => {
                if *v {
                    "True".to_string()
                } else {
                    "False".to_string()
                }
            }
            BlobVal::I8(v) => v.to_string(),
            BlobVal::U8(v) => v.to_string(),
            BlobVal::Char(v) => (*v as u32).to_string(),
            BlobVal::I16(v) => v.to_string(),
            BlobVal::U16(v) => v.to_string(),
            BlobVal::I32(v) => v.to_string(),
            BlobVal::U32(v) => v.to_string(),
            BlobVal::I64(v) => v.to_string(),
            BlobVal::U64(v) => v.to_string(),
            BlobVal::F32(v) => {
                format_shortest_float(*v as f64, &format!("{v:e}"), &format!("{v}"), 7)
            }
            BlobVal::F64(v) => format_shortest_float(*v, &format!("{v:e}"), &format!("{v}"), 15),
            BlobVal::Str(Some(s)) => s.clone(),
            BlobVal::Str(None) => "null".to_string(),
            BlobVal::Array(_) => "System.Array".to_string(),
            BlobVal::Type(_) => "System.Type".to_string(),
        }
    }
    /// Formatting for dump.cs field/parameter defaults: strings quoted+escaped,
    /// chars as '\x..', everything else via the plain-text rendering above.
    pub fn to_dump_string(&self, executor: &Executor) -> String {
        match &self.value {
            BlobVal::Str(Some(s)) => format!("\"{}\"", crate::cursor::to_escaped_string(s)),
            BlobVal::Str(None) => "null".to_string(),
            BlobVal::Char(c) => format!("'\\x{:x}'", *c as u32),
            BlobVal::Type(idx) => {
                let t = &executor.engine.types[*idx];
                format!("typeof({})", executor.get_type_name(t, false, false))
            }
            BlobVal::Null => "null".to_string(),
            _ => self.to_display(),
        }
    }
}

pub enum DefaultValue {
    Value(BlobValue),
    /// Fallback: the metadata offset itself (rendered as /*Metadata offset 0x..*/).
    Pointer(u64),
}

pub struct Executor<'a> {
    pub metadata: &'a Metadata,
    pub engine: &'a Engine,
    pub custom_attribute_generators: Vec<u64>,
}

fn type_string(ty: Il2CppTypeEnum) -> Option<&'static str> {
    Some(match ty {
        Il2CppTypeEnum::Void => "void",
        Il2CppTypeEnum::Boolean => "bool",
        Il2CppTypeEnum::Char => "char",
        Il2CppTypeEnum::I1 => "sbyte",
        Il2CppTypeEnum::U1 => "byte",
        Il2CppTypeEnum::I2 => "short",
        Il2CppTypeEnum::U2 => "ushort",
        Il2CppTypeEnum::I4 => "int",
        Il2CppTypeEnum::U4 => "uint",
        Il2CppTypeEnum::I8 => "long",
        Il2CppTypeEnum::U8 => "ulong",
        Il2CppTypeEnum::R4 => "float",
        Il2CppTypeEnum::R8 => "double",
        Il2CppTypeEnum::String => "string",
        Il2CppTypeEnum::TypedByRef => "TypedReference",
        Il2CppTypeEnum::I => "IntPtr",
        Il2CppTypeEnum::U => "UIntPtr",
        Il2CppTypeEnum::Object => "object",
        _ => return None,
    })
}

impl<'a> Executor<'a> {
    pub fn new(metadata: &'a Metadata, engine: &'a Engine) -> Executor<'a> {
        let mut custom_attribute_generators = Vec::new();
        if engine.version >= 27.0 && engine.version < 29.0 {
            let total: usize = metadata
                .image_defs
                .iter()
                .map(|x| x.custom_attribute_count as usize)
                .sum();
            custom_attribute_generators = vec![0u64; total];
            for image_def in &metadata.image_defs {
                let image_name = metadata.get_string_from_index(image_def.name_index);
                if let Some(code_gen_module) = engine.code_gen_modules.get(&image_name) {
                    if image_def.custom_attribute_count > 0 {
                        if let Ok(off) =
                            engine.map_vatr(code_gen_module.custom_attribute_cache_generator)
                        {
                            if let Ok(pointers) = engine.read_array_at(
                                off,
                                image_def.custom_attribute_count as u64,
                                |c| c.read_uptr(),
                            ) {
                                let start = image_def.custom_attribute_start as usize;
                                for (i, p) in pointers.into_iter().enumerate() {
                                    if start + i < custom_attribute_generators.len() {
                                        custom_attribute_generators[start + i] = p;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if engine.version < 27.0 {
            custom_attribute_generators = engine.custom_attribute_generators.clone();
        }
        Executor {
            metadata,
            engine,
            custom_attribute_generators,
        }
    }

    pub fn type_index_of_ptr(&self, ptr: u64) -> Option<usize> {
        self.engine.type_ptr_index.get(&ptr).copied()
    }

    pub fn get_type_name(
        &self,
        il2cpp_type: &Il2CppType,
        add_namespace: bool,
        is_nested: bool,
    ) -> String {
        match il2cpp_type.ty {
            Il2CppTypeEnum::Array => {
                if let Ok(array_type) = self
                    .engine
                    .map_vatr_read(il2cpp_type.datapoint, read_array_type)
                {
                    if let Some(element) = self.type_index_of_ptr(array_type.etype) {
                        let elem = self.engine.types[element].clone();
                        return format!(
                            "{}[{}]",
                            self.get_type_name(&elem, add_namespace, false),
                            ",".repeat(array_type.rank.saturating_sub(1) as usize)
                        );
                    }
                }
                "object[]".to_string()
            }
            Il2CppTypeEnum::SzArray => {
                if let Some(element) = self.type_index_of_ptr(il2cpp_type.datapoint) {
                    let elem = self.engine.types[element].clone();
                    return format!("{}[]", self.get_type_name(&elem, add_namespace, false));
                }
                "object[]".to_string()
            }
            Il2CppTypeEnum::Ptr => {
                if let Some(ori) = self.type_index_of_ptr(il2cpp_type.datapoint) {
                    let ori_t = self.engine.types[ori].clone();
                    return format!("{}*", self.get_type_name(&ori_t, add_namespace, false));
                }
                "void*".to_string()
            }
            Il2CppTypeEnum::Var | Il2CppTypeEnum::MVar => {
                let param_idx = self.get_generic_parameter_from_il2cpp_type(il2cpp_type);
                self.metadata
                    .generic_parameters
                    .get(param_idx)
                    .map(|p| self.metadata.get_string_from_index(p.name_index))
                    .unwrap_or_default()
            }
            Il2CppTypeEnum::Class | Il2CppTypeEnum::ValueType | Il2CppTypeEnum::GenericInst => {
                let mut s = String::new();
                let (type_def_idx, generic_class) = if il2cpp_type.ty == Il2CppTypeEnum::GenericInst
                {
                    let gc = self
                        .engine
                        .map_vatr_read(il2cpp_type.datapoint, |c| {
                            read_generic_class(c, self.engine.version)
                        })
                        .ok();
                    let td = gc
                        .as_ref()
                        .and_then(|g| self.get_generic_class_type_definition(g));
                    (td, gc)
                } else {
                    (
                        Some(self.get_type_definition_from_il2cpp_type(il2cpp_type)),
                        None,
                    )
                };
                let type_def_idx = match type_def_idx {
                    Some(i) => i,
                    None => return "object".to_string(),
                };
                let type_def = self.metadata.type_defs[type_def_idx].clone();
                if type_def.declaring_type_index != -1 {
                    let declaring =
                        self.engine.types[type_def.declaring_type_index as usize].clone();
                    s += &self.get_type_name(&declaring, add_namespace, true);
                    s += ".";
                } else if add_namespace {
                    let ns = self
                        .metadata
                        .get_string_from_index(type_def.namespace_index);
                    if !ns.is_empty() {
                        s += &ns;
                        s += ".";
                    }
                }
                let type_name = self.metadata.get_string_from_index(type_def.name_index);
                match type_name.find('`') {
                    Some(i) => s += &type_name[..i],
                    None => s += &type_name,
                }
                if is_nested {
                    return s;
                }
                if let Some(gc) = generic_class {
                    if let Ok(generic_inst) = self
                        .engine
                        .map_vatr_read(gc.context.class_inst, read_generic_inst)
                    {
                        s += &self.get_generic_inst_params(&generic_inst);
                    }
                } else if type_def.generic_container_index >= 0 {
                    let container = self.metadata.generic_containers
                        [type_def.generic_container_index as usize]
                        .clone();
                    s += &self.get_generic_container_params(&container);
                }
                s
            }
            _ => type_string(il2cpp_type.ty).unwrap_or("object").to_string(),
        }
    }

    pub fn get_type_def_name(
        &self,
        type_def: &Il2CppTypeDefinition,
        add_namespace: bool,
        generic_parameter: bool,
    ) -> String {
        let mut prefix = String::new();
        if type_def.declaring_type_index != -1 {
            let declaring = self.engine.types[type_def.declaring_type_index as usize].clone();
            prefix = self.get_type_name(&declaring, add_namespace, true) + ".";
        } else if add_namespace {
            let ns = self
                .metadata
                .get_string_from_index(type_def.namespace_index);
            if !ns.is_empty() {
                prefix = ns + ".";
            }
        }
        let mut type_name = self.metadata.get_string_from_index(type_def.name_index);
        if type_def.generic_container_index >= 0 {
            if let Some(i) = type_name.find('`') {
                type_name = type_name[..i].to_string();
            }
            if generic_parameter {
                let container = self.metadata.generic_containers
                    [type_def.generic_container_index as usize]
                    .clone();
                type_name += &self.get_generic_container_params(&container);
            }
        }
        prefix + &type_name
    }

    pub fn get_generic_inst_params(&self, generic_inst: &Il2CppGenericInst) -> String {
        let mut names = Vec::new();
        if let Ok(pointers) = self
            .engine
            .map_vatr_u64_array(generic_inst.type_argv, generic_inst.type_argc as u64)
        {
            for p in pointers.iter().take(generic_inst.type_argc.max(0) as usize) {
                if let Some(t) = self.type_index_of_ptr(*p) {
                    let ty = self.engine.types[t].clone();
                    names.push(self.get_type_name(&ty, false, false));
                }
            }
        }
        format!("<{}>", names.join(", "))
    }

    pub fn get_generic_container_params(
        &self,
        generic_container: &Il2CppGenericContainer,
    ) -> String {
        let mut names = Vec::new();
        for i in 0..generic_container.type_argc() {
            let idx = generic_container.generic_parameter_start + i;
            if let Some(param) = self.metadata.generic_parameters.get(idx as usize) {
                names.push(self.metadata.get_string_from_index(param.name_index));
            }
        }
        format!("<{}>", names.join(", "))
    }

    pub fn get_method_spec_name(
        &self,
        method_spec: &Il2CppMethodSpec,
        add_namespace: bool,
    ) -> (String, String) {
        // Defensive lookups: obfuscated binaries can carry method specs
        // whose indices do not resolve (see Engine::build_generic_method_maps);
        // return empty names instead of panicking.
        let Some(method_def) = self
            .metadata
            .method_defs
            .get(method_spec.method_definition_index as usize)
        else {
            return (String::new(), String::new());
        };
        let method_def = method_def.clone();
        let Some(type_def) = self
            .metadata
            .type_defs
            .get(method_def.declaring_type as usize)
        else {
            return (String::new(), String::new());
        };
        let type_def = type_def.clone();
        let mut type_name = self.get_type_def_name(&type_def, add_namespace, false);
        if method_spec.class_index_index != -1 {
            if let Some(class_inst) = self
                .engine
                .generic_insts
                .get(method_spec.class_index_index as usize)
            {
                let class_inst = class_inst.clone();
                type_name += &self.get_generic_inst_params(&class_inst);
            }
        }
        let mut method_name = self.metadata.get_string_from_index(method_def.name_index);
        if method_spec.method_index_index != -1 {
            if let Some(method_inst) = self
                .engine
                .generic_insts
                .get(method_spec.method_index_index as usize)
            {
                let method_inst = method_inst.clone();
                method_name += &self.get_generic_inst_params(&method_inst);
            }
        }
        (type_name, method_name)
    }

    pub fn get_method_spec_generic_context(
        &self,
        method_spec: &Il2CppMethodSpec,
    ) -> Il2CppGenericContext {
        let mut ctx = Il2CppGenericContext::default();
        if method_spec.class_index_index != -1 {
            ctx.class_inst = self
                .engine
                .generic_inst_pointers
                .get(method_spec.class_index_index as usize)
                .copied()
                .unwrap_or(0);
        }
        if method_spec.method_index_index != -1 {
            ctx.method_inst = self
                .engine
                .generic_inst_pointers
                .get(method_spec.method_index_index as usize)
                .copied()
                .unwrap_or(0);
        }
        ctx
    }

    pub fn get_rgctx_definition_for_type(
        &self,
        image_name: &str,
        type_def: &Il2CppTypeDefinition,
    ) -> Option<Vec<Il2CppRGCTXDefinition>> {
        if self.engine.version >= 24.2 {
            self.engine
                .rgctxs_dictionary
                .get(image_name)?
                .get(&type_def.token)
                .cloned()
        } else if type_def.rgctx_count > 0 {
            Some(
                self.metadata
                    .rgctx_entries
                    .iter()
                    .skip(type_def.rgctx_start_index as usize)
                    .take(type_def.rgctx_count as usize)
                    .cloned()
                    .collect(),
            )
        } else {
            None
        }
    }

    pub fn get_rgctx_definition_for_method(
        &self,
        image_name: &str,
        method_def: &Il2CppMethodDefinition,
    ) -> Option<Vec<Il2CppRGCTXDefinition>> {
        if self.engine.version >= 24.2 {
            self.engine
                .rgctxs_dictionary
                .get(image_name)?
                .get(&method_def.token)
                .cloned()
        } else if method_def.rgctx_count > 0 {
            Some(
                self.metadata
                    .rgctx_entries
                    .iter()
                    .skip(method_def.rgctx_start_index as usize)
                    .take(method_def.rgctx_count as usize)
                    .cloned()
                    .collect(),
            )
        } else {
            None
        }
    }

    pub fn get_generic_class_type_definition(
        &self,
        generic_class: &Il2CppGenericClass,
    ) -> Option<usize> {
        if self.engine.version >= 27.0 {
            let il2cpp_type = self.type_index_of_ptr(generic_class.ty)?;
            let t = self.engine.types[il2cpp_type].clone();
            Some(self.get_type_definition_from_il2cpp_type(&t))
        } else {
            if generic_class.type_definition_index == 4294967295
                || generic_class.type_definition_index == -1
            {
                return None;
            }
            Some(generic_class.type_definition_index as usize)
        }
    }

    pub fn get_type_definition_from_il2cpp_type(&self, il2cpp_type: &Il2CppType) -> usize {
        if self.engine.version >= 27.0 && self.engine.is_dumped {
            let base = if self.engine.version < 38.0 {
                self.metadata.header.type_definitions_offset as u64
            } else {
                self.metadata.header.type_definitions.offset as u64
            };
            let offset = il2cpp_type
                .datapoint
                .wrapping_sub(self.metadata.image_base)
                .wrapping_sub(base);
            (offset / self.metadata.size_of_type_definition() as u64) as usize
        } else {
            il2cpp_type.datapoint as usize
        }
    }

    pub fn get_generic_parameter_from_il2cpp_type(&self, il2cpp_type: &Il2CppType) -> usize {
        if self.engine.version >= 27.0 && self.engine.is_dumped {
            let base = if self.engine.version < 38.0 {
                self.metadata.header.generic_parameters_offset as u64
            } else {
                self.metadata.header.generic_parameters.offset as u64
            };
            let offset = il2cpp_type
                .datapoint
                .wrapping_sub(self.metadata.image_base)
                .wrapping_sub(base);
            (offset / self.metadata.size_of_generic_parameter() as u64) as usize
        } else {
            il2cpp_type.datapoint as usize
        }
    }

    pub fn try_get_default_value(&self, type_index: i32, data_index: i32) -> DefaultValue {
        let pointer = self.metadata.get_default_value_from_index(data_index);
        let default_value_type = self.engine.types[type_index as usize].clone();
        let c = Cursor::new(&self.metadata.data, false);
        c.set_position(pointer);
        match self.get_constant_value_from_blob(default_value_type.ty, &c) {
            Some(v) => DefaultValue::Value(v),
            None => DefaultValue::Pointer(pointer),
        }
    }

    pub fn get_constant_value_from_blob(
        &self,
        ty: Il2CppTypeEnum,
        reader: &Cursor,
    ) -> Option<BlobValue> {
        let mut value = BlobValue {
            value: BlobVal::Null,
            ty,
            enum_type: None,
        };
        match ty {
            Il2CppTypeEnum::Boolean => {
                value.value = BlobVal::Bool(reader.read_bool().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::U1 => {
                value.value = BlobVal::U8(reader.read_u8().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::I1 => {
                value.value = BlobVal::I8(reader.read_i8().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::Char => {
                let b = reader.read_bytes(2).ok()?;
                value.value = BlobVal::Char(
                    char::from_u32(u16::from_le_bytes(b.try_into().ok()?) as u32).unwrap_or('\0'),
                );
                Some(value)
            }
            Il2CppTypeEnum::U2 => {
                value.value = BlobVal::U16(reader.read_u16().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::I2 => {
                value.value = BlobVal::I16(reader.read_i16().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::U4 => {
                if self.engine.version >= 29.0 {
                    value.value = BlobVal::U32(reader.read_compressed_u32().ok()?);
                } else {
                    value.value = BlobVal::U32(reader.read_u32().ok()?);
                }
                Some(value)
            }
            Il2CppTypeEnum::I4 => {
                if self.engine.version >= 29.0 {
                    value.value = BlobVal::I32(reader.read_compressed_i32().ok()?);
                } else {
                    value.value = BlobVal::I32(reader.read_i32().ok()?);
                }
                Some(value)
            }
            Il2CppTypeEnum::U8 => {
                value.value = BlobVal::U64(reader.read_u64().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::I8 => {
                value.value = BlobVal::I64(reader.read_i64().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::R4 => {
                value.value = BlobVal::F32(reader.read_f32().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::R8 => {
                value.value = BlobVal::F64(reader.read_f64().ok()?);
                Some(value)
            }
            Il2CppTypeEnum::String => {
                let length: i32;
                if self.engine.version >= 29.0 {
                    length = reader.read_compressed_i32().ok()?;
                    if length == -1 {
                        value.value = BlobVal::Str(None);
                    } else {
                        let bytes = reader.read_bytes(length as usize).ok()?;
                        value.value =
                            BlobVal::Str(Some(String::from_utf8_lossy(&bytes).into_owned()));
                    }
                } else {
                    length = reader.read_i32().ok()?;
                    let s = reader.read_string_chars(length as usize).ok()?;
                    value.value = BlobVal::Str(Some(s));
                }
                Some(value)
            }
            Il2CppTypeEnum::SzArray => {
                let array_len = reader.read_compressed_i32().ok()?;
                if array_len == -1 {
                    value.value = BlobVal::Null;
                } else {
                    let mut array = Vec::with_capacity(array_len.max(0) as usize);
                    let (mut array_element_type, mut enum_type) =
                        self.read_encoded_type_enum(reader)?;
                    let array_elements_are_different = reader.read_u8().ok()?;
                    for _ in 0..array_len {
                        let mut element_type = array_element_type;
                        if array_elements_are_different == 1 {
                            let (t, e) = self.read_encoded_type_enum(reader)?;
                            element_type = t;
                            enum_type = e;
                        }
                        if let Some(mut data) =
                            self.get_constant_value_from_blob(element_type, reader)
                        {
                            data.ty = element_type;
                            data.enum_type = enum_type;
                            array.push(data);
                        }
                    }
                    let _ = &mut array_element_type;
                    value.value = BlobVal::Array(array);
                }
                Some(value)
            }
            Il2CppTypeEnum::Il2CppTypeIndex => {
                let type_index = reader.read_compressed_i32().ok()?;
                if type_index == -1 {
                    value.value = BlobVal::Null;
                } else {
                    value.value = BlobVal::Type(type_index as usize);
                }
                Some(value)
            }
            _ => None,
        }
    }

    pub fn read_encoded_type_enum(
        &self,
        reader: &Cursor,
    ) -> Option<(Il2CppTypeEnum, Option<usize>)> {
        let mut enum_type = None;
        let mut ty = Il2CppTypeEnum::from_u8(reader.read_u8().ok()?);
        if ty == Il2CppTypeEnum::Enum {
            let enum_type_index = reader.read_compressed_i32().ok()?;
            let enum_idx = enum_type_index as usize;
            enum_type = Some(enum_idx);
            let enum_t = self.engine.types.get(enum_idx)?.clone();
            let type_def_idx = self.get_type_definition_from_il2cpp_type(&enum_t);
            let type_def = self.metadata.type_defs.get(type_def_idx)?;
            let elem_idx = type_def.get_enum_element_type_index(self.engine.version);
            ty = self.engine.types.get(elem_idx as usize)?.ty;
        }
        Some((ty, enum_type))
    }
}
