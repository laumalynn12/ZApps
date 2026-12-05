//! dump.cs writer.

use crate::config::Config;
use crate::constants::*;
use crate::executor::{DefaultValue, Executor};
use crate::metadata::attr::CustomAttributeDataReader;
use crate::metadata::tables::*;
use crate::model::types::Il2CppMethodSpec;
use std::io::Write;

pub struct Decompiler<'a> {
    pub executor: &'a Executor<'a>,
}

impl<'a> Decompiler<'a> {
    pub fn new(executor: &'a Executor<'a>) -> Decompiler<'a> {
        Decompiler { executor }
    }

    pub fn decompile(&mut self, config: &Config, output_dir: &str) -> std::io::Result<u64> {
        let metadata = self.executor.metadata;
        let il2cpp = self.executor.engine;
        let path = format!("{output_dir}dump.cs");
        let file = std::fs::File::create(&path)?;
        let mut writer = std::io::BufWriter::new(file);
        let mut lines: u64 = 0;
        macro_rules! w {
            ($($arg:tt)*) => {{
                let s = format!($($arg)*);
                lines += s.matches('\n').count() as u64;
                writer.write_all(s.as_bytes())?;
            }};
        }
        for (image_index, image_def) in metadata.image_defs.iter().enumerate() {
            w!(
                "// Image {}: {} - {}\n",
                image_index,
                metadata.get_string_from_index(image_def.name_index),
                image_def.type_start
            );
        }
        for (image_idx, image_def) in metadata.image_defs.iter().enumerate() {
            let image_def = image_def.clone();
            let image_name = metadata.get_string_from_index(image_def.name_index);
            let type_end = image_def.type_start + image_def.type_count as i32;
            for type_def_index in image_def.type_start..type_end {
                let type_def = match metadata.type_defs.get(type_def_index as usize) {
                    Some(t) => t.clone(),
                    None => continue,
                };
                let result: std::io::Result<()> = (|| {
                    let mut extends: Vec<String> = Vec::new();
                    if type_def.parent_index >= 0 {
                        let parent = il2cpp.types[type_def.parent_index as usize].clone();
                        let parent_name = self.executor.get_type_name(&parent, false, false);
                        if !type_def.is_value_type()
                            && !type_def.is_enum()
                            && parent_name != "object"
                        {
                            extends.push(parent_name);
                        }
                    }
                    if type_def.interfaces_count > 0 {
                        for i in 0..type_def.interfaces_count {
                            let iface = il2cpp.types[metadata.interface_indices
                                [(type_def.interfaces_start + i as i32) as usize]
                                as usize]
                                .clone();
                            extends.push(self.executor.get_type_name(&iface, false, false));
                        }
                    }
                    w!(
                        "\n// Namespace: {}\n",
                        metadata.get_string_from_index(type_def.namespace_index)
                    );
                    if config.dump_attribute {
                        w!(
                            "{}",
                            self.get_custom_attribute(
                                image_idx,
                                type_def.custom_attribute_index,
                                type_def.token,
                                ""
                            )
                        );
                        if (type_def.flags & TYPE_ATTRIBUTE_SERIALIZABLE) != 0 {
                            w!("[Serializable]\n");
                        }
                    }
                    let visibility = type_def.flags & TYPE_ATTRIBUTE_VISIBILITY_MASK;
                    match visibility {
                        TYPE_ATTRIBUTE_PUBLIC | TYPE_ATTRIBUTE_NESTED_PUBLIC => w!("public "),
                        TYPE_ATTRIBUTE_NOT_PUBLIC
                        | TYPE_ATTRIBUTE_NESTED_FAM_AND_ASSEM
                        | TYPE_ATTRIBUTE_NESTED_ASSEMBLY => {
                            w!("internal ")
                        }
                        TYPE_ATTRIBUTE_NESTED_PRIVATE => w!("private "),
                        TYPE_ATTRIBUTE_NESTED_FAMILY => w!("protected "),
                        TYPE_ATTRIBUTE_NESTED_FAM_OR_ASSEM => w!("protected internal "),
                        _ => {}
                    }
                    if (type_def.flags & TYPE_ATTRIBUTE_ABSTRACT) != 0
                        && (type_def.flags & TYPE_ATTRIBUTE_SEALED) != 0
                    {
                        w!("static ");
                    } else if (type_def.flags & TYPE_ATTRIBUTE_INTERFACE) == 0
                        && (type_def.flags & TYPE_ATTRIBUTE_ABSTRACT) != 0
                    {
                        w!("abstract ");
                    } else if !type_def.is_value_type()
                        && !type_def.is_enum()
                        && (type_def.flags & TYPE_ATTRIBUTE_SEALED) != 0
                    {
                        w!("sealed ");
                    }
                    if (type_def.flags & TYPE_ATTRIBUTE_INTERFACE) != 0 {
                        w!("interface ");
                    } else if type_def.is_enum() {
                        w!("enum ");
                    } else if type_def.is_value_type() {
                        w!("struct ");
                    } else {
                        w!("class ");
                    }
                    let type_name = self.executor.get_type_def_name(&type_def, false, true);
                    w!("{type_name}");
                    if !extends.is_empty() {
                        w!(" : {}", extends.join(", "));
                    }
                    if config.dump_type_def_index {
                        w!(" // TypeDefIndex: {type_def_index}\n{{");
                    } else {
                        w!("\n{{");
                    }
                    if config.dump_field && type_def.field_count > 0 {
                        w!("\n\t// Fields\n");
                        let field_end = type_def.field_start + type_def.field_count as i32;
                        for i in type_def.field_start..field_end {
                            let field_def = metadata.field_defs[i as usize].clone();
                            let field_type = il2cpp.types[field_def.type_index as usize].clone();
                            let mut is_static = false;
                            let mut is_const = false;
                            if config.dump_attribute {
                                w!(
                                    "{}",
                                    self.get_custom_attribute(
                                        image_idx,
                                        field_def.custom_attribute_index,
                                        field_def.token,
                                        "\t"
                                    )
                                );
                            }
                            w!("\t");
                            let access = field_type.attrs & FIELD_ATTRIBUTE_FIELD_ACCESS_MASK;
                            match access {
                                FIELD_ATTRIBUTE_PRIVATE => w!("private "),
                                FIELD_ATTRIBUTE_PUBLIC => w!("public "),
                                FIELD_ATTRIBUTE_FAMILY => w!("protected "),
                                FIELD_ATTRIBUTE_ASSEMBLY | FIELD_ATTRIBUTE_FAM_AND_ASSEM => {
                                    w!("internal ")
                                }
                                FIELD_ATTRIBUTE_FAM_OR_ASSEM => w!("protected internal "),
                                _ => {}
                            }
                            if (field_type.attrs & FIELD_ATTRIBUTE_LITERAL) != 0 {
                                is_const = true;
                                w!("const ");
                            } else {
                                if (field_type.attrs & FIELD_ATTRIBUTE_STATIC) != 0 {
                                    is_static = true;
                                    w!("static ");
                                }
                                if (field_type.attrs & FIELD_ATTRIBUTE_INIT_ONLY) != 0 {
                                    w!("readonly ");
                                }
                            }
                            w!(
                                "{} {}",
                                self.executor.get_type_name(&field_type, false, false),
                                metadata.get_string_from_index(field_def.name_index)
                            );
                            if let Some(field_default) =
                                metadata.get_field_default_value_from_index(i)
                            {
                                if field_default.data_index != -1 {
                                    match self.executor.try_get_default_value(
                                        field_default.type_index,
                                        field_default.data_index,
                                    ) {
                                        DefaultValue::Value(value) => {
                                            w!(" = {}", value.to_dump_string(self.executor));
                                        }
                                        DefaultValue::Pointer(ptr) => {
                                            w!(" /*Metadata offset 0x{ptr:X}*/");
                                        }
                                    }
                                }
                            }
                            if config.dump_field_offset && !is_const {
                                w!(
                                    "; // 0x{:X}\n",
                                    il2cpp.get_field_offset_from_index(
                                        type_def_index,
                                        i - type_def.field_start,
                                        i,
                                        type_def.is_value_type(),
                                        is_static
                                    )
                                );
                            } else {
                                w!(";\n");
                            }
                        }
                    }
                    if config.dump_property && type_def.property_count > 0 {
                        w!("\n\t// Properties\n");
                        let property_end = type_def.property_start + type_def.property_count as i32;
                        for i in type_def.property_start..property_end {
                            let property_def = metadata.property_defs[i as usize].clone();
                            if config.dump_attribute {
                                w!(
                                    "{}",
                                    self.get_custom_attribute(
                                        image_idx,
                                        property_def.custom_attribute_index,
                                        property_def.token,
                                        "\t"
                                    )
                                );
                            }
                            w!("\t");
                            if property_def.get >= 0 {
                                let method_idx = metadata.get_type_method_index(
                                    &type_def,
                                    type_def_index,
                                    property_def.get,
                                );
                                let method_def = metadata.method_defs[method_idx as usize].clone();
                                w!("{}", self.get_modifiers(&method_def));
                                let property_type =
                                    il2cpp.types[method_def.return_type as usize].clone();
                                w!(
                                    "{} {} {{ ",
                                    self.executor.get_type_name(&property_type, false, false),
                                    metadata.get_string_from_index(property_def.name_index)
                                );
                            } else if property_def.set >= 0 {
                                let method_idx = metadata.get_type_method_index(
                                    &type_def,
                                    type_def_index,
                                    property_def.set,
                                );
                                let method_def = metadata.method_defs[method_idx as usize].clone();
                                w!("{}", self.get_modifiers(&method_def));
                                let parameter_def = metadata.parameter_defs
                                    [method_def.parameter_start as usize]
                                    .clone();
                                let property_type =
                                    il2cpp.types[parameter_def.type_index as usize].clone();
                                w!(
                                    "{} {} {{ ",
                                    self.executor.get_type_name(&property_type, false, false),
                                    metadata.get_string_from_index(property_def.name_index)
                                );
                            }
                            if property_def.get >= 0 {
                                w!("get; ");
                            }
                            if property_def.set >= 0 {
                                w!("set; ");
                            }
                            w!("}}\n");
                        }
                    }
                    if config.dump_method && type_def.method_count > 0 {
                        w!("\n\t// Methods\n");
                        for local_method_index in 0..type_def.method_count {
                            let i = metadata.get_type_method_index(
                                &type_def,
                                type_def_index,
                                local_method_index as i32,
                            );
                            w!("\n");
                            let method_def = metadata.method_defs[i as usize].clone();
                            let is_abstract =
                                (method_def.flags as u32 & METHOD_ATTRIBUTE_ABSTRACT) != 0;
                            if config.dump_attribute {
                                w!(
                                    "{}",
                                    self.get_custom_attribute(
                                        image_idx,
                                        method_def.custom_attribute_index,
                                        method_def.token,
                                        "\t"
                                    )
                                );
                            }
                            if config.dump_method_offset {
                                let method_pointer =
                                    il2cpp.get_method_pointer(&image_name, &method_def);
                                if !is_abstract && method_pointer > 0 {
                                    let fixed = il2cpp.get_rva(method_pointer);
                                    let off = il2cpp.map_vatr(method_pointer).unwrap_or(0);
                                    w!("\t// RVA: 0x{fixed:X} Offset: 0x{off:X} VA: 0x{method_pointer:X}");
                                } else {
                                    w!("\t// RVA: -1 Offset: -1");
                                }
                                if method_def.slot != u16::MAX {
                                    w!(" Slot: {}", method_def.slot);
                                }
                                w!("\n");
                            }
                            w!("\t");
                            w!("{}", self.get_modifiers(&method_def));
                            let method_return_type =
                                il2cpp.types[method_def.return_type as usize].clone();
                            let mut method_name =
                                metadata.get_string_from_index(method_def.name_index);
                            if method_def.generic_container_index >= 0 {
                                let container = metadata.generic_containers
                                    [method_def.generic_container_index as usize]
                                    .clone();
                                method_name +=
                                    &self.executor.get_generic_container_params(&container);
                            }
                            if method_return_type.byref == 1 {
                                w!("ref ");
                            }
                            w!(
                                "{} {}(",
                                self.executor
                                    .get_type_name(&method_return_type, false, false),
                                method_name
                            );
                            let mut parameter_strs: Vec<String> = Vec::new();
                            for j in 0..method_def.parameter_count {
                                let mut parameter_str = String::new();
                                let parameter_def = metadata.parameter_defs
                                    [(method_def.parameter_start + j as i32) as usize]
                                    .clone();
                                let parameter_name =
                                    metadata.get_string_from_index(parameter_def.name_index);
                                let parameter_type =
                                    il2cpp.types[parameter_def.type_index as usize].clone();
                                let parameter_type_name =
                                    self.executor.get_type_name(&parameter_type, false, false);
                                if parameter_type.byref == 1 {
                                    if (parameter_type.attrs & PARAM_ATTRIBUTE_OUT) != 0
                                        && (parameter_type.attrs & PARAM_ATTRIBUTE_IN) == 0
                                    {
                                        parameter_str += "out ";
                                    } else if (parameter_type.attrs & PARAM_ATTRIBUTE_OUT) == 0
                                        && (parameter_type.attrs & PARAM_ATTRIBUTE_IN) != 0
                                    {
                                        parameter_str += "in ";
                                    } else {
                                        parameter_str += "ref ";
                                    }
                                } else {
                                    if (parameter_type.attrs & PARAM_ATTRIBUTE_IN) != 0 {
                                        parameter_str += "[In] ";
                                    }
                                    if (parameter_type.attrs & PARAM_ATTRIBUTE_OUT) != 0 {
                                        parameter_str += "[Out] ";
                                    }
                                }
                                parameter_str += &format!("{parameter_type_name} {parameter_name}");
                                if let Some(parameter_default) = metadata
                                    .get_parameter_default_value_from_index(
                                        method_def.parameter_start + j as i32,
                                    )
                                {
                                    if parameter_default.data_index != -1 {
                                        match self.executor.try_get_default_value(
                                            parameter_default.type_index,
                                            parameter_default.data_index,
                                        ) {
                                            DefaultValue::Value(value) => {
                                                // A null default writes "null" straight to the
                                                // stream, not into the parameter text.
                                                if matches!(
                                                    value.value,
                                                    crate::executor::BlobVal::Null
                                                ) || matches!(
                                                    value.value,
                                                    crate::executor::BlobVal::Str(None)
                                                ) {
                                                    w!("null");
                                                } else {
                                                    parameter_str += &format!(
                                                        " = {}",
                                                        value.to_dump_string(self.executor)
                                                    );
                                                }
                                            }
                                            DefaultValue::Pointer(ptr) => {
                                                parameter_str +=
                                                    &format!(" /*Metadata offset 0x{ptr:X}*/");
                                            }
                                        }
                                    }
                                }
                                parameter_strs.push(parameter_str);
                            }
                            w!("{}", parameter_strs.join(", "));
                            if is_abstract {
                                w!(");\n");
                            } else {
                                w!(") {{ }}\n");
                            }
                            if let Some(method_specs) =
                                il2cpp.method_definition_method_specs.get(&i)
                            {
                                w!("\t/* GenericInstMethod :\n");
                                // Group by generic method pointer, preserving first-seen order.
                                let mut groups: Vec<(u64, Vec<Il2CppMethodSpec>)> = Vec::new();
                                for spec in method_specs {
                                    let ptr = il2cpp
                                        .method_spec_generic_method_pointers
                                        .get(spec)
                                        .copied()
                                        .unwrap_or(0);
                                    if let Some(g) = groups.iter_mut().find(|(p, _)| *p == ptr) {
                                        g.1.push(spec.clone());
                                    } else {
                                        groups.push((ptr, vec![spec.clone()]));
                                    }
                                }
                                for (generic_method_pointer, group_specs) in groups {
                                    w!("\t|\n");
                                    if generic_method_pointer > 0 {
                                        let fixed = il2cpp.get_rva(generic_method_pointer);
                                        let off =
                                            il2cpp.map_vatr(generic_method_pointer).unwrap_or(0);
                                        w!("\t|-RVA: 0x{fixed:X} Offset: 0x{off:X} VA: 0x{generic_method_pointer:X}\n");
                                    } else {
                                        w!("\t|-RVA: -1 Offset: -1\n");
                                    }
                                    for method_spec in group_specs {
                                        let (tn, mn) =
                                            self.executor.get_method_spec_name(&method_spec, false);
                                        w!("\t|-{tn}.{mn}\n");
                                    }
                                }
                                w!("\t*/\n");
                            }
                        }
                    }
                    w!("}}\n");
                    Ok(())
                })();
                if let Err(e) = result {
                    w!("/*\n{e}\n*/\n}}\n");
                }
            }
        }
        writer.flush()?;
        Ok(lines)
    }

    pub fn get_custom_attribute(
        &self,
        image_idx: usize,
        custom_attribute_index: i32,
        token: u32,
        padding: &str,
    ) -> String {
        let metadata = self.executor.metadata;
        let il2cpp = self.executor.engine;
        if il2cpp.version < 21.0 {
            return String::new();
        }
        let attribute_index =
            metadata.get_custom_attribute_index(image_idx, custom_attribute_index, token);
        if attribute_index < 0 {
            return String::new();
        }
        if il2cpp.version < 29.0 {
            let method_pointer = self
                .executor
                .custom_attribute_generators
                .get(attribute_index as usize)
                .copied()
                .unwrap_or(0);
            let fixed = il2cpp.get_rva(method_pointer);
            let range = match metadata.attribute_type_ranges.get(attribute_index as usize) {
                Some(r) => r.clone(),
                None => return String::new(),
            };
            let mut sb = String::new();
            for i in 0..range.count {
                let type_index = metadata.attribute_types[(range.start + i) as usize];
                let type_name =
                    self.executor
                        .get_type_name(&il2cpp.types[type_index as usize], false, false);
                let off = il2cpp.map_vatr(method_pointer).unwrap_or(0);
                sb += &format!("{padding}[{type_name}] // RVA: 0x{fixed:X} Offset: 0x{off:X} VA: 0x{method_pointer:X}\n");
            }
            sb
        } else {
            let start_range = match metadata.attribute_data_ranges.get(attribute_index as usize) {
                Some(r) => r.clone(),
                None => return String::new(),
            };
            let end_range = match metadata
                .attribute_data_ranges
                .get((attribute_index + 1) as usize)
            {
                Some(r) => r.clone(),
                None => return String::new(),
            };
            let base = if il2cpp.version < 38.0 {
                metadata.header.attribute_data_offset
            } else {
                metadata.header.attribute_data.offset
            };
            let pos = base as u64 + start_range.start_offset as u64;
            let len = (end_range.start_offset - start_range.start_offset) as usize;
            let c = crate::cursor::Cursor::new(&metadata.data, false);
            c.set_position(pos);
            let buff = match c.read_bytes(len) {
                Ok(b) => b,
                Err(_) => return String::new(),
            };
            let mut reader = match CustomAttributeDataReader::new(self.executor, buff) {
                Ok(r) => r,
                Err(_) => return String::new(),
            };
            if reader.count == 0 {
                return String::new();
            }
            let mut sb = String::new();
            for _ in 0..reader.count {
                sb += padding;
                sb += &reader.get_string_custom_attribute_data();
                sb += "\n";
            }
            sb
        }
    }

    pub fn get_modifiers(&self, method_def: &Il2CppMethodDefinition) -> String {
        // Modifiers are a pure function of the flags, so recomputing them
        // per method gives identical output.
        let mut s = String::new();
        let access = method_def.flags as u32 & METHOD_ATTRIBUTE_MEMBER_ACCESS_MASK;
        match access {
            METHOD_ATTRIBUTE_PRIVATE => s += "private ",
            METHOD_ATTRIBUTE_PUBLIC => s += "public ",
            METHOD_ATTRIBUTE_FAMILY => s += "protected ",
            METHOD_ATTRIBUTE_ASSEM | METHOD_ATTRIBUTE_FAM_AND_ASSEM => s += "internal ",
            METHOD_ATTRIBUTE_FAM_OR_ASSEM => s += "protected internal ",
            _ => {}
        }
        if (method_def.flags as u32 & METHOD_ATTRIBUTE_STATIC) != 0 {
            s += "static ";
        }
        if (method_def.flags as u32 & METHOD_ATTRIBUTE_ABSTRACT) != 0 {
            s += "abstract ";
            if (method_def.flags as u32 & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK)
                == METHOD_ATTRIBUTE_REUSE_SLOT
            {
                s += "override ";
            }
        } else if (method_def.flags as u32 & METHOD_ATTRIBUTE_FINAL) != 0 {
            if (method_def.flags as u32 & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK)
                == METHOD_ATTRIBUTE_REUSE_SLOT
            {
                s += "sealed override ";
            }
        } else if (method_def.flags as u32 & METHOD_ATTRIBUTE_VIRTUAL) != 0 {
            if (method_def.flags as u32 & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK)
                == METHOD_ATTRIBUTE_NEW_SLOT
            {
                s += "virtual ";
            } else {
                s += "override ";
            }
        }
        if (method_def.flags as u32 & METHOD_ATTRIBUTE_PINVOKE_IMPL) != 0 {
            s += "extern ";
        }
        s
    }
}
