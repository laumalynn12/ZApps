//! Custom attribute data reading.

use crate::cursor::Cursor;
use crate::executor::{BlobVal, BlobValue, Executor};
use crate::metadata::Metadata;
use crate::model::types::Il2CppTypeEnum;
use anyhow::Result;

pub struct CustomAttributeDataReader<'a> {
    pub executor: &'a Executor<'a>,
    pub count: u32,
    ctor_buffer: u64,
    data_buffer: u64,
    data: Vec<u8>,
}

impl<'a> CustomAttributeDataReader<'a> {
    pub fn new(executor: &'a Executor<'a>, buff: Vec<u8>) -> Result<CustomAttributeDataReader<'a>> {
        let c = Cursor::new(&buff, false);
        let count = c.read_compressed_u32()?;
        let ctor_buffer = c.position();
        let data_buffer = c.position() + count as u64 * 4;
        Ok(CustomAttributeDataReader {
            executor,
            count,
            ctor_buffer,
            data_buffer,
            data: buff,
        })
    }

    fn cursor_at(&self, pos: u64) -> Cursor<'_> {
        let c = Cursor::new(&self.data, false);
        c.set_position(pos);
        c
    }

    /// GetStringCustomAttributeData: renders one attribute as "[Name(arg, ...)]".
    /// Advances ctor_buffer/data_buffer as it renders.
    pub fn get_string_custom_attribute_data(&mut self) -> String {
        let metadata = self.executor.metadata;
        let ctor_cursor = self.cursor_at(self.ctor_buffer);
        let ctor_index = match ctor_cursor.read_u32() {
            Ok(raw) => self.resolve_ctor_index(raw),
            Err(_) => return String::new(),
        };
        self.ctor_buffer = ctor_cursor.position();
        let method_def = match metadata.method_defs.get(ctor_index as usize) {
            Some(m) => m.clone(),
            None => return String::new(),
        };
        let type_def = match metadata.type_defs.get(method_def.declaring_type as usize) {
            Some(t) => t.clone(),
            None => return String::new(),
        };
        let mut data_cursor = self.cursor_at(self.data_buffer);
        let argument_count = data_cursor.read_compressed_u32().unwrap_or(0);
        let field_count = data_cursor.read_compressed_u32().unwrap_or(0);
        let property_count = data_cursor.read_compressed_u32().unwrap_or(0);
        let mut arg_list: Vec<String> = Vec::new();
        for _ in 0..argument_count {
            if let Some(v) = self.read_attribute_data_value(&mut data_cursor) {
                arg_list.push(self.attribute_data_to_string(&v));
            }
        }
        for _ in 0..field_count {
            let s = self
                .read_attribute_data_value(&mut data_cursor)
                .map(|v| self.attribute_data_to_string(&v))
                .unwrap_or_default();
            if let Some((declaring, field_index)) =
                self.read_named_argument_class_and_index(&mut data_cursor, &type_def)
            {
                if let Some(field_def) = metadata
                    .field_defs
                    .get((declaring.field_start + field_index) as usize)
                {
                    arg_list.push(format!(
                        "{} = {}",
                        metadata.get_string_from_index(field_def.name_index),
                        s
                    ));
                }
            }
        }
        for _ in 0..property_count {
            let s = self
                .read_attribute_data_value(&mut data_cursor)
                .map(|v| self.attribute_data_to_string(&v))
                .unwrap_or_default();
            if let Some((declaring, property_index)) =
                self.read_named_argument_class_and_index(&mut data_cursor, &type_def)
            {
                if let Some(property_def) = metadata
                    .property_defs
                    .get((declaring.property_start + property_index) as usize)
                {
                    arg_list.push(format!(
                        "{} = {}",
                        metadata.get_string_from_index(property_def.name_index),
                        s
                    ));
                }
            }
        }
        self.data_buffer = data_cursor.position();
        let type_name = metadata
            .get_string_from_index(type_def.name_index)
            .replace("Attribute", "");
        if arg_list.is_empty() {
            format!("[{type_name}]")
        } else {
            format!("[{type_name}({})]", arg_list.join(", "))
        }
    }

    fn attribute_data_to_string(&self, blob: &BlobValue) -> String {
        if matches!(blob.value, BlobVal::Null) {
            return "null".to_string();
        }
        match blob.ty {
            Il2CppTypeEnum::String => match &blob.value {
                BlobVal::Str(Some(s)) => format!("\"{s}\""),
                _ => "null".to_string(),
            },
            Il2CppTypeEnum::SzArray => match &blob.value {
                BlobVal::Array(items) => {
                    let list: Vec<String> = items
                        .iter()
                        .map(|i| self.attribute_data_to_string(i))
                        .collect();
                    format!("new[] {{ {} }}", list.join(", "))
                }
                _ => "null".to_string(),
            },
            Il2CppTypeEnum::Il2CppTypeIndex => match &blob.value {
                BlobVal::Type(idx) => {
                    let t = &self.executor.engine.types[*idx];
                    format!("typeof({})", self.executor.get_type_name(t, false, false))
                }
                _ => "null".to_string(),
            },
            _ => blob.to_display(),
        }
    }

    fn read_attribute_data_value(&self, cursor: &mut Cursor) -> Option<BlobValue> {
        let (ty, enum_type) = self.executor.read_encoded_type_enum(cursor)?;
        let mut blob = self.executor.get_constant_value_from_blob(ty, cursor)?;
        blob.enum_type = enum_type;
        Some(blob)
    }

    fn read_named_argument_class_and_index(
        &self,
        cursor: &mut Cursor,
        type_def: &crate::metadata::tables::Il2CppTypeDefinition,
    ) -> Option<(crate::metadata::tables::Il2CppTypeDefinition, i32)> {
        let metadata: &Metadata = self.executor.metadata;
        let member_index = cursor.read_compressed_i32().ok()?;
        if member_index >= 0 {
            return Some((type_def.clone(), member_index));
        }
        let member_index = -(member_index + 1);
        let type_index = cursor.read_compressed_u32().ok()?;
        let declaring = if metadata.version >= 106.0 {
            let il2cpp_type = self.executor.engine.types.get(type_index as usize)?.clone();
            let idx = self.get_type_definition(&il2cpp_type)?;
            metadata.type_defs.get(idx)?.clone()
        } else {
            metadata.type_defs.get(type_index as usize)?.clone()
        };
        Some((declaring, member_index))
    }

    fn get_type_definition(&self, il2cpp_type: &crate::model::types::Il2CppType) -> Option<usize> {
        if il2cpp_type.ty == Il2CppTypeEnum::GenericInst {
            let gc = self
                .executor
                .engine
                .map_vatr_read(il2cpp_type.datapoint, |c| {
                    crate::model::types::read_generic_class(c, self.executor.engine.version)
                })
                .ok()?;
            self.executor.get_generic_class_type_definition(&gc)
        } else {
            Some(
                self.executor
                    .get_type_definition_from_il2cpp_type(il2cpp_type),
            )
        }
    }

    fn resolve_ctor_index(&self, raw: u32) -> i32 {
        let metadata = self.executor.metadata;
        if metadata.version < 106.0 {
            return raw as i32;
        }
        let usage = metadata.decode_usage(raw);
        let index = Metadata::get_decoded_method_index(metadata.version, raw) as i32;
        match usage {
            crate::metadata::tables::Il2CppMetadataUsage::MethodDef => index,
            crate::metadata::tables::Il2CppMetadataUsage::MethodRef => self
                .executor
                .engine
                .method_specs
                .get(index as usize)
                .map(|s| s.method_definition_index)
                .unwrap_or(index),
            _ => index,
        }
    }
}
