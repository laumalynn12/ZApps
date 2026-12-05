//! script.json / stringliteral.json model.
//! Serialized with PascalCase field names — serde renames match.

use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub struct ScriptJson {
    #[serde(rename = "ScriptMethod")]
    pub script_method: Vec<ScriptMethod>,
    #[serde(rename = "ScriptString")]
    pub script_string: Vec<ScriptString>,
    #[serde(rename = "ScriptMetadata")]
    pub script_metadata: Vec<ScriptMetadata>,
    #[serde(rename = "ScriptMetadataMethod")]
    pub script_metadata_method: Vec<ScriptMetadataMethod>,
    #[serde(rename = "Addresses")]
    pub addresses: Vec<u64>,
}

#[derive(Debug, Default, Serialize)]
pub struct ScriptMethod {
    #[serde(rename = "Address")]
    pub address: u64,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Signature")]
    pub signature: String,
    #[serde(rename = "TypeSignature")]
    pub type_signature: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ScriptString {
    #[serde(rename = "Address")]
    pub address: u64,
    #[serde(rename = "Value")]
    pub value: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ScriptMetadata {
    #[serde(rename = "Address")]
    pub address: u64,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Signature")]
    pub signature: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ScriptMetadataMethod {
    #[serde(rename = "Address")]
    pub address: u64,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "MethodAddress")]
    pub method_address: u64,
}

/// stringliteral.json entries: { "value": ..., "address": "0x..." }.
#[derive(Debug, Serialize)]
pub struct StringLiteralEntry {
    pub value: String,
    pub address: String,
}

use crate::model::types::Il2CppTypeEnum;

pub fn get_method_type_signature(types: &[Il2CppTypeEnum]) -> String {
    let mut signature = String::new();
    for ty in types {
        signature += match ty {
            Il2CppTypeEnum::Void => "v",
            Il2CppTypeEnum::Boolean
            | Il2CppTypeEnum::Char
            | Il2CppTypeEnum::I1
            | Il2CppTypeEnum::U1
            | Il2CppTypeEnum::I2
            | Il2CppTypeEnum::U2
            | Il2CppTypeEnum::I4
            | Il2CppTypeEnum::U4 => "i",
            Il2CppTypeEnum::I8 | Il2CppTypeEnum::U8 => "j",
            Il2CppTypeEnum::R4 => "f",
            Il2CppTypeEnum::R8 => "d",
            Il2CppTypeEnum::String
            | Il2CppTypeEnum::Ptr
            | Il2CppTypeEnum::ValueType
            | Il2CppTypeEnum::Class
            | Il2CppTypeEnum::Var
            | Il2CppTypeEnum::Array
            | Il2CppTypeEnum::GenericInst
            | Il2CppTypeEnum::TypedByRef
            | Il2CppTypeEnum::I
            | Il2CppTypeEnum::U
            | Il2CppTypeEnum::Object
            | Il2CppTypeEnum::SzArray
            | Il2CppTypeEnum::MVar => "i",
            _ => "i",
        };
    }
    signature
}

/// String escaping for these outputs: " \ control chars,
/// HTML-sensitive < > & ', and all non-ASCII as \uXXXX (surrogate pairs).
pub fn stj_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    push_escaped(&mut out, s);
    out
}

/// Appends the quoted, escaped form of `s` (see [`stj_escape`]) to `out`.
fn push_escaped(out: &mut String, s: &str) {
    use std::fmt::Write as _;
    out.reserve(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            // These ASCII characters escape as \uXXXX (not \" for the quote): " + ` < > & '
            '"' => out.push_str("\\u0022"),
            '+' => out.push_str("\\u002B"),
            '`' => out.push_str("\\u0060"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            '<' => out.push_str("\\u003C"),
            '>' => out.push_str("\\u003E"),
            '&' => out.push_str("\\u0026"),
            '\'' => out.push_str("\\u0027"),
            c if (c as u32) >= 0x7F => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{unit:04X}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn indent(level: usize) -> String {
    "  ".repeat(level)
}

/// Serialize ScriptJson with indented JSON.
pub fn serialize_script_json(json: &ScriptJson) -> String {
    let mut out = String::new();
    out += "{\n";
    out += &format!("{}\"ScriptMethod\": ", indent(1));
    out += &serialize_script_methods(&json.script_method);
    out += ",\n";
    out += &format!("{}\"ScriptString\": ", indent(1));
    out += &serialize_script_strings(&json.script_string);
    out += ",\n";
    out += &format!("{}\"ScriptMetadata\": ", indent(1));
    out += &serialize_script_metadata(&json.script_metadata);
    out += ",\n";
    out += &format!("{}\"ScriptMetadataMethod\": ", indent(1));
    out += &serialize_script_metadata_methods(&json.script_metadata_method);
    out += ",\n";
    out += &format!("{}\"Addresses\": ", indent(1));
    if json.addresses.is_empty() {
        out += "[]";
    } else {
        out += "[\n";
        for (i, a) in json.addresses.iter().enumerate() {
            out += &format!("{}{}", indent(2), a);
            if i + 1 < json.addresses.len() {
                out += ",";
            }
            out += "\n";
        }
        out += &indent(1);
        out += "]";
    }
    out += "\n}";
    out
}

fn serialize_script_methods(methods: &[ScriptMethod]) -> String {
    use std::fmt::Write as _;
    if methods.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::with_capacity(methods.len() * 320 + 16);
    out.push_str("[\n");
    for (i, m) in methods.iter().enumerate() {
        out.push_str("    {\n      \"Address\": ");
        let _ = write!(out, "{}", m.address);
        out.push_str(",\n      \"Name\": ");
        push_escaped(&mut out, &m.name);
        out.push_str(",\n      \"Signature\": ");
        push_escaped(&mut out, &m.signature);
        out.push_str(",\n      \"TypeSignature\": ");
        push_escaped(&mut out, &m.type_signature);
        out.push_str("\n    }");
        if i + 1 < methods.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]");
    out
}

fn serialize_script_strings(strings: &[ScriptString]) -> String {
    use std::fmt::Write as _;
    if strings.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::with_capacity(strings.len() * 128 + 16);
    out.push_str("[\n");
    for (i, m) in strings.iter().enumerate() {
        out.push_str("    {\n      \"Address\": ");
        let _ = write!(out, "{}", m.address);
        out.push_str(",\n      \"Value\": ");
        push_escaped(&mut out, &m.value);
        out.push_str("\n    }");
        if i + 1 < strings.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]");
    out
}

fn serialize_script_metadata(items: &[ScriptMetadata]) -> String {
    use std::fmt::Write as _;
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::with_capacity(items.len() * 128 + 16);
    out.push_str("[\n");
    for (i, m) in items.iter().enumerate() {
        out.push_str("    {\n      \"Address\": ");
        let _ = write!(out, "{}", m.address);
        out.push_str(",\n      \"Name\": ");
        push_escaped(&mut out, &m.name);
        out.push_str(",\n      \"Signature\": ");
        match &m.signature {
            Some(sig) => push_escaped(&mut out, sig),
            None => out.push_str("null"),
        }
        out.push_str("\n    }");
        if i + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]");
    out
}

fn serialize_script_metadata_methods(items: &[ScriptMetadataMethod]) -> String {
    use std::fmt::Write as _;
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::with_capacity(items.len() * 128 + 16);
    out.push_str("[\n");
    for (i, m) in items.iter().enumerate() {
        out.push_str("    {\n      \"Address\": ");
        let _ = write!(out, "{}", m.address);
        out.push_str(",\n      \"Name\": ");
        push_escaped(&mut out, &m.name);
        out.push_str(",\n      \"MethodAddress\": ");
        let _ = write!(out, "{}", m.method_address);
        out.push_str("\n    }");
        if i + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]");
    out
}

pub fn serialize_string_literals(items: &[StringLiteralEntry]) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::from("[\n");
    for (i, m) in items.iter().enumerate() {
        out += &indent(1);
        out += "{\n";
        out += &format!("{}\"value\": {},\n", indent(2), stj_escape(&m.value));
        out += &format!("{}\"address\": {}\n", indent(2), stj_escape(&m.address));
        out += &indent(1);
        out += "}";
        if i + 1 < items.len() {
            out += ",";
        }
        out += "\n";
    }
    out += "]";
    out
}
