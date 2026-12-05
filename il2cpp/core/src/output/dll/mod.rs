//! DummyDll generation.
//!
//! The first assembly (`Il2CppDummyDll.dll`) is written verbatim from the
//! embedded resource. Every other image gets a fresh assembly produced by
//! the minimal ECMA-335 writer in `ecma.rs`.
//!
//! Notes on the generated assemblies:
//! - Generic parameters are created per owner (type/method) instead of
//!   reusing one shared parameter object across owners; a shared object
//!   would be written with the first owner's identity.
//! - A property with neither getter nor setter gets a `System.Void` type
//!   instead of crashing the writer.
//! - Delegate methods get an empty body (a 1-byte tiny header, code size 0),
//!   as for a body with no instructions.
//! - The `Mvid` of generated assemblies is zero (a fresh random GUID per
//!   write would make byte-identical output impossible).

pub(crate) mod ecma;
pub(crate) mod writer;

use crate::binary::engine::Engine;
use crate::constants::*;
use crate::executor::{BlobVal, BlobValue, DefaultValue, Executor};
use crate::metadata::tables::*;
use crate::metadata::Metadata;
use crate::model::types::*;
use crate::output::dll::ecma::*;
use crate::output::dll::writer::{AssemblyWriter, BodyKind};
use anyhow::{anyhow, Result};
use std::collections::{HashMap, HashSet};

pub const EMBEDDED_DUMMY_DLL: &[u8] = include_bytes!("../../../assets/Il2CppDummyDll.dll");

const MSCORLIB_NAME: &str = "mscorlib";
const MSCORLIB_VERSION: (u16, u16, u16, u16) = (4, 0, 0, 0);
const MSCORLIB_PUBLIC_KEY_TOKEN: &[u8] = &[0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89];
const DUMMY_DLL_NAME: &str = "Il2CppDummyDll";
const DUMMY_DLL_VERSION: (u16, u16, u16, u16) = (1, 0, 0, 0);

const METHOD_ATTRIBUTE_ABSTRACT: u32 = 0x0400;
const METHOD_ATTRIBUTE_PINVOKEIMPL: u32 = 0x2000;
const METHOD_ATTRIBUTE_STATIC: u32 = 0x0010;
const METHOD_IMPL_INTERNALCALL: u32 = 0x1000;
const METHOD_IMPL_CODE_TYPE_MASK: u32 = 0x0003;

struct AsmCtx {
    writer: AssemblyWriter,
    /// metadata type-def index -> TypeDef row (1-based) in this assembly.
    type_def_rows: HashMap<i32, u32>,
}

struct MethodInfo {
    row: u32,
    return_type: CliType,
    param_types: Vec<CliType>,
    is_static: bool,
}

/// Assembly a type-def belongs to: (assembly name, assembly version).
type AssemblyTarget = (String, (u16, u16, u16, u16));

pub struct DummyDllGenerator<'a> {
    executor: &'a Executor<'a>,
    add_token: bool,
    ctxs: Vec<AsmCtx>,
    /// metadata type-def index -> (assembly name, assembly version) of the
    /// assembly that owns it (for cross-assembly TypeRefs).
    type_def_target: HashMap<i32, AssemblyTarget>,
    method_info: HashMap<i32, MethodInfo>,
    /// Metadata type-def indices whose BaseType has been assigned by
    /// now. Importing a TypeDefinition snapshots the target's
    /// `IsValueType` at import time for cross-module references, and a
    /// TypeDefinition only reports `IsValueType == true` once its
    /// BaseType is assigned — which happens in the phase-1 loop, in
    /// metadata order. A cross-module generic argument
    /// naming a struct whose BaseType has not been assigned yet is
    /// therefore written with the CLASS (0x12) marker instead of
    /// VALUETYPE (0x11): e.g. `BoundsField : BaseField<Bounds>` (Bounds
    /// is TypeDefIndex 3258, BoundsField 1600). Same-module references
    /// return the live TypeDefinition, so they always encode the ground
    /// truth; see `resolve_type_def`. Generic-instance ELEMENTS always
    /// snapshot (see `snapshot_is_value_type`): e.g.
    /// `ConditionalWeakTable<TKey, TValue> :
    /// IEnumerable<KeyValuePair<TKey, TValue>>` (KeyValuePair 1292,
    /// ConditionalWeakTable 994) encodes the KeyValuePair element as
    /// CLASS.
    base_assigned: HashSet<i32>,
    /// First-creation owner of each il2cpp generic parameter (key: index
    /// into `metadata.generic_parameters`): `true` when the parameter was
    /// first created owned by a method, `false` when owned by a type.
    /// First creation wins: a VAR/MVAR reference encodes as MVAR (0x1e) only
    /// when the cached GenericParameter is method-owned, otherwise as
    /// VAR (0x13). Creation order matters — e.g.
    /// `Visit<TCollection, TElement>` on `ICollectionPropertyBagVisitor`
    /// encodes its second argument as VAR because resolving
    /// `TCollection`'s constraint (during the method's generic-parameter
    /// creation, before `TElement` is created) already created
    /// `TElement` owned by the declaring type.
    generic_param_owner: HashMap<usize, bool>,
}

impl<'a> DummyDllGenerator<'a> {
    pub fn new(executor: &'a Executor<'a>, add_token: bool) -> Result<DummyDllGenerator<'a>> {
        let metadata = executor.metadata;
        let mut ctxs: Vec<AsmCtx> = Vec::new();
        let mut type_def_target: HashMap<i32, AssemblyTarget> = HashMap::new();
        for image_def in metadata.image_defs.iter() {
            let image_name = metadata.get_string_from_index(image_def.name_index);
            let assembly_def = &metadata.assembly_defs[image_def.assembly_index as usize];
            let aname = &assembly_def.aname;
            let assembly_name = metadata.get_string_from_index(aname.name_index);
            let version: (u16, u16, u16, u16) = if aname.build >= 0 {
                (
                    aname.major as u16,
                    aname.minor as u16,
                    aname.build as u16,
                    aname.revision as u16,
                )
            } else {
                (3, 7, 1, 6)
            };
            let type_end = image_def.type_start + image_def.type_count as i32;
            for index in image_def.type_start..type_end {
                type_def_target.insert(index, (assembly_name.clone(), version));
            }
            ctxs.push(AsmCtx {
                writer: AssemblyWriter::new(&image_name, &assembly_name, version),
                type_def_rows: HashMap::new(),
            });
        }
        let mut gen = DummyDllGenerator {
            executor,
            add_token,
            ctxs,
            type_def_target,
            method_info: HashMap::new(),
            base_assigned: HashSet::new(),
            generic_param_owner: HashMap::new(),
        };
        gen.build()?;
        Ok(gen)
    }

    fn metadata(&self) -> &'a Metadata {
        self.executor.metadata
    }
    fn engine(&self) -> &'a Engine {
        self.executor.engine
    }

    fn build(&mut self) -> Result<()> {
        // Both the Il2CppDummyDll and the mscorlib AssemblyRef are
        // emitted for every assembly (in that order), even when an
        // assembly happens to need no corlib TypeRef of its own (e.g.
        // UnityEngine.dll has only one TypeRef yet still lists both refs).
        // Forcing them here, before any TypeRef is created, keeps the row
        // order deterministic. The refs are deduped by name, so assemblies
        // that would have gained them anyway are unaffected. This also
        // covers mscorlib itself, which lists a self-referencing
        // mscorlib AssemblyRef.
        for ctx_idx in 0..self.ctxs.len() {
            self.dummy_dll_ref(ctx_idx);
            self.mscorlib_ref(ctx_idx);
        }
        for ctx_idx in 0..self.ctxs.len() {
            let image_def = self.metadata().image_defs[ctx_idx].clone();
            let type_end = image_def.type_start + image_def.type_count as i32;
            for index in image_def.type_start..type_end {
                let type_def = self.metadata().type_defs[index as usize].clone();
                let namespace = if type_def.declaring_type_index == -1 {
                    self.metadata()
                        .get_string_from_index(type_def.namespace_index)
                } else {
                    String::new()
                };
                let name = self.metadata().get_string_from_index(type_def.name_index);
                let ctx = &mut self.ctxs[ctx_idx];
                let name_idx = ctx.writer.add_string(&name);
                let ns_idx = ctx.writer.add_string(&namespace);
                ctx.writer.type_defs.push(TypeDefRow {
                    flags: type_def.flags,
                    name: name_idx,
                    namespace: ns_idx,
                    extends: None,
                    field_list: 0,
                    method_list: 0,
                });
                let row = ctx.writer.type_defs.len() as u32;
                ctx.type_def_rows.insert(index, row);
            }
        }
        for ctx_idx in 0..self.ctxs.len() {
            let image_def = self.metadata().image_defs[ctx_idx].clone();
            let type_end = image_def.type_start + image_def.type_count as i32;
            let mut nested_rows: Vec<NestedClassRow> = Vec::new();
            for index in image_def.type_start..type_end {
                let type_def = self.metadata().type_defs[index as usize].clone();
                let enclosing_row = self.ctxs[ctx_idx].type_def_rows[&index];
                for i in 0..type_def.nested_type_count {
                    let nested_index = self.metadata().nested_type_indices
                        [(type_def.nested_types_start + i as i32) as usize];
                    let nested_row = self.ctxs[ctx_idx].type_def_rows[&(nested_index)];
                    nested_rows.push(NestedClassRow {
                        nested: nested_row,
                        enclosing: enclosing_row,
                    });
                }
            }
            self.ctxs[ctx_idx].writer.nested_classes.extend(nested_rows);
        }
        for ctx_idx in 0..self.ctxs.len() {
            let image_def = self.metadata().image_defs[ctx_idx].clone();
            let type_end = image_def.type_start + image_def.type_count as i32;
            for index in image_def.type_start..type_end {
                self.build_type_phase1(ctx_idx, index)?;
            }
        }
        for ctx_idx in 0..self.ctxs.len() {
            let image_def = self.metadata().image_defs[ctx_idx].clone();
            let type_end = image_def.type_start + image_def.type_count as i32;
            for index in image_def.type_start..type_end {
                self.build_type_phase2(ctx_idx, index)?;
            }
        }
        for ctx_idx in 0..self.ctxs.len() {
            let image_def = self.metadata().image_defs[ctx_idx].clone();
            let type_end = image_def.type_start + image_def.type_count as i32;
            let mut field_running = 0u32;
            let mut method_running = 0u32;
            for index in image_def.type_start..type_end {
                let type_def = self.metadata().type_defs[index as usize].clone();
                let row = self.ctxs[ctx_idx].type_def_rows[&index];
                let ctx = &mut self.ctxs[ctx_idx];
                ctx.writer.type_defs[(row - 1) as usize].field_list = field_running + 1;
                ctx.writer.type_defs[(row - 1) as usize].method_list = method_running + 1;
                field_running += type_def.field_count as u32;
                method_running += type_def.method_count as u32;
            }
        }
        Ok(())
    }

    fn build_type_phase1(&mut self, ctx_idx: usize, index: i32) -> Result<()> {
        let type_def = self.metadata().type_defs[index as usize].clone();
        let type_row = self.ctxs[ctx_idx].type_def_rows[&index];
        if self.add_token {
            let token_attr = self.token_attribute(ctx_idx, &format!("0x{:X}", type_def.token))?;
            self.ctxs[ctx_idx]
                .writer
                .custom_attributes
                .push(CustomAttributeRow {
                    parent: HasCustomAttribute::TypeDef(type_row),
                    ty: token_attr.0,
                    value: token_attr.1,
                });
        }
        if type_def.generic_container_index >= 0 {
            let generic_container = self.metadata().generic_containers
                [type_def.generic_container_index as usize]
                .clone();
            for i in 0..generic_container.type_argc() {
                let generic_parameter_index = generic_container.generic_parameter_start + i;
                let param =
                    self.metadata().generic_parameters[generic_parameter_index as usize].clone();
                self.add_generic_param(
                    ctx_idx,
                    generic_parameter_index as usize,
                    &param,
                    TypeOrMethodDef::TypeDef(type_row),
                    i as u16,
                )?;
            }
        }
        let extends: Option<TypeDefOrRef> = if type_def.is_enum()
            && type_def.get_enum_element_type_index(self.engine().version) == type_def.parent_index
        {
            Some(self.enum_type_ref(ctx_idx)?)
        } else if type_def.parent_index >= 0 {
            let parent = self.engine().types[type_def.parent_index as usize].clone();
            let parent_cli = self.resolve_type(ctx_idx, &parent)?;
            Some(
                self.ctxs[ctx_idx]
                    .writer
                    .resolve_typedef_or_ref(&parent_cli),
            )
        } else {
            None
        };
        self.ctxs[ctx_idx].writer.type_defs[(type_row - 1) as usize].extends = extends;
        // BaseType is assigned here (before interfaces, in the same
        // phase-1 iteration); from this point on, references to this type
        // snapshot IsValueType == true when it is a struct/enum.
        self.base_assigned.insert(index);
        for i in 0..type_def.interfaces_count {
            let interface_type = self.engine().types[self.metadata().interface_indices
                [(type_def.interfaces_start + i as i32) as usize]
                as usize]
                .clone();
            let iface_cli = self.resolve_type(ctx_idx, &interface_type)?;
            let iface = self.ctxs[ctx_idx].writer.resolve_typedef_or_ref(&iface_cli);
            self.ctxs[ctx_idx]
                .writer
                .interface_impls
                .push(InterfaceImplRow {
                    class: type_row,
                    interface: iface,
                });
        }
        Ok(())
    }

    fn build_type_phase2(&mut self, ctx_idx: usize, index: i32) -> Result<()> {
        let image_def = self.metadata().image_defs[ctx_idx].clone();
        let image_name = self.metadata().get_string_from_index(image_def.name_index);
        let type_def = self.metadata().type_defs[index as usize].clone();
        let type_row = self.ctxs[ctx_idx].type_def_rows[&index];
        let is_delegate = self.type_is_delegate(&type_def);
        let field_end = type_def.field_start + type_def.field_count as i32;
        for i in type_def.field_start..field_end {
            self.build_field(ctx_idx, index, i, &type_def)?;
        }
        for local_method_index in 0..type_def.method_count {
            let i =
                self.metadata()
                    .get_type_method_index(&type_def, index, local_method_index as i32);
            self.build_method(ctx_idx, &image_name, i, is_delegate)?;
        }
        let property_end = type_def.property_start + type_def.property_count as i32;
        let mut first_property_row: Option<u32> = None;
        for i in type_def.property_start..property_end {
            let row = self.build_property(ctx_idx, index, i)?;
            if first_property_row.is_none() {
                first_property_row = Some(row);
            }
        }
        if let Some(first) = first_property_row {
            self.ctxs[ctx_idx]
                .writer
                .property_maps
                .push(PropertyMapRow {
                    ty: type_row,
                    property_list: first,
                });
        }
        let event_end = type_def.event_start + type_def.event_count as i32;
        let mut first_event_row: Option<u32> = None;
        for i in type_def.event_start..event_end {
            let row = self.build_event(ctx_idx, index, i)?;
            if first_event_row.is_none() {
                first_event_row = Some(row);
            }
        }
        if let Some(first) = first_event_row {
            self.ctxs[ctx_idx].writer.event_maps.push(EventMapRow {
                ty: type_row,
                event_list: first,
            });
        }
        Ok(())
    }

    fn type_is_delegate(&self, type_def: &Il2CppTypeDefinition) -> bool {
        if type_def.parent_index < 0 {
            return false;
        }
        let parent = &self.engine().types[type_def.parent_index as usize];
        if parent.ty != Il2CppTypeEnum::Class && parent.ty != Il2CppTypeEnum::ValueType {
            return false;
        }
        let parent_def_idx = self.executor.get_type_definition_from_il2cpp_type(parent);
        let parent_def = &self.metadata().type_defs[parent_def_idx];
        self.metadata()
            .get_string_from_index(parent_def.namespace_index)
            == "System"
            && self.metadata().get_string_from_index(parent_def.name_index) == "MulticastDelegate"
    }

    fn build_field(
        &mut self,
        ctx_idx: usize,
        type_index: i32,
        i: i32,
        type_def: &Il2CppTypeDefinition,
    ) -> Result<()> {
        let field_def = self.metadata().field_defs[i as usize].clone();
        let field_type = self.engine().types[field_def.type_index as usize].clone();
        let field_name = self.metadata().get_string_from_index(field_def.name_index);
        let field_cli = self.resolve_type(ctx_idx, &field_type)?;
        let mut sig = vec![0x06];
        self.ctxs[ctx_idx].writer.encode_type(&field_cli, &mut sig);
        let sig_idx = self.ctxs[ctx_idx].writer.add_blob(&sig);
        let ctx = &mut self.ctxs[ctx_idx];
        let name_idx = ctx.writer.add_string(&field_name);
        ctx.writer.fields.push(FieldRow {
            flags: field_type.attrs as u16,
            name: name_idx,
            signature: sig_idx,
        });
        let field_row = ctx.writer.fields.len() as u32;
        if self.add_token {
            let token_attr = self.token_attribute(ctx_idx, &format!("0x{:X}", field_def.token))?;
            self.ctxs[ctx_idx]
                .writer
                .custom_attributes
                .push(CustomAttributeRow {
                    parent: HasCustomAttribute::Field(field_row),
                    ty: token_attr.0,
                    value: token_attr.1,
                });
        }
        if let Some(field_default) = self
            .metadata()
            .get_field_default_value_from_index(i)
            .cloned()
        {
            if field_default.data_index != -1 {
                match self
                    .executor
                    .try_get_default_value(field_default.type_index, field_default.data_index)
                {
                    DefaultValue::Value(value) => {
                        if let Some((ty, blob)) = self.constant_blob(ctx_idx, &value)? {
                            let value_idx = self.ctxs[ctx_idx].writer.add_blob(&blob);
                            self.ctxs[ctx_idx].writer.constants.push(ConstantRow {
                                ty,
                                parent: HasConstant::Field(field_row),
                                value: value_idx,
                            });
                        }
                    }
                    DefaultValue::Pointer(offset) => {
                        let attr =
                            self.metadata_offset_attribute(ctx_idx, &format!("0x{offset:X}"))?;
                        self.ctxs[ctx_idx]
                            .writer
                            .custom_attributes
                            .push(CustomAttributeRow {
                                parent: HasCustomAttribute::Field(field_row),
                                ty: attr.0,
                                value: attr.1,
                            });
                    }
                }
            }
        }
        if (field_type.attrs & FIELD_ATTRIBUTE_LITERAL) == 0 {
            let field_offset = self.engine().get_field_offset_from_index(
                type_index,
                i - type_def.field_start,
                i,
                type_def.is_value_type(),
                (field_type.attrs & FIELD_ATTRIBUTE_STATIC) != 0,
            );
            if field_offset >= 0 {
                let attr = self.field_offset_attribute(ctx_idx, &format!("0x{field_offset:X}"))?;
                self.ctxs[ctx_idx]
                    .writer
                    .custom_attributes
                    .push(CustomAttributeRow {
                        parent: HasCustomAttribute::Field(field_row),
                        ty: attr.0,
                        value: attr.1,
                    });
            }
        }
        Ok(())
    }

    fn build_method(
        &mut self,
        ctx_idx: usize,
        image_name: &str,
        i: i32,
        is_delegate: bool,
    ) -> Result<()> {
        let method_def = self.metadata().method_defs[i as usize].clone();
        let method_name = self.metadata().get_string_from_index(method_def.name_index);
        let is_static = (method_def.flags as u32 & METHOD_ATTRIBUTE_STATIC) != 0;
        let generic_count: u32 = if method_def.generic_container_index >= 0 {
            self.metadata().generic_containers[method_def.generic_container_index as usize]
                .type_argc() as u32
        } else {
            0
        };
        // Generic parameters (owner = this method). They are created
        // BEFORE resolving the return type and parameter types, and the
        // creation order decides the Var/MVar encoding of later
        // references (see `generic_param_owner`). The row this method
        // will occupy is known up front: methods are pushed in order
        // and nothing else pushes MethodRows in between.
        let method_row = (self.ctxs[ctx_idx].writer.methods.len() + 1) as u32;
        if method_def.generic_container_index >= 0 {
            let generic_container = self.metadata().generic_containers
                [method_def.generic_container_index as usize]
                .clone();
            for j in 0..generic_container.type_argc() {
                let generic_parameter_index = generic_container.generic_parameter_start + j;
                let param =
                    self.metadata().generic_parameters[generic_parameter_index as usize].clone();
                self.add_generic_param(
                    ctx_idx,
                    generic_parameter_index as usize,
                    &param,
                    TypeOrMethodDef::MethodDef(method_row),
                    j as u16,
                )?;
            }
        }
        let method_return_type = self.engine().types[method_def.return_type as usize].clone();
        let return_cli = self.resolve_type_with_byref(ctx_idx, &method_return_type)?;
        let mut param_clis: Vec<CliType> = Vec::new();
        let mut param_defs: Vec<Il2CppParameterDefinition> = Vec::new();
        for j in 0..method_def.parameter_count {
            let parameter_def = self.metadata().parameter_defs
                [(method_def.parameter_start + j as i32) as usize]
                .clone();
            let parameter_type = self.engine().types[parameter_def.type_index as usize].clone();
            param_clis.push(self.resolve_type_with_byref(ctx_idx, &parameter_type)?);
            param_defs.push(parameter_def);
        }
        let mut sig = Vec::new();
        let mut call_conv: u8 = if is_static { 0x00 } else { 0x20 };
        if generic_count > 0 {
            call_conv |= 0x10;
        }
        sig.push(call_conv);
        if generic_count > 0 {
            write_compressed_u32(&mut sig, generic_count);
        }
        write_compressed_u32(&mut sig, param_clis.len() as u32);
        self.ctxs[ctx_idx].writer.encode_type(&return_cli, &mut sig);
        for p in &param_clis {
            self.ctxs[ctx_idx].writer.encode_type(p, &mut sig);
        }
        let sig_idx = self.ctxs[ctx_idx].writer.add_blob(&sig);
        let ctx = &mut self.ctxs[ctx_idx];
        let name_idx = ctx.writer.add_string(&method_name);
        ctx.writer.methods.push(MethodRow {
            rva: 0,
            impl_flags: method_def.iflags,
            flags: method_def.flags,
            name: name_idx,
            signature: sig_idx,
            param_list: (ctx.writer.params.len() + 1) as u32,
        });
        debug_assert_eq!(method_row, ctx.writer.methods.len() as u32);
        ctx.writer.method_bodies.push(None);
        if self.add_token {
            let token_attr = self.token_attribute(ctx_idx, &format!("0x{:X}", method_def.token))?;
            self.ctxs[ctx_idx]
                .writer
                .custom_attributes
                .push(CustomAttributeRow {
                    parent: HasCustomAttribute::MethodDef(method_row),
                    ty: token_attr.0,
                    value: token_attr.1,
                });
        }
        let has_body = (method_def.flags as u32 & METHOD_ATTRIBUTE_ABSTRACT) == 0
            && (method_def.flags as u32 & METHOD_ATTRIBUTE_PINVOKEIMPL) == 0
            && (method_def.iflags as u32 & METHOD_IMPL_INTERNALCALL) == 0
            && (method_def.iflags as u32 & METHOD_IMPL_CODE_TYPE_MASK) == 0;
        let body_kind = if !has_body {
            BodyKind::None
        } else if is_delegate {
            BodyKind::Empty
        } else if return_cli == CliType::Void {
            BodyKind::Void
        } else if return_cli.is_value_type() {
            let initobj = self.ctxs[ctx_idx]
                .writer
                .resolve_typedef_or_ref(&return_cli);
            let token: u32 = match initobj {
                TypeDefOrRef::TypeDef(r) => 0x02000000 | r,
                TypeDefOrRef::TypeRef(r) => 0x01000000 | r,
                TypeDefOrRef::TypeSpec(r) => 0x1B000000 | r,
            };
            BodyKind::ValueType(return_cli.clone(), token)
        } else {
            BodyKind::Null
        };
        let body = self.ctxs[ctx_idx].writer.make_body(body_kind);
        self.ctxs[ctx_idx].writer.method_bodies[(method_row - 1) as usize] = body;
        self.method_info.insert(
            i,
            MethodInfo {
                row: method_row,
                return_type: return_cli,
                param_types: param_clis.clone(),
                is_static,
            },
        );
        // Only write a Param row for a parameter that carries metadata:
        // a name, non-zero flags, or a default value. A parameter
        // with an empty name, no flags and no default (e.g. the unnamed
        // `byte` parameter of the compiler-generated
        // `EmbeddedAttribute`/`NullableAttribute` .ctors) still has a slot
        // in the method signature, but no Param row; the method's ParamList
        // range simply covers fewer rows. Emitting a row for such a
        // parameter adds a spurious empty-named Param row.
        for (j, parameter_def) in param_defs.iter().enumerate() {
            let parameter_name = self
                .metadata()
                .get_string_from_index(parameter_def.name_index);
            let parameter_type = self.engine().types[parameter_def.type_index as usize].clone();
            let parameter_default = self
                .metadata()
                .get_parameter_default_value_from_index(method_def.parameter_start + j as i32)
                .cloned();
            let has_default = parameter_default
                .as_ref()
                .is_some_and(|d| d.data_index != -1);
            if parameter_name.is_empty() && parameter_type.attrs == 0 && !has_default {
                continue;
            }
            let ctx = &mut self.ctxs[ctx_idx];
            let name_idx = ctx.writer.add_string(&parameter_name);
            ctx.writer.params.push(ParamRow {
                flags: parameter_type.attrs as u16,
                sequence: (j + 1) as u16,
                name: name_idx,
            });
            let param_row = ctx.writer.params.len() as u32;
            if let Some(parameter_default) = parameter_default {
                if parameter_default.data_index != -1 {
                    match self.executor.try_get_default_value(
                        parameter_default.type_index,
                        parameter_default.data_index,
                    ) {
                        DefaultValue::Value(value) => {
                            if let Some((ty, blob)) = self.constant_blob(ctx_idx, &value)? {
                                let value_idx = self.ctxs[ctx_idx].writer.add_blob(&blob);
                                self.ctxs[ctx_idx].writer.constants.push(ConstantRow {
                                    ty,
                                    parent: HasConstant::Param(param_row),
                                    value: value_idx,
                                });
                            }
                        }
                        DefaultValue::Pointer(offset) => {
                            let attr =
                                self.metadata_offset_attribute(ctx_idx, &format!("0x{offset:X}"))?;
                            self.ctxs[ctx_idx]
                                .writer
                                .custom_attributes
                                .push(CustomAttributeRow {
                                    parent: HasCustomAttribute::Param(param_row),
                                    ty: attr.0,
                                    value: attr.1,
                                });
                        }
                    }
                }
            }
        }
        if (method_def.flags as u32 & METHOD_ATTRIBUTE_ABSTRACT) == 0 {
            let method_pointer = self.engine().get_method_pointer(image_name, &method_def);
            if method_pointer > 0 {
                let rva = self.engine().get_rva(method_pointer);
                let offset = self.engine().map_vatr(method_pointer).unwrap_or(0);
                let mut named: Vec<(String, String)> = vec![
                    ("RVA".to_string(), format!("0x{rva:X}")),
                    ("Offset".to_string(), format!("0x{offset:X}")),
                    ("VA".to_string(), format!("0x{method_pointer:X}")),
                ];
                if method_def.slot != u16::MAX {
                    named.push(("Slot".to_string(), method_def.slot.to_string()));
                }
                let named_refs: Vec<(&str, &str)> = named
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let attr = self.address_attribute(ctx_idx, &named_refs)?;
                self.ctxs[ctx_idx]
                    .writer
                    .custom_attributes
                    .push(CustomAttributeRow {
                        parent: HasCustomAttribute::MethodDef(method_row),
                        ty: attr.0,
                        value: attr.1,
                    });
            }
        }
        Ok(())
    }

    fn build_property(&mut self, ctx_idx: usize, type_index: i32, i: i32) -> Result<u32> {
        let property_def = self.metadata().property_defs[i as usize].clone();
        let property_name = self
            .metadata()
            .get_string_from_index(property_def.name_index);
        let type_def = self.metadata().type_defs[type_index as usize].clone();
        let mut property_type: Option<CliType> = None;
        let mut get_row: Option<u32> = None;
        let mut set_row: Option<u32> = None;
        let mut has_this = false;
        if property_def.get >= 0 {
            let get_idx =
                self.metadata()
                    .get_type_method_index(&type_def, type_index, property_def.get);
            if let Some(info) = self.method_info.get(&get_idx) {
                property_type = Some(info.return_type.clone());
                get_row = Some(info.row);
                has_this = !info.is_static;
            }
        }
        if property_def.set >= 0 {
            let set_idx =
                self.metadata()
                    .get_type_method_index(&type_def, type_index, property_def.set);
            if let Some(info) = self.method_info.get(&set_idx) {
                if property_type.is_none() {
                    property_type = info.param_types.first().cloned();
                }
                set_row = Some(info.row);
                has_this = has_this || !info.is_static;
            }
        }
        // No getter or setter supplied a type; fall back to void.
        let property_type = property_type.unwrap_or(CliType::Void);
        let mut sig = Vec::new();
        // ECMA-335 II.23.2.5: a property signature starts with PROPERTY
        // (0x08), ORed with HASTHIS (0x20) for instance properties — i.e.
        // 0x28 / 0x08. (0x20 / 0x00 is a *method* calling convention.)
        sig.push(if has_this { 0x28 } else { 0x08 });
        write_compressed_u32(&mut sig, 0);
        self.ctxs[ctx_idx]
            .writer
            .encode_type(&property_type, &mut sig);
        let sig_idx = self.ctxs[ctx_idx].writer.add_blob(&sig);
        let ctx = &mut self.ctxs[ctx_idx];
        let name_idx = ctx.writer.add_string(&property_name);
        ctx.writer.properties.push(PropertyRow {
            flags: property_def.attrs as u16,
            name: name_idx,
            ty: sig_idx,
        });
        let property_row = ctx.writer.properties.len() as u32;
        if let Some(get) = get_row {
            self.ctxs[ctx_idx]
                .writer
                .method_semantics
                .push(MethodSemanticsRow {
                    semantics: 0x0002,
                    method: get,
                    association: HasSemantics::Property(property_row),
                });
        }
        if let Some(set) = set_row {
            self.ctxs[ctx_idx]
                .writer
                .method_semantics
                .push(MethodSemanticsRow {
                    semantics: 0x0001,
                    method: set,
                    association: HasSemantics::Property(property_row),
                });
        }
        if self.add_token {
            let token_attr =
                self.token_attribute(ctx_idx, &format!("0x{:X}", property_def.token))?;
            self.ctxs[ctx_idx]
                .writer
                .custom_attributes
                .push(CustomAttributeRow {
                    parent: HasCustomAttribute::Property(property_row),
                    ty: token_attr.0,
                    value: token_attr.1,
                });
        }
        Ok(property_row)
    }

    fn build_event(&mut self, ctx_idx: usize, type_index: i32, i: i32) -> Result<u32> {
        let event_def = self.metadata().event_defs[i as usize].clone();
        let event_name = self.metadata().get_string_from_index(event_def.name_index);
        let event_type = self.engine().types[event_def.type_index as usize].clone();
        let event_cli = self.resolve_type(ctx_idx, &event_type)?;
        let event_tor = self.ctxs[ctx_idx].writer.resolve_typedef_or_ref(&event_cli);
        let ctx = &mut self.ctxs[ctx_idx];
        let name_idx = ctx.writer.add_string(&event_name);
        ctx.writer.events.push(EventRow {
            flags: event_type.attrs as u16,
            name: name_idx,
            event_type: event_tor,
        });
        let event_row = ctx.writer.events.len() as u32;
        let type_def = self.metadata().type_defs[type_index as usize].clone();
        if event_def.add >= 0 {
            let idx = self
                .metadata()
                .get_type_method_index(&type_def, type_index, event_def.add);
            if let Some(info) = self.method_info.get(&idx) {
                let row = info.row;
                self.ctxs[ctx_idx]
                    .writer
                    .method_semantics
                    .push(MethodSemanticsRow {
                        semantics: 0x0008,
                        method: row,
                        association: HasSemantics::Event(event_row),
                    });
            }
        }
        if event_def.remove >= 0 {
            let idx =
                self.metadata()
                    .get_type_method_index(&type_def, type_index, event_def.remove);
            if let Some(info) = self.method_info.get(&idx) {
                let row = info.row;
                self.ctxs[ctx_idx]
                    .writer
                    .method_semantics
                    .push(MethodSemanticsRow {
                        semantics: 0x0010,
                        method: row,
                        association: HasSemantics::Event(event_row),
                    });
            }
        }
        if event_def.raise >= 0 {
            let idx = self
                .metadata()
                .get_type_method_index(&type_def, type_index, event_def.raise);
            if let Some(info) = self.method_info.get(&idx) {
                let row = info.row;
                self.ctxs[ctx_idx]
                    .writer
                    .method_semantics
                    .push(MethodSemanticsRow {
                        semantics: 0x0020,
                        method: row,
                        association: HasSemantics::Event(event_row),
                    });
            }
        }
        if self.add_token {
            let token_attr = self.token_attribute(ctx_idx, &format!("0x{:X}", event_def.token))?;
            self.ctxs[ctx_idx]
                .writer
                .custom_attributes
                .push(CustomAttributeRow {
                    parent: HasCustomAttribute::Event(event_row),
                    ty: token_attr.0,
                    value: token_attr.1,
                });
        }
        Ok(event_row)
    }

    fn add_generic_param(
        &mut self,
        ctx_idx: usize,
        param_idx: usize,
        param: &Il2CppGenericParameter,
        owner: TypeOrMethodDef,
        number: u16,
    ) -> Result<()> {
        // Record the first creation (the GenericParam table row is still
        // written with the passed owner, while signatures use the cached
        // GenericParameter object; see `generic_param_owner`). The
        // record must precede constraint resolution: a constraint can
        // reference this very parameter, and the parameter is created
        // (and cached) before constraints are resolved.
        let is_method = matches!(owner, TypeOrMethodDef::MethodDef(_));
        self.create_generic_param(param_idx, is_method);
        let name = self.metadata().get_string_from_index(param.name_index);
        let ctx = &mut self.ctxs[ctx_idx];
        let name_idx = ctx.writer.add_string(&name);
        ctx.writer.generic_params.push(GenericParamRow {
            number,
            flags: param.flags,
            owner,
            name: name_idx,
        });
        let generic_param_row = ctx.writer.generic_params.len() as u32;
        for i in 0..param.constraints_count {
            let constraint_type = self.engine().types[self.metadata().constraint_indices
                [(param.constraints_start + i) as usize]
                .index as usize]
                .clone();
            let constraint_cli = self.resolve_type(ctx_idx, &constraint_type)?;
            let constraint = self.ctxs[ctx_idx]
                .writer
                .resolve_typedef_or_ref(&constraint_cli);
            self.ctxs[ctx_idx]
                .writer
                .generic_param_constraints
                .push(GenericParamConstraintRow {
                    owner: generic_param_row,
                    constraint,
                });
        }
        Ok(())
    }

    /// (ELEMENT_TYPE, constant blob bytes) for a default value, or None when
    /// no Constant row should be written.
    fn constant_blob(
        &mut self,
        ctx_idx: usize,
        value: &BlobValue,
    ) -> Result<Option<(u8, Vec<u8>)>> {
        let blob: Option<(u8, Vec<u8>)> = match &value.value {
            BlobVal::Null => None,
            BlobVal::Bool(v) => Some((0x02, vec![*v as u8])),
            BlobVal::Char(v) => Some((0x03, (*v as u16).to_le_bytes().to_vec())),
            BlobVal::I8(v) => Some((0x04, vec![*v as u8])),
            BlobVal::U8(v) => Some((0x05, vec![*v])),
            BlobVal::I16(v) => Some((0x06, v.to_le_bytes().to_vec())),
            BlobVal::U16(v) => Some((0x07, v.to_le_bytes().to_vec())),
            BlobVal::I32(v) => Some((0x08, v.to_le_bytes().to_vec())),
            BlobVal::U32(v) => Some((0x09, v.to_le_bytes().to_vec())),
            BlobVal::I64(v) => Some((0x0a, v.to_le_bytes().to_vec())),
            BlobVal::U64(v) => Some((0x0b, v.to_le_bytes().to_vec())),
            BlobVal::F32(v) => Some((0x0c, v.to_le_bytes().to_vec())),
            BlobVal::F64(v) => Some((0x0d, v.to_le_bytes().to_vec())),
            BlobVal::Str(Some(s)) => {
                let mut bytes = Vec::new();
                for unit in s.encode_utf16() {
                    bytes.extend_from_slice(&unit.to_le_bytes());
                }
                Some((0x0e, bytes))
            }
            BlobVal::Str(None) => None,
            BlobVal::Array(_) => None,
            BlobVal::Type(idx) => {
                let ty = self.engine().types[*idx].clone();
                let cli = self.resolve_type(ctx_idx, &ty)?;
                let tor = self.ctxs[ctx_idx].writer.resolve_typedef_or_ref(&cli);
                let coded = match tor {
                    TypeDefOrRef::TypeDef(r) => r << 2,
                    TypeDefOrRef::TypeRef(r) => (r << 2) | 1,
                    TypeDefOrRef::TypeSpec(r) => (r << 2) | 2,
                };
                let mut blob = Vec::new();
                write_compressed_u32(&mut blob, coded);
                Some((0x12, blob))
            }
        };
        Ok(blob)
    }

    // attribute helpers

    fn mscorlib_ref(&mut self, ctx_idx: usize) -> u32 {
        self.ctxs[ctx_idx].writer.add_assembly_ref(
            MSCORLIB_NAME,
            MSCORLIB_VERSION,
            0,
            MSCORLIB_PUBLIC_KEY_TOKEN,
        )
    }

    fn dummy_dll_ref(&mut self, ctx_idx: usize) -> u32 {
        self.ctxs[ctx_idx]
            .writer
            .add_assembly_ref(DUMMY_DLL_NAME, DUMMY_DLL_VERSION, 0, &[])
    }

    /// The System.Enum base type of enums: the strong-named (token)
    /// mscorlib reference. Inside mscorlib itself, that scope resolves
    /// to the module (a single System.Enum TypeRef with Module scope,
    /// coded index 4, and no token-less mscorlib AssemblyRef at all).
    fn enum_type_ref(&mut self, ctx_idx: usize) -> Result<TypeDefOrRef> {
        if self.ctxs[ctx_idx].writer.assembly_name == MSCORLIB_NAME {
            let row =
                self.ctxs[ctx_idx]
                    .writer
                    .add_type_ref(ResolutionScope::Module, "System", "Enum");
            Ok(TypeDefOrRef::TypeRef(row))
        } else {
            Ok(self.ctxs[ctx_idx].writer.corlib_type_ref("Enum"))
        }
    }

    /// The value-type flag a generic-instance ELEMENT of `type_def_idx`
    /// must carry right now: the il2cpp ground truth, ANDed with whether
    /// that type's BaseType has been assigned yet (see `base_assigned`).
    /// Generic-instance elements always snapshot — even same-module ones
    /// (`KeyValuePair` in `ConditionalWeakTable`'s interface encodes as
    /// CLASS while its BaseType is still unassigned). Generic-instance ARGUMENTS and
    /// direct references instead use `resolve_type_def`, where
    /// same-module references are live.
    fn snapshot_is_value_type(&self, type_def_idx: i32) -> bool {
        let td = &self.metadata().type_defs[type_def_idx as usize];
        td.is_value_type() && self.base_assigned.contains(&type_def_idx)
    }

    /// Record the first creation of generic parameter `param_idx` with
    /// the given owner kind; returns the recorded kind (first creation
    /// wins — see `generic_param_owner`).
    fn create_generic_param(&mut self, param_idx: usize, is_method: bool) -> bool {
        *self
            .generic_param_owner
            .entry(param_idx)
            .or_insert(is_method)
    }

    /// Resolve a VAR/MVAR type through the generic-parameter cache.
    /// A parameter first created owned by a method encodes as MVar
    /// (0x1e); any other — type-owned, or first seen here (created owned
    /// by the referencing type) — encodes as Var (0x13).
    fn resolve_generic_param(&mut self, ty: &Il2CppType) -> CliType {
        let param_idx = self.executor.get_generic_parameter_from_il2cpp_type(ty);
        let param = self.metadata().generic_parameters[param_idx].clone();
        let is_method = self.create_generic_param(param_idx, false);
        if is_method {
            CliType::MVar(param.num as u32)
        } else {
            CliType::Var(param.num as u32)
        }
    }

    fn attribute_ctor(&mut self, ctx_idx: usize, attr_name: &str) -> Result<CustomAttributeType> {
        let dummy = self.dummy_dll_ref(ctx_idx);
        let type_ref = self.ctxs[ctx_idx].writer.add_type_ref(
            ResolutionScope::AssemblyRef(dummy),
            "Il2CppDummyDll",
            attr_name,
        );
        // .ctor signature: HasThis, 0 params, void return.
        let sig = [0x20u8, 0x00, 0x01];
        let member_ref = self.ctxs[ctx_idx].writer.add_member_ref(
            MemberRefParent::TypeRef(type_ref),
            ".ctor",
            &sig,
        );
        Ok(CustomAttributeType::MemberRef(member_ref))
    }

    fn attribute_blob(
        &mut self,
        ctx_idx: usize,
        attr_name: &str,
        named: &[(&str, &str)],
    ) -> Result<(CustomAttributeType, u32)> {
        let ty = self.attribute_ctor(ctx_idx, attr_name)?;
        let blob = AssemblyWriter::custom_attribute_blob_string_fields(named);
        let blob_idx = self.ctxs[ctx_idx].writer.add_blob(&blob);
        Ok((ty, blob_idx))
    }

    fn token_attribute(
        &mut self,
        ctx_idx: usize,
        token: &str,
    ) -> Result<(CustomAttributeType, u32)> {
        self.attribute_blob(ctx_idx, "TokenAttribute", &[("Token", token)])
    }

    fn field_offset_attribute(
        &mut self,
        ctx_idx: usize,
        offset: &str,
    ) -> Result<(CustomAttributeType, u32)> {
        self.attribute_blob(ctx_idx, "FieldOffsetAttribute", &[("Offset", offset)])
    }

    fn metadata_offset_attribute(
        &mut self,
        ctx_idx: usize,
        offset: &str,
    ) -> Result<(CustomAttributeType, u32)> {
        self.attribute_blob(ctx_idx, "MetadataOffsetAttribute", &[("Offset", offset)])
    }

    fn address_attribute(
        &mut self,
        ctx_idx: usize,
        named: &[(&str, &str)],
    ) -> Result<(CustomAttributeType, u32)> {
        self.attribute_blob(ctx_idx, "AddressAttribute", named)
    }

    // type resolution

    fn resolve_type_with_byref(&mut self, ctx_idx: usize, ty: &Il2CppType) -> Result<CliType> {
        let base = self.resolve_type(ctx_idx, ty)?;
        if ty.byref == 1 {
            Ok(CliType::ByRef(Box::new(base)))
        } else {
            Ok(base)
        }
    }

    fn resolve_type(&mut self, ctx_idx: usize, ty: &Il2CppType) -> Result<CliType> {
        match ty.ty {
            Il2CppTypeEnum::Void => Ok(CliType::Void),
            Il2CppTypeEnum::Boolean => Ok(CliType::Bool),
            Il2CppTypeEnum::Char => Ok(CliType::Char),
            Il2CppTypeEnum::I1 => Ok(CliType::I1),
            Il2CppTypeEnum::U1 => Ok(CliType::U1),
            Il2CppTypeEnum::I2 => Ok(CliType::I2),
            Il2CppTypeEnum::U2 => Ok(CliType::U2),
            Il2CppTypeEnum::I4 => Ok(CliType::I4),
            Il2CppTypeEnum::U4 => Ok(CliType::U4),
            Il2CppTypeEnum::I8 => Ok(CliType::I8),
            Il2CppTypeEnum::U8 => Ok(CliType::U8),
            Il2CppTypeEnum::R4 => Ok(CliType::R4),
            Il2CppTypeEnum::R8 => Ok(CliType::R8),
            Il2CppTypeEnum::String => Ok(CliType::String),
            Il2CppTypeEnum::TypedByRef => Ok(CliType::TypedReference),
            Il2CppTypeEnum::I => Ok(CliType::IntPtr),
            Il2CppTypeEnum::U => Ok(CliType::UIntPtr),
            Il2CppTypeEnum::Object => Ok(CliType::Object),
            Il2CppTypeEnum::Class | Il2CppTypeEnum::ValueType => {
                let type_def_idx = self.executor.get_type_definition_from_il2cpp_type(ty);
                self.resolve_type_def(ctx_idx, type_def_idx)
            }
            Il2CppTypeEnum::Ptr => {
                let ori_idx = self
                    .executor
                    .type_index_of_ptr(ty.datapoint)
                    .ok_or_else(|| anyhow!("pointer type with unresolvable target"))?;
                let ori = self.engine().types[ori_idx].clone();
                Ok(CliType::Ptr(Box::new(self.resolve_type(ctx_idx, &ori)?)))
            }
            Il2CppTypeEnum::Array => {
                let array_type = self.engine().map_vatr_read(ty.datapoint, read_array_type)?;
                let elem_idx = self
                    .executor
                    .type_index_of_ptr(array_type.etype)
                    .ok_or_else(|| anyhow!("array type with unresolvable element"))?;
                let elem = self.engine().types[elem_idx].clone();
                Ok(CliType::Array(
                    Box::new(self.resolve_type(ctx_idx, &elem)?),
                    array_type.rank as u32,
                ))
            }
            Il2CppTypeEnum::SzArray => {
                let elem_idx = self
                    .executor
                    .type_index_of_ptr(ty.datapoint)
                    .ok_or_else(|| anyhow!("szarray type with unresolvable element"))?;
                let elem = self.engine().types[elem_idx].clone();
                Ok(CliType::SzArray(Box::new(
                    self.resolve_type(ctx_idx, &elem)?,
                )))
            }
            Il2CppTypeEnum::GenericInst => {
                let generic_class = self.engine().map_vatr_read(ty.datapoint, |c| {
                    read_generic_class(c, self.engine().version)
                })?;
                let type_def_idx = self
                    .executor
                    .get_generic_class_type_definition(&generic_class)
                    .ok_or_else(|| anyhow!("generic instance with unresolvable type definition"))?;
                let element = self.resolve_type_def(ctx_idx, type_def_idx)?;
                let generic_inst = self
                    .engine()
                    .map_vatr_read(generic_class.context.class_inst, read_generic_inst)?;
                let pointers = self
                    .engine()
                    .map_vatr_u64_array(generic_inst.type_argv, generic_inst.type_argc as u64)?;
                let mut args = Vec::new();
                for pointer in pointers {
                    let arg_idx = self
                        .executor
                        .type_index_of_ptr(pointer)
                        .ok_or_else(|| anyhow!("generic argument with unresolvable type"))?;
                    let arg = self.engine().types[arg_idx].clone();
                    args.push(self.resolve_type(ctx_idx, &arg)?);
                }
                Ok(CliType::GenericInst {
                    element: Box::new(element),
                    is_value_type: self.snapshot_is_value_type(type_def_idx as i32),
                    args,
                })
            }
            // VAR and MVAR resolve identically (both go through the
            // generic-parameter cache); the encoding follows the cached
            // parameter's owner — see `resolve_generic_param`.
            Il2CppTypeEnum::Var | Il2CppTypeEnum::MVar => Ok(self.resolve_generic_param(ty)),
            other => Err(anyhow!(
                "unsupported Il2Cpp type in DummyDll generation: {other:?}"
            )),
        }
    }

    fn resolve_type_def(&mut self, ctx_idx: usize, type_def_idx: usize) -> Result<CliType> {
        let type_def = self.metadata().type_defs[type_def_idx].clone();
        // Same-module references return the live TypeDefinition, so they
        // always encode the ground truth; cross-module references snapshot
        // IsValueType at import time (see `snapshot_is_value_type`).
        // `SingleRange` (System.dll) and `VoidTaskResult` (mscorlib)
        // encode as VALUETYPE in Loop-C members even though their BaseType
        // is not assigned yet, while cross-module `Bounds`/`RaycastHit`
        // encode as CLASS there.
        let is_value_type = if self.ctxs[ctx_idx]
            .type_def_rows
            .contains_key(&(type_def_idx as i32))
        {
            type_def.is_value_type()
        } else {
            self.snapshot_is_value_type(type_def_idx as i32)
        };
        if let Some(row) = self.ctxs[ctx_idx].type_def_rows.get(&(type_def_idx as i32)) {
            return Ok(CliType::TypeDef(*row, is_value_type));
        }
        let (assembly_name, assembly_version) = self
            .type_def_target
            .get(&(type_def_idx as i32))
            .cloned()
            .ok_or_else(|| anyhow!("type definition {type_def_idx} has no owning assembly"))?;
        let assembly_ref =
            self.ctxs[ctx_idx]
                .writer
                .add_assembly_ref(&assembly_name, assembly_version, 0, &[]);
        let name = self.metadata().get_string_from_index(type_def.name_index);
        if type_def.declaring_type_index != -1 {
            // declaringTypeIndex is a *Type* index (il2cpp.types[...]), not a
            // TypeDefinition index: resolve it through the Il2CppType first.
            let declaring_ty = self
                .engine()
                .types
                .get(type_def.declaring_type_index as usize)
                .ok_or_else(|| {
                    anyhow!(
                        "declaring type index {} out of range",
                        type_def.declaring_type_index
                    )
                })?
                .clone();
            let enclosing = self.resolve_type(ctx_idx, &declaring_ty)?;
            let scope_row = match enclosing {
                CliType::TypeRef(r, _) => r,
                _ => return Err(anyhow!("nested type with non-TypeRef enclosing type")),
            };
            let row = self.ctxs[ctx_idx].writer.add_type_ref(
                ResolutionScope::TypeRef(scope_row),
                "",
                &name,
            );
            Ok(CliType::TypeRef(row, is_value_type))
        } else {
            let namespace = self
                .metadata()
                .get_string_from_index(type_def.namespace_index);
            let row = self.ctxs[ctx_idx].writer.add_type_ref(
                ResolutionScope::AssemblyRef(assembly_ref),
                &namespace,
                &name,
            );
            Ok(CliType::TypeRef(row, is_value_type))
        }
    }

    /// Write all assemblies into `<output_dir>/DummyDll/`, recreating the
    /// directory. Returns the number of DLLs written.
    pub fn export(&mut self, output_dir: &str) -> Result<u64> {
        let dummy_dir = format!("{output_dir}DummyDll");
        if std::path::Path::new(&dummy_dir).exists() {
            std::fs::remove_dir_all(&dummy_dir)?;
        }
        std::fs::create_dir_all(&dummy_dir)?;
        let mut count = 0u64;
        std::fs::write(
            format!("{dummy_dir}/Il2CppDummyDll.dll"),
            EMBEDDED_DUMMY_DLL,
        )?;
        count += 1;
        for ctx in self.ctxs.iter_mut() {
            let bytes = ctx.writer.write_pe();
            let module_name = ctx.writer.module_name.clone();
            std::fs::write(format!("{dummy_dir}/{module_name}"), bytes)?;
            count += 1;
        }
        Ok(count)
    }
}
