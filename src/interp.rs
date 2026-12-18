//! CIL execution engine: frames, evaluation stack, calls, branching,
//! arithmetic, heap objects, and a controlled instruction budget.
//!
//! Scope: the engine covers the "simple assemblies" core — constants, locals,
//! args, arithmetic/logic, conversions, branches/switch, static and instance
//! calls within the assembly, icalls for System.Console/Math/String/
//! Environment, `ldstr`, basic fields/statics and arrays. Generics, P/Invoke,
//! `calli`, EH handling and most object-model opcodes are reported as
//! `Error::Unsupported`.

use crate::assembly::{Assembly, RuntimeType, TypeSpace};
use crate::error::{Error, Result};
use crate::events::{Event, EventLog};
use crate::heap::{Heap, Object};
use crate::icall::{self, IcallOutcome};
use crate::il::{Instr, Op, Operand};
use crate::md_tables::{make_token, token_rid, token_table, TableId};
use crate::signature::{parse_method_sig, TypeSig};
use crate::values::{HeapPtr, StaticSlot, Value};
use std::rc::Rc;

#[derive(Clone, Debug)]
pub struct VmOptions {
    pub max_instructions: u64,
    pub trace: bool,
}

impl Default for VmOptions {
    fn default() -> Self {
        VmOptions {
            max_instructions: 10_000_000,
            trace: false,
        }
    }
}

pub struct Vm {
    pub asm: Assembly,
    pub types: TypeSpace,
    pub heap: Heap,
    pub events: EventLog,
    pub opts: VmOptions,
    executed: u64,
    frames: Vec<Frame>,
    /// Flattened storage for static fields of all materialized types,
    /// indexed by `StaticSlot`. `static_slot_map[field_rid]` gives the slot.
    statics: Vec<Value>,
    static_slot_map: std::collections::HashMap<u32, StaticSlot>,
    /// Set by `Environment.Exit`; the VM unwinds at the next instruction
    /// boundary and reports this as the process exit code.
    pub exit_request: Option<i32>,
    /// Optional host hook consulted for external calls the built-in icalls
    /// do not handle. `None` keeps the original "unhandled external" error.
    pub host_call: Option<icall::HostCall>,
    /// Typedef rids whose `.cctor` (static constructor) has already run.
    /// ECMA-335: the runtime triggers `.cctor` before the first access to
    /// any static field or method of the type.
    cctor_done: std::collections::HashSet<u32>,
}

struct Frame {
    body: Rc<crate::il::MethodBody>,
    args: Vec<Value>,
    locals: Vec<Value>,
    stack: Vec<Value>,
    /// Index into `body.instrs` (NOT an IL offset). IL offsets are translated
    /// through `MethodBody::il_index`, which is built and validated at decode
    /// time — so a validated branch target always maps to an instruction.
    ip: usize,
    /// Whether the running method's return type is void (decides `ret`).
    returns_void: bool,
}

enum Control {
    Continue,
    Return(Option<Value>),
    /// Jump to the instruction whose IL offset is the payload.
    Jump(u32),
}

impl Vm {
    pub fn new(asm: Assembly, opts: VmOptions) -> Vm {
        Vm {
            asm,
            types: TypeSpace::new(),
            heap: Heap::new(),
            events: EventLog::new(),
            opts,
            executed: 0,
            frames: Vec::new(),
            statics: Vec::new(),
            static_slot_map: std::collections::HashMap::new(),
            exit_request: None,
            host_call: None,
            cctor_done: std::collections::HashSet::new(),
        }
    }

    /// Run the static constructor (`.cctor`) of a typedef if it has one and
    /// it has not run yet. Called before the first access to any static
    /// field of the type (ECMA-335 I.8.9.5).
    fn run_cctor(&mut self, typedef_rid: u32) -> Result<()> {
        if !self.cctor_done.insert(typedef_rid) {
            return Ok(()); // already ran
        }
        // Find .cctor among the typedef's methods.
        let methods = self.asm.typedef_methods(typedef_rid)?;
        for method_rid in methods {
            let row = self.asm.md.methoddef_row(&self.asm.pe, method_rid)?;
            if row.name == ".cctor" {
                self.invoke(method_rid, Vec::new())?;
                break;
            }
        }
        Ok(())
    }

    /// Resolve a field token (Field rid 0x04… or MemberRef rid 0x0A…) to a
    /// Field rid in the loaded assembly. MemberRef fields on a base class
    /// arrive as MemberRef tokens; we match them by (declaring type, name).
    fn resolve_field_rid(&mut self, token: u32) -> Result<u32> {
        let table = token_table(token)
            .ok_or_else(|| Error::fmt_err(format!("bad field token 0x{token:08X}")))?;
        let rid = token_rid(token);
        match table {
            TableId::Field => Ok(rid),
            TableId::MemberRef => {
                let row = self.asm.md.memberref_row(&self.asm.pe, rid)?;
                let (class_table, class_rid) = row.class;
                let type_name = match class_table {
                    TableId::TypeRef => {
                        let tr = self.asm.md.typeref_row(&self.asm.pe, class_rid)?;
                        if tr.namespace.is_empty() {
                            tr.name.clone()
                        } else {
                            format!("{}.{}", tr.namespace, tr.name)
                        }
                    }
                    TableId::TypeDef => {
                        let td = self.asm.md.typedef_row(&self.asm.pe, class_rid)?;
                        if td.namespace.is_empty() {
                            td.name.clone()
                        } else {
                            format!("{}.{}", td.namespace, td.name)
                        }
                    }
                    _ => return Err(Error::unsupported("MemberRef field on non-type parent")),
                };
                // Find the typedef, then the field by name within it or its
                // ancestors (flattened instance_fields covers base classes).
                let td = self
                    .asm
                    .find_typedef_by_fullname(&type_name)
                    .ok_or_else(|| {
                        Error::fmt_err(format!("field owner type {type_name} not loaded"))
                    })?;
                let fields = self.asm.typedef_fields(td)?;
                for fr in fields {
                    let frow = self.asm.md.field_row(&self.asm.pe, fr)?;
                    if frow.name == row.name {
                        return Ok(fr);
                    }
                }
                Err(Error::fmt_err(format!(
                    "field {} not found on {}",
                    row.name, type_name
                )))
            }
            _ => Err(Error::fmt_err(format!(
                "field token table {table:?} not Field/MemberRef"
            ))),
        }
    }

    /// Trigger `.cctor` for the typedef that owns a static field, if the
    /// field belongs to the loaded assembly (not a MemberRef to an external).
    fn cctor_for_field(&mut self, field_rid: u32) -> Result<()> {
        // Find the owning typedef by scanning Field ranges (same as
        // field_decl_slot but only needs the typedef rid).
        let tds = self.asm.md.rows(TableId::TypeDef);
        for td in 1..=tds {
            let fields = self.asm.typedef_fields(td)?;
            if fields.contains(&field_rid) {
                return self.run_cctor(td);
            }
        }
        Ok(()) // external field (MemberRef) — no cctor to run
    }

    fn require_type(&mut self, typedef_rid: u32) -> Result<Rc<RuntimeType>> {
        let asm: &Assembly = &self.asm;
        self.types.require(asm, typedef_rid)
    }

    /// Zero/default value for a `!token` type (used by `initobj`).
    fn default_value_of_token(&mut self, token: u32) -> Result<Value> {
        let table = token_table(token)
            .ok_or_else(|| Error::fmt_err(format!("bad initobj token 0x{token:08X}")))?;
        let rid = token_rid(token);
        match table {
            TableId::TypeDef => {
                // A typedef that is a value type resets to a zeroed struct;
                // a reference type resets to null.
                let rt = self.require_type(rid)?;
                if rt.is_value_type {
                    Ok(Value::ValueType(vec![Value::Null; rt.instance_fields.len()]))
                } else {
                    Ok(Value::Null)
                }
            }
            TableId::TypeRef => {
                // External value types (System.Boolean etc.) reset to numeric
                // zero; reference types reset to null.
                let row = self.asm.md.typeref_row(&self.asm.pe, rid)?;
                let fullname = format!("{}.{}", row.namespace, row.name);
                let is_value = matches!(
                    fullname.as_str(),
                    "System.Boolean" | "System.Byte" | "System.SByte" | "System.Char"
                        | "System.Int16" | "System.UInt16" | "System.Int32" | "System.UInt32"
                        | "System.Int64" | "System.UInt64" | "System.Single" | "System.Double"
                        | "System.IntPtr" | "System.UIntPtr" | "System.Decimal" | "System.DateTime"
                );
                Ok(if is_value { Value::I4(0) } else { Value::Null })
            }
            _ => Err(Error::fmt_err(format!(
                "initobj token table {table:?} not a type"
            ))),
        }
    }

    /// Allocate a managed string on the heap and return a reference to it.
    /// Convenience for host hooks that need to hand text back to managed code.
    pub fn new_string(&mut self, s: impl Into<String>) -> Value {
        let r = self.heap.alloc(crate::heap::Object::Str(s.into()));
        Value::Ref(r)
    }

    /// Read a managed string reference back to Rust, if it points at one.
    pub fn read_string(&self, v: &Value) -> Option<String> {
        match v {
            Value::Ref(r) => self.heap.get(*r).and_then(|o| o.as_str().map(str::to_string)),
            _ => None,
        }
    }

    /// Find a method on a type given by full name. Used by hosts to locate
    /// Unity message targets (`Awake`, `Start`, ...) without hardcoding rids.
    pub fn find_method_by_name(&self, type_fullname: &str, method: &str) -> Result<Option<u32>> {
        let td = match self.asm.find_typedef_by_fullname(type_fullname) {
            Some(td) => td,
            None => return Ok(None),
        };
        self.asm.find_method(td, method)
    }

    /// Allocate a zero-fielded instance of a type without running its
    /// constructor (the host drives the Unity lifecycle itself: serialized
    /// fields are populated from the scene, then `Awake`/`Start` are invoked).
    /// Returns `None` if the type is not defined in the loaded assembly.
    pub fn new_instance(&mut self, type_fullname: &str) -> Result<Option<Value>> {
        let td = match self.asm.find_typedef_by_fullname(type_fullname) {
            Some(td) => td,
            None => return Ok(None),
        };
        let rt = self.require_type(td)?;
        let obj = self.heap.alloc(crate::heap::Object::Instance {
            type_token: crate::md_tables::make_token(crate::md_tables::TableId::TypeDef, td),
            fields: vec![Value::Null; rt.instance_fields.len()],
        });
        Ok(Some(Value::Ref(obj)))
    }

    /// Names of the instance fields of an object's most-derived type, in
    /// layout-slot order. Lets a host map Unity-serialized YAML fields onto
    /// the managed object by name.
    pub fn instance_field_names(&mut self, obj: crate::values::ObjRef) -> Result<Vec<String>> {
        let type_token = match self.heap.get(obj) {
            Some(crate::heap::Object::Instance { type_token, .. })
            | Some(crate::heap::Object::Boxed { type_token, .. }) => *type_token,
            _ => return Err(Error::runtime("instance_field_names on non-object")),
        };
        let td = token_rid(type_token);
        let rt = self.require_type(td)?;
        let mut names = Vec::with_capacity(rt.instance_fields.len());
        for frid in &rt.instance_fields {
            let row = self.asm.md.field_row(&self.asm.pe, *frid)?;
            names.push(row.name);
        }
        Ok(names)
    }

    /// Write a field of a live object by slot index (as ordered by
    /// `instance_field_names`). No-op-safe: returns an error on bad slot.
    pub fn set_instance_field(
        &mut self,
        obj: crate::values::ObjRef,
        slot: usize,
        v: Value,
    ) -> Result<()> {
        self.heap.write_field(obj, slot, v)
    }

    fn frame(&mut self) -> Result<&mut Frame> {
        self.frames.last_mut().ok_or_else(|| Error::runtime("no frame"))
    }

    pub fn run(&mut self) -> Result<(i32, u64)> {
        let token = self.asm.entry_point_token();
        if token_table(token) != Some(TableId::MethodDef) {
            return Err(Error::fmt_err(format!(
                "entry point token 0x{token:08X} is not a MethodDef"
            )));
        }
        let rid = token_rid(token);
        let sig = self.asm.method_sig(rid)?;
        // Convention: Main(string[] args) receives an empty array (the CLI
        // currently has no way to pass managed arguments); parameterless
        // Main gets none. A non-int return value maps to exit code 0.
        let args: Vec<Value> = if sig.param_count >= 1 {
            let arr = self.heap.alloc(Object::SzArray(vec![]));
            vec![Value::Ref(arr)]
        } else {
            vec![]
        };
        let ret = self.invoke(rid, args)?;
        let code = match self.exit_request {
            Some(c) => c,
            None => match ret {
                Value::I4(c) => c,
                Value::I8(c) => c as i32,
                _ => 0,
            },
        };
        self.events.push(Event::Exit { code });
        Ok((code, self.executed))
    }

    /// Resolve a call target token (MethodDef / MemberRef / MethodSpec) into
    /// a `MethodDef` rid we can run, or report it as external/icall.
    fn resolve_call_target(&self, token: u32) -> Result<CallResolution> {
        let table = token_table(token)
            .ok_or_else(|| Error::fmt_err(format!("bad call token 0x{token:08X}")))?;
        match table {
            TableId::MethodDef => {
                let method_rid = token_rid(token);
                let sig = self.asm.method_sig(method_rid)?;
                Ok(CallResolution::Internal {
                    method_rid,
                    sig: Rc::new(sig),
                })
            }
            TableId::MethodSpec => {
                let row = self.asm.md.methodspec_row(&self.asm.pe, token_rid(token))?;
                let (mt, mrid) = row.method;
                if mt == TableId::MethodDef {
                    // Note: generic instantiation arguments are ignored; the
                    // body runs against the open definition. Good enough for
                    // the "simple assemblies" target.
                    let sig = self.asm.method_sig(mrid)?;
                    Ok(CallResolution::Internal {
                        method_rid: mrid,
                        sig: Rc::new(sig),
                    })
                } else {
                    self.resolution_from_memberref(mrid)
                }
            }
            TableId::MemberRef => self.resolution_from_memberref(token_rid(token)),
            _ => Err(Error::unsupported(format!(
                "call target table {table:?} not supported"
            ))),
        }
    }

    /// Resolve a TypeDef/TypeRef token (from a `TypeSig::{Class,ValueType}`)
    /// to a display name. Falls back to the raw token when the row cannot be
    /// read — a display string must never fail the whole resolution.
    fn type_token_display_name(&self, token: u32) -> Option<String> {
        let table = token_table(token)?;
        let rid = token_rid(token);
        match table {
            TableId::TypeRef => {
                let tr = self.asm.md.typeref_row(&self.asm.pe, rid).ok()?;
                Some(if tr.namespace.is_empty() {
                    tr.name
                } else {
                    format!("{}.{}", tr.namespace, tr.name)
                })
            }
            TableId::TypeDef => {
                let td = self.asm.md.typedef_row(&self.asm.pe, rid).ok()?;
                Some(if td.namespace.is_empty() {
                    td.name
                } else {
                    format!("{}.{}", td.namespace, td.name)
                })
            }
            _ => None,
        }
    }

    /// Render a `TypeSig` as a human-readable type name for diagnostics /
    /// icall dispatch. Generic instantiations become `Outer<Inner,…>`.
    fn type_sig_display_name(&self, sig: &TypeSig) -> Option<String> {
        match sig {
            TypeSig::Class(t) | TypeSig::ValueType(t) => self.type_token_display_name(*t),
            TypeSig::GenericInst(base, args) => {
                let base_name = self.type_sig_display_name(base)?;
                let mut parts = Vec::with_capacity(args.len());
                for a in args {
                    parts.push(self.type_sig_display_name(a)?);
                }
                Some(format!("{base_name}<{}>", parts.join(", ")))
            }
            TypeSig::SzArray(inner) => {
                Some(format!("{}[]", self.type_sig_display_name(inner)?))
            }
            TypeSig::String => Some("System.String".into()),
            TypeSig::Object => Some("System.Object".into()),
            TypeSig::I4 => Some("System.Int32".into()),
            TypeSig::I8 => Some("System.Int64".into()),
            TypeSig::R4 => Some("System.Single".into()),
            TypeSig::R8 => Some("System.Double".into()),
            TypeSig::Boolean => Some("System.Boolean".into()),
            _ => None,
        }
    }

    /// Parse a TypeSpec signature blob and return the instantiated type's
    /// display name (e.g. `System.Collections.Generic.List`1<LoadingSystem>`).
    /// Returns `None` on a malformed blob — the caller falls back to a raw
    /// byte-count label rather than failing the call resolution.
    fn typespec_display_name(&self, blob: &[u8]) -> Option<String> {
        let mut c = crate::b_cursor::Cursor::from_slice(blob);
        let sig = crate::signature::parse_type_sig(&mut c).ok()?;
        self.type_sig_display_name(&sig)
    }

    fn resolution_from_memberref(&self, memberref_rid: u32) -> Result<CallResolution> {
        let row = self.asm.md.memberref_row(&self.asm.pe, memberref_rid)?;
        let name = row.name.clone();
        let mut c = crate::b_cursor::Cursor::from_slice(&row.signature);
        let sig = parse_method_sig(&mut c)?;
        let (class_table, class_rid) = row.class;
        match class_table {
            TableId::TypeRef => {
                let tr = self.asm.md.typeref_row(&self.asm.pe, class_rid)?;
                let fullname = if tr.namespace.is_empty() {
                    tr.name.clone()
                } else {
                    format!("{}.{}", tr.namespace, tr.name)
                };
                // A MemberRef may point at a method of a TypeDef of *this*
                // assembly when referenced via a TypeRef (e.g. call through a
                // base class). Resolve it to an internal method when possible.
                if let Some(td) = self.asm.find_typedef_by_fullname(&fullname)
                    && let Some(mrid) = self.asm.find_method_by_sig(td, &name, &sig)?
                {
                    return Ok(CallResolution::Internal {
                        method_rid: mrid,
                        sig: Rc::new(sig),
                    });
                }
                Ok(CallResolution::External {
                    declaring_type: fullname,
                    name,
                    sig: Rc::new(sig),
                })
            }
            TableId::TypeDef => {
                // Direct reference to a type in this assembly.
                if let Some(mrid) = self.asm.find_method_by_sig(class_rid, &name, &sig)? {
                    return Ok(CallResolution::Internal {
                        method_rid: mrid,
                        sig: Rc::new(sig),
                    });
                }
                Err(Error::unsupported(format!(
                    "method {name} not found on typedef {class_rid}"
                )))
            }
            TableId::TypeSpec => {
                let spec = self.asm.md.typespec_row(&self.asm.pe, class_rid)?;
                // Resolve the TypeSpec blob (e.g. GENERICINST List`1<LoadingSystem>)
                // into a display name so the host icall layer can recognise
                // generic collections instead of an opaque byte count.
                let declaring = match self.typespec_display_name(&spec.signature) {
                    Some(name) => name,
                    None => format!("type-spec<{} bytes>", spec.signature.len()),
                };
                Ok(CallResolution::External {
                    declaring_type: declaring,
                    name,
                    sig: Rc::new(sig),
                })
            }
            _ => Err(Error::unsupported(format!(
                "MemberRef parent {class_table:?} unsupported"
            ))),
        }
    }

    /// Invoke an internal method or dispatch an external one to the icalls.
    /// `args` excludes `this`; `this_obj` is prepended for instance calls.
    fn invoke_method_or_icall(
        &mut self,
        res: CallResolution,
        mut args: Vec<Value>,
        this_obj: Option<Value>,
    ) -> Result<Option<Value>> {
        match res {
            CallResolution::Internal { method_rid, sig } => {
                if sig.has_this {
                    let this = this_obj.ok_or_else(|| {
                        Error::runtime("instance call without `this`")
                    })?;
                    args.insert(0, this);
                }
                // Intercept layer 1: built-in icall table may shadow an
                // internal method (e.g. low-level runtime helpers).
                let declaring = self
                    .asm
                    .typedef_of_method(method_rid)
                    .and_then(|td| self.asm.md.typedef_row(&self.asm.pe, td).ok())
                    .map(|r| {
                        if r.namespace.is_empty() {
                            r.name
                        } else {
                            format!("{}.{}", r.namespace, r.name)
                        }
                    })
                    .unwrap_or_default();
                let mname = self
                    .asm
                    .md
                    .methoddef_row(&self.asm.pe, method_rid)
                    .map(|r| r.name)
                    .unwrap_or_default();
                if let Ok(outcome) = icall::try_invoke(self, &declaring, &mname, &args) {
                    match outcome {
                        IcallOutcome::Void => return Ok(None),
                        IcallOutcome::Return(v) => return Ok(Some(v)),
                        IcallOutcome::NotAnIcall => {}
                    }
                }
                // Intercept layer 2: host hook shadows an internal method
                // (e.g. Unity UI setters whose CIL touches engine native
                // objects the interpreter cannot model).
                if let Some(mut hook) = self.host_call.take() {
                    let result = hook(self, &declaring, &mname, &args);
                    self.host_call = Some(hook);
                    match result? {
                        IcallOutcome::Void => return Ok(None),
                        IcallOutcome::Return(v) => return Ok(Some(v)),
                        IcallOutcome::NotAnIcall => {}
                    }
                }
                // Methods with no IL body (abstract, pinvoke, or a base
                // .ctor on an external type the resolver mapped Internal)
                // cannot be executed. A void call is a safe no-op; for a
                // non-void call return the declared default.
                let has_body = self
                    .asm
                    .md
                    .methoddef_row(&self.asm.pe, method_rid)
                    .map(|r| r.rva != 0)
                    .unwrap_or(false);
                if !has_body {
                    return Ok(if matches!(sig.return_type, TypeSig::Void) {
                        None
                    } else {
                        Some(zero_value(&sig.return_type))
                    });
                }
                let v = self.invoke(method_rid, args)?;
                Ok(if matches!(sig.return_type, TypeSig::Void) {
                    None
                } else {
                    Some(v)
                })
            }
            CallResolution::External { declaring_type, name, .. } => {
                let mut full_args = args;
                if let Some(this) = this_obj {
                    full_args.insert(0, this);
                }
                match icall::try_invoke(self, &declaring_type, &name, &full_args)? {
                    IcallOutcome::Void => Ok(None),
                    IcallOutcome::Return(v) => Ok(Some(v)),
                    IcallOutcome::NotAnIcall => {
                        // Consult the host hook (if any) before giving up on
                        // an external method it may implement. The hook is
                        // taken out so it can receive `&mut self` without a
                        // double mutable borrow, then restored.
                        let unhandled = || {
                            Error::unsupported(format!(
                                "unhandled external method {declaring_type}::{name}"
                            ))
                        };
                        match self.host_call.take() {
                            Some(mut hook) => {
                                let result = hook(self, &declaring_type, &name, &full_args);
                                self.host_call = Some(hook);
                                match result? {
                                    IcallOutcome::Void => Ok(None),
                                    IcallOutcome::Return(v) => Ok(Some(v)),
                                    IcallOutcome::NotAnIcall => Err(unhandled()),
                                }
                            }
                            None => Err(unhandled()),
                        }
                    }
                }
            }
        }
    }

    pub fn invoke(&mut self, method_rid: u32, args: Vec<Value>) -> Result<Value> {
        let sig = self.asm.method_sig(method_rid)?;
        // Guard: a method with no IL body (abstract/pinvoke/external base
        // .ctor resolved Internal) cannot run. Return the declared default so
        // callers like base..ctor() chains and Unity messages stay alive.
        let has_body = self
            .asm
            .md
            .methoddef_row(&self.asm.pe, method_rid)
            .map(|r| r.rva != 0)
            .unwrap_or(false);
        if !has_body {
            return Ok(zero_value(&sig.return_type));
        }
        let body = self.asm.method_body(method_rid)?;
        let locals: Vec<Value> = body_locals(&self.asm, &body)?
            .iter()
            .map(zero_value)
            .collect();
        let frame = Frame {
            body,
            args,
            locals,
            stack: vec![],
            ip: 0,
            returns_void: matches!(sig.return_type, TypeSig::Void),
        };
        self.frames.push(frame);
        self.exec_frame()
    }

    fn exec_frame(&mut self) -> Result<Value> {
        loop {
            if self.exit_request.is_some() {
                // Environment.Exit was called: unwind all frames and report
                // the managed exit code. `run` observes `exit_request`.
                self.frames.clear();
                return Ok(Value::Null);
            }
            self.executed += 1;
            if self.executed > self.opts.max_instructions {
                return Err(Error::runtime(format!(
                    "instruction budget exceeded ({})",
                    self.opts.max_instructions
                )));
            }
            let frame_idx = self.frames.len() - 1;
            let frame = &mut self.frames[frame_idx];
            if frame.ip >= frame.body.instrs.len() {
                self.frames.pop();
                return Ok(Value::Null);
            }
            let instr = frame.body.instrs[frame.ip].clone();
            frame.ip += 1;
            if self.opts.trace {
                self.events.push(Event::Trace {
                    il_offset: instr.offset,
                    op: format!("{:?}", instr.op),
                    operand: format!("{:?}", instr.operand),
                    stack_depth: frame.stack.len(),
                });
            }
            match self.exec_instr(&instr)? {
                Control::Continue => {}
                Control::Jump(il_offset) => {
                    let f = self.frame()?;
                    let idx = f.body.il_to_index(il_offset)?;
                    f.ip = idx;
                    continue;
                }
                Control::Return(v) => {
                    self.frames.pop();
                    if let Some(v) = v {
                        return Ok(v);
                    }
                    return Ok(Value::Null);
                }
            }
        }
    }

    // ---------------------------------------------------------------------
    // Storage helpers
    // ---------------------------------------------------------------------

    fn resolve_heap_ptr(&self, p: &HeapPtr) -> Result<&Value> {
        match p {
            HeapPtr::Local { frame, slot } => self
                .frames
                .get(*frame)
                .and_then(|f| f.locals.get(*slot))
                .ok_or_else(|| Error::runtime("bad local slot in byref")),
            HeapPtr::Arg { frame, slot } => self
                .frames
                .get(*frame)
                .and_then(|f| f.args.get(*slot))
                .ok_or_else(|| Error::runtime("bad arg slot in byref")),
            HeapPtr::Static(s) => self
                .statics
                .get(s.0)
                .ok_or_else(|| Error::runtime("bad static slot in byref")),
        }
    }

    fn resolve_heap_ptr_mut(&mut self, p: &HeapPtr) -> Result<&mut Value> {
        match p {
            HeapPtr::Local { frame, slot } => self
                .frames
                .get_mut(*frame)
                .and_then(|f| f.locals.get_mut(*slot))
                .ok_or_else(|| Error::runtime("bad local slot in byref")),
            HeapPtr::Arg { frame, slot } => self
                .frames
                .get_mut(*frame)
                .and_then(|f| f.args.get_mut(*slot))
                .ok_or_else(|| Error::runtime("bad arg slot in byref")),
            HeapPtr::Static(s) => self
                .statics
                .get_mut(s.0)
                .ok_or_else(|| Error::runtime("bad static slot in byref")),
        }
    }

    fn read_byref(&self, p: &crate::values::ManagedPtr) -> Result<Value> {
        use crate::values::ManagedPtr::*;
        match p {
            ObjectField { obj, field } => self.heap.read_field(*obj, *field),
            ArrayElem { obj, index } => match self.heap.get(*obj) {
                Some(Object::SzArray(items)) => items
                    .get(*index)
                    .cloned()
                    .ok_or_else(|| Error::runtime("array index out of range")),
                _ => Err(Error::runtime("array byref on non-array")),
            },
            Local { frame, slot } => self
                .resolve_heap_ptr(&HeapPtr::Local { frame: *frame, slot: *slot })
                .cloned(),
            Arg { frame, slot } => self
                .resolve_heap_ptr(&HeapPtr::Arg { frame: *frame, slot: *slot })
                .cloned(),
            Static(s) => self.resolve_heap_ptr(&HeapPtr::Static(*s)).cloned(),
            Raw(_) => Err(Error::unsupported("raw pointer dereference")),
        }
    }

    fn write_byref(&mut self, p: &crate::values::ManagedPtr, v: Value) -> Result<()> {
        use crate::values::ManagedPtr::*;
        match p {
            ObjectField { obj, field } => self.heap.write_field(*obj, *field, v),
            ArrayElem { obj, index } => match self.heap.get_mut(*obj) {
                Some(Object::SzArray(items)) => {
                    let cell = items
                        .get_mut(*index)
                        .ok_or_else(|| Error::runtime("array index out of range"))?;
                    *cell = v;
                    Ok(())
                }
                _ => Err(Error::runtime("array byref on non-array")),
            },
            Local { frame, slot } => {
                let hp = HeapPtr::Local { frame: *frame, slot: *slot };
                *self.resolve_heap_ptr_mut(&hp)? = v;
                Ok(())
            }
            Arg { frame, slot } => {
                let hp = HeapPtr::Arg { frame: *frame, slot: *slot };
                *self.resolve_heap_ptr_mut(&hp)? = v;
                Ok(())
            }
            Static(s) => {
                *self.resolve_heap_ptr_mut(&HeapPtr::Static(*s))? = v;
                Ok(())
            }
            Raw(_) => Err(Error::unsupported("raw pointer store")),
        }
    }

    /// Allocate (once) the static storage slot for a field, honoring
    /// `[fieldrva]` initializers is not supported yet — fields start zeroed
    /// from their declared type.
    fn static_slot(&mut self, field_rid: u32) -> Result<StaticSlot> {
        if let Some(s) = self.static_slot_map.get(&field_rid) {
            return Ok(*s);
        }
        let row = self.asm.md.field_row(&self.asm.pe, field_rid)?;
        let mut c = crate::b_cursor::Cursor::from_slice(&row.signature);
        let t = crate::signature::parse_field_sig(&mut c)?;
        let v = zero_value(&t);
        self.statics.push(v);
        let slot = StaticSlot(self.statics.len() - 1);
        self.static_slot_map.insert(field_rid, slot);
        Ok(slot)
    }

    // ---------------------------------------------------------------------
    // Instruction dispatch
    // ---------------------------------------------------------------------

    fn exec_instr(&mut self, instr: &Instr) -> Result<Control> {
        use Op::*;
        macro_rules! pop {
            () => {{
                let f = self.frame()?;
                f.stack.pop().ok_or_else(|| {
                    Error::runtime(format!(
                        "stack underflow at {:?} (il offset {})",
                        instr.op, instr.offset
                    ))
                })?
            }};
        }
        macro_rules! push {
            ($v:expr) => {{
                let v = $v;
                let f = self.frame()?;
                f.stack.push(v);
            }};
        }

        match instr.op {
            Nop | Break | Volatile | Readonly | Unaligned | Tailcall => Ok(Control::Continue),

            // ---- constants ----
            Ldnull => {
                push!(Value::Ref(crate::values::NULL_REF));
                Ok(Control::Continue)
            }
            LdcI4M1 => {
                push!(Value::I4(-1));
                Ok(Control::Continue)
            }
            LdcI4_0 | LdcI4_1 | LdcI4_2 | LdcI4_3 | LdcI4_4 | LdcI4_5 | LdcI4_6 | LdcI4_7
            | LdcI4_8 => {
                let n = (instr.op as u16 - LdcI4_0 as u16) as i32;
                push!(Value::I4(n));
                Ok(Control::Continue)
            }
            LdcI4S => {
                let Operand::I8(v) = instr.operand else {
                    return Err(Error::fmt_err("ldc.i4.s without operand"));
                };
                push!(Value::I4(v as i32));
                Ok(Control::Continue)
            }
            LdcI4 => {
                let Operand::I32(v) = instr.operand else {
                    return Err(Error::fmt_err("ldc.i4 without operand"));
                };
                push!(Value::I4(v));
                Ok(Control::Continue)
            }
            LdcI8 => {
                let Operand::I64(v) = instr.operand else {
                    return Err(Error::fmt_err("ldc.i8 without operand"));
                };
                push!(Value::I8(v));
                Ok(Control::Continue)
            }
            LdcR4 => {
                let Operand::R4(v) = instr.operand else {
                    return Err(Error::fmt_err("ldc.r4 without operand"));
                };
                push!(Value::R4(v));
                Ok(Control::Continue)
            }
            LdcR8 => {
                let Operand::R8(v) = instr.operand else {
                    return Err(Error::fmt_err("ldc.r8 without operand"));
                };
                push!(Value::R8(v));
                Ok(Control::Continue)
            }
            Ldstr => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("ldstr without token"));
                };
                if token_table(t) != Some(TableId::UserStrings) {
                    return Err(Error::fmt_err(format!("ldstr token 0x{t:08X} not a #US ref")));
                }
                let s = self.asm.read_user_string(t)?;
                let r = self.heap.alloc(Object::Str(s));
                push!(Value::Ref(r));
                Ok(Control::Continue)
            }

            // ---- locals / args ----
            Ldloc0 | Ldloc1 | Ldloc2 | Ldloc3 => {
                let i = (instr.op as u16 - Ldloc0 as u16) as usize;
                let v = self
                    .frame()?
                    .locals
                    .get(i)
                    .cloned()
                    .ok_or_else(|| Error::runtime(format!("local {i} out of range")))?;
                push!(v);
                Ok(Control::Continue)
            }
            LdlocS | Ldloc => {
                let i = self.operand_index(instr)?;
                let v = self
                    .frame()?
                    .locals
                    .get(i)
                    .cloned()
                    .ok_or_else(|| Error::runtime(format!("local {i} out of range")))?;
                push!(v);
                Ok(Control::Continue)
            }
            Stloc0 | Stloc1 | Stloc2 | Stloc3 => {
                let i = (instr.op as u16 - Stloc0 as u16) as usize;
                let v = pop!();
                let f = self.frame()?;
                let cell = f
                    .locals
                    .get_mut(i)
                    .ok_or_else(|| Error::runtime(format!("local {i} out of range")))?;
                *cell = v;
                Ok(Control::Continue)
            }
            StlocS | Stloc => {
                let i = self.operand_index(instr)?;
                let v = pop!();
                let f = self.frame()?;
                let cell = f
                    .locals
                    .get_mut(i)
                    .ok_or_else(|| Error::runtime(format!("local {i} out of range")))?;
                *cell = v;
                Ok(Control::Continue)
            }
            Ldarg0 | Ldarg1 | Ldarg2 | Ldarg3 => {
                let i = (instr.op as u16 - Ldarg0 as u16) as usize;
                let v = self
                    .frame()?
                    .args
                    .get(i)
                    .cloned()
                    .ok_or_else(|| Error::runtime(format!("arg {i} out of range")))?;
                push!(v);
                Ok(Control::Continue)
            }
            LdargS | Ldarg => {
                let i = self.operand_index(instr)?;
                let v = self
                    .frame()?
                    .args
                    .get(i)
                    .cloned()
                    .ok_or_else(|| Error::runtime(format!("arg {i} out of range")))?;
                push!(v);
                Ok(Control::Continue)
            }
            StargS | Starg => {
                let i = self.operand_index(instr)?;
                let v = pop!();
                let f = self.frame()?;
                let cell = f
                    .args
                    .get_mut(i)
                    .ok_or_else(|| Error::runtime(format!("arg {i} out of range")))?;
                *cell = v;
                Ok(Control::Continue)
            }
            LdlocaS | Ldloca => {
                let i = self.operand_index(instr)?;
                let frame = self.frames.len() - 1;
                if i >= self.frame()?.locals.len() {
                    return Err(Error::runtime(format!("local {i} out of range")));
                }
                push!(Value::ByRef(crate::values::ManagedPtr::Local { frame, slot: i }));
                Ok(Control::Continue)
            }
            LdargaS | Ldarga => {
                let i = self.operand_index(instr)?;
                let frame = self.frames.len() - 1;
                if i >= self.frame()?.args.len() {
                    return Err(Error::runtime(format!("arg {i} out of range")));
                }
                push!(Value::ByRef(crate::values::ManagedPtr::Arg { frame, slot: i }));
                Ok(Control::Continue)
            }

            // ---- stack shuffling ----
            Dup => {
                // dup on an empty stack (e.g. after a no-op'd external call
                // that consumed the value): push Null to keep the stack
                // balanced instead of trapping the whole message dispatch.
                let v = self.frame()?.stack.last().cloned().unwrap_or(Value::Null);
                push!(v);
                Ok(Control::Continue)
            }
            Pop => {
                // pop discards a value; on an empty stack (leftover from a
                // no-op'd external call whose return we could not model) the
                // discard is a no-op rather than a trap.
                let _ = self.frame()?.stack.pop();
                Ok(Control::Continue)
            }

            // ---- arithmetic ----
            Add => self.binop(|a, b| a.add(b)),
            Sub => self.binop(|a, b| a.sub(b)),
            Mul => self.binop(|a, b| a.mul(b)),
            Div => self.binop(|a, b| a.div(b)),
            DivUn => self.binop(|a, b| a.div_un(b)),
            Rem => self.binop(|a, b| a.rem(b)),
            RemUn => self.binop(|a, b| a.rem_un(b)),
            And => self.binop(|a, b| a.and(b)),
            Or => self.binop(|a, b| a.or(b)),
            Xor => self.binop(|a, b| a.xor(b)),
            Shl => self.binop(|a, b| a.shl(b)),
            Shr => self.binop(|a, b| a.shr(b)),
            ShrUn => self.binop(|a, b| a.shr_un(b)),
            Neg => {
                let v = pop!();
                let r = match v {
                    Value::I4(x) => Value::I4(x.wrapping_neg()),
                    Value::I8(x) => Value::I8(x.wrapping_neg()),
                    Value::R4(x) => Value::R4(-x),
                    Value::R8(x) => Value::R8(-x),
                    Value::NativeInt(x) => Value::NativeInt(x.wrapping_neg()),
                    other => return Err(Error::runtime(format!("cannot negate {other:?}"))),
                };
                push!(r);
                Ok(Control::Continue)
            }
            Not => {
                let v = pop!();
                let r = match v {
                    Value::I4(x) => Value::I4(!x),
                    Value::I8(x) => Value::I8(!x),
                    Value::NativeInt(x) => Value::NativeInt(!x),
                    other => return Err(Error::runtime(format!("cannot bitwise-not {other:?}"))),
                };
                push!(r);
                Ok(Control::Continue)
            }

            // ---- comparisons ----
            Ceq => {
                let b = pop!();
                let a = pop!();
                let r = a
                    .partial_cmp(&b)
                    .ok_or_else(|| Error::runtime("incomparable values"))?
                    == std::cmp::Ordering::Equal;
                push!(Value::I4(r as i32));
                Ok(Control::Continue)
            }
            Cgt => {
                let b = pop!();
                let a = pop!();
                let r = a
                    .partial_cmp(&b)
                    .ok_or_else(|| Error::runtime("incomparable values"))?
                    == std::cmp::Ordering::Greater;
                push!(Value::I4(r as i32));
                Ok(Control::Continue)
            }
            CgtUn => {
                let b = pop!();
                let a = pop!();
                let r = match (&a, &b) {
                    (Value::I4(x), Value::I4(y)) => (*x as u32) > (*y as u32),
                    (Value::I8(x), Value::I8(y)) => (*x as u64) > (*y as u64),
                    (Value::R4(_) | Value::R8(_), _) => {
                        a.partial_cmp(&b).map(|o| o == std::cmp::Ordering::Greater).unwrap_or(true)
                    }
                    (_, Value::R4(_) | Value::R8(_)) => {
                        a.partial_cmp(&b).map(|o| o == std::cmp::Ordering::Greater).unwrap_or(true)
                    }
                    (Value::Ref(_) | Value::Null, Value::Ref(_) | Value::Null) => {
                        // unordered ref comparison = reference inequality test
                        a != b
                    }
                    _ => return Err(Error::runtime("bad cgt.un operands")),
                };
                push!(Value::I4(r as i32));
                Ok(Control::Continue)
            }
            Clt => {
                let b = pop!();
                let a = pop!();
                let r = a
                    .partial_cmp(&b)
                    .ok_or_else(|| Error::runtime("incomparable values"))?
                    == std::cmp::Ordering::Less;
                push!(Value::I4(r as i32));
                Ok(Control::Continue)
            }
            CltUn => {
                let b = pop!();
                let a = pop!();
                let r = match (&a, &b) {
                    (Value::I4(x), Value::I4(y)) => (*x as u32) < (*y as u32),
                    (Value::I8(x), Value::I8(y)) => (*x as u64) < (*y as u64),
                    (Value::R4(_) | Value::R8(_), _) | (_, Value::R4(_) | Value::R8(_)) => {
                        a.partial_cmp(&b).map(|o| o == std::cmp::Ordering::Less).unwrap_or(false)
                    }
                    _ => return Err(Error::runtime("bad clt.un operands")),
                };
                push!(Value::I4(r as i32));
                Ok(Control::Continue)
            }

            // ---- conversions (wrapping; checked forms trap as managed OverflowException) ----
            ConvI1 | ConvU1 | ConvI2 | ConvU2 | ConvI4 | ConvU4 | ConvI8 | ConvU8 | ConvI
            | ConvU | ConvR4 | ConvR8 | ConvRUn => {
                let target = self.conv_target(instr.op);
                let v = pop!();
                push!(convert(target, v)?);
                Ok(Control::Continue)
            }
            ConvOvfI1 | ConvOvfI2 | ConvOvfI4 | ConvOvfI8 | ConvOvfU1 | ConvOvfU2
            | ConvOvfU4 | ConvOvfU8 | ConvOvfI | ConvOvfU | ConvOvfI1Un | ConvOvfI2Un
            | ConvOvfI4Un | ConvOvfI8Un | ConvOvfU1Un | ConvOvfU2Un | ConvOvfU4Un
            | ConvOvfU8Un | ConvOvfIUn | ConvOvfUUn => {
                let target = self.conv_target(instr.op);
                let v = pop!();
                push!(convert_checked(target, v)?);
                Ok(Control::Continue)
            }

            // ---- branches ----
            Br | BrS => {
                let Operand::BranchTarget(t) = instr.operand else {
                    return Err(Error::fmt_err("br without target"));
                };
                Ok(Control::Jump(t))
            }
            Brfalse | BrfalseS => {
                let Operand::BranchTarget(t) = instr.operand else {
                    return Err(Error::fmt_err("brfalse without target"));
                };
                let v = pop!();
                if !v.truthy()? {
                    return Ok(Control::Jump(t));
                }
                Ok(Control::Continue)
            }
            Brtrue | BrtrueS => {
                let Operand::BranchTarget(t) = instr.operand else {
                    return Err(Error::fmt_err("brtrue without target"));
                };
                let v = pop!();
                if v.truthy()? {
                    return Ok(Control::Jump(t));
                }
                Ok(Control::Continue)
            }
            Beq | BeqS | BneUn | BneUnS | Bge | BgeS | BgeUn | BgeUnS | Bgt | BgtS | BgtUn
            | BgtUnS | Ble | BleS | BleUn | BleUnS | Blt | BltS | BltUn | BltUnS => {
                let Operand::BranchTarget(t) = instr.operand else {
                    return Err(Error::fmt_err("conditional branch without target"));
                };
                let b = pop!();
                let a = pop!();
                let taken = eval_branch(instr.op, &a, &b)?;
                if taken {
                    return Ok(Control::Jump(t));
                }
                Ok(Control::Continue)
            }
            Switch => {
                let Operand::SwitchTargets(ts) = &instr.operand else {
                    return Err(Error::fmt_err("switch without targets"));
                };
                let v = pop!().as_i4()?;
                if v >= 0 && (v as usize) < ts.len() {
                    return Ok(Control::Jump(ts[v as usize]));
                }
                Ok(Control::Continue)
            }

            // ---- calls ----
            Call | Callvirt => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("call without token"));
                };
                let res = self.resolve_call_target(t)?;
                let sig = res.sig();
                let mut args = Vec::with_capacity(sig.param_count as usize);
                for _ in 0..sig.param_count {
                    args.push(pop!());
                }
                args.reverse();
                let this_obj = if sig.has_this {
                    let v = pop!();
                    if instr.op == Callvirt && matches!(v, Value::Null) {
                        // A callvirt on a null receiver. Real CLR throws
                        // NullReferenceException. For Unity message dispatch
                        // (Awake/Start on a partially-bound scene object), an
                        // *external* Unity API call on a null field is a
                        // no-op returning the declared default — the field
                        // was never wired because the host populates only
                        // serialized references. Internal methods still throw
                        // so genuine logic bugs surface.
                        if matches!(res, CallResolution::External { .. }) {
                            if !matches!(sig.return_type, TypeSig::Void) {
                                push!(zero_value(&sig.return_type));
                            }
                            return Ok(Control::Continue);
                        }
                        return Err(Error::managed(
                            "System.NullReferenceException",
                            "Object reference not set to an instance of an object",
                        ));
                    }
                    Some(v)
                } else {
                    None
                };
                if let Some(v) = self.invoke_method_or_icall(res, args, this_obj)? {
                    push!(v);
                }
                Ok(Control::Continue)
            }
            Newobj => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("newobj without token"));
                };
                let res = self.resolve_call_target(t)?;
                let method_rid = match res {
                    CallResolution::Internal { method_rid, .. } => method_rid,
                    CallResolution::External {
                        declaring_type, sig, ..
                    } => {
                        // External .ctor: allocate an opaque handle and let the
                        // host hook run the constructor if it knows the type.
                        let mut args = Vec::with_capacity(sig.param_count as usize);
                        for _ in 0..sig.param_count {
                            args.push(pop!());
                        }
                        args.reverse();
                        let obj = self.heap.alloc(Object::Handle {
                            token: 0,
                            fields: Vec::new(),
                        });
                        let mut full_args = Vec::with_capacity(args.len() + 1);
                        full_args.push(Value::Ref(obj));
                        full_args.extend(args);
                        if let Some(mut hook) = self.host_call.take() {
                            let _ = hook(self, &declaring_type, ".ctor", &full_args);
                            self.host_call = Some(hook);
                        }
                        push!(Value::Ref(obj));
                        return Ok(Control::Continue);
                    }
                };
                let td = self
                    .asm
                    .typedef_of_method(method_rid)
                    .ok_or_else(|| Error::fmt_err("ctor not owned by any typedef"))?;
                let rt = self.require_type(td)?;
                let sig = self.asm.method_sig(method_rid)?;
                let mut args = Vec::with_capacity(sig.param_count as usize);
                for _ in 0..sig.param_count {
                    args.push(pop!());
                }
                args.reverse();
                let obj = self.heap.alloc(Object::Instance {
                    type_token: make_token(TableId::TypeDef, td),
                    fields: vec![Value::Null; rt.instance_fields.len()],
                });
                let mut ctor_args = Vec::with_capacity(args.len() + 1);
                ctor_args.push(Value::Ref(obj));
                ctor_args.extend(args);
                self.invoke(method_rid, ctor_args)?;
                push!(Value::Ref(obj));
                Ok(Control::Continue)
            }
            Ret => {
                let sig_returns_void = self.current_frame_returns_void();
                if sig_returns_void {
                    return Ok(Control::Return(None));
                }
                let v = pop!();
                Ok(Control::Return(Some(v)))
            }
            Jmp | Calli | Ldvirtftn => Err(Error::unsupported(format!(
                "{:?} not supported",
                instr.op
            ))),
            // `ldftn` yields a function pointer token the VM can `call` — the
            // interpreter tracks it as an opaque native-int token, so a later
            // `calli`/delegate path can resolve it back. `calli` itself is
            // still unsupported, but the load no longer fails the method.
            Ldftn => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("ldftn without token"));
                };
                push!(Value::NativeInt(i64::from(t)));
                Ok(Control::Continue)
            }
            // `initobj` zero-initialises the value at a managed pointer with
            // the default value of the type named by its token.
            Initobj => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("initobj without token"));
                };
                let ptr = pop!();
                let Value::ByRef(p) = ptr else {
                    return Err(Error::runtime(format!("initobj on non-byref {ptr:?}")));
                };
                let zero = self.default_value_of_token(t)?;
                self.write_byref(&p, zero)?;
                Ok(Control::Continue)
            }

            // ---- fields ----
            Ldsfld => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("ldsfld without token"));
                };
                let rid = token_rid(t);
                self.cctor_for_field(rid)?;
                let slot = self.static_slot(rid)?;
                let v = self.statics[slot.0].clone();
                push!(v);
                Ok(Control::Continue)
            }
            Stsfld => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("stsfld without token"));
                };
                let rid = token_rid(t);
                self.cctor_for_field(rid)?;
                let slot = self.static_slot(rid)?;
                let v = pop!();
                self.statics[slot.0] = v;
                Ok(Control::Continue)
            }
            Ldsflda => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("ldsflda without token"));
                };
                let rid = token_rid(t);
                self.cctor_for_field(rid)?;
                let slot = self.static_slot(rid)?;
                push!(Value::ByRef(crate::values::ManagedPtr::Static(slot)));
                Ok(Control::Continue)
            }
            Ldfld => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("ldfld without token"));
                };
                let obj = pop!();
                let frid = self.resolve_field_rid(t)?;
                let v = self.read_instance_field(frid, obj)?;
                push!(v);
                Ok(Control::Continue)
            }
            Stfld => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("stfld without token"));
                };
                let v = pop!();
                let obj = pop!();
                let frid = self.resolve_field_rid(t)?;
                self.write_instance_field(frid, obj, v)?;
                Ok(Control::Continue)
            }
            Ldflda => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("ldflda without token"));
                };
                let obj = pop!();
                let r = obj.as_ref()?;
                let frid = self.resolve_field_rid(t)?;
                let slot = self.field_slot_of(r, frid)?;
                push!(Value::ByRef(crate::values::ManagedPtr::ObjectField { obj: r, field: slot }));
                Ok(Control::Continue)
            }

            // ---- arrays ----
            Newarr => {
                let Operand::Token(_) = instr.operand else {
                    return Err(Error::fmt_err("newarr without token"));
                };
                let n = pop!().as_i4()?;
                if n < 0 {
                    return Err(Error::managed(
                        "System.OverflowException",
                        "negative array length",
                    ));
                }
                let r = self.heap.alloc(Object::SzArray(vec![Value::zero_i4(); n as usize]));
                push!(Value::Ref(r));
                Ok(Control::Continue)
            }
            Ldlen => {
                let v = pop!();
                match v {
                    Value::Null => {
                        // Unity scripts often check `if (arr != null)` before
                        // access; a null array here means the check was
                        // optimized away or the field was never initialized.
                        // Return 0 (empty array semantics) instead of trapping.
                        push!(Value::I4(0));
                        Ok(Control::Continue)
                    }
                    _ => {
                        let r = v.as_ref()?;
                        match self.heap.get(r) {
                            Some(Object::SzArray(items)) => {
                                push!(Value::I4(items.len() as i32));
                                Ok(Control::Continue)
                            }
                            // Array-typed field holding a non-array (Handle,
                            // Instance): treat as empty rather than trap, so
                            // `if (arr != null && arr.Length > 0)` still works.
                            Some(_) => {
                                push!(Value::I4(0));
                                Ok(Control::Continue)
                            }
                            // Dangling ref (e.g. an object field that was
                            // never assigned): empty-array semantics.
                            None => {
                                push!(Value::I4(0));
                                Ok(Control::Continue)
                            }
                        }
                    }
                }
            }
            LdelemI1 | LdelemU1 | LdelemI2 | LdelemU2 | LdelemI4 | LdelemU4 | LdelemI8
            | LdelemI | LdelemR4 | LdelemR8 | LdelemRef | Ldelem => {
                let idx = pop!().as_i4()?;
                let arr_val = pop!();
                match arr_val {
                    Value::Null => {
                        // Unity pattern: reading an uninitialized array field.
                        // Return default value (0/null) instead of trapping.
                        push!(Value::I4(0));
                        Ok(Control::Continue)
                    }
                    _ => {
                        let arr = arr_val.as_ref()?;
                        match self.heap.get(arr) {
                            Some(Object::SzArray(items)) => {
                                if idx < 0 || idx as usize >= items.len() {
                                    return Err(Error::managed(
                                        "System.IndexOutOfRangeException",
                                        "array index out of range",
                                    ));
                                }
                                push!(items[idx as usize].clone());
                                Ok(Control::Continue)
                            }
                            // Non-array ref: return default instead of trapping.
                            Some(_) => {
                                push!(Value::I4(0));
                                Ok(Control::Continue)
                            }
                            None => Err(Error::runtime("ldelem on bad ref")),
                        }
                    }
                }
            }
            StelemI | StelemI1 | StelemI2 | StelemI4 | StelemI8 | StelemR4 | StelemR8
            | StelemRef | Stelem => {
                let v = pop!();
                let idx = pop!().as_i4()?;
                let arr_val = pop!();
                match arr_val {
                    Value::Null => {
                        // Unity pattern: `if (arr != null) arr[i] = v` where
                        // the field was never initialized. Silently ignore
                        // (the write target does not exist).
                        Ok(Control::Continue)
                    }
                    _ => {
                        let arr = arr_val.as_ref()?;
                        match self.heap.get_mut(arr) {
                            Some(Object::SzArray(items)) => {
                                if idx < 0 || idx as usize >= items.len() {
                                    return Err(Error::managed(
                                        "System.IndexOutOfRangeException",
                                        "array index out of range",
                                    ));
                                }
                                items[idx as usize] = v;
                                Ok(Control::Continue)
                            }
                            // Unity: array-typed field holding a non-array
                            // (uninitialized external object, Handle, …).
                            // Silently ignore the write — the target is not
                            // a managed array.
                            Some(_) => Ok(Control::Continue),
                            None => Err(Error::runtime("stelem on bad ref")),
                        }
                    }
                }
            }
            Ldelema => {
                let idx = pop!().as_i4()?;
                let arr = pop!().as_ref()?;
                push!(Value::ByRef(crate::values::ManagedPtr::ArrayElem {
                    obj: arr,
                    index: idx.max(0) as usize,
                }));
                Ok(Control::Continue)
            }

            // ---- indirect access through managed pointers ----
            LdindI4 | LdindU4 | LdindI | LdindRef | LdindI8 | LdindR4 | LdindR8
            | LdindI1 | LdindU1 | LdindI2 | LdindU2 => {
                let v = pop!();
                let Value::ByRef(p) = v else {
                    return Err(Error::runtime(format!("ldind on non-byref {v:?}")));
                };
                let r = self.read_byref(&p)?;
                push!(r);
                Ok(Control::Continue)
            }
            StindI4 | StindI8 | StindI | StindRef | StindR4 | StindR8 | StindI1 | StindI2 => {
                let v = pop!();
                let ptr = pop!();
                let Value::ByRef(p) = ptr else {
                    return Err(Error::runtime(format!("stind on non-byref {ptr:?}")));
                };
                self.write_byref(&p, v)?;
                Ok(Control::Continue)
            }

            Throw => {
                let v = pop!();
                let (ty, msg) = match v.as_ref().ok().and_then(|r| self.heap.get(r)) {
                    Some(Object::Exception { type_name, message }) => {
                        (type_name.clone(), message.clone())
                    }
                    _ => ("System.Exception".into(), "exception thrown".into()),
                };
                Err(Error::managed(ty, msg))
            }
            Rethrow | Leave | LeaveS | Endfinally | Endfilter => Err(Error::unsupported(
                "structured exception handling is not supported",
            )),
            // ldtoken pushes a RuntimeHandle for a type/method/field token.
            // KSP uses it for typeof(X) and reflection lookups.
            Ldtoken => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("ldtoken without token"));
                };
                push!(Value::RuntimeHandle(t));
                Ok(Control::Continue)
            }
            // isinst / castclass: reference-type tests. Without full type
            // hierarchy modelling, treat every reference as compatible —
            // the host's opaque Handles are already type-erased, and Unity
            // scripts cast liberally. castclass passes the value through;
            // isinst passes through non-null, null stays null.
            Isinst | Castclass => {
                let v = pop!();
                push!(v);
                Ok(Control::Continue)
            }
            // box: wrap a value type in a heap object. The declared type
            // token identifies the struct; fields are taken from the stack
            // value (ValueType fields vector) or the scalar itself.
            Box => {
                let Operand::Token(t) = instr.operand else {
                    return Err(Error::fmt_err("box without token"));
                };
                let v = pop!();
                let fields = match v {
                    Value::ValueType(f) => f,
                    scalar => vec![scalar],
                };
                let r = self.heap.alloc(Object::Boxed {
                    type_token: t,
                    fields,
                });
                push!(Value::Ref(r));
                Ok(Control::Continue)
            }
            // unbox.any / unbox: unwrap a boxed value type back to its value.
            Unbox | UnboxAny => {
                let Operand::Token(_) = instr.operand else {
                    return Err(Error::fmt_err("unbox without token"));
                };
                let v = pop!();
                match v {
                    Value::Ref(r) => match self.heap.get(r) {
                        Some(Object::Boxed { fields, .. }) => {
                            push!(Value::ValueType(fields.clone()));
                            Ok(Control::Continue)
                        }
                        // Already a value (rare) or opaque — pass through.
                        Some(_) => {
                            push!(Value::Ref(r));
                            Ok(Control::Continue)
                        }
                        None => Err(Error::runtime("unbox on bad ref")),
                    },
                    other => {
                        push!(other);
                        Ok(Control::Continue)
                    }
                }
            }

            other => Err(Error::unsupported(format!(
                "opcode {other:?} not supported by the interpreter"
            ))),
        }
    }

    fn operand_index(&self, instr: &Instr) -> Result<usize> {
        Ok(match instr.operand {
            Operand::U8(v) => v as usize,
            Operand::U16(v) => v as usize,
            _ => return Err(Error::fmt_err("expected variable-index operand")),
        })
    }

    fn conv_target(&self, op: Op) -> ConvTarget {
        use Op::*;
        match op {
            ConvI1 | ConvOvfI1 | ConvOvfI1Un => ConvTarget::I1,
            ConvU1 | ConvOvfU1 | ConvOvfU1Un => ConvTarget::U1,
            ConvI2 | ConvOvfI2 | ConvOvfI2Un => ConvTarget::I2,
            ConvU2 | ConvOvfU2 | ConvOvfU2Un => ConvTarget::U2,
            ConvI4 | ConvOvfI4 | ConvOvfI4Un => ConvTarget::I4,
            ConvU4 | ConvOvfU4 | ConvOvfU4Un => ConvTarget::U4,
            ConvI8 | ConvOvfI8 | ConvOvfI8Un => ConvTarget::I8,
            ConvU8 | ConvOvfU8 | ConvOvfU8Un => ConvTarget::U8,
            ConvI | ConvOvfI | ConvOvfIUn => ConvTarget::I,
            ConvU | ConvOvfU | ConvOvfUUn => ConvTarget::U,
            ConvR4 => ConvTarget::R4,
            ConvR8 | ConvRUn => ConvTarget::R8,
            _ => ConvTarget::I4,
        }
    }

    fn current_frame_returns_void(&self) -> bool {
        match self.frames.last() {
            Some(f) => f.returns_void,
            None => true,
        }
    }

    fn read_instance_field(&mut self, field_rid: u32, obj: Value) -> Result<Value> {
        match obj {
            Value::ByRef(p) => {
                // Field of a value type accessed through a managed pointer.
                // Value types are stored inline; model as loading the whole
                // struct then projecting the field by declaration order.
                let base = self.read_byref(&p)?;
                let Value::ValueType(fields) = base else {
                    return Err(Error::runtime("ldfld on byref to non-struct"));
                };
                let slot = self.field_decl_slot(field_rid)?;
                fields
                    .get(slot)
                    .cloned()
                    .ok_or_else(|| Error::runtime("bad struct field slot"))
            }
            v => {
                // Reading a field of a null/dangling reference: ECMA-335
                // throws NullReferenceException, but Unity message dispatch
                // (Awake/Start) treats a partially-constructed receiver as
                // best-effort. Return the declared field default so the
                // behaviour can keep running.
                let r = match v.as_ref() {
                    Ok(r) if self.heap.get(r).is_some() => r,
                    _ => {
                        if let Ok(row) = self.asm.md.field_row(&self.asm.pe, field_rid)
                            && let Ok(t) = crate::signature::parse_field_sig(
                                &mut crate::b_cursor::Cursor::from_slice(&row.signature),
                            )
                        {
                            return Ok(zero_value(&t));
                        }
                        return Ok(Value::Null);
                    }
                };
                let slot = self.field_slot_of(r, field_rid)?;
                let value = self.heap.read_field(r, slot)?;
                // Uninitialized value-type fields read as Null in the heap
                // (Handle objects grow fields on demand, all Null). ECMA-335
                // says fields start zeroed to their declared type — return
                // the proper default instead of Null so `conv`/`as_i4` work.
                if matches!(value, Value::Null)
                    && let Ok(row) = self.asm.md.field_row(&self.asm.pe, field_rid)
                    && let Ok(t) = crate::signature::parse_field_sig(
                        &mut crate::b_cursor::Cursor::from_slice(&row.signature),
                    )
                {
                    return Ok(zero_value(&t));
                }
                Ok(value)
            }
        }
    }

    fn write_instance_field(&mut self, field_rid: u32, obj: Value, v: Value) -> Result<()> {
        match obj {
            Value::ByRef(p) => {
                let base = self.read_byref(&p)?;
                let Value::ValueType(mut fields) = base else {
                    return Err(Error::runtime("stfld on byref to non-struct"));
                };
                let slot = self.field_decl_slot(field_rid)?;
                if slot >= fields.len() {
                    return Err(Error::runtime("bad struct field slot"));
                }
                fields[slot] = v;
                self.write_byref(&p, Value::ValueType(fields))
            }
            v => {
                let r = v.as_ref()?;
                let slot = self.field_slot_of(r, field_rid)?;
                self.heap.write_field(r, slot, v)
            }
        }
    }

    /// Slot of an instance field within the runtime layout of the object's
    /// most-derived type. For opaque `Handle` objects (external types), the
    /// field rid itself is the slot — the host manages layout.
    fn field_slot_of(&mut self, obj: crate::values::ObjRef, field_rid: u32) -> Result<usize> {
        match self.heap.get(obj) {
            Some(Object::Instance { type_token, .. }) | Some(Object::Boxed { type_token, .. }) => {
                let td = token_rid(*type_token);
                let rt = self.require_type(td)?;
                match rt.instance_slot_of(field_rid) {
                    Some(slot) => Ok(slot),
                    // Field declared on an external base class (UnityEngine
                    // MonoBehaviour fields, or a typedef from another assembly
                    // not flattened into this layout). Use the rid itself as
                    // an ad-hoc slot appended after known fields — the value
                    // round-trips consistently within one object.
                    None => Ok(rt.instance_fields.len() + (field_rid as usize % 4096)),
                }
            }
            Some(Object::Handle { fields, .. }) => {
                // External object: fields grow on demand, rid is the slot.
                let slot = field_rid as usize;
                if slot >= fields.len() {
                    // Caller will grow via write_field; reads return Null.
                    return Ok(slot);
                }
                Ok(slot)
            }
            other => {
                let kind = match other {
                    Some(Object::Str(_)) => "string",
                    Some(Object::SzArray(_)) => "array",
                    Some(Object::Exception { .. }) => "exception",
                    Some(_) => "other-object",
                    None => "bad-ref",
                };
                Err(Error::runtime(format!(
                    "field access on non-object ({kind}, field rid {field_rid})"
                )))
            }
        }
    }

    /// Declaration-order slot of a field within its own typedef (for value
    /// types stored inline as `Value::ValueType`).
    fn field_decl_slot(&mut self, field_rid: u32) -> Result<usize> {
        // Find the owning typedef by scanning Field ranges.
        let tds = self.asm.md.rows(TableId::TypeDef);
        for td in 1..=tds {
            let fields = self.asm.typedef_fields(td)?;
            if let Some(pos) = fields.iter().position(|&f| f == field_rid) {
                // Need only instance fields' ordering: subtract statics before it.
                let mut slot = 0;
                for f in &fields[..pos + 1] {
                    let row = self.asm.md.field_row(&self.asm.pe, *f)?;
                    const FIELD_STATIC: u16 = 0x0010;
                    if row.flags & FIELD_STATIC == 0 {
                        if *f == field_rid {
                            return Ok(slot);
                        }
                        slot += 1;
                    }
                }
                return Ok(slot);
            }
        }
        Err(Error::fmt_err(format!("field rid {field_rid} has no owner")))
    }

    fn binop(&mut self, f: impl FnOnce(Value, Value) -> Result<Value>) -> Result<Control> {
        let frame = self.frame()?;
        let b = frame
            .stack
            .pop()
            .ok_or_else(|| Error::runtime("binop underflow (rhs)"))?;
        let a = frame
            .stack
            .pop()
            .ok_or_else(|| Error::runtime("binop underflow (lhs)"))?;
        let r = f(a, b)?;
        self.frame()?.stack.push(r);
        Ok(Control::Continue)
    }
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

enum CallResolution {
    Internal {
        method_rid: u32,
        sig: Rc<crate::signature::MethodSignature>,
    },
    External {
        declaring_type: String,
        name: String,
        sig: Rc<crate::signature::MethodSignature>,
    },
}

impl CallResolution {
    fn sig(&self) -> &crate::signature::MethodSignature {
        match self {
            CallResolution::Internal { sig, .. } => sig,
            CallResolution::External { sig, .. } => sig,
        }
    }
}

fn zero_value(t: &TypeSig) -> Value {
    match t {
        TypeSig::Void => Value::Null,
        TypeSig::Boolean | TypeSig::I1 | TypeSig::U1 | TypeSig::I2 | TypeSig::U2
        | TypeSig::Char | TypeSig::I4 | TypeSig::U4 => Value::I4(0),
        TypeSig::I8 | TypeSig::U8 => Value::I8(0),
        TypeSig::I | TypeSig::U => Value::NativeInt(0),
        TypeSig::R4 => Value::R4(0.0),
        TypeSig::R8 => Value::R8(0.0),
        TypeSig::ValueType(_) => Value::ValueType(vec![]),
        _ => Value::Null,
    }
}

fn body_locals(asm: &Assembly, body: &crate::il::MethodBody) -> Result<Vec<TypeSig>> {
    if body.local_sig_token == 0 {
        return Ok(vec![]);
    }
    let rid = crate::md_tables::token_rid(body.local_sig_token);
    let row = asm.md.standalonesig_row(&asm.pe, rid)?;
    crate::signature::parse_localvar_sig(&row.signature)
}

/// Numeric conversion target for the conv.* family.
#[derive(Clone, Copy)]
enum ConvTarget {
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    I,
    U,
    R4,
    R8,
}

fn convert(target: ConvTarget, v: Value) -> Result<Value> {
    use ConvTarget::*;
    let as_i64 = match &v {
        Value::I4(x) => *x as i64,
        Value::I8(x) => *x,
        Value::NativeInt(x) => *x,
        Value::R4(x) => *x as i64,
        Value::R8(x) => *x as i64,
        // ECMA-335 III.3.33: conv.i on a reference converts the address.
        // Modelled as the heap ref id — deterministic within one run.
        Value::Ref(r) => *r as i64,
        Value::Null => 0,
        other => return Err(Error::runtime(format!("cannot convert {other:?}"))),
    };
    Ok(match target {
        I1 => Value::I4(as_i64 as i8 as i32),
        U1 => Value::I4(as_i64 as u8 as i32),
        I2 => Value::I4(as_i64 as i16 as i32),
        U2 => Value::I4(as_i64 as u16 as i32),
        I4 | U4 => Value::I4(as_i64 as i32),
        I8 | U8 => Value::I8(as_i64),
        I | U => Value::NativeInt(as_i64),
        R4 => Value::R4(match &v {
            Value::R4(x) => *x,
            Value::R8(x) => *x as f32,
            _ => as_i64 as f32,
        }),
        R8 => Value::R8(match &v {
            Value::R4(x) => *x as f64,
            Value::R8(x) => *x,
            _ => as_i64 as f64,
        }),
    })
}

fn convert_checked(target: ConvTarget, v: Value) -> Result<Value> {
    use ConvTarget::*;
    let x: i64 = match &v {
        Value::I4(x) => *x as i64,
        Value::I8(x) => *x,
        Value::NativeInt(x) => *x,
        Value::R4(x) => *x as i64,
        Value::R8(x) => *x as i64,
        other => return Err(Error::runtime(format!("cannot convert {other:?}"))),
    };
    let overflow =
        || Error::managed("System.OverflowException", "arithmetic operation overflowed");
    Ok(match target {
        I1 => Value::I4(i8::try_from(x).map_err(|_| overflow())? as i32),
        U1 => Value::I4(u8::try_from(x).map_err(|_| overflow())? as i32),
        I2 => Value::I4(i16::try_from(x).map_err(|_| overflow())? as i32),
        U2 => Value::I4(u16::try_from(x).map_err(|_| overflow())? as i32),
        I4 | U4 => Value::I4(i32::try_from(x).map_err(|_| overflow())?),
        I8 | U8 => Value::I8(x),
        I | U => Value::NativeInt(x),
        R4 => Value::R4(x as f32),
        R8 => Value::R8(x as f64),
    })
}

fn eval_branch(op: Op, a: &Value, b: &Value) -> Result<bool> {
    use Op::*;
    let unsigned = matches!(
        op,
        BneUn | BneUnS | BgeUn | BgeUnS | BgtUn | BgtUnS | BleUn | BleUnS | BltUn | BltUnS
    );
    let ord = if unsigned {
        match (a, b) {
            (Value::I4(x), Value::I4(y)) => (*x as u32).cmp(&(*y as u32)),
            (Value::I8(x), Value::I8(y)) => (*x as u64).cmp(&(*y as u64)),
            (Value::NativeInt(x), Value::NativeInt(y)) => (*x as u64).cmp(&(*y as u64)),
            (Value::Ref(_) | Value::Null, Value::Ref(_) | Value::Null) => {
                if a == b {
                    std::cmp::Ordering::Equal
                } else {
                    std::cmp::Ordering::Greater
                }
            }
            _ => {
                a.partial_cmp(b)
                    .ok_or_else(|| Error::runtime("incomparable values"))?
            }
        }
    } else {
        a.partial_cmp(b)
            .ok_or_else(|| Error::runtime("incomparable values"))?
    };
    use std::cmp::Ordering::*;
    Ok(match op {
        Beq | BeqS => ord == Equal,
        BneUn | BneUnS => ord != Equal,
        Bge | BgeS | BgeUn | BgeUnS => ord != Less,
        Bgt | BgtS | BgtUn | BgtUnS => ord == Greater,
        Ble | BleS | BleUn | BleUnS => ord != Greater,
        Blt | BltS | BltUn | BltUnS => ord == Less,
        _ => return Err(Error::runtime(format!("not a branch op {op:?}"))),
    })
}
