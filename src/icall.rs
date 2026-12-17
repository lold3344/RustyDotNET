//! Built-in implementations ("icalls") for the most-load-bearing BCL methods.
//! The resolver names use fully-qualified type name + method name.

use crate::error::Result;
use crate::events::Event;
use crate::heap::Object;
use crate::values::Value;

fn fmt_value(vm: &crate::interp::Vm, v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::I4(i) => i.to_string(),
        Value::I8(i) => i.to_string(),
        Value::R4(f) => format_r(*f as f64),
        Value::R8(f) => format_r(*f),
        Value::NativeInt(i) => i.to_string(),
        Value::Ref(r) => match vm.heap.get(*r) {
            Some(Object::Str(s)) => s.clone(),
            Some(Object::SzArray(items)) => format!("System.Array[{}]", items.len()),
            Some(Object::Instance { .. }) => "instance".into(),
            Some(Object::Boxed { .. }) => "boxed".into(),
            Some(Object::Handle { .. }) => "handle".into(),
            Some(Object::Exception { type_name, message }) => {
                format!("{type_name}: {message}")
            }
            None => String::new(),
        },
        Value::ByRef(_) => "<byref>".into(),
        Value::ValueType(fields) => format!("struct({} fields)", fields.len()),
        Value::RuntimeHandle(t) => format!("0x{t:08X}"),
    }
}

fn format_r(x: f64) -> String {
    format!("{x}")
}

/// Outcome of an icall dispatch attempt. Replaces the previous
/// `Result<Option<Option<Value>>>` triple nesting.
pub enum IcallOutcome {
    /// Not a known icall — the caller should try normal interpretation (or
    /// report the method as unhandled external).
    NotAnIcall,
    /// Known icall, managed return type is void.
    Void,
    /// Known icall producing a value to push on the evaluation stack.
    Return(Value),
}

/// Host-provided hook for external calls the built-in icall table does not
/// cover (Unity engine APIs, game-specific helpers). Receives the
/// fully-qualified declaring type, the method name and the evaluated
/// arguments (`this` first for instance calls). Returning `NotAnIcall` makes
/// the VM report the call as an unhandled external method.
pub type HostCall = Box<dyn FnMut(&mut crate::interp::Vm, &str, &str, &[Value]) -> Result<IcallOutcome>>;

/// Try to execute a target as an internal call.
pub fn try_invoke(
    vm: &mut crate::interp::Vm,
    declaring: &str,
    name: &str,
    args: &[Value],
) -> Result<IcallOutcome> {
    use IcallOutcome::*;
    match (declaring, name) {
        ("System.Console", "WriteLine") => {
            let text = if args.is_empty() {
                String::new()
            } else {
                fmt_value(vm, &args[0])
            };
            let out = format!("{text}\n");
            vm.events.push(Event::Stdout { text: out });
            Ok(Void)
        }
        ("System.Console", "Write") => {
            let text = if args.is_empty() {
                String::new()
            } else {
                fmt_value(vm, &args[0])
            };
            vm.events.push(Event::Stdout { text });
            Ok(Void)
        }
        ("System.Console", "ReadLine") => {
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_ok() {
                while line.ends_with('\n') || line.ends_with('\r') {
                    line.pop();
                }
                let r = vm.heap.alloc(Object::Str(line));
                Ok(Return(Value::Ref(r)))
            } else {
                Ok(Return(Value::Null))
            }
        }
        ("System.Environment", "Exit") => {
            let code = args.first().and_then(|v| v.as_i4().ok()).unwrap_or(0);
            // No encoded control strings: the VM observes this field and
            // unwinds cleanly at the next instruction boundary.
            vm.exit_request = Some(code);
            Ok(Void)
        }
        ("System.String", "Concat") => {
            let text = args.iter().map(|a| fmt_value(vm, a)).collect::<String>();
            let r = vm.heap.alloc(Object::Str(text));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "get_Length") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            Ok(Return(Value::I4(s.chars().count() as i32)))
        }
        ("System.String", "op_Equality") => {
            let a = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let b = fmt_value(vm, args.get(1).unwrap_or(&Value::Null));
            Ok(Return(Value::I4((a == b) as i32)))
        }
        ("System.String", "op_Inequality") => {
            let a = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let b = fmt_value(vm, args.get(1).unwrap_or(&Value::Null));
            Ok(Return(Value::I4((a != b) as i32)))
        }
        ("System.String", "IsNullOrEmpty") => {
            let empty = match args.first() {
                Some(Value::Null) | None => true,
                Some(v) => fmt_value(vm, v).is_empty(),
            };
            Ok(Return(Value::I4(empty as i32)))
        }
        ("System.String", "IsNullOrWhiteSpace") => {
            let blank = match args.first() {
                Some(Value::Null) | None => true,
                Some(v) => fmt_value(vm, v).trim().is_empty(),
            };
            Ok(Return(Value::I4(blank as i32)))
        }
        ("System.String", "ToLower") | ("System.String", "ToLowerInvariant") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null)).to_lowercase();
            let r = vm.heap.alloc(Object::Str(s));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "ToUpper") | ("System.String", "ToUpperInvariant") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null)).to_uppercase();
            let r = vm.heap.alloc(Object::Str(s));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "Contains") => {
            let hay = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let needle = fmt_value(vm, args.get(1).unwrap_or(&Value::Null));
            Ok(Return(Value::I4(hay.contains(&needle) as i32)))
        }
        ("System.String", "StartsWith") => {
            let hay = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let needle = fmt_value(vm, args.get(1).unwrap_or(&Value::Null));
            Ok(Return(Value::I4(hay.starts_with(&needle) as i32)))
        }
        ("System.String", "EndsWith") => {
            let hay = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let needle = fmt_value(vm, args.get(1).unwrap_or(&Value::Null));
            Ok(Return(Value::I4(hay.ends_with(&needle) as i32)))
        }
        ("System.Math", "Abs") => {
            let r = match args.first() {
                Some(Value::I4(v)) => Value::I4(v.wrapping_abs()),
                Some(Value::I8(v)) => Value::I8(v.wrapping_abs()),
                Some(Value::R8(v)) => Value::R8(v.abs()),
                Some(Value::R4(v)) => Value::R4(v.abs()),
                _ => return Ok(NotAnIcall),
            };
            Ok(Return(r))
        }
        ("System.Math", "Min") => {
            let r = match (args.first(), args.get(1)) {
                (Some(Value::I4(a)), Some(Value::I4(b))) => Value::I4((*a).min(*b)),
                (Some(Value::I8(a)), Some(Value::I8(b))) => Value::I8((*a).min(*b)),
                (Some(Value::R8(a)), Some(Value::R8(b))) => Value::R8(a.min(*b)),
                _ => return Ok(NotAnIcall),
            };
            Ok(Return(r))
        }
        ("System.Math", "Max") => {
            let r = match (args.first(), args.get(1)) {
                (Some(Value::I4(a)), Some(Value::I4(b))) => Value::I4((*a).max(*b)),
                (Some(Value::I8(a)), Some(Value::I8(b))) => Value::I8((*a).max(*b)),
                (Some(Value::R8(a)), Some(Value::R8(b))) => Value::R8(a.max(*b)),
                _ => return Ok(NotAnIcall),
            };
            Ok(Return(r))
        }
        ("System.Math", "Sqrt") => match args.first() {
            Some(Value::R8(x)) => Ok(Return(Value::R8(x.sqrt()))),
            _ => Ok(NotAnIcall),
        },
        ("System.Math", "Sin") => match args.first() {
            Some(Value::R8(x)) => Ok(Return(Value::R8(x.sin()))),
            _ => Ok(NotAnIcall),
        },
        ("System.Math", "Cos") => match args.first() {
            Some(Value::R8(x)) => Ok(Return(Value::R8(x.cos()))),
            _ => Ok(NotAnIcall),
        },
        // Instance constructors with no managed work: `System.Object::.ctor`
        // is empty in the real CLR, and Unity's `UnityEngine.MonoBehaviour::.ctor`
        // only touches native-side state the interpreter does not model. The
        // object was fully allocated by `new_instance`, so both are Void no-ops.
        // Without this, any `[MethodImpl(InternalCall)]`-less chain ctor
        // (`class X : MonoBehaviour { }` → `X::.ctor` calls base) aborts the VM.
        ("System.Object", ".ctor") | ("UnityEngine.MonoBehaviour", ".ctor") => Ok(Void),
        ("System.Math", "Atan2") => match (args.first(), args.get(1)) {
            (Some(Value::R8(y)), Some(Value::R8(x))) => Ok(Return(Value::R8(y.atan2(*x)))),
            _ => Ok(NotAnIcall),
        },
        _ => Ok(NotAnIcall),
    }
}
