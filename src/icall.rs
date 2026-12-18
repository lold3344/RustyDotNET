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
        // --- UnityEngine icalls (host-side state) -------------------------
        ("UnityEngine.LayerMask", "NameToLayer") => {
            let name = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            // Unity built-in layers 0-7 are fixed; KSP uses 0 (Default),
            // 1 (TransparentFX), 2 (IgnoreRaycast), 4 (Water), 5 (UI).
            let layer = match name.as_str() {
                "Default" => 0,
                "TransparentFX" => 1,
                "Ignore Raycast" | "IgnoreRaycast" => 2,
                "Water" => 4,
                "UI" => 5,
                _ => 0,
            };
            Ok(Return(Value::I4(layer)))
        }
        ("System.Globalization.CultureInfo", "CreateSpecificCulture") => {
            // Return an opaque handle; KSP only stores it, never formats.
            let r = vm.heap.alloc(Object::Handle {
                token: 0,
                fields: Vec::new(),
            });
            Ok(Return(Value::Ref(r)))
        }
        // --- Array helpers (avoid stelem/ldlen on null) -------------------
        ("System.Array", "get_Length") => {
            let len = match args.first() {
                Some(Value::Ref(r)) => match vm.heap.get(*r) {
                    Some(Object::SzArray(items)) => items.len() as i32,
                    _ => 0,
                },
                _ => 0,
            };
            Ok(Return(Value::I4(len)))
        }
        // --- Object identity ------------------------------------------------
        ("System.Object", "GetHashCode") => {
            let hash = match args.first() {
                Some(Value::Ref(r)) => *r as i32,
                Some(Value::I4(v)) => *v,
                _ => 0,
            };
            Ok(Return(Value::I4(hash)))
        }
        ("System.Object", "GetType") => {
            let r = vm.heap.alloc(Object::Handle {
                token: 0,
                fields: Vec::new(),
            });
            Ok(Return(Value::Ref(r)))
        }
        // --- Type helpers ----------------------------------------------------
        ("System.Type", "GetTypeFromHandle") => {
            // RuntimeTypeHandle → opaque Type handle.
            let r = vm.heap.alloc(Object::Handle {
                token: 0,
                fields: Vec::new(),
            });
            Ok(Return(Value::Ref(r)))
        }
        ("System.Type", "get_FullName") => {
            let r = vm.heap.alloc(Object::Str("System.Object".into()));
            Ok(Return(Value::Ref(r)))
        }
        // --- IO path helpers -------------------------------------------------
        ("System.IO.Path", "Combine") => {
            let parts: Vec<String> = args.iter().map(|a| fmt_value(vm, a)).collect();
            let joined = parts
                .iter()
                .filter(|p| !p.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join("\\");
            let r = vm.heap.alloc(Object::Str(joined));
            Ok(Return(Value::Ref(r)))
        }
        // --- IO file probes (read-only; writes are host concern) -----------
        ("System.IO.File", "Exists") => Ok(Return(Value::I4(0))),
        ("System.IO.Directory", "Exists") => Ok(Return(Value::I4(0))),
        ("System.IO.File", "ReadAllText") => {
            let r = vm.heap.alloc(Object::Str(String::new()));
            Ok(Return(Value::Ref(r)))
        }
        ("System.IO.File", "ReadAllLines") => {
            let r = vm.heap.alloc(Object::SzArray(Vec::new()));
            Ok(Return(Value::Ref(r)))
        }
        ("System.IO.File", "WriteAllText") | ("System.IO.File", "WriteAllLines")
        | ("System.IO.Directory", "CreateDirectory") => Ok(Void),
        // --- String equality (instance Equals; static op_Equality above) ---
        ("System.String", "Equals") => {
            let a = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let b = fmt_value(vm, args.get(1).unwrap_or(&Value::Null));
            Ok(Return(Value::I4((a == b) as i32)))
        }
        // --- String helpers used by KSP logging/UI ---------------------------
        ("System.String", "Format") => {
            // Minimal {0} substitution for KSP log messages.
            let template = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let mut result = template.clone();
            for (i, arg) in args.iter().skip(1).enumerate() {
                let placeholder = format!("{{{i}}}");
                result = result.replace(&placeholder, &fmt_value(vm, arg));
            }
            let r = vm.heap.alloc(Object::Str(result));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "Join") => {
            let sep = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let items: Vec<String> = match args.get(1) {
                Some(Value::Ref(r)) => match vm.heap.get(*r) {
                    Some(Object::SzArray(items)) => {
                        items.iter().map(|v| fmt_value(vm, v)).collect()
                    }
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            };
            let r = vm.heap.alloc(Object::Str(items.join(&sep)));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "Substring") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let start = args.get(1).and_then(|v| v.as_i4().ok()).unwrap_or(0) as usize;
            let len = args.get(2).and_then(|v| v.as_i4().ok()).map(|l| l as usize);
            let sub = match len {
                Some(l) => s.chars().skip(start).take(l).collect(),
                None => s.chars().skip(start).collect(),
            };
            let r = vm.heap.alloc(Object::Str(sub));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "Replace") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let old = fmt_value(vm, args.get(1).unwrap_or(&Value::Null));
            let new = fmt_value(vm, args.get(2).unwrap_or(&Value::Null));
            let r = vm.heap.alloc(Object::Str(s.replace(&old, &new)));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "Trim") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let r = vm.heap.alloc(Object::Str(s.trim().to_owned()));
            Ok(Return(Value::Ref(r)))
        }
        ("System.String", "ToCharArray") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            let chars: Vec<Value> = s.chars().map(|c| Value::I4(c as i32)).collect();
            let r = vm.heap.alloc(Object::SzArray(chars));
            Ok(Return(Value::Ref(r)))
        }
        // --- Activator / reflection stubs ------------------------------------
        ("System.Activator", "CreateInstance") => {
            let r = vm.heap.alloc(Object::Handle {
                token: 0,
                fields: Vec::new(),
            });
            Ok(Return(Value::Ref(r)))
        }
        ("System.Math", "Atan2") => match (args.first(), args.get(1)) {
            (Some(Value::R8(y)), Some(Value::R8(x))) => Ok(Return(Value::R8(y.atan2(*x)))),
            _ => Ok(NotAnIcall),
        },
        // --- Unity engine stubs (host-side, no real GPU/threads) -----------
        ("UnityEngine.RenderTexture", "Create") => Ok(Void),
        ("UnityEngine.Texture", ".ctor") | ("UnityEngine.RenderTexture", ".ctor")
        | ("UnityEngine.Texture2D", ".ctor") => Ok(Void),
        ("System.Threading.Thread", "set_CurrentCulture")
        | ("System.Threading.Thread", "set_CurrentUICulture")
        | ("System.Threading.Thread", "get_CurrentCulture")
        | ("System.Threading.Thread", "get_CurrentUICulture") => {
            if name.starts_with("get_") {
                let r = vm.heap.alloc(Object::Handle {
                    token: 0,
                    fields: Vec::new(),
                });
                Ok(Return(Value::Ref(r)))
            } else {
                Ok(Void)
            }
        }
        ("System.Threading.Thread", "get_CurrentThread") => {
            let r = vm.heap.alloc(Object::Handle {
                token: 0,
                fields: Vec::new(),
            });
            Ok(Return(Value::Ref(r)))
        }
        // --- UnityEngine runtime state (host answers, VM stays alive) ------
        ("UnityEngine.Application", "get_isPlaying")
        | ("UnityEngine.Application", "get_isEditor") => Ok(Return(Value::I4(1))),
        ("UnityEngine.Camera", "set_orthographicSize") | ("UnityEngine.Camera", "set_fieldOfView")
        | ("UnityEngine.Camera", "set_orthographic") | ("UnityEngine.Camera", "set_nearClipPlane")
        | ("UnityEngine.Camera", "set_farClipPlane") | ("UnityEngine.Camera", "set_depth")
        | ("UnityEngine.Camera", "set_backgroundColor") | ("UnityEngine.Camera", "set_clearFlags")
        | ("UnityEngine.Camera", "set_cullingMask") | ("UnityEngine.Camera", "set_rect")
        | ("UnityEngine.Camera", "set_aspect") | ("UnityEngine.Camera", "set_targetTexture") => Ok(Void),
        ("UnityEngine.Camera", "get_orthographicSize") | ("UnityEngine.Camera", "get_fieldOfView")
        | ("UnityEngine.Camera", "get_nearClipPlane") | ("UnityEngine.Camera", "get_farClipPlane")
        | ("UnityEngine.Camera", "get_depth") => Ok(Return(Value::R4(0.0))),
        ("UnityEngine.Camera", "get_orthographic") | ("UnityEngine.Camera", "get_main")
        | ("UnityEngine.Camera", "get_current") => {
            if name == "get_orthographic" {
                Ok(Return(Value::I4(0)))
            } else {
                let r = vm.heap.alloc(Object::Handle {
                    token: 0,
                    fields: Vec::new(),
                });
                Ok(Return(Value::Ref(r)))
            }
        }
        // --- Reflection (opaque Type/MemberInfo handles) -------------------
        ("System.Type", "op_Equality") | ("System.Type", "op_Inequality") => {
            // Compare two Type handles by ref identity; Null==Null is true.
            let eq = match (args.first(), args.get(1)) {
                (Some(Value::Ref(a)), Some(Value::Ref(b))) => a == b,
                (Some(Value::Null), Some(Value::Null)) => true,
                (Some(Value::Null), Some(_)) | (Some(_), Some(Value::Null)) => false,
                _ => false,
            };
            let result = if name == "op_Equality" { eq } else { !eq };
            Ok(Return(Value::I4(result as i32)))
        }
        ("System.Reflection.MemberInfo", "get_Name")
        | ("System.Type", "get_Name")
        | ("System.Reflection.MethodBase", "get_Name") => {
            let r = vm.heap.alloc(Object::Str(String::new()));
            Ok(Return(Value::Ref(r)))
        }
        // --- Unity player prefs / input (host-owned settings) --------------
        ("UnityEngine.PlayerPrefs", "GetInt") => Ok(Return(Value::I4(0))),
        ("UnityEngine.PlayerPrefs", "GetFloat") => Ok(Return(Value::R4(0.0))),
        ("UnityEngine.PlayerPrefs", "GetString") => {
            let r = vm.heap.alloc(Object::Str(String::new()));
            Ok(Return(Value::Ref(r)))
        }
        ("UnityEngine.PlayerPrefs", "HasKey") => Ok(Return(Value::I4(0))),
        ("UnityEngine.Behaviour", "set_enabled") | ("UnityEngine.Behaviour", "set_isActiveAndEnabled")
        | ("UnityEngine.Component", "set_enabled") => Ok(Void),
        ("UnityEngine.Behaviour", "get_enabled") | ("UnityEngine.Behaviour", "get_isActiveAndEnabled") => {
            Ok(Return(Value::I4(1)))
        }
        ("UnityEngine.GameObject", "SetActive") => Ok(Void),
        ("UnityEngine.GameObject", "get_activeSelf") | ("UnityEngine.GameObject", "get_activeInHierarchy") => {
            Ok(Return(Value::I4(1)))
        }
        ("System.String", "Split") => {
            let s = fmt_value(vm, args.first().unwrap_or(&Value::Null));
            // Honour a separator when one is passed; otherwise split on
            // whitespace. Each piece becomes its own heap string.
            let sep = args
                .get(1)
                .map(|a| fmt_value(vm, a))
                .filter(|x| !x.is_empty());
            let pieces: Vec<String> = match sep {
                Some(p) => s.split(&p).map(str::to_string).collect(),
                None => s.split_whitespace().map(str::to_string).collect(),
            };
            let items: Vec<Value> = pieces
                .into_iter()
                .map(|piece| {
                    let r = vm.heap.alloc(Object::Str(piece));
                    Value::Ref(r)
                })
                .collect();
            let r = vm.heap.alloc(Object::SzArray(items));
            Ok(Return(Value::Ref(r)))
        }
        ("UnityEngine.PlayerPrefs", "SetInt") | ("UnityEngine.PlayerPrefs", "SetFloat")
        | ("UnityEngine.PlayerPrefs", "SetString") | ("UnityEngine.PlayerPrefs", "Save") => Ok(Void),
        ("UnityEngine.Input", "GetJoystickNames") => {
            let r = vm.heap.alloc(Object::SzArray(Vec::new()));
            Ok(Return(Value::Ref(r)))
        }
        ("UnityEngine.Input", "get_mousePresent") | ("UnityEngine.Input", "get_anyKey") => {
            Ok(Return(Value::I4(0)))
        }
        ("UnityEngine.Application", "get_platform") => Ok(Return(Value::I4(0))), // WindowsPlayer
        ("UnityEngine.Application", "get_dataPath")
        | ("UnityEngine.Application", "get_persistentDataPath")
        | ("UnityEngine.Application", "get_streamingAssetsPath") => {
            let r = vm.heap.alloc(Object::Str(String::new()));
            Ok(Return(Value::Ref(r)))
        }
        ("UnityEngine.Application", "get_version") | ("UnityEngine.Application", "get_productName") => {
            let r = vm.heap.alloc(Object::Str(String::new()));
            Ok(Return(Value::Ref(r)))
        }
        // RectTransform / Transform setters: layout is host-side; the VM
        // accepts the write and moves on.
        ("UnityEngine.RectTransform", "set_sizeDelta")
        | ("UnityEngine.RectTransform", "set_anchoredPosition")
        | ("UnityEngine.RectTransform", "set_anchorMin")
        | ("UnityEngine.RectTransform", "set_anchorMax")
        | ("UnityEngine.RectTransform", "set_pivot")
        | ("UnityEngine.RectTransform", "set_offsetMin")
        | ("UnityEngine.RectTransform", "set_offsetMax") => Ok(Void),
        ("UnityEngine.RectTransform", "get_sizeDelta")
        | ("UnityEngine.RectTransform", "get_anchoredPosition")
        | ("UnityEngine.RectTransform", "get_rect") => {
            let r = vm.heap.alloc(Object::Boxed {
                type_token: 0,
                fields: vec![Value::R4(0.0); 4],
            });
            Ok(Return(Value::Ref(r)))
        }
        // --- Delegates / events (opaque, host drives invocation) -----------
        ("System.Delegate", "get_Target") => {
            let r = vm.heap.alloc(Object::Handle {
                token: 0,
                fields: Vec::new(),
            });
            Ok(Return(Value::Ref(r)))
        }
        ("System.Delegate", "Combine") | ("System.Delegate", "Remove") => {
            Ok(Return(args.first().cloned().unwrap_or(Value::Null)))
        }
        ("UnityEngine.SceneManagement.SceneManager", "add_sceneLoaded")
        | ("UnityEngine.SceneManagement.SceneManager", "remove_sceneLoaded")
        | ("UnityEngine.SceneManagement.SceneManager", "add_sceneUnloaded")
        | ("UnityEngine.SceneManagement.SceneManager", "remove_sceneUnloaded") => Ok(Void),
        // --- LINQ (lazy sequences collapse to an empty inert enumerable) ---
        ("System.Linq.Enumerable", "Where") | ("System.Linq.Enumerable", "Select")
        | ("System.Linq.Enumerable", "ToList") | ("System.Linq.Enumerable", "ToArray")
        | ("System.Linq.Enumerable", "OrderBy") | ("System.Linq.Enumerable", "Cast") => {
            let r = vm.heap.alloc(Object::Handle {
                token: 0,
                fields: Vec::new(),
            });
            Ok(Return(Value::Ref(r)))
        }
        ("System.Linq.Enumerable", "Any") | ("System.Linq.Enumerable", "Contains") => {
            Ok(Return(Value::I4(0)))
        }
        ("System.Linq.Enumerable", "Count") | ("System.Linq.Enumerable", "Sum") => {
            Ok(Return(Value::I4(0)))
        }
        ("System.Linq.Enumerable", "FirstOrDefault") | ("System.Linq.Enumerable", "First")
        | ("System.Linq.Enumerable", "SingleOrDefault") | ("System.Linq.Enumerable", "Single") => {
            Ok(Return(Value::Null))
        }
        // --- Opaque TypeSpec generics (unparseable generic instantiation) --
        // e.g. List<!0> enumerator — the display name could not be resolved,
        // so we match on the opaque "type-spec" marker + method name.
        _ if declaring.starts_with("type-spec<") => match name {
            "GetEnumerator" => {
                let r = vm.heap.alloc(Object::Handle {
                    token: 0,
                    fields: Vec::new(),
                });
                Ok(Return(Value::Ref(r)))
            }
            "get_Count" => Ok(Return(Value::I4(0))),
            ".ctor" => Ok(Void),
            _ => Ok(NotAnIcall),
        },
        // --- UnityEngine catch-all: property setters are host-side state ---
        // Any UnityEngine.* set_X (set_enabled, set_allowHDR, set_color, …)
        // mutates engine objects the interpreter does not model. Swallow the
        // write so Awake/Start keep running.
        _ if declaring.starts_with("UnityEngine.") && name.starts_with("set_") => Ok(Void),
        // UnityEngine.* get_X returning a scalar/struct: return a zero-ish
        // default; colour/vector accessors return a boxed zero struct.
        _ if declaring.starts_with("UnityEngine.") && name.starts_with("get_") => {
            let r = vm.heap.alloc(Object::Boxed {
                type_token: 0,
                fields: vec![Value::R4(0.0); 4],
            });
            Ok(Return(Value::Ref(r)))
        }
        // --- KSP event system (EventData<T> in Assembly-CSharp) ------------
        // EventData.Add/Remove register a delegate; the host drives events,
        // so registration is a no-op that must not trap Awake.
        _ if declaring.starts_with("EventData`") => match name {
            "Add" | "Remove" | ".ctor" => Ok(Void),
            "Fire" | "get_Count" => Ok(Return(Value::I4(0))),
            _ => Ok(NotAnIcall),
        },
        // --- Generic collections (declaring name arrives instantiated, e.g.
        // "System.Collections.Generic.List`1<System.String>") ---------------
        _ if declaring.starts_with("System.Collections.Generic.List`1") => match name {
            "get_Count" => Ok(Return(Value::I4(0))),
            "Contains" => Ok(Return(Value::I4(0))),
            "get_Item" => Ok(Return(Value::Null)),
            "Add" | "set_Item" | "Insert" | "Remove" | "RemoveAt" | "Clear" => Ok(Void),
            ".ctor" => Ok(Void),
            "GetEnumerator" => {
                let r = vm.heap.alloc(Object::Handle {
                    token: 0,
                    fields: Vec::new(),
                });
                Ok(Return(Value::Ref(r)))
            }
            _ => Ok(NotAnIcall),
        },
        _ if declaring.starts_with("System.Collections.Generic.Dictionary`2") => match name {
            "get_Count" => Ok(Return(Value::I4(0))),
            "ContainsKey" | "ContainsValue" | "Remove" => Ok(Return(Value::I4(0))),
            "get_Item" => Ok(Return(Value::Null)),
            "TryGetValue" => Ok(Return(Value::I4(0))),
            "set_Item" | "Add" | "Clear" | ".ctor" => Ok(Void),
            "get_Keys" | "get_Values" | "GetEnumerator" => {
                let r = vm.heap.alloc(Object::Handle {
                    token: 0,
                    fields: Vec::new(),
                });
                Ok(Return(Value::Ref(r)))
            }
            _ => Ok(NotAnIcall),
        },
        _ => Ok(NotAnIcall),
    }
}
