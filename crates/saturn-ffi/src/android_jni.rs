//! Android JNI exports matching `org.saturn.core.SaturnClient`.

use std::ffi::{CStr, CString};
use std::os::raw::c_void;
use std::sync::Mutex;

use jni::objects::{GlobalRef, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jlongArray, jstring};
use jni::{JNIEnv, JavaVM};

use crate::{
    saturn_client_create, saturn_client_destroy, saturn_client_get_stats,
    saturn_client_notify_network_change, saturn_client_start_tun_fd, saturn_client_stop,
    saturn_exclude_cidrs_json, saturn_free_string, SaturnCallbacks, SaturnHandle, SaturnStats,
};

struct JniCtx {
    vm: JavaVM,
    listener: GlobalRef,
}

static ACTIVE_CTX: Mutex<Option<usize>> = Mutex::new(None);

extern "C" fn jni_on_state(ctx: *mut c_void, state: i32, detail: *const std::os::raw::c_char) {
    if ctx.is_null() {
        return;
    }
    let jc = unsafe { &*(ctx as *const JniCtx) };
    let msg = if detail.is_null() {
        ""
    } else {
        unsafe { CStr::from_ptr(detail).to_str().unwrap_or("") }
    };
    if let Ok(mut env) = jc.vm.attach_current_thread() {
        if let Ok(jmsg) = env.new_string(msg) {
            let _ = env.call_method(
                &jc.listener,
                "onStateChanged",
                "(ILjava/lang/String;)V",
                &[JValue::Int(state), JValue::Object(&jmsg)],
            );
        }
    }
}

extern "C" fn jni_protect_socket(ctx: *mut c_void, fd: i32) -> bool {
    if ctx.is_null() {
        return false;
    }
    let jc = unsafe { &*(ctx as *const JniCtx) };
    if let Ok(mut env) = jc.vm.attach_current_thread() {
        if let Ok(res) = env.call_method(&jc.listener, "protectSocket", "(I)Z", &[JValue::Int(fd)])
        {
            return res.z().unwrap_or(false);
        }
    }
    false
}

#[no_mangle]
pub extern "system" fn Java_org_saturn_core_SaturnClient_createNative(
    mut env: JNIEnv,
    _this: JObject,
    config_json: JString,
    listener: JObject,
) -> jlong {
    let Ok(cfg_str) = env.get_string(&config_json) else {
        return 0;
    };
    let Ok(c_cfg) = CString::new(cfg_str.to_string_lossy().into_owned()) else {
        return 0;
    };
    let Ok(vm) = env.get_java_vm() else {
        return 0;
    };
    let Ok(global) = env.new_global_ref(listener) else {
        return 0;
    };
    let ctx_box = Box::new(JniCtx {
        vm,
        listener: global,
    });
    let ctx_ptr = Box::into_raw(ctx_box);
    let cbs = SaturnCallbacks {
        ctx: ctx_ptr as *mut c_void,
        on_state: Some(jni_on_state),
        on_log: None,
        protect_socket: Some(jni_protect_socket),
        on_packet_out: None,
    };
    let handle = saturn_client_create(c_cfg.as_ptr(), cbs);
    if handle.is_null() {
        unsafe { drop(Box::from_raw(ctx_ptr)) };
        return 0;
    }
    *ACTIVE_CTX.lock().unwrap() = Some(ctx_ptr as usize);
    handle as jlong
}

#[no_mangle]
pub extern "system" fn Java_org_saturn_core_SaturnClient_startNative(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
    tun_fd: jint,
) -> jboolean {
    if handle == 0 {
        return 0;
    }
    if saturn_client_start_tun_fd(handle as *mut SaturnHandle, tun_fd) == 0 {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_org_saturn_core_SaturnClient_stopNative(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    if handle != 0 {
        saturn_client_stop(handle as *mut SaturnHandle);
    }
}

#[no_mangle]
pub extern "system" fn Java_org_saturn_core_SaturnClient_notifyNetworkChangeNative(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
    available: jboolean,
) {
    if handle != 0 {
        saturn_client_notify_network_change(handle as *mut SaturnHandle, available != 0);
    }
}

#[no_mangle]
pub extern "system" fn Java_org_saturn_core_SaturnClient_getStatsNative(
    env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jlongArray {
    let mut stats = SaturnStats::default();
    if handle != 0 {
        saturn_client_get_stats(handle as *mut SaturnHandle, &mut stats);
    }
    let arr = env.new_long_array(6).unwrap();
    let vals = [
        stats.bytes_up as i64,
        stats.bytes_down as i64,
        stats.active_streams as i64,
        stats.rtt_ms as i64,
        stats.state as i64,
        stats.transport as i64,
    ];
    let _ = env.set_long_array_region(&arr, 0, &vals);
    arr.into_raw()
}

#[no_mangle]
pub extern "system" fn Java_org_saturn_core_SaturnClient_destroyNative(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    if handle != 0 {
        saturn_client_destroy(handle as *mut SaturnHandle);
        if let Some(ctx_addr) = ACTIVE_CTX.lock().unwrap().take() {
            unsafe { drop(Box::from_raw(ctx_addr as *mut JniCtx)) };
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_org_saturn_core_SaturnClient_excludeCidrJson(
    mut env: JNIEnv,
    _class: JClass,
    included_json: JString,
    excluded_json: JString,
) -> jstring {
    let inc = env
        .get_string(&included_json)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "[]".into());
    let exc = env
        .get_string(&excluded_json)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "[]".into());
    let c_inc = CString::new(inc).unwrap();
    let c_exc = CString::new(exc).unwrap();
    let out = saturn_exclude_cidrs_json(c_inc.as_ptr(), c_exc.as_ptr());
    let s = if out.is_null() {
        "[]".to_string()
    } else {
        let val = unsafe { CStr::from_ptr(out).to_str().unwrap_or("[]").to_owned() };
        unsafe { saturn_free_string(out) };
        val
    };
    let _ = JObjectArray::default();
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
