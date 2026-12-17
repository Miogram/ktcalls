//! ktcalls' native side: srtp (`srtp`), reached through the static natives of `cn.ellerotta.ktcalls.srtp.SrtpNative`.
//! one jni call per packet: the packet is copied into the context's buffer, protected or opened there in place, and
//! comes back as a new array of its exact length

mod srtp;

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jint, jlong};
use jni::{Env, EnvUnowned};
use srtp::{Context, SessionKeys};

type Result<T, E = jni::errors::Error> = std::result::Result<T, E>;

fn signed_mut(bytes: &mut [u8]) -> &mut [i8] {
    unsafe { std::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast(), bytes.len()) }
}

/// [op] over [packet] in the context of [handle]; null when it refuses the packet
fn packet_call<'local>(
    env: &mut EnvUnowned<'local>,
    handle: jlong,
    packet: JByteArray<'local>,
    op: fn(&mut Context, usize) -> Option<&[u8]>,
) -> JByteArray<'local> {
    env.with_env(|env: &mut Env<'local>| -> Result<_> {
        // SAFETY: the handle is a live context of `create`: the kotlin side calls under its lock and never after destroy
        let context = unsafe { &mut *(handle as *mut Context) };
        let n = packet.len(env)?;
        packet.get_region(env, 0, signed_mut(context.buffer(n)))?;
        match op(context, n) {
            Some(out) => env.byte_array_from_slice(out),
            None => Ok(JByteArray::default()),
        }
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// the session key of [label] (rfc 3711 4.3.3), [length] bytes; null when the master key is not 16 bytes or the salt over 16
#[unsafe(export_name = "Java_cn_ellerotta_ktcalls_srtp_SrtpNative_derive")]
extern "system" fn derive<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    master_key: JByteArray<'local>,
    master_salt: JByteArray<'local>,
    label: jint,
    length: jint,
) -> JByteArray<'local> {
    env.with_env(|env: &mut Env<'local>| -> Result<_> {
        let key = env.convert_byte_array(&master_key)?;
        let salt = env.convert_byte_array(&master_salt)?;
        let mut out = vec![0u8; length.max(0) as usize];
        match srtp::derive(&key, &salt, label as u8, &mut out) {
            Some(()) => env.byte_array_from_slice(&out),
            None => Ok(JByteArray::default()),
        }
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// a context from the session keys of rtp and rtcp, freed by destroy; 0 when a key has the wrong length
#[unsafe(export_name = "Java_cn_ellerotta_ktcalls_srtp_SrtpNative_create")]
#[allow(clippy::too_many_arguments)]
extern "system" fn create<'local>(
    mut env: EnvUnowned<'local>,
    _: JClass<'local>,
    gcm: jboolean,
    rtp_key: JByteArray<'local>,
    rtp_salt: JByteArray<'local>,
    rtp_auth: JByteArray<'local>,
    rtcp_key: JByteArray<'local>,
    rtcp_salt: JByteArray<'local>,
    rtcp_auth: JByteArray<'local>,
) -> jlong {
    env.with_env(|env: &mut Env<'local>| -> Result<_> {
        let bytes = |array: &JByteArray| env.convert_byte_array(array);
        let (rk, rs, ra) = (bytes(&rtp_key)?, bytes(&rtp_salt)?, bytes(&rtp_auth)?);
        let (ck, cs, ca) = (bytes(&rtcp_key)?, bytes(&rtcp_salt)?, bytes(&rtcp_auth)?);
        let rtp = SessionKeys { encryption: &rk, salt: &rs, auth: &ra };
        let rtcp = SessionKeys { encryption: &ck, salt: &cs, auth: &ca };
        Ok(Context::new(gcm, &rtp, &rtcp).map_or(0, |context| Box::into_raw(Box::new(context)) as jlong))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(export_name = "Java_cn_ellerotta_ktcalls_srtp_SrtpNative_destroy")]
extern "system" fn destroy(_: EnvUnowned, _: JClass, handle: jlong) {
    if handle != 0 {
        // SAFETY: a context of `create`, destroyed once by the kotlin side's close
        unsafe { drop(Box::from_raw(handle as *mut Context)) }
    }
}

#[unsafe(export_name = "Java_cn_ellerotta_ktcalls_srtp_SrtpNative_protectRtp")]
extern "system" fn protect_rtp<'local>(mut env: EnvUnowned<'local>, _: JClass<'local>, handle: jlong, packet: JByteArray<'local>) -> JByteArray<'local> {
    packet_call(&mut env, handle, packet, Context::protect_rtp)
}

#[unsafe(export_name = "Java_cn_ellerotta_ktcalls_srtp_SrtpNative_unprotectRtp")]
extern "system" fn unprotect_rtp<'local>(mut env: EnvUnowned<'local>, _: JClass<'local>, handle: jlong, packet: JByteArray<'local>) -> JByteArray<'local> {
    packet_call(&mut env, handle, packet, Context::unprotect_rtp)
}

#[unsafe(export_name = "Java_cn_ellerotta_ktcalls_srtp_SrtpNative_protectRtcp")]
extern "system" fn protect_rtcp<'local>(mut env: EnvUnowned<'local>, _: JClass<'local>, handle: jlong, packet: JByteArray<'local>) -> JByteArray<'local> {
    packet_call(&mut env, handle, packet, Context::protect_rtcp)
}

#[unsafe(export_name = "Java_cn_ellerotta_ktcalls_srtp_SrtpNative_unprotectRtcp")]
extern "system" fn unprotect_rtcp<'local>(mut env: EnvUnowned<'local>, _: JClass<'local>, handle: jlong, packet: JByteArray<'local>) -> JByteArray<'local> {
    packet_call(&mut env, handle, packet, Context::unprotect_rtcp)
}
