# bouncy castle's lightweight tls and crypto run without reflection
# libktcalls binds its jni functions by these names (src/main/rust/src/lib.rs)
-keep class cn.ellerotta.ktcalls.srtp.SrtpNative {
    native <methods>;
}
