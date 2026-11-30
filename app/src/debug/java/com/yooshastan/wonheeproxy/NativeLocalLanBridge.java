package com.yooshastan.wonheeproxy;
final class NativeLocalLanBridge {
    private NativeLocalLanBridge(){}
    static native long create(long session,int fd,int destination,int localPort,int remotePort,int protocol);
    static native void close(long handle);
    static native int feed(long handle,byte[] packet);
    static native int poll(long handle,byte[] output);
}
