//go:build linux || android

package dualwg

import (
    "testing"
    "golang.org/x/sys/unix"
)
func TestCollectRoleDescriptors(t *testing.T) {
    var sessions [3]*Session
    for i:=range sessions {
        a,e:=unix.Socket(unix.AF_INET,unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,unix.IPPROTO_UDP)
        if e!=nil {t.Fatal(e)};defer unix.Close(a)
        b,e:=unix.Socket(unix.AF_INET6,unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,unix.IPPROTO_UDP)
        if e!=nil {t.Fatal(e)};defer unix.Close(b)
        bind:=newProtectedBind(&descriptorBind{a:a,b:b},&fakeProtector{})
        bind.ready=true;bind.observationGeneration=1
        sessions[i]=&Session{started:true,configured:true,protected:true,bind:bind}
    }
    for mask:=1;mask<8;mask++{
        var active [3]*Session;var want uint8
        for i,s:=range sessions {if mask&(1<<i)!=0{active[i]=s;want|=3<<uint(2*i)}}
        batch,ok:=collectRoleDescriptors(active)
        if !ok||batch.mask!=want{t.Fatal("role collection failed")}
        copies:=[]int{}
        for _,p:=range batch.pairs{if p!=nil{copies=append(copies,p.fds[:]...)}}
        batch.close();batch.close()
        for _,fd:=range copies{if _,e:=unix.FcntlInt(uintptr(fd),unix.F_GETFD,0);e!=unix.EBADF{t.Fatal("copy leaked")}}
    }
    if b,ok:=collectRoleDescriptors([3]*Session{sessions[0],sessions[0],nil});ok||b!=nil{t.Fatal("duplicate session")}
    sessions[2].closed=true
    if b,ok:=collectRoleDescriptors(sessions);ok||b!=nil{t.Fatal("closed session")}
    if b,ok:=collectRoleDescriptors([3]*Session{});ok||b!=nil{t.Fatal("empty snapshot")}
}
