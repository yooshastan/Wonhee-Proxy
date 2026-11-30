//go:build linux || android

package dualwg

import (
    "testing"
    "golang.org/x/sys/unix"
)

type descriptorBind struct {
    fakeProtectedBind
    a,b int
}
func (f *descriptorBind) PeekLookAtSocketFd4()(int,error){return f.a,nil}
func (f *descriptorBind) PeekLookAtSocketFd6()(int,error){return f.b,nil}

func TestRoleDescriptorDuplicates(t *testing.T) {
    a,e:=unix.Socket(unix.AF_INET,unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,unix.IPPROTO_UDP)
    if e!=nil{t.Fatal(e)}
    defer unix.Close(a)
    b,e:=unix.Socket(unix.AF_INET6,unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,unix.IPPROTO_UDP)
    if e!=nil{t.Fatal(e)}
    defer unix.Close(b)
    bind:=newProtectedBind(&descriptorBind{a:a,b:b},&fakeProtector{})
    if p,ok:=bind.duplicateRoleDescriptors();ok||p!=nil{t.Fatal("unready bind")}
    bind.ready=true;bind.observationGeneration=1
    p,ok:=bind.duplicateRoleDescriptors()
    if !ok{t.Fatal("duplicate failed")}
    defer p.close()
    copies:=p.fds
    for i,fd:=range copies{
        original:=[2]int{a,b}[i]
        if fd==original{t.Fatal("not duplicated")}
        flags,e:=unix.FcntlInt(uintptr(fd),unix.F_GETFD,0)
        if e!=nil||flags&unix.FD_CLOEXEC==0{t.Fatal("missing CLOEXEC")}
    }
    p.close();p.close()
    for _,fd:=range copies{if _,e:=unix.FcntlInt(uintptr(fd),unix.F_GETFD,0);e!=unix.EBADF{t.Fatal("copy not closed")}}
    for _,fd:=range []int{a,b}{if _,e:=unix.FcntlInt(uintptr(fd),unix.F_GETFD,0);e!=nil{t.Fatal("original closed")}}
    bind.ready=false
    if p,ok:=bind.duplicateRoleDescriptors();ok||p!=nil{t.Fatal("stale bind")}
}
