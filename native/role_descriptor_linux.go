//go:build linux || android

package dualwg

import (
    "golang.org/x/sys/unix"
    "golang.zx2c4.com/wireguard/conn"
)

// roleDescriptorPair owns short-lived diagnostic duplicates only. No transport,
// no socket mutation, no exposure to JNI or packet paths in this increment.
type roleDescriptorPair struct {
    generation uint64
    fds [2]int
}
func (p *roleDescriptorPair) close() {
    for i,fd:=range p.fds {
        if fd>=0 { _=unix.Close(fd); p.fds[i]=-1 }
    }
}
// Caller holds session lock; bind read lock protects original FD lifetime.
func (b *protectedBind) duplicateRoleDescriptors() (*roleDescriptorPair,bool) {
    if b==nil {return nil,false}
    b.mu.RLock()
    defer b.mu.RUnlock()
    if !b.ready || b.observationGeneration==0 || b.observationGeneration==^uint64(0) {return nil,false}
    peek,ok:=b.inner.(conn.PeekLookAtSocketFd)
    if !ok {return nil,false}
    v4,e4:=peek.PeekLookAtSocketFd4()
    v6,e6:=peek.PeekLookAtSocketFd6()
    if e4!=nil || e6!=nil || v4<0 || v6<0 || v4==v6 {return nil,false}
    c4,ok4:=readRoleCookie(v4,unix.AF_INET)
    c6,ok6:=readRoleCookie(v6,unix.AF_INET6)
    if !ok4 || !ok6 || c4==c6 {return nil,false}
    p:=&roleDescriptorPair{generation:b.observationGeneration,fds:[2]int{-1,-1}}
    for i,fd:=range [2]int{v4,v6} {
        dup,err:=unix.FcntlInt(uintptr(fd),unix.F_DUPFD_CLOEXEC,0)
        if err!=nil {p.close();return nil,false}
        p.fds[i]=dup
        family:=unix.AF_INET
        want:=c4
        if i==1 {family=unix.AF_INET6;want=c6}
        got,ok:=readRoleCookie(dup,family)
        if !ok || got!=want {p.close();return nil,false}
    }
    return p,true
}
// Internal staging only: do not retain across a route generation or invoke IPC
// while session/bind locks are held. Caller must close on every path.
func (s *Session) duplicateRoleDescriptors() (*roleDescriptorPair,bool) {
    if s==nil {return nil,false}
    s.mu.Lock()
    defer s.mu.Unlock()
    if s.closed || !s.started || !s.configured || !s.protected || s.configurationFailed || s.bind==nil {return nil,false}
    return s.bind.duplicateRoleDescriptors()
}

// roleDescriptorBatch is an internal all-or-nothing diagnostic capture. The
// slot mask uses A4,A6,B4,B6,Home4,Home6; an absent session leaves both bits off.
// This staging API does not enable any IPC or change the dual-family invariant.
type roleDescriptorBatch struct {
    pairs [3]*roleDescriptorPair
    mask uint8
}
func (b *roleDescriptorBatch) close() {
    for i,p:=range b.pairs {if p!=nil {p.close();b.pairs[i]=nil}}
    b.mask=0
}
func collectRoleDescriptors(sessions [3]*Session) (*roleDescriptorBatch,bool) {
    batch:=&roleDescriptorBatch{}
    cookies:=map[uint64]bool{}
    for i,s:=range sessions {
        if s==nil {continue}
        for j:=0;j<i;j++ {if sessions[j]==s {batch.close();return nil,false}}
        p,ok:=s.duplicateRoleDescriptors()
        if !ok {batch.close();return nil,false}
        batch.pairs[i]=p
        for j,fd:=range p.fds {
            family:=unix.AF_INET;if j==1 {family=unix.AF_INET6}
            cookie,ok:=readRoleCookie(fd,family)
            if !ok||cookies[cookie] {batch.close();return nil,false}
            cookies[cookie]=true
        }
        batch.mask|=3<<uint(2*i)
    }
    if batch.mask==0 {return nil,false}
    // Recheck live original bind snapshots. A successful check is only a
    // point-in-time claim; the transport must invalidate on later migration.
    for i,p:=range batch.pairs {
        if p==nil {continue}
        live,ok:=sessions[i].sessionRoleSnapshot()
        a,aok:=readRoleCookie(p.fds[0],unix.AF_INET)
        b,bok:=readRoleCookie(p.fds[1],unix.AF_INET6)
        if !ok||!aok||!bok||live.generation!=p.generation||live.v4!=a||live.v6!=b {
            batch.close();return nil,false
        }
    }
    return batch,true
}
