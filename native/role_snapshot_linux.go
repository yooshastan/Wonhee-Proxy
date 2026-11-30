//go:build linux || android

package dualwg

import (
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

// roleSocketPair is strictly in-process diagnostics metadata. No serialization,
// exported JNI method, logging, file, networking or descriptor duplication.
// A pair is a point-in-time claim, not protection or packet-delivery evidence.
type roleSocketPair struct {
	generation uint64
	v4, v6 uint64
}

func readRoleCookie(fd, family int) (uint64, bool) {
	if fd < 0 { return 0, false }
	typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || typ != unix.SOCK_DGRAM { return 0, false }
	proto, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if err != nil || proto != unix.IPPROTO_UDP { return 0, false }
	domain, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if err != nil || domain != family { return 0, false }
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	return cookie, err == nil && cookie != 0 && cookie != ^uint64(0)
}

func (b *protectedBind) roleSocketSnapshot(read func(int,int)(uint64,bool)) (roleSocketPair,bool) {
	if b == nil || read == nil { return roleSocketPair{}, false }
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.ready || b.observationGeneration == 0 || b.observationGeneration == ^uint64(0) {
		return roleSocketPair{},false
	}
	peek, ok := b.inner.(conn.PeekLookAtSocketFd)
	if !ok { return roleSocketPair{},false }
	v4,e4 := peek.PeekLookAtSocketFd4()
	v6,e6 := peek.PeekLookAtSocketFd6()
	if e4!=nil || e6!=nil || v4<0 || v6<0 || v4==v6 { return roleSocketPair{},false }
	a,ok4 := read(v4,unix.AF_INET)
	c,ok6 := read(v6,unix.AF_INET6)
	if !ok4 || !ok6 || a==0 || c==0 || a==c || a==^uint64(0) || c==^uint64(0) {
		return roleSocketPair{},false
	}
	return roleSocketPair{generation:b.observationGeneration,v4:a,v6:c},true
}

// sessionRoleSnapshot takes the existing session->bind lock order. No caller
// is wired up in this batch. Future callers must scope to real routing
// sessions (not smoke/probe/handshake sessions) and authenticated opt-in.
func (s *Session) sessionRoleSnapshot() (roleSocketPair,bool) {
	if s==nil { return roleSocketPair{},false }
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.started || !s.configured || !s.protected || s.configurationFailed || s.bind==nil {
		return roleSocketPair{},false
	}
	return s.bind.roleSocketSnapshot(readRoleCookie)
}
