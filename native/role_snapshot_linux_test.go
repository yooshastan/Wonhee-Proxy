//go:build linux || android

package dualwg

import (
	"testing"
	"golang.org/x/sys/unix"
)

func TestRoleSnapshotLifecycle(t *testing.T) {
	f:=&fakeProtectedBind{}
	b:=newProtectedBind(f,&fakeProtector{})
	reader:=func(fd,family int)(uint64,bool){
		if fd==10 && family==unix.AF_INET {return 100,true}
		if fd==11 && family==unix.AF_INET6 {return 200,true}
		return 0,false
	}
	if _,ok:=b.roleSocketSnapshot(reader);ok{t.Fatal("closed bind accepted")}
	if _,_,err:=b.Open(0);err!=nil{t.Fatal(err)}
	a,ok:=b.roleSocketSnapshot(reader)
	if !ok || a.generation!=1 || a.v4!=100 || a.v6!=200 {t.Fatal("first pair unavailable")}
	if _,ok=b.roleSocketSnapshot(func(int,int)(uint64,bool){return 1,true});ok{t.Fatal("duplicate cookie accepted")}
	if _,ok=b.roleSocketSnapshot(func(int,int)(uint64,bool){return 0,false});ok{t.Fatal("unavailable cookie accepted")}
	if _,ok=b.roleSocketSnapshot(func(int,int)(uint64,bool){return ^uint64(0),true});ok{t.Fatal("invalid cookie accepted")}
	if err:=b.Close();err!=nil{t.Fatal(err)}
	if _,ok=b.roleSocketSnapshot(reader);ok{t.Fatal("closed pair accepted")}
	if _,_,err:=b.Open(0);err!=nil{t.Fatal(err)}
	c,ok:=b.roleSocketSnapshot(reader)
	if !ok || c.generation==a.generation {t.Fatal("reopen not invalidated")}
	b.mu.Lock();b.observationGeneration=^uint64(0);b.mu.Unlock()
	if _,ok=b.roleSocketSnapshot(reader);ok{t.Fatal("exhausted generation accepted")}
	_ = b.Close()
}

func TestRoleCookieLocalSocketShape(t *testing.T) {
	v4,e:=unix.Socket(unix.AF_INET,unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,unix.IPPROTO_UDP)
	if e!=nil{t.Fatal(e)}
	defer unix.Close(v4)
	v6,e:=unix.Socket(unix.AF_INET6,unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,unix.IPPROTO_UDP)
	if e!=nil{t.Fatal(e)}
	defer unix.Close(v6)
	tcp,e:=unix.Socket(unix.AF_INET,unix.SOCK_STREAM|unix.SOCK_CLOEXEC,unix.IPPROTO_TCP)
	if e!=nil{t.Fatal(e)}
	defer unix.Close(tcp)
	a,ok:=readRoleCookie(v4,unix.AF_INET)
	b,ok2:=readRoleCookie(v6,unix.AF_INET6)
	if !ok || !ok2 || a==b{t.Fatal("local cookie unavailable")}
	if c,ok:=readRoleCookie(v4,unix.AF_INET);!ok||c!=a{t.Fatal("cookie unstable")}
	if _,ok:=readRoleCookie(v4,unix.AF_INET6);ok{t.Fatal("wrong family accepted")}
	if _,ok:=readRoleCookie(tcp,unix.AF_INET);ok{t.Fatal("TCP accepted")}
	if _,ok:=readRoleCookie(-1,unix.AF_INET);ok{t.Fatal("invalid fd accepted")}
}
