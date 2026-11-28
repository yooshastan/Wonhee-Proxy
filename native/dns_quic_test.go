package dualwg

import (
 "context"
 "crypto/x509"
 "net"
 "testing"
 "syscall"
 "fmt"
)
func TestDNSProviderMatrix(t *testing.T){
 for p:=0;p<4;p++{for m:=1;m<=2;m++{
  _,err:=DNSProvider(p,m);want:=m==1&&(p==1||p==2)||m==2&&(p==0||p==1||p==2)
  if (err==nil)!=want{t.Fatalf("provider %d mode %d",p,m)}
 }}
}
type noNetwork struct{net.PacketConn;writes int}
func (p *noNetwork) WriteTo(b []byte,a net.Addr)(int,error){p.writes++;return len(b),nil}
func TestQuicBounds(t *testing.T){
 p:=&noNetwork{}
 if _,err:=(boundedPacketConn{p}).WriteTo(make([]byte,1253),nil);err==nil||p.writes!=0{t.Fatal("oversize datagram transmitted")}
 if _,err:=(boundedPacketConn{p}).WriteTo(make([]byte,1200),nil);err!=nil||p.writes!=1{t.Fatal("valid size refused")}
 if _,err:=ExchangeQuicDNS(context.Background(),p,DnsEndpoint{},x509.NewCertPool(),make([]byte,16));err==nil{t.Fatal("invalid query accepted")}
}

func TestDNSAlternateAddressMatrix(t *testing.T){
 for _,v:=range []struct{p,m int;ip string}{{1,1,"149.112.112.112"},{2,1,"94.140.15.15"},{0,2,"1.0.0.1"},{1,2,"149.112.112.112"},{2,2,"94.140.15.15"}}{
  a,e:=DNSProviderAddress(v.p,v.m,1);b,f:=DNSProvider(v.p,v.m)
  if e!=nil||f!=nil||a.IP!=v.ip||a.IP==b.IP||a.Host!=b.Host||a.Port!=b.Port||a.Mode!=b.Mode{t.Fatalf("alternate mismatch %v %v",a,e)}
 }
 if _,e:=DNSProviderAddress(1,1,2);e==nil{t.Fatal("arbitrary address index admitted")}
}

func TestRedactedDnsSocketFailure(t *testing.T){
 for _,v:=range []struct{err error;code int}{{syscall.EPERM,-12},{syscall.EACCES,-12},{syscall.ENETUNREACH,-13},{syscall.EHOSTUNREACH,-13},{syscall.ECONNREFUSED,-14},{syscall.EMSGSIZE,-15},{syscall.EADDRNOTAVAIL,-16},{fmt.Errorf("unknown"),0}}{
  if got:=dnsSocketErrorCode(fmt.Errorf("wrapped: %w",v.err));got!=v.code{t.Fatalf("error class: got %d want %d",got,v.code)}
 }
 p:=&dnsObservedConn{}
 p.record(0,syscall.EPERM,true);p.record(0,syscall.ECONNREFUSED,false)
 if p.failureCode()!=-12||p.snapshot()[6]!=1||p.snapshot()[7]!=1{t.Fatal("write error evidence lost")}
 p.clearFailures();if p.failureCode()!=0||p.snapshot()[6]!=1{t.Fatal("exchange reset changed cumulative metrics")}
 p.record(0,syscall.ENETUNREACH,false);if p.failureCode()!=-13{t.Fatal("read failure not captured")}
}
