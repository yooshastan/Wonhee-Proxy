package dualwg

import (
 "encoding/binary"
 "errors"
 "net"
 "net/netip"
 "sync"
 "time"
 "golang.zx2c4.com/wireguard/tun"
 "golang.zx2c4.com/wireguard/tun/netstack"
)

// LanTCPPool shares a virtual TCP listener only among exact, independently
// admitted tuples targeting the same endpoint in the same approval session.
// It has no physical dialer. All upstream sockets are preconnected by Android.
type lanEndpointKey struct{session uint64;ip uint32;port uint16}
type LanTCPPool struct{
 mu sync.Mutex
 groups map[lanEndpointKey]*lanSharedEndpoint
}
type lanSharedEndpoint struct{
 pool *LanTCPPool
 key lanEndpointKey
 dev tun.Device
 listener net.Listener
 mu sync.Mutex
 flows map[uint16]*LanFlow
 // Never reassign a local port in a living stack: a delayed accept or packet
 // from the former TCP incarnation must not reach a new upstream socket.
 used [1024]uint64
 wg sync.WaitGroup
}
func(p *LanTCPPool) NewFlow(session uint64,conn net.Conn,ip uint32,lp,rp uint16,proto byte)(*LanFlow,error){
 if session==0{return nil,errors.New("LAN session missing")}
 if proto!=6{return NewLanFlow(conn,ip,lp,rp,proto)}
 if conn==nil||!lanPrivate(ip)||ip==0x0afd0001||lp==0||!lanPort(rp){return nil,errors.New("LAN tuple refused")}
 key:=lanEndpointKey{session,ip,rp}
 p.mu.Lock();defer p.mu.Unlock()
 if p.groups==nil{p.groups=make(map[lanEndpointKey]*lanSharedEndpoint)}
 g:=p.groups[key]
 if g==nil{
  addr:=netip.AddrFrom4([4]byte{byte(ip>>24),byte(ip>>16),byte(ip>>8),byte(ip)})
  dev,n,e:=netstack.CreateNetTUN([]netip.Addr{addr},nil,1280);if e!=nil{return nil,e}
  listener,e:=n.ListenTCP(&net.TCPAddr{IP:net.IP(addr.AsSlice()),Port:int(rp)});if e!=nil{dev.Close();return nil,e}
  g=&lanSharedEndpoint{pool:p,key:key,dev:dev,listener:listener,flows:make(map[uint16]*LanFlow)}
  p.groups[key]=g
  g.wg.Add(2);go g.read();go g.accept()
 }
 g.mu.Lock()
 if g.flows[lp]!=nil{g.mu.Unlock();return nil,errors.New("duplicate LAN tuple")}
 mask:=uint64(1)<<(lp%64)
 if g.used[lp/64]&mask!=0{
  g.mu.Unlock()
  // A recycled port gets an isolated in-memory stack, never a different
  // physical route or a shared endpoint with an ambiguous old incarnation.
  return NewLanFlow(conn,ip,lp,rp,proto)
 }
 g.used[lp/64]|=mask
 f:=&LanFlow{conn:conn,ip:ip,lp:lp,rp:rp,proto:proto,dev:g.dev,shared:g,packets:make(chan []byte,128),writes:make(chan []byte,32),done:make(chan struct{}),created:time.Now()}
 g.flows[lp]=f
 g.mu.Unlock()
 return f,nil
}
func(g *lanSharedEndpoint) read(){
 defer g.wg.Done()
 buf:=make([]byte,1280);sizes:=make([]int,1)
 for{
  n,e:=g.dev.Read([][]byte{buf},sizes,0);if e!=nil{return}
  if n!=1||sizes[0]<40||sizes[0]>len(buf){continue}
  p:=buf[:sizes[0]]
  port:=binary.BigEndian.Uint16(p[22:24])
  g.mu.Lock();f:=g.flows[port];g.mu.Unlock()
  if f!=nil&&f.matches(p,true){f.emit(append([]byte(nil),p...))}
 }
}
func(g *lanSharedEndpoint) accept(){
 defer g.wg.Done()
 for{
  c,e:=g.listener.Accept();if e!=nil{return}
  remote,ok:=c.RemoteAddr().(*net.TCPAddr)
  local,lok:=c.LocalAddr().(*net.TCPAddr)
  if !ok||!lok||!remote.IP.Equal(net.IPv4(10,253,0,1))||remote.Port<1||remote.Port>65535||local.Port!=int(g.key.port)||!local.IP.Equal(net.IPv4(byte(g.key.ip>>24),byte(g.key.ip>>16),byte(g.key.ip>>8),byte(g.key.ip))){c.Close();continue}
  g.mu.Lock()
  f:=g.flows[uint16(remote.Port)]
  if f==nil||!f.accepted.CompareAndSwap(false,true){g.mu.Unlock();c.Close();continue}
  // remove() and Add are serialized by the group lock. Close waits only
  // after removal, so a late accept cannot start another copy worker.
  f.wg.Add(1)
  g.mu.Unlock()
  go func(){defer f.wg.Done();f.serveTCPConn(c)}()
 }
}
func(p *LanTCPPool) remove(f *LanFlow){
 g:=f.shared
 p.mu.Lock()
 g.mu.Lock()
 if g.flows[f.lp]==f{delete(g.flows,f.lp)}
 empty:=len(g.flows)==0
 g.mu.Unlock()
 if empty&&p.groups[g.key]==g{delete(p.groups,g.key)}
 p.mu.Unlock()
 if empty{g.listener.Close();g.dev.Close();g.wg.Wait()}
}
