package dualwg

import (
 "encoding/binary"
 "errors"
 "io"
 "net"
 "net/netip"
 "sync"
 "sync/atomic"
 "time"
 "golang.zx2c4.com/wireguard/tun"
 "golang.zx2c4.com/wireguard/tun/netstack"
)

// LanFlow owns a previously connected, physically bound socket supplied by
// Android. It never dials, resolves names, or chooses an upstream destination.
// Every flow is scoped to one captured IPv4 tuple; TCP may share an
// in-memory stack with other independently admitted tuples at its endpoint.
type LanFlow struct{
 conn net.Conn
 ip uint32
 lp,rp uint16
 proto byte
 dev tun.Device
 shared *lanSharedEndpoint
 listener net.Listener
 packets chan []byte
 writes chan []byte
 done chan struct{}
 once sync.Once
 mu sync.Mutex
 client net.Conn
 feedMu sync.Mutex
 wg sync.WaitGroup
 created time.Time
 accepted atomic.Bool
 finishedAt atomic.Int64
 streamError atomic.Bool
 queueDrops atomic.Uint64
}
func lanPrivate(ip uint32)bool{return ip>>24==10||ip&0xfff00000==0xac100000||ip&0xffff0000==0xc0a80000}
func lanPort(p uint16)bool{return p!=0&&p!=53&&p!=853&&p!=5353&&p!=1900}
func NewLanFlow(conn net.Conn,ip uint32,lp,rp uint16,proto byte)(*LanFlow,error){
 if conn==nil||!lanPrivate(ip)||ip==0x0afd0001||lp==0||!lanPort(rp)||(proto!=6&&proto!=17){return nil,errors.New("LAN tuple refused")}
 f:=&LanFlow{conn:conn,ip:ip,lp:lp,rp:rp,proto:proto,packets:make(chan []byte,128),writes:make(chan []byte,32),done:make(chan struct{}),created:time.Now()}
 if proto==6{
  addr:=netip.AddrFrom4([4]byte{byte(ip>>24),byte(ip>>16),byte(ip>>8),byte(ip)})
  dev,n,err:=netstack.CreateNetTUN([]netip.Addr{addr},nil,1280);if err!=nil{return nil,err}
  listener,err:=n.ListenTCP(&net.TCPAddr{IP:net.IP(addr.AsSlice()),Port:int(rp)});if err!=nil{dev.Close();return nil,err}
  f.dev=dev;f.listener=listener
  f.wg.Add(2);go f.readTCP();go f.serveTCP()
 }else{
  f.wg.Add(2);go f.readUDP();go f.writeUDP()
 }
 return f,nil
}
func(f *LanFlow) matches(p []byte,reply bool)bool{
 if len(p)<28||len(p)>1280||p[0]!=0x45||p[9]!=f.proto||int(binary.BigEndian.Uint16(p[2:4]))!=len(p)||binary.BigEndian.Uint16(p[6:8])&0xbfff!=0{return false}
 if f.proto==6{if len(p)<40||p[32]>>4<5||20+int(p[32]>>4)*4>len(p){return false}}else if int(binary.BigEndian.Uint16(p[24:26]))!=len(p)-20{return false}
 src,dst:=binary.BigEndian.Uint32(p[12:16]),binary.BigEndian.Uint32(p[16:20])
 sp,dp:=binary.BigEndian.Uint16(p[20:22]),binary.BigEndian.Uint16(p[22:24])
 if reply{src,dst=dst,src;sp,dp=dp,sp}
 return src==0x0afd0001&&dst==f.ip&&sp==f.lp&&dp==f.rp
}
func(f *LanFlow) Feed(p []byte)bool{
 if !f.matches(p,false){return false}
 f.feedMu.Lock();defer f.feedMu.Unlock()
 select{case <-f.done:return false;default:}
 if f.proto==6{n,e:=f.dev.Write([][]byte{p},0);return e==nil&&n==1}
 payload:=append([]byte(nil),p[28:]...)
 select{case <-f.done:return false;case f.writes<-payload:return true;default:return false}
}
func(f *LanFlow) emit(p []byte){
 if !f.matches(p,true){return}
 select{case <-f.done:return;default:}
 select{case f.packets<-p:default:f.queueDrops.Add(1)}
}
func(f *LanFlow) Poll()[]byte{
 select{case <-f.done:return nil;default:}
 select{case b:=<-f.packets:return b;default:return nil}
}
// Drain up to eight complete packets, encoded as big-endian uint16 length
// followed by bytes. The fixed buffer always accommodates eight max packets.
func(f *LanFlow) DrainPackets(out []byte)int{
 if len(out)<8*(1280+2){return -1}
 offset:=0
 for i:=0;i<8;i++{
  p:=f.Poll();if len(p)==0{break}
  if len(p)>1280||len(p)<28{return -1}
  binary.BigEndian.PutUint16(out[offset:offset+2],uint16(len(p)))
  copy(out[offset+2:],p);offset+=2+len(p)
 }
 return offset
}
// Reclaim only after the TCP stream has ended and queued FIN/data has had
// time to drain, or the virtual client never completed its handshake.
// The caller owns Close and removes the exact tuple; no live flow eviction.
func(f *LanFlow) markFinished(){f.finishedAt.CompareAndSwap(0,int64(time.Since(f.created))+1)}
func(f *LanFlow) ReclaimReason()int{
 if f.proto==6&&!f.accepted.Load()&&time.Since(f.created)>=15*time.Second{return 3}
 end:=f.finishedAt.Load()
 if end>0&&len(f.packets)==0&&time.Since(f.created)-time.Duration(end-1)>=3*time.Second{
  if f.streamError.Load(){return 4};return 2
 }
 return 0
}
func(f *LanFlow) Reclaimable()bool{return f.ReclaimReason()!=0}
func(f *LanFlow) TakeQueueDrops()uint64{return f.queueDrops.Swap(0)}
func(f *LanFlow) readTCP(){
 defer f.wg.Done()
 buf:=make([]byte,1280);sizes:=make([]int,1)
 for{n,e:=f.dev.Read([][]byte{buf},sizes,0);if e!=nil{return}
  if n==1&&sizes[0]>0&&sizes[0]<=len(buf){f.emit(append([]byte(nil),buf[:sizes[0]]...))}
 }
}
func halfClose(c net.Conn)error{if w,ok:=c.(interface{CloseWrite()error});ok{return w.CloseWrite()};return c.Close()}
func(f *LanFlow) serveTCP(){
 defer f.wg.Done()
 defer f.markFinished()
 c,e:=f.listener.Accept();if e!=nil{f.streamError.Store(true);return}
 _=f.listener.Close()
 f.serveTCPConn(c)
}
func(f *LanFlow) serveTCPConn(c net.Conn){
 defer f.markFinished()
 f.accepted.Store(true)
 defer c.Close()
 f.mu.Lock()
 select{case <-f.done:f.mu.Unlock();return;default:}
 f.client=c;f.mu.Unlock()
 // Only one virtual client and one preconnected upstream per tuple.
 _=c.SetDeadline(time.Now().Add(5*time.Minute));_=f.conn.SetDeadline(time.Now().Add(5*time.Minute))
 finished:=make(chan struct{})
 abort:=func(){f.streamError.Store(true);_=f.conn.Close();_=c.Close()}
 go func(){defer close(finished);if _,err:=io.Copy(f.conn,c);err!=nil{abort();return};if err:=halfClose(f.conn);err!=nil{abort()}}()
 if _,err:=io.Copy(c,f.conn);err!=nil{abort()}else if err:=halfClose(c);err!=nil{abort()}
 <-finished
 _=f.conn.Close()
}
func(f *LanFlow) readUDP(){
 defer f.wg.Done()
 defer f.markFinished()
 buf:=make([]byte,1253)
 for{
  n,e:=f.conn.Read(buf);if e!=nil{f.streamError.Store(true);return};if n>1252{continue}
  b:=make([]byte,28+n);b[0]=0x45;b[8]=64;b[9]=17
  binary.BigEndian.PutUint16(b[2:4],uint16(len(b)))
  binary.BigEndian.PutUint32(b[12:16],f.ip);binary.BigEndian.PutUint32(b[16:20],0x0afd0001)
  binary.BigEndian.PutUint16(b[20:22],f.rp);binary.BigEndian.PutUint16(b[22:24],f.lp);binary.BigEndian.PutUint16(b[24:26],uint16(8+n))
  copy(b[28:],buf[:n])
  var sum uint32;for i:=0;i<20;i+=2{sum+=uint32(binary.BigEndian.Uint16(b[i:i+2]))};for sum>>16!=0{sum=(sum&65535)+(sum>>16)}
  binary.BigEndian.PutUint16(b[10:12],uint16(^sum))
  f.emit(b)
 }
}
func(f *LanFlow) writeUDP(){
 defer f.wg.Done()
 defer f.markFinished()
 for{select{case <-f.done:return;case b:=<-f.writes:
  _=f.conn.SetWriteDeadline(time.Now().Add(2*time.Second));if n,e:=f.conn.Write(b);e!=nil||n!=len(b){f.streamError.Store(true);return}
 }}
}
func(f *LanFlow) Close(){
 f.once.Do(func(){
  close(f.done);_=f.conn.Close()
  if f.listener!=nil{_=f.listener.Close()}
  f.mu.Lock();if f.client!=nil{_=f.client.Close()};f.mu.Unlock()
  f.feedMu.Lock();if f.shared!=nil{f.shared.pool.remove(f)}else if f.dev!=nil{_=f.dev.Close()};f.feedMu.Unlock()
  f.wg.Wait()
 })
}
