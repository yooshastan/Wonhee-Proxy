package dualwg
import (
 "context"
 "bytes"
 "fmt"
 "encoding/binary"
 "io"
 "net"
 "net/netip"
 "testing"
 "time"
 "golang.zx2c4.com/wireguard/tun/netstack"
)
func TestLanTCPScopedFlow(t *testing.T){
 a,b:=net.Pipe();defer b.Close()
 client,n,e:=netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.253.0.1")},nil,1280);if e!=nil{t.Fatal(e)};defer client.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 type result struct{c net.Conn;e error};dial:=make(chan result,1)
 go func(){c,e:=n.DialContextTCP(ctx,&net.TCPAddr{IP:net.IP{192,168,50,10},Port:8080});dial<-result{c,e}}()
 first:=make(chan []byte,1)
 go func(){buf:=make([]byte,1280);sizes:=make([]int,1);if count,e:=client.Read([][]byte{buf},sizes,0);e==nil&&count==1{first<-append([]byte(nil),buf[:sizes[0]]...)}}()
 var syn []byte;select{case syn=<-first:case <-ctx.Done():t.Fatal("no SYN")}
 if len(syn)<40{t.Fatal("short SYN")}
 lp:=binary.BigEndian.Uint16(syn[20:22])
 f,e:=NewLanFlow(a,0xc0a8320a,lp,8080,6);if e!=nil{t.Fatal(e)};defer f.Close()
 wrong:=append([]byte(nil),syn...);wrong[21]^=1
 if f.Feed(wrong){t.Fatal("wrong source port accepted")}
 if !f.Feed(syn){t.Fatal("SYN rejected")}
 done:=make(chan struct{});defer close(done)
 go func(){buf:=make([]byte,1280);sizes:=make([]int,1);for{n,e:=client.Read([][]byte{buf},sizes,0);if e!=nil{return};if n==1{f.Feed(buf[:sizes[0]])}}}()
 go func(){tick:=time.NewTicker(time.Millisecond);defer tick.Stop();for{select{case <-done:return;case <-tick.C:for{p:=f.Poll();if p==nil{break};_,_=client.Write([][]byte{p},0)}}}}()
 payload:=bytes.Repeat([]byte("Wonhee LAN test payload!"),16384)
 go func(){defer b.Close();q:=make([]byte,4);if _,e:=io.ReadFull(b,q);e==nil{_,_=b.Write(q);_,_=b.Write(payload)}}()
 var c net.Conn;select{case x:=<-dial:if x.e!=nil{t.Fatal(x.e)};c=x.c;case <-ctx.Done():t.Fatal("TCP connect timed out")};defer c.Close()
 _=c.SetDeadline(time.Now().Add(15*time.Second))
 if _,e:=c.Write([]byte("LAN!"));e!=nil{t.Fatal(e)}
 reply:=make([]byte,4);if _,e:=io.ReadFull(c,reply);e!=nil||string(reply)!="LAN!"{t.Fatal("TCP relay",e)}
 bulk:=make([]byte,len(payload));start:=time.Now();if _,e:=io.ReadFull(c,bulk);e!=nil||!bytes.Equal(bulk,payload){t.Fatal("TCP sustained relay",e)}
 t.Logf("synthetic LAN transfer %d bytes in %s",len(bulk),time.Since(start))
 _=c.Close()
 until:=time.Now().Add(2*time.Second);for f.finishedAt.Load()==0&&time.Now().Before(until){time.Sleep(time.Millisecond)}
 if f.finishedAt.Load()==0{t.Fatal("completed stream not marked for reclamation")}
}
func TestLanUDPScopedFlow(t *testing.T){
 a,b:=net.Pipe();defer b.Close()
 f,e:=NewLanFlow(a,0xc0a8320a,23456,8080,17);if e!=nil{t.Fatal(e)};defer f.Close()
 q:=make([]byte,31);q[0]=0x45;q[9]=17
 binary.BigEndian.PutUint16(q[2:4],uint16(len(q)));binary.BigEndian.PutUint32(q[12:16],0x0afd0001);binary.BigEndian.PutUint32(q[16:20],0xc0a8320a)
 binary.BigEndian.PutUint16(q[20:22],23456);binary.BigEndian.PutUint16(q[22:24],8080);binary.BigEndian.PutUint16(q[24:26],11);copy(q[28:],"abc")
 wrong:=append([]byte(nil),q...);wrong[19]++
 if f.Feed(wrong){t.Fatal("wrong target accepted")}
 if !f.Feed(q){t.Fatal("valid datagram refused")}
 _=b.SetDeadline(time.Now().Add(time.Second));buf:=make([]byte,3);if _,e:=io.ReadFull(b,buf);e!=nil||string(buf)!="abc"{t.Fatal("outgoing",e)}
 if _,e:=b.Write([]byte("xyz"));e!=nil{t.Fatal(e)}
 until:=time.Now().Add(time.Second);for time.Now().Before(until){if p:=f.Poll();p!=nil{if !f.matches(p,true)||string(p[28:])!="xyz"{t.Fatal("reply mismatch")};return};time.Sleep(time.Millisecond)}
 t.Fatal("no reply")
}

func TestLanCompletedFlowReclaimGate(t *testing.T){
 // Pure lifecycle boundary: never reclaim active flow or pending output.
 f:=&LanFlow{proto:6,created:time.Now().Add(-20*time.Second),packets:make(chan []byte,2)}
 if !f.Reclaimable(){t.Fatal("unaccepted TCP slot retained")}
 f.accepted.Store(true)
 if f.Reclaimable(){t.Fatal("live TCP reclaimed")}
 f.finishedAt.Store(int64(15*time.Second)+1)
 f.packets<-[]byte{1}
 if f.Reclaimable(){t.Fatal("queued output discarded")}
 <-f.packets
 if !f.Reclaimable(){t.Fatal("finished drained flow retained")}
 f.finishedAt.Store(int64(time.Since(f.created))+1)
 if f.Reclaimable(){t.Fatal("FIN grace skipped")}
}

func TestLanConcurrentTCPFlows(t *testing.T){
 var pool LanTCPPool
 const count=24
 const payloadSize=64*1024
 const rounds=3
 dev,network,err:=netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.253.0.1")},nil,1280)
 if err!=nil{t.Fatal(err)}
 defer dev.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
 defer cancel()
 type dialResult struct{c net.Conn;err error}
 results:=make(chan dialResult,count)
 packets:=make(chan []byte,256)
 go func(){
  b:=make([]byte,1280);sizes:=make([]int,1)
  for{n,e:=dev.Read([][]byte{b},sizes,0);if e!=nil{return};if n==1{p:=append([]byte(nil),b[:sizes[0]]...);select{case packets<-p:case <-ctx.Done():return}}}
 }()
 flows:=map[uint16]*LanFlow{}
 peers:=[]net.Conn{}
 defer func(){for _,p:=range peers{p.Close()};for _,f:=range flows{f.Close()}}()
 for i:=0;i<count;i++{go func(){c,e:=network.DialContextTCP(ctx,&net.TCPAddr{IP:net.IP{192,168,50,10},Port:8080});results<-dialResult{c,e}}()}
 tick:=time.NewTicker(time.Millisecond);defer tick.Stop()
 clients:=[]net.Conn{}
 defer func(){for _,c:=range clients{c.Close()}}()
 // Hold all established connections open before allowing any request.
 for len(clients)<count{
  select{
  case <-ctx.Done():t.Fatalf("only %d concurrent TCP connections established",len(clients))
  case p:=<-packets:
   if len(p)<40{continue}
   port:=binary.BigEndian.Uint16(p[20:22])
   f:=flows[port]
   if f==nil{
    if p[33]&0x17!=2||len(flows)>=count{t.Fatal("unexpected tuple")}
    a,b:=net.Pipe();peers=append(peers,b)
    f,err=pool.NewFlow(1,a,0xc0a8320a,port,8080,6);if err!=nil{a.Close();t.Fatal(err)}
    flows[port]=f
    go func(c net.Conn){defer c.Close();buf:=make([]byte,payloadSize);for round:=0;round<rounds;round++{if _,e:=io.ReadFull(c,buf);e!=nil{return};if _,e:=c.Write(buf);e!=nil{return}}}(b)
   }
   if !f.Feed(p){t.Fatal("TCP feed rejected")}
  case <-tick.C:
   for _,f:=range flows{for i:=0;i<8;i++{p:=f.Poll();if p==nil{break};if _,e:=dev.Write([][]byte{p},0);e!=nil{t.Fatal(e)}}}
  case result:=<-results:
   if result.err!=nil{t.Fatal(result.err)};clients=append(clients,result.c)
  }
 }
 if len(flows)!=count{t.Fatal("concurrent tuple count")}
 if len(pool.groups)!=1{t.Fatal("expected one shared stack")}
 for _,f:=range flows{if f.shared==nil{t.Fatal("not sharing TCP stack")}}
 replies:=make(chan error,count)
 for i,c:=range clients{go func(i int,c net.Conn){
  _=c.SetDeadline(time.Now().Add(15*time.Second));q:=bytes.Repeat([]byte{byte(i),0xaa,0x55,byte(i)},payloadSize/4)
  b:=make([]byte,len(q))
  for round:=0;round<rounds;round++{
   q[0]=byte(round)
   if _,e:=c.Write(q);e!=nil{replies<-e;return}
   if _,e:=io.ReadFull(c,b);e!=nil{replies<-e;return}
   if !bytes.Equal(q,b){replies<-fmt.Errorf("cross-flow reply %d",i);return}
  }
  replies<-nil
 }(i,c)}
 start:=time.Now()
 for remaining:=count;remaining>0;{
  select{
  case <-ctx.Done():t.Fatal("concurrent TCP replies timed out")
  case e:=<-replies:if e!=nil{t.Fatal(e)};remaining--
  case p:=<-packets:
   if len(p)>=40{if f:=flows[binary.BigEndian.Uint16(p[20:22])];f!=nil{if !f.Feed(p){t.Fatal("TCP feed rejected")}}}
  case <-tick.C:
   for _,f:=range flows{for i:=0;i<8;i++{p:=f.Poll();if p==nil{break};if _,e:=dev.Write([][]byte{p},0);e!=nil{t.Fatal(e)}}}
  }
 }
 t.Logf("concurrent LAN echo: %d flows, %d bytes each direction in %s",count,count*payloadSize*rounds,time.Since(start))
}

func TestLanQueuePressureAndReclaimReasons(t *testing.T){
 f:=&LanFlow{proto:6,created:time.Now().Add(-20*time.Second),packets:make(chan []byte,1)}
 if f.ReclaimReason()!=3{t.Fatal("handshake reason")}
 f.accepted.Store(true)
 f.finishedAt.Store(int64(15*time.Second)+1)
 if f.ReclaimReason()!=2{t.Fatal("completion reason")}
 f.streamError.Store(true)
 if f.ReclaimReason()!=4{t.Fatal("stream error reason")}
 f.queueDrops.Add(7)
 if f.TakeQueueDrops()!=7||f.TakeQueueDrops()!=0{t.Fatal("queue drop accounting")}
}

func TestLanSharedSessionAndTupleIsolation(t *testing.T){
 var p LanTCPPool
 a,b:=net.Pipe();defer b.Close()
 f,e:=p.NewFlow(1,a,0xc0a8320a,23456,8080,6);if e!=nil{t.Fatal(e)};defer f.Close()
 x,y:=net.Pipe();defer y.Close()
 g,e:=p.NewFlow(1,x,0xc0a8320a,23457,8080,6);if e!=nil{t.Fatal(e)};defer g.Close()
 if f.shared!=g.shared{t.Fatal("same endpoint not shared")}
 x2,y2:=net.Pipe();defer x2.Close();defer y2.Close()
 if h,e:=p.NewFlow(1,x2,0xc0a8320a,23456,8080,6);e==nil{h.Close();t.Fatal("duplicate tuple")}
 x3,y3:=net.Pipe();defer y3.Close()
 h,e:=p.NewFlow(2,x3,0xc0a8320a,23456,8080,6);if e!=nil{t.Fatal(e)};defer h.Close()
 if h.shared==f.shared{t.Fatal("cross session shared")}
 x4,y4:=net.Pipe();defer y4.Close()
 k,e:=p.NewFlow(1,x4,0xc0a8320b,23456,8080,6);if e!=nil{t.Fatal(e)};defer k.Close()
 if k.shared==f.shared{t.Fatal("cross destination shared")}
 f.Close()
 x5,y5:=net.Pipe();defer y5.Close()
 reused,e:=p.NewFlow(1,x5,0xc0a8320a,23456,8080,6);if e!=nil{t.Fatal(e)};defer reused.Close()
 if reused.shared!=nil{t.Fatal("retired port reused in shared stack")}
 g.Close();h.Close();k.Close();reused.Close()
 if len(p.groups)!=0{t.Fatal("shared stack retained after last owner")}
}

func TestLanPacketBatchBounds(t *testing.T){
 f:=&LanFlow{packets:make(chan []byte,10),done:make(chan struct{})}
 for i:=0;i<10;i++{p:=make([]byte,1280);p[0]=byte(i);f.packets<-p}
 out:=make([]byte,8*(1280+2))
 if f.DrainPackets(out[:100])!=-1{t.Fatal("undersized batch accepted")}
 if n:=f.DrainPackets(out);n!=len(out){t.Fatal("batch length",n)}
 for i:=0;i<8;i++{at:=i*(1280+2);if binary.BigEndian.Uint16(out[at:at+2])!=1280||out[at+2]!=byte(i){t.Fatal("batch order")}}
 if n:=f.DrainPackets(out);n!=2*(1280+2){t.Fatal("tail batch",n)}
 if f.DrainPackets(out)!=0{t.Fatal("nonempty batch")}
}

 // Exercise real TCP sockets instead of net.Pipe: EOF in one direction must
 // leave the reverse direction open until the peer has sent its response.
 func TestLanPhysicalHalfClosePreservesReverseDirection(t *testing.T){
  pair:=func()(*net.TCPConn,*net.TCPConn){
   l,e:=net.ListenTCP("tcp4",&net.TCPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer l.Close()
   a,e:=net.DialTCP("tcp4",nil,l.Addr().(*net.TCPAddr));if e!=nil{t.Fatal(e)}
   b,e:=l.AcceptTCP();if e!=nil{a.Close();t.Fatal(e)}
   t.Cleanup(func(){a.Close();b.Close()})
   return a,b
  }
  client,virtual:=pair();physical,server:=pair()
  f:=&LanFlow{conn:physical,done:make(chan struct{}),created:time.Now()}
  ended:=make(chan struct{});go func(){defer close(ended);f.serveTCPConn(virtual)}()
  defer func(){client.Close();server.Close();physical.Close();virtual.Close();<-ended}()
  for _,c:=range []*net.TCPConn{client,server}{if e:=c.SetDeadline(time.Now().Add(3*time.Second));e!=nil{t.Fatal(e)}}
  if _,e:=client.Write([]byte("request"));e!=nil{t.Fatal(e)}
  if e:=client.CloseWrite();e!=nil{t.Fatal(e)}
  request,e:=io.ReadAll(server);if e!=nil||string(request)!="request"{t.Fatalf("upstream EOF: %q %v",request,e)}
  if _,e:=server.Write([]byte("response after FIN"));e!=nil{t.Fatal(e)}
  if e:=server.CloseWrite();e!=nil{t.Fatal(e)}
  response,e:=io.ReadAll(client);if e!=nil||string(response)!="response after FIN"{t.Fatalf("reverse EOF: %q %v",response,e)}
  select{case <-ended:case <-time.After(3*time.Second):t.Fatal("relay not finished")}
  if f.streamError.Load()||f.finishedAt.Load()==0{t.Fatal("graceful half-close misclassified")}
 }
