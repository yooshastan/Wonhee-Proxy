package dualwg
import (
 "context"
 "bytes"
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
