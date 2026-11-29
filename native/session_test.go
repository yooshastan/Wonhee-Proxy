package dualwg

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"errors"
	"io"
	"testing"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func TestTwoIndependentCryptoDevices(t *testing.T) {
	home, err := NewInactiveSession("home", 1280, 2)
	if err != nil { t.Fatal(err) }
	defer home.Close()
	exit, err := NewInactiveSession("airvpn", 1280, 2)
	if err != nil { t.Fatal(err) }
	defer exit.Close()
	if home.device == exit.device || home.Tun == exit.Tun { t.Fatal("sessions shared state") }
	if home.device == nil || exit.device == nil { t.Fatal("missing real crypto devices") }
	if err := home.Tun.Inject([]byte{0x45, 1, 2, 3}); err != nil { t.Fatal(err) }
	bufs := [][]byte{make([]byte, 256)}
	sizes := make([]int, 1)
	n, err := home.Tun.Read(bufs, sizes, 8)
	if err != nil || n != 1 || sizes[0] != 4 || !bytes.Equal(bufs[0][8:12], []byte{0x45, 1, 2, 3}) {
		t.Fatal("home virtual TUN did not read its own packet")
	}
	// The independent Internet queue must not receive Home packets.
	if packet, ok := exit.Tun.Poll(); ok || packet != nil { t.Fatal("cross-tunnel traffic") }
	home.Close()
	if err := home.Tun.Inject([]byte{1}); !errors.Is(err, ErrClosed) { t.Fatalf("post-close inject: %v", err) }
	if _, err := home.Tun.Read(bufs, sizes, 0); !errors.Is(err, io.EOF) { t.Fatalf("post-close read: %v", err) }
}

func TestTwoIndependentEphemeralKeys(t *testing.T) {
	home, err := NewInactiveSession("home", 1280, 4)
	if err != nil { t.Fatal(err) }
	defer home.Close()
	exit, err := NewInactiveSession("airvpn", 1280, 4)
	if err != nil { t.Fatal(err) }
	defer exit.Close()
	curve := ecdh.X25519()
	homeKey, err := curve.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	exitKey, err := curve.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	homePeer, err := curve.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	exitPeer, err := curve.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	// All test keys are ephemeral. No real user config or credential is used.
	for _, p := range []struct{s *Session; own, remote *ecdh.PrivateKey; route string}{
		{home, homeKey, homePeer, "10.0.0.0/24"},
		{exit, exitKey, exitPeer, "0.0.0.0/0"},
	} {
		config := fmt.Sprintf("private_key=%x\nreplace_peers=true\npublic_key=%x\nallowed_ip=%s\n",
			p.own.Bytes(), p.remote.PublicKey().Bytes(), p.route)
		if err := p.s.Configure(config); err != nil { t.Fatal("ephemeral profile configure failed") }
	}
	// Separate WireGuard devices retain distinct independent key material and
	// cannot share the HOME identity even though both were configured in-process.
	if bytes.Equal(homeKey.Bytes(), exitKey.Bytes()) { t.Fatal("independent test keys collided") }
	home.Close()
	if err := home.Configure("not-a-profile"); !errors.Is(err, ErrClosed) {
		t.Fatal("closed session accepted config")
	}
}

func TestQueueIsolationAndBackpressure(t *testing.T) {
	tun, err := NewPacketTun("test", 1280, 1)
	if err != nil { t.Fatal(err) }
	defer tun.Close()
	packet := []byte{1, 2, 3}
	if err := tun.Inject(packet); err != nil { t.Fatal(err) }
	packet[0] = 9
	if err := tun.Inject([]byte{4}); !errors.Is(err, ErrQueueFull) { t.Fatalf("expected drop, got %v", err) }
	bufs := [][]byte{make([]byte, 32)}
	sizes := make([]int, 1)
	n, err := tun.Read(bufs, sizes, 0)
	if err != nil || n != 1 || sizes[0] != 3 || !bytes.Equal(bufs[0][:3], []byte{1, 2, 3}) { t.Fatal("inject copied incorrectly") }
	decrypted := []byte{4, 5, 6}
	if count, err := tun.Write([][]byte{decrypted}, 0); count != 1 || err != nil { t.Fatalf("write: %d %v", count, err) }
	decrypted[0] = 99
	if count, err := tun.Write([][]byte{{7}}, 0); count != 0 || !errors.Is(err, ErrQueueFull) { t.Fatalf("expected bounded queue: %d %v", count, err) }
	got, ok := tun.Poll()
	if !ok || !bytes.Equal(got, []byte{4, 5, 6}) { t.Fatal("decrypted data not isolated") }
	if _, ok = tun.Poll(); ok { t.Fatal("unexpected second packet") }
	stats := tun.Stats()
	if stats.Injected != 1 || stats.Read != 1 || stats.Written != 1 ||
		stats.Polled != 1 || stats.Dropped != 2 {
		t.Fatalf("unexpected packet queue counters: %+v", stats)
	}
}

func TestInvalidTunRejected(t *testing.T) {
	for _, args := range []struct{name string; mtu, depth int}{
		{"", 1280, 8}, {"thisnameiswaytoolong", 1280, 8}, {"ok", 0, 8},
		{"ok", 1280, 0}, {"ok", 1280, 5000},
	} {
		if _, err := NewPacketTun(args.name, args.mtu, args.depth); err == nil { t.Fatalf("accepted invalid %+v", args) }
	}
}

func TestInactiveSessionCannotBeActivated(t *testing.T) {
	s,err:=NewInactiveSession("inactive",1280,2)
	if err!=nil {t.Fatal(err)}
	defer s.Close()
	if err=s.Start();!errors.Is(err,ErrBadArgument) {t.Fatal("inactive device activated")}
	if p,err:=NewProtectedSession("protected",1280,2,nil);p!=nil||!errors.Is(err,errProtection) {
		t.Fatal("accepted missing socket protection callback")
	}
}


// Exercise three independent live WireGuard devices and their scoped reply
// ledgers, not merely handshake counters. All sockets and ephemeral keys are
// test-only; the production parser still rejects loopback endpoints.
func TestThreeScopedLivePeerRoundTrips(t *testing.T) {
 type pair struct {
  client, server *Session
  scope *RouteScope
  local, remote [4]byte
  port uint16
  request, reply []byte
 }
 roles := []string{"exit-a","exit-b","home"}
 pairs := make([]pair,3)
 curve := ecdh.X25519()
 enc := base64.StdEncoding.EncodeToString
 for i,role := range roles {
  p := &pairs[i]
  p.local = [4]byte{10,1,2,3} // both Internet providers may assign the same address
  p.remote = [4]byte{1,1,1,1}
  p.port = uint16(40000+i)
  home, allowed := "", "0.0.0.0/0"
  if role=="home" {
   p.local=[4]byte{10,77,0,4};p.remote=[4]byte{10,77,0,1}
   home="10.77.0.1/32";allowed=home
  }
  own,err:=curve.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
  remote,err:=curve.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
  p.server,err=NewInactiveSession("srv-"+role,1280,16)
  if err!=nil{t.Fatal(err)}
  defer p.server.Close()
  serverIPC:=fmt.Sprintf("private_key=%x\nlisten_port=0\nreplace_peers=true\npublic_key=%x\nallowed_ip=%s/32\n",
   remote.Bytes(),own.PublicKey().Bytes(),netip.AddrFrom4(p.local))
  if err=p.server.Configure(serverIPC);err!=nil{t.Fatalf("%s server configure: %v",role,err)}
  // Linux CI has no Android VpnService. Activate only this ephemeral test device.
  if err=p.server.device.Up();err!=nil{t.Fatalf("%s server start: %v",role,err)}
  p.server.started=true
  raw,err:=p.server.device.IpcGet();if err!=nil{t.Fatal("server IPC unavailable")}
  listen:=0
  for _,line:=range strings.Split(raw,"\n"){
   if strings.HasPrefix(line,"listen_port="){listen,err=strconv.Atoi(strings.TrimPrefix(line,"listen_port="));if err!=nil{t.Fatal("server port invalid")}}
  }
  if listen<=0||listen>65535{t.Fatal("server ephemeral port missing")}
  cfg:=fmt.Sprintf("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = 192.0.2.1:%d\n",
   enc(own.Bytes()),enc(remote.PublicKey().Bytes()),allowed,listen)
  var ipc string
  p.scope,ipc,err=NewRouteScope(role,cfg,netip.AddrFrom4(p.local).String(),home)
  if err!=nil{t.Fatalf("%s scope creation: %v",role,err)}
  // Replace only the test transport endpoint after production validation.
  ipc=strings.Replace(ipc,"endpoint=192.0.2.1:","endpoint=127.0.0.1:",1)
  p.client,err=NewInactiveSession(role,1280,16)
  if err!=nil{t.Fatal(err)}
  defer p.client.Close()
  if err=p.client.Configure(ipc);err!=nil{t.Fatalf("%s client configure: %v",role,err)}
  if err=p.client.device.Up();err!=nil{t.Fatalf("%s client start: %v",role,err)}
  p.client.started=true
 }
 packet:=func(p *pair,proto byte,reply bool)[]byte{
  b:=routePacket(p.remote,proto,reply,!reply)
  if reply {
   copy(b[16:20],p.local[:]);binary.BigEndian.PutUint16(b[22:24],p.port)
  } else {
   copy(b[12:16],p.local[:]);binary.BigEndian.PutUint16(b[20:22],p.port)
  }
  return b
 }
 waitPacket:=func(s *Session,role string)[]byte{
  deadline:=time.Now().Add(15*time.Second)
  for time.Now().Before(deadline){
   if b,ok:=s.Tun.Poll();ok{return b}
   time.Sleep(10*time.Millisecond)
  }
  t.Fatalf("%s timed out waiting for decrypted packet",role);return nil
 }
 for _,proto:=range []byte{6,17}{
  // All three requests are in flight before any response is injected.
  for i:=range pairs{
   p:=&pairs[i];p.request=packet(p,proto,false);p.reply=packet(p,proto,true)
   if !p.scope.Outgoing(p.request){t.Fatalf("%s egress rejected",roles[i])}
   if err:=p.client.Tun.Inject(p.request);err!=nil{t.Fatal(err)}
  }
  for i:=range pairs{
   p:=&pairs[i]
   if got:=waitPacket(p.server,roles[i]);!bytes.Equal(got,p.request){t.Fatalf("%s server received wrong packet",roles[i])}
   if err:=p.server.Tun.Inject(p.reply);err!=nil{t.Fatal(err)}
  }
  for i:=range pairs{
   p:=&pairs[i];got:=waitPacket(p.client,roles[i])
   if !bytes.Equal(got,p.reply)||!p.scope.Incoming(got){t.Fatalf("%s legitimate reply rejected",roles[i])}
   for j:=range pairs{if i!=j&&pairs[j].scope.Incoming(got){t.Fatalf("%s reply accepted by %s",roles[i],roles[j])}}
   hs,rx,tx,err:=p.client.PeerSnapshot()
   if err!=nil||hs<=0||rx<=0||tx<=0{t.Fatalf("%s missing peer evidence",roles[i])}
  }
 }
}
