package schlage_uweave

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

var errFakeTimeout = errors.New("fake: timeout")

// fakeLock is a Transport backed by the lock side of the protocol: connection
// handshake, SAT exchange, session cipher and packet counters.
type fakeLock struct {
	t       *testing.T
	handler func(api int, req map[int]interface{}) map[int]interface{}

	mu           sync.Mutex
	asm          *Assembler
	counter      uint8
	clientRandom []byte
	awaitSAT     bool
	cipher       *SessionCipher
	replies      [][]byte
	requests     []int // API of each request received
	timeouts     int   // number of coming Receive calls that time out
	failWrites   int   // number of coming Write calls that fail
}

var (
	fakeServerRandom = bytes.Repeat([]byte{0x5a}, 12)
	fakeSATTag       = bytes.Repeat([]byte{0x77}, macaroonMACLen)
)

func fakeCreds(t *testing.T) *StoredCredentials {
	sat, err := SerializeMacaroon(&Macaroon{Caveats: [][]byte{{0x01}}, MACTag: fakeSATTag})
	if err != nil {
		t.Fatal(err)
	}
	return &StoredCredentials{PairingToken: []byte("cat"), SessionToken: sat}
}

func (l *fakeLock) Addr() string                 { return "00:11:22:33:44:55" }
func (l *fakeLock) ExchangeMTU(int) (int, error) { return 23, nil }

func (l *fakeLock) Write(pkt []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failWrites > 0 {
		l.failWrites--
		return errors.New("fake: write failed")
	}
	hdr := DecodeHeader(pkt[0])
	if hdr.IsControl { // ConnectionRequest
		l.asm, l.counter, l.cipher, l.replies = NewAssembler(), 1, nil, nil
		confirm := []byte{EncodeHeader(PacketHeader{IsControl: true, Command: 1}), 0, 1, 0, 20}
		if len(pkt) == 20 {
			l.clientRandom, l.awaitSAT = append([]byte(nil), pkt[8:]...), true
			confirm = append(confirm, fakeServerRandom...)
		}
		l.replies = append(l.replies, confirm)
		return nil
	}
	if hdr.Counter != l.counter {
		l.t.Errorf("lock: packet counter %d, want %d", hdr.Counter, l.counter)
	}
	l.counter = (l.counter + 1) % 8
	msg, done, err := l.asm.Feed(pkt)
	if err != nil {
		l.t.Errorf("lock: %v", err)
	}
	if !done {
		return nil
	}
	if l.awaitSAT {
		if _, err := DeserializeMacaroon(msg); err != nil {
			l.t.Errorf("lock: SAT handshake message unreadable: %v", err)
		}
		km := append([]byte{0x02}, l.clientRandom...)
		km = append(append(km, fakeServerRandom...), fakeSATTag...)
		keys, err := DeriveSessionKeys(km)
		if err != nil {
			return err
		}
		l.awaitSAT, l.cipher = false, NewSessionCipher(keys, false)
		l.replies = append(l.replies, make([]byte, macaroonMACLen))
		return nil
	}
	if l.cipher != nil {
		if msg, err = l.cipher.Decrypt(msg); err != nil {
			l.t.Errorf("lock: %v", err)
			return nil
		}
	}
	req, err := cborDecodeMap(msg)
	if err != nil {
		l.t.Errorf("lock: %v", err)
		return nil
	}
	api := cborInt(req[privetKeyAPI])
	l.requests = append(l.requests, api)
	resp := map[int]interface{}{privetKeyRequestID: req[privetKeyRequestID]}
	if api != APIAuth && l.handler != nil {
		resp = l.handler(api, req)
	}
	out, err := cborEncodeMap(resp)
	if err != nil {
		return err
	}
	if l.cipher != nil {
		if out, err = l.cipher.Encrypt(out); err != nil {
			return err
		}
	}
	l.replies = append(l.replies, out)
	return nil
}

func (l *fakeLock) Receive() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.timeouts > 0 {
		l.timeouts--
		return nil, errFakeTimeout
	}
	if len(l.replies) == 0 {
		return nil, errFakeTimeout
	}
	r := l.replies[0]
	l.replies = l.replies[1:]
	return r, nil
}

func connectFake(t *testing.T, l *fakeLock) *Session {
	t.Helper()
	l.t = t
	s := NewSession(l)
	if err := s.Connect(CryptoModeTokenSHA256); err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(fakeCreds(t)); err != nil {
		t.Fatal(err)
	}
	return s
}

// The lock answers everything, but refuses to lock.
func refuseLock(api int, req map[int]interface{}) map[int]interface{} {
	resp := map[int]interface{}{privetKeyRequestID: req[privetKeyRequestID]}
	if api == APIData && cborInt(req[privetKeyRequestID]) == RequestIDWriteData {
		resp[privetKeyError] = map[int]interface{}{privetKeyErrorCode: 13}
	} else {
		resp[privetKeyResult] = map[int]interface{}{privetKeyResult: 1}
	}
	return resp
}

func TestLateResponseIsNotTakenForTheNextOne(t *testing.T) {
	l := &fakeLock{handler: refuseLock}
	s := connectFake(t, l)
	l.timeouts = 1 // the response stays queued, and arrives late

	_, err := s.GetTimezone()
	if !errors.Is(err, ErrSessionBroken) || !errors.Is(err, errFakeTimeout) {
		t.Fatalf("GetTimezone = %v, want ErrSessionBroken wrapping the timeout", err)
	}
	sent := len(l.requests)
	if err := s.Lock(); !errors.Is(err, ErrSessionBroken) {
		t.Fatalf("Lock = %v, want ErrSessionBroken", err)
	}
	if len(l.requests) != sent {
		t.Error("a request was sent on a broken session")
	}
}

func TestWriteFailureBreaksSession(t *testing.T) {
	l := &fakeLock{handler: refuseLock}
	s := connectFake(t, l)
	l.failWrites = 1
	for i := 0; i < 2; i++ {
		if err := s.Lock(); !errors.Is(err, ErrSessionBroken) {
			t.Fatalf("Lock %d = %v, want ErrSessionBroken", i, err)
		}
	}
}

func TestLockErrorDoesNotBreakSession(t *testing.T) {
	s := connectFake(t, &fakeLock{handler: refuseLock})
	var pe *PrivetError
	if err := s.Lock(); !errors.As(err, &pe) || errors.Is(err, ErrSessionBroken) {
		t.Fatalf("Lock = %v, want a PrivetError only", err)
	}
	if tz, err := s.GetTimezone(); tz != 1 || err != nil {
		t.Fatalf("GetTimezone = %d, %v", tz, err)
	}
}

func TestReconnectSameSession(t *testing.T) {
	l := &fakeLock{handler: refuseLock}
	s := connectFake(t, l)
	l.timeouts = 1
	if _, err := s.GetTimezone(); err == nil {
		t.Fatal("expected a timeout")
	}
	if err := s.Connect(CryptoModeTokenSHA256); err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(fakeCreds(t)); err != nil {
		t.Fatal(err)
	}
	if tz, err := s.GetTimezone(); tz != 1 || err != nil {
		t.Fatalf("GetTimezone = %d, %v", tz, err)
	}
	// Same randoms, so same keys and nonces: must be refused.
	if err := s.Authenticate(fakeCreds(t)); err == nil {
		t.Error("second Authenticate on one connection succeeded")
	}
}

func TestUseBeforeConnect(t *testing.T) {
	s := NewSession(&fakeLock{t: t})
	if _, err := s.Pair("12345678"); !errors.Is(err, errNotConnected) {
		t.Errorf("Pair = %v", err)
	}
	if err := s.Lock(); !errors.Is(err, errNotConnected) {
		t.Errorf("Lock = %v", err)
	}
}

func TestConcurrentCalls(t *testing.T) {
	l := &fakeLock{handler: func(api int, req map[int]interface{}) map[int]interface{} {
		// Answer with the property that was asked for.
		params := req[privetKeyParams].(map[int]interface{})
		return map[int]interface{}{privetKeyResult: map[int]interface{}{privetKeyResult: params[1]}}
	}}
	s := connectFake(t, l)
	var wg sync.WaitGroup
	for g := 1; g <= 8; g++ {
		wg.Add(1)
		go func(prop int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				resp, err := s.ProbeProperty(TraitLockConfig, prop)
				if err != nil {
					t.Errorf("property %d: %v", prop, err)
					return
				}
				if got := cborInt(resp.Result[privetKeyResult]); got != prop {
					t.Errorf("property %d got the response for %d", prop, got)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
