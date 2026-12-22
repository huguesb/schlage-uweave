package schlage_uweave

import (
	"bytes"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
)

// cannedTransport records what is written and returns canned responses.
type cannedTransport struct {
	replies []map[int]interface{}
	writes  int
}

func (c *cannedTransport) Write([]byte) error           { c.writes++; return nil }
func (c *cannedTransport) Addr() string                 { return "" }
func (c *cannedTransport) ExchangeMTU(int) (int, error) { return 23, nil }
func (c *cannedTransport) Receive() ([]byte, error) {
	r := c.replies[0]
	c.replies = c.replies[1:]
	return cborEncodeMap(r)
}

func canned(replies ...map[int]interface{}) (*Session, *cannedTransport) {
	tr := &cannedTransport{replies: replies}
	s := NewSession(tr)
	s.ConnectDirect()
	return s, tr
}

func TestInvalidPINs(t *testing.T) {
	for _, pin := range []string{"", "123", "123456789", "-1234", "+1234", "12a4", "1234 ", "99999999999999999999"} {
		s, tr := canned()
		err := s.AddAccessCode(pin, "bob")
		if err == nil || tr.writes != 0 {
			t.Errorf("AddAccessCode(%q) = %v after %d writes", pin, err, tr.writes)
		} else if len(pin) > 1 && strings.Contains(err.Error(), strings.TrimSpace(pin)) {
			t.Errorf("error contains the PIN: %v", err)
		}
	}
	// Removal accepts odd lengths, so that any stored code can be deleted.
	s, _ := canned(map[int]interface{}{2: 2})
	if err := s.RemoveAccessCode("12"); err != nil {
		t.Errorf("RemoveAccessCode: %v", err)
	}
}

func TestInvalidAccessCodeLength(t *testing.T) {
	for _, n := range []int{-5, 0, 3, 9} {
		s, tr := canned()
		if err := s.SetAccessCodeLength(n); err == nil || tr.writes != 0 {
			t.Errorf("SetAccessCodeLength(%d) = %v after %d writes", n, err, tr.writes)
		}
	}
}

func TestSecretsNotLogged(t *testing.T) {
	var out bytes.Buffer
	level, writer := log.GetLevel(), log.StandardLogger().Out
	log.SetOutput(&out)
	log.SetLevel(log.DebugLevel)
	defer func() { log.SetOutput(writer); log.SetLevel(level) }()

	type m = map[int]interface{}
	code := m{0: 847261, 2: 847261, 10: 0} // the lock may echo it anywhere
	reply := m{17: m{4: 0, 17: code}}
	s, _ := canned(m{17: m{17: 1}}, reply, reply, reply)
	if codes, err := s.ListAccessCodes(); err != nil || codes[0].Code != 847261 {
		t.Fatalf("ListAccessCodes = %v, %v", codes, err)
	}
	if err := s.AddAccessCode("847261", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveAccessCode("847261"); err != nil {
		t.Fatal(err)
	}
	s, _ = canned(m{17: m{0: []byte{1, 2, 3, 4}}}, m{17: m{0: []byte{1, 2, 3, 4}}})
	if err := s.Claim(); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"847261", "[1 2 3 4]"} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("log output contains %q", secret)
		}
	}
}
