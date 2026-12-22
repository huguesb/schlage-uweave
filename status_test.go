package schlage_uweave

import (
	"errors"
	"testing"
)

// statusTransport always gives the same response.
type statusTransport struct{ reply map[int]interface{} }

func (s statusTransport) Write([]byte) error           { return nil }
func (s statusTransport) Addr() string                 { return "" }
func (s statusTransport) ExchangeMTU(int) (int, error) { return 23, nil }
func (s statusTransport) Receive() ([]byte, error)     { return cborEncodeMap(s.reply) }

func TestDataStatus(t *testing.T) {
	type m = map[int]interface{}
	run := func(result m, f func(*Session) error) error {
		s := NewSession(statusTransport{m{privetKeyResult: result}})
		s.ConnectDirect()
		return f(s)
	}
	for name, f := range map[string]func(*Session) error{
		"Lock":             (*Session).Lock,
		"RemoveAccessCode": func(s *Session) error { return s.RemoveAccessCode("1234") },
		"ListAccessCodes":  func(s *Session) error { _, err := s.ListAccessCodes(); return err },
	} {
		var pe *PrivetError
		if err := run(m{4: 2}, f); !errors.As(err, &pe) || pe.Code != 2 {
			t.Errorf("%s with status 2 = %v, want PrivetError 2", name, err)
		}
		for _, ok := range []m{{4: 0}, {}} {
			if err := run(ok, f); err != nil {
				t.Errorf("%s with result %v = %v, want success", name, ok, err)
			}
		}
	}
	// Key 4 is only a status in /data results.
	state := m{4: 9, 1: m{0: m{0: m{1: m{PropLockStatus: LockStateLocked}}}}}
	if err := run(state, func(s *Session) error { _, _, _, _, err := s.GetState(); return err }); err != nil {
		t.Errorf("GetState = %v", err)
	}
}
