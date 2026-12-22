package schlage_uweave

import (
	"errors"
	"testing"
)

type cmap = map[int]interface{}

// scriptedTransport returns canned responses, then fails.
type scriptedTransport struct {
	replies  []cmap
	receives int
}

func (s *scriptedTransport) Write([]byte) error           { return nil }
func (s *scriptedTransport) Addr() string                 { return "" }
func (s *scriptedTransport) ExchangeMTU(int) (int, error) { return 23, nil }
func (s *scriptedTransport) Receive() ([]byte, error) {
	s.receives++
	if len(s.replies) == 0 {
		return nil, errors.New("disconnected")
	}
	r := s.replies[0]
	s.replies = s.replies[1:]
	return cborEncodeMap(r)
}

func scripted(replies ...cmap) (*Session, *scriptedTransport) {
	tr := &scriptedTransport{replies: replies}
	s := NewSession(tr)
	s.ConnectDirect()
	return s, tr
}

func stateReply(traits cmap) cmap {
	return cmap{17: cmap{1: cmap{0: cmap{0: cmap{1: traits}}}}}
}

func dataReply(v interface{}) cmap { return cmap{17: cmap{4: 0, 17: v}} }

func TestGetStateNeedsLockStatus(t *testing.T) {
	for name, r := range map[string]cmap{
		"empty response": {},
		"no status":      stateReply(cmap{PropBatteryLevel: 80}),
		"text status":    stateReply(cmap{PropLockStatus: "locked"}),
	} {
		s, _ := scripted(r)
		if _, _, _, _, err := s.GetState(); err == nil {
			t.Errorf("%s: reported as unlocked without an error", name)
		}
	}
	s, _ := scripted(stateReply(cmap{PropLockStatus: LockStateLocked, PropBatteryLevel: 80}))
	if locked, battery, _, _, err := s.GetState(); !locked || battery != 80 || err != nil {
		t.Errorf("GetState = %v, %d, %v", locked, battery, err)
	}
}

func TestBulkReadsStopOnDeadLink(t *testing.T) {
	s, tr := scripted(dataReply(1))
	if _, err := s.GetSettings(); err == nil || tr.receives != 2 {
		t.Errorf("GetSettings: err %v after %d receives, want an error after 2", err, tr.receives)
	}
	s, tr = scripted()
	if _, err := s.GetDeviceInfo(); err == nil || tr.receives != 1 {
		t.Errorf("GetDeviceInfo: err %v after %d receives, want an error after 1", err, tr.receives)
	}
}

func TestGetSettingsSkipsUnsupported(t *testing.T) {
	unsupported := cmap{3: cmap{4: 5}}
	s, _ := scripted(dataReply(1), dataReply(30), dataReply(0), dataReply(0), dataReply(1),
		dataReply(-20), unsupported, unsupported, unsupported)
	got, err := s.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !got.BeeperEnabled || got.AutoLockTime != 30 || got.TimezoneOffset != -20 {
		t.Errorf("GetSettings = %+v", got)
	}
}

func TestListAccessCodesIncomplete(t *testing.T) {
	first := dataReply(cmap{1: "bob", 2: 1234, 10: 2})
	s, _ := scripted(dataReply(1), first, cmap{17: cmap{4: 0}})
	if codes, err := s.ListAccessCodes(); len(codes) != 1 || err == nil {
		t.Errorf("got %d codes, err %v; want 1 and an error", len(codes), err)
	}
	s, _ = scripted(dataReply(1), first, dataReply(cmap{1: "eve", 2: 5678, 10: 0}))
	if codes, err := s.ListAccessCodes(); len(codes) != 2 || err != nil {
		t.Errorf("got %d codes, err %v; want 2", len(codes), err)
	}
}

func TestGetHistoryTerminates(t *testing.T) {
	stuck := dataReply(cmap{4: 1, 10: 0}) // claims more, has no entry
	s, tr := scripted(dataReply(1), stuck, stuck, stuck)
	if events, err := s.GetHistory(5); len(events) != 0 || err == nil || tr.receives != 2 {
		t.Errorf("got %d events, err %v, %d receives", len(events), err, tr.receives)
	}
	entry := func(more int) cmap { return dataReply(cmap{1: 1700000000, 4: more}) }
	s, _ = scripted(dataReply(1), entry(1), cmap{17: cmap{4: 0}})
	if events, err := s.GetHistory(5); len(events) != 1 || err == nil {
		t.Errorf("cut short: got %d events, err %v; want 1 and an error", len(events), err)
	}
	s, _ = scripted(dataReply(1), entry(1), entry(0))
	if events, err := s.GetHistory(5); len(events) != 2 || err != nil {
		t.Errorf("complete: got %d events, err %v; want 2", len(events), err)
	}
	batch := dataReply(cmap{4: 1, 10: cmap{1: 1}, 11: cmap{1: 2}, 12: cmap{1: 3}})
	s, _ = scripted(dataReply(1), batch)
	if events, err := s.GetHistory(2); len(events) != 2 || err != nil {
		t.Errorf("got %d events, err %v; want 2", len(events), err)
	}
}

func TestMalformedErrorIsAnError(t *testing.T) {
	s, _ := scripted(cmap{2: 7, 3: 13})
	var pe *PrivetError
	if err := s.Lock(); !errors.As(err, &pe) || pe.Code != 13 {
		t.Errorf("Lock = %v, want PrivetError 13", err)
	}
}
