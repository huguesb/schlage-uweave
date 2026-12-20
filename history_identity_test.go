package schlage_uweave

import "testing"

func TestHistoryIdentity(t *testing.T) {
	actor := []byte("0123456789abcdef")
	device := []byte("fedcba9876543210")
	raw := map[int]interface{}{0: actor, 1: 1700000000, 3: map[int]interface{}{0: LockEventUnlockedByCode, 1: device}}
	entries := extractHistoryBatch(map[int]interface{}{10: raw, 11: map[int]interface{}{0: []byte{1}}})
	if len(entries) != 2 {
		t.Fatal(len(entries))
	}
	ev := entries[0]
	if ev.Timestamp != 1700000000 || ev.Type != LockEventUnlockedByCode || ev.AccessorUUID != "30313233343536373839616263646566" || ev.RelatedDeviceUUID != "66656463626139383736353433323130" {
		t.Fatalf("%+v", ev)
	}
	if entries[1].AccessorUUID != "" || entries[1].RelatedDeviceUUID != "" {
		t.Fatal("malformed or missing IDs must stay unknown")
	}
	if historyUUID(make([]byte, 16)) != "" {
		t.Fatal("zero UUID is not an identity")
	}
	single := extractHistoryBatch(raw)
	if len(single) != 1 || single[0] != ev {
		t.Fatal("flat and batched history must preserve the same identity")
	}
	for _, bad := range []interface{}{nil, make([]byte, 17), "0123456789abcdef", 1} {
		if historyUUID(bad) != "" {
			t.Fatal("invalid UUID accepted")
		}
	}
}
