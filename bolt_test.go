package schlage_uweave

import "testing"

func TestBoltState(t *testing.T) {
	for _, tc := range []struct {
		value                   interface{}
		locked, jammed, wantErr bool
	}{
		{int64(0), false, false, false},
		{1, true, false, false},
		{2, true, true, false},
		{int64(3), false, false, true},
		{4, false, true, true},
		{5, false, false, false},
		{6, true, false, false},
		{nil, false, false, true},
		{"0", false, false, true},
		{false, false, false, true},
		{-1, false, false, true},
		{int64(1 << 32), false, false, true},
	} {
		locked, jammed, err := boltState(tc.value)
		if locked != tc.locked || jammed != tc.jammed || (err != nil) != tc.wantErr {
			t.Errorf("boltState(%#v) = (%t, %t, %v), want locked=%t jammed=%t error=%t",
				tc.value, locked, jammed, err, tc.locked, tc.jammed, tc.wantErr)
		}
	}
}
