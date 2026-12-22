package schlage_uweave

import (
	"bytes"
	"testing"
)

func TestCborDecodeHostileInput(t *testing.T) {
	ff8 := bytes.Repeat([]byte{0xff}, 8)
	cases := map[string][]byte{
		"huge bytes":     append([]byte{0x5b}, ff8...),
		"huge text":      append([]byte{0x7b}, ff8...),
		"huge array":     append([]byte{0x9b}, ff8...),
		"huge map":       append([]byte{0xbb}, ff8...),
		"32-bit array":   {0x9a, 0xff, 0xff, 0xff, 0xff},
		"32-bit map":     {0xba, 0xff, 0xff, 0xff, 0xff},
		"short bytes":    {0x42, 0x01},
		"short map":      {0xa2, 0x01, 0x02},
		"deep nesting":   bytes.Repeat([]byte{0x81}, 1<<20),
		"uint overflow":  append([]byte{0x1b}, ff8...),
		"nested in map":  append([]byte{0xa1, 0x11, 0x5b}, ff8...),
		"nested in list": append([]byte{0x81, 0x7b}, ff8...),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if v, err := CborDecodeRaw(data); err == nil {
				t.Errorf("decoded to %v, want an error", v)
			}
		})
	}
}

func TestCborDecodeNestingWithinLimit(t *testing.T) {
	data := append(bytes.Repeat([]byte{0x81}, cborMaxDepth), 0x00)
	if _, err := CborDecodeRaw(data); err != nil {
		t.Errorf("nesting at the limit: %v", err)
	}
}

func FuzzCborDecode(f *testing.F) {
	f.Add([]byte{0xa2, 0x02, 0x04, 0x11, 0xa1, 0x04, 0x00})
	f.Add([]byte{0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		v, n, err := cborDecodeValue(data)
		if err != nil {
			return
		}
		if n <= 0 || n > len(data) {
			t.Fatalf("consumed %d of %d bytes", n, len(data))
		}
		if _, err := cborEncodeValue(v); err != nil {
			t.Fatalf("decoded value does not re-encode: %v", err)
		}
	})
}

func TestAssemblerBoundsMessageSize(t *testing.T) {
	a := NewAssembler()
	pkt := make([]byte, 1025)
	pkt[0] = EncodeHeader(PacketHeader{IsFirst: true})
	for i := 0; i < 100; i++ {
		if _, _, err := a.Feed(pkt); err != nil {
			if len(a.buf) != 0 {
				t.Errorf("%d bytes still buffered after the error", len(a.buf))
			}
			return
		}
		pkt[0] = EncodeHeader(PacketHeader{})
	}
	t.Fatal("assembler kept buffering a message that never ends")
}
