package masque

import "testing"

func BenchmarkH2Send(b *testing.B) {
	s := &h2Stream{output: make(chan *h2Frame, h2QueuePackets), done: make(chan struct{})}
	packet := make([]byte, MTU)
	write := func(data []byte) error {
		if len(data) != h2BatchPackets*(MTU+4) {
			b.Fatal("incomplete batch")
		}
		return nil
	}
	b.SetBytes(MTU * h2BatchPackets)
	b.ReportAllocs()
	for b.Loop() {
		for range h2BatchPackets {
			s.WritePacket(packet)
		}
		if err := s.writeBatch(<-s.output, write); err != nil {
			b.Fatal(err)
		}
	}
}
