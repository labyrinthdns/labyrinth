package pool

import "testing"

func TestGetBufferPanicsOnForeignValue(t *testing.T) {
	// sync.Pool may drop items, so retry: on a single goroutine a Put is
	// returned by the next Get unless a GC intervenes.
	for i := 0; i < 100; i++ {
		panicked := func() (p bool) {
			defer func() { p = recover() != nil }()
			BufferPool.Put(new(string))
			PutBuffer(GetBuffer())
			return false
		}()
		if panicked {
			return
		}
	}
	t.Fatal("GetBuffer never saw the foreign value")
}
