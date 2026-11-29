package nodequality

import (
	"bytes"
	"context"
	"testing"
)

func BenchmarkBudgetCopyStream(b *testing.B) {
	payload := make([]byte, 2<<20)
	b.Run("unlimited", func(b *testing.B) {
		budget := NewBudget(0)
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, _, err := budget.copyStream(context.Background(), bytes.NewReader(payload), int64(len(payload))); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("rate-limited", func(b *testing.B) {
		budget := NewBudget(10 << 30)
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, _, err := budget.copyStream(context.Background(), bytes.NewReader(payload), int64(len(payload))); err != nil {
				b.Fatal(err)
			}
		}
	})
}
