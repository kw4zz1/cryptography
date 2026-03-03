package parallel

import (
	"runtime"
	"sync"
)

func Run[T any](f func() T) <-chan T {
	ch := make(chan T, 1)
	go func() {
		ch <- f()
		close(ch)
	}()
	return ch
}

func Process(n int, f func(i int)) {
	if n == 0 {
		return
	}
	workers := runtime.NumCPU()
	if workers > n {
		workers = n
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		sem <- struct{}{}
		go func(idx int) {
			defer func() {
				<-sem
				wg.Done()
			}()
			f(idx)
		}(i)
	}
	wg.Wait()
}

func WaitAll(channels ...<-chan error) []error {
	var wg sync.WaitGroup
	errors := make([]error, len(channels))
	for i, ch := range channels {
		wg.Add(1)
		go func(idx int, c <-chan error) {
			defer wg.Done()
			errors[idx] = <-c
		}(i, ch)
	}
	wg.Wait()
	return errors
}
