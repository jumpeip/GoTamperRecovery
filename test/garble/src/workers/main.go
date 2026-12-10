package main

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

type job struct {
	id   int
	text string
}

type result struct {
	id    int
	words int
	upper string
}

func worker(jobs <-chan job, out chan<- result, wg *sync.WaitGroup) {
	defer wg.Done()
	for j := range jobs {
		out <- result{j.id, len(strings.Fields(j.text)), strings.ToUpper(j.text)}
	}
}

func main() {
	jobs := make(chan job)
	out := make(chan result, 16)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go worker(jobs, out, &wg)
	}
	go func() {
		for i, s := range []string{"alpha beta", "gamma delta epsilon", "zeta", "eta theta iota kappa"} {
			jobs <- job{i, s}
		}
		close(jobs)
	}()
	go func() { wg.Wait(); close(out) }()
	var rs []result
	for r := range out {
		rs = append(rs, r)
	}
	sort.Slice(rs, func(a, b int) bool { return rs[a].id < rs[b].id })
	for _, r := range rs {
		fmt.Println(r.id, r.words, r.upper)
	}
}
