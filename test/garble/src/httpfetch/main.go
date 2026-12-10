package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type fetcher struct {
	client *http.Client
	ua     string
}

func newFetcher() *fetcher {
	return &fetcher{client: &http.Client{Timeout: 5 * time.Second}, ua: "sample-agent/1.0"}
}

func (f *fetcher) get(url string) (int, []byte, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", f.ua)
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	return resp.StatusCode, b, err
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: httpfetch URL")
		return
	}
	code, body, err := newFetcher().get(os.Args[1])
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	fmt.Printf("status %d, %d bytes\n", code, len(body))
}
