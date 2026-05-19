package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"
)

type ScanRequest struct {
	URL  string   `json:"url"`
	Args []string `json:"args"`
}

type ScanJob struct {
	ID      string
	Status  string
	Log     []string
	Report  string
	Created time.Time
	Done    chan struct{}
}

var (
	jobs   = make(map[string]*ScanJob)
	jobsMu sync.Mutex
)

func main() {
	http.HandleFunc("/api/scans", handleScan)
	http.HandleFunc("/api/scans/", handleScanEvents)
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("API listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

func handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id := fmt.Sprintf("scan-%d-%d", time.Now().Unix(), rand.Intn(10000))
	job := &ScanJob{ID: id, Status: "queued", Created: time.Now(), Done: make(chan struct{})}
	jobsMu.Lock()
	jobs[id] = job
	jobsMu.Unlock()
	go runScan(job, req)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"scanId": id})
}

func handleScanEvents(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Path[len("/api/scans/"):]
	if id == "" {
		http.Error(w, "missing scan id", http.StatusBadRequest)
		return
	}
	jobsMu.Lock()
	job, ok := jobs[id]
	jobsMu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	ctx := r.Context()
	last := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-job.Done:
			for ; last < len(job.Log); last++ {
				fmt.Fprintf(w, "data: %s\n\n", job.Log[last])
				w.(http.Flusher).Flush()
			}
			return
		default:
			for ; last < len(job.Log); last++ {
				fmt.Fprintf(w, "data: %s\n\n", job.Log[last])
				w.(http.Flusher).Flush()
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
}

func runScan(job *ScanJob, req ScanRequest) {
	job.Status = "running"
	cmdArgs := append([]string{"--url", req.URL}, req.Args...)
	cmd := exec.CommandContext(context.Background(), "./bin/scanner.exe", cmdArgs...)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	_ = cmd.Start()
	go streamOutput(stdout, job)
	go streamOutput(stderr, job)
	_ = cmd.Wait()
	job.Status = "done"
	close(job.Done)
}

func streamOutput(pipe io.ReadCloser, job *ScanJob) {
	buf := make([]byte, 4096)
	for {
		n, err := pipe.Read(buf)
		if n > 0 {
			lines := string(buf[:n])
			job.Log = append(job.Log, lines)
		}
		if err != nil {
			return
		}
	}
}
