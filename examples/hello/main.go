package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

const appVersion = "A"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	releaseID := os.Getenv("AURA_RELEASE_ID")
	readyMode := os.Getenv("READY_MODE") // "", "ok", "fail", "delay"
	delayMS, _ := strconv.Atoi(os.Getenv("READY_DELAY_MS"))
	startedAt := time.Now()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"app":        "hello",
			"version":    appVersion,
			"release_id": releaseID,
			"host":       r.Host,
		})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if readyMode == "fail" {
			http.Error(w, "unready", http.StatusServiceUnavailable)
			return
		}
		if readyMode == "delay" && time.Since(startedAt) < time.Duration(delayMS)*time.Millisecond {
			http.Error(w, "warming up", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("hello version=%s release=%s listening on :%s", appVersion, releaseID, port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
