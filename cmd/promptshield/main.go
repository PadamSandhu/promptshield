package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/padamsandhu/promptshield/internal/api"
	"github.com/padamsandhu/promptshield/internal/benchmark"
	"github.com/padamsandhu/promptshield/internal/firewall"
)

func main() {
	benchFlag := flag.Bool("bench", false, "Run the built-in red-team benchmark suite and exit")
	portFlag := flag.String("port", "", "HTTP listen port (overrides PORT env)")
	staticFlag := flag.String("static", "", "Optional static UI directory")
	flag.Parse()

	engine := firewall.NewEngine()
	if _, err := engine.Canaries.Mint("demo-session", "system-prompt-guard", "PS_CANARY"); err != nil {
		log.Fatalf("seed canary failed: %v", err)
	}

	if *benchFlag {
		report := benchmark.RunSuite(engine)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			log.Fatalf("encode benchmark report: %v", err)
		}
		return
	}

	port := *portFlag
	if port == "" {
		port = os.Getenv("PORT")
	}
	if port == "" {
		port = "8080"
	}

	staticDir := *staticFlag
	if staticDir == "" {
		staticDir = os.Getenv("PROMPTSHIELD_STATIC_DIR")
	}
	if staticDir == "" {
		if _, err := os.Stat("web/dist"); err == nil {
			staticDir = "web/dist"
		}
	}

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           api.NewRouter(engine, staticDir),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		fmt.Printf("promptshield listening on http://localhost:%s\n", port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
