package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/quic-go/quic-go"
	"golang.org/x/term"
)

func main() {
	var (
		addr     = flag.String("addr", "localhost:4242", "server address")
		insecure = flag.Bool("insecure", true, "skip TLS verification (use for self-signed certs)")
	)
	flag.Parse()

	tlsConf := &tls.Config{
		InsecureSkipVerify: *insecure,
		NextProtos:         []string{"qrs-1"},
	}

	conn, err := quic.DialAddr(context.Background(), *addr, tlsConf, &quic.Config{})
	if err != nil {
		fatalf("dial: %v", err)
	}
	defer conn.CloseWithError(0, "bye")

	stream, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		fatalf("open stream: %v", err)
	}
	defer stream.Close()

	stdinFD := int(os.Stdin.Fd())
	isTTY := term.IsTerminal(stdinFD)
	var oldState *term.State
	if isTTY {
		oldState, err = term.MakeRaw(stdinFD)
		if err != nil {
			fatalf("make raw: %v", err)
		}
		defer term.Restore(stdinFD, oldState)
	}

	// Restore terminal on Ctrl+C
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigc
		if isTTY && oldState != nil {
			_ = term.Restore(stdinFD, oldState)
		}
		os.Exit(0)
	}()

	copyDone := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, os.Stdin)
		copyDone <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(os.Stdout, stream)
		copyDone <- struct{}{}
	}()

	<-copyDone
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
