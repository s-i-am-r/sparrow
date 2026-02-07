# quic-remoteshell

Simple QUIC-based remote shell using quic-go.

## Build

```
go mod tidy

go build -o bin/quic-shell-server ./cmd/server

go build -o bin/quic-shell-client ./cmd/client
```

## Run

Server:

```
./bin/quic-shell-server -addr :4242
```

Client:

```
./bin/quic-shell-client -addr localhost:4242 -insecure
```

## Notes

- Server uses a self-signed cert by default. Use `-cert` and `-key` to supply your own.
- Client uses raw mode for basic interactivity. No window resize support yet.
