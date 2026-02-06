set shell := ["bash", "-cu"]

BIN_MACOS := "bin/macos"
BIN_WINDOWS := "bin/windows"
MACOS_ARCH := "arm64"
WINDOWS_ARCH := "amd64"

# Run all tests
@test:
	go test ./...

# Build macOS binaries (override with `just build-macos MACOS_ARCH=amd64` if needed)
build-macos:
	mkdir -p {{BIN_MACOS}}
	VERSION=$$(git describe --tags --always --dirty 2>/dev/null || echo dev); \
	GOOS=darwin GOARCH={{MACOS_ARCH}} go build -ldflags \"-X main.version=$$VERSION\" -o {{BIN_MACOS}}/ipfixer ./cmd/ipfixer; \
	GOOS=darwin GOARCH={{MACOS_ARCH}} go build -ldflags \"-X main.version=$$VERSION\" -o {{BIN_MACOS}}/ipfixer-creds ./cmd/ipfixer-creds

# Build Windows binaries
build-windows:
	mkdir -p {{BIN_WINDOWS}}
	VERSION=$$(git describe --tags --always --dirty 2>/dev/null || echo dev); \
	GOOS=windows GOARCH={{WINDOWS_ARCH}} go build -ldflags \"-X main.version=$$VERSION\" -o {{BIN_WINDOWS}}/ipfixer.exe ./cmd/ipfixer; \
	GOOS=windows GOARCH={{WINDOWS_ARCH}} go build -ldflags \"-X main.version=$$VERSION\" -o {{BIN_WINDOWS}}/ipfixer-creds.exe ./cmd/ipfixer-creds

# Build both platforms
build: build-macos build-windows
