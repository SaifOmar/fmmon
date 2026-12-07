BINARY  := spoofer
APP_NAME := fmmon
MODULE  := github.com/saif/spoofer

.PHONY: build test vet lint clean install run cap

debug:
	go build -gcflags="all=-N -l" -o $(BINARY) .

build:
	go build -o $(BINARY) .

cap: build
	sudo setcap cap_net_raw=+ep $(BINARY)
	@echo "Granted CAP_NET_RAW to $(BINARY). Run: ./$(BINARY)"

build-windows:
	GOOS=windows GOARCH=amd64 go build -ldflags="-s -w -H=windowsgui" -o $(BINARY).exe .

sync-windows: build-windows
	cp $(BINARY).exe ~/Windows/

install: build
	sudo ./install.sh

run: build
	./$(BINARY)

run-windows: build-windows
	./$(BINARY).exe

test:
	go test ./... -count=1

vet:
	go vet ./...

lint: vet
	@which golangci-lint > /dev/null 2>&1 && golangci-lint run ./... || echo "golangci-lint not installed, skipping"

clean:
	rm -f $(BINARY) $(BINARY).exe
