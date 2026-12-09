.PHONY: build test vet fmt demo-gin demo-chi check

build:
	go build ./...

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

check: fmt vet test

demo-gin:
	go run ./demo/gingorm

demo-chi:
	go run ./demo/chisqlc

sqlc:
	cd store/sqlcstore && sqlc generate -f sqlc.yaml
