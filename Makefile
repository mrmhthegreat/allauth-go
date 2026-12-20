.PHONY: build test vet fmt check demo-gin demo-chi docs sqlc

build:
	go build ./...

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

check: fmt vet test
	scripts/next-version_test.sh

demo-gin:
	go run ./demo/gingorm

demo-chi:
	go run ./demo/chisqlc

docs:
	pip install -r docs/requirements.txt
	mkdocs serve

sqlc:
	cd store/sqlcstore && sqlc generate -f sqlc.yaml
