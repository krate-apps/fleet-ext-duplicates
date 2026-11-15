.PHONY: build pack
build:
	mkdir -p bin
	go build -trimpath -o bin/duplicates-worker ./cmd/duplicates-worker

pack:
	bash scripts/pack.sh dist
