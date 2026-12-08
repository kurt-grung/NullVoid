.PHONY: all help build dev test lint install

all: help

help:
	@echo "NullVoid - Makefile targets"
	@echo ""
	@echo "  make            - Show this help (default)"
	@echo "  make build      - Build TypeScript scanner"
	@echo "  make dev        - Start scanner in dev mode"
	@echo "  make test       - Run tests"
	@echo "  make lint       - Run linter"
	@echo "  make install    - Install dependencies"
	@echo ""

build:
	npm run build

dev:
	npm run dev

test:
	npm run test

lint:
	npm run lint

install:
	npm install
