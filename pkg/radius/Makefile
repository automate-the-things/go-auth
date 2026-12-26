GO ?= go
DOCKER ?= docker
INTEGRATION_IMAGE ?= go-auth-radius-integration:latest

MODULE_ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
REPO_ROOT := $(abspath $(MODULE_ROOT)/../..)
include $(REPO_ROOT)/mk/go-tags.mk

.PHONY: test
test: unit

.PHONY: unit
unit:
	CGO_ENABLED=0 $(GO) test$(GO_TAGS_FLAG) ./...

.PHONY: coverage
coverage:
	CGO_ENABLED=0 $(GO) test -coverprofile=coverage.out$(GO_TAGS_FLAG) ./...
	$(GO) tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

.PHONY: docker-build-integration
docker-build-integration:
	DOCKER=$(DOCKER) $(SHELL) $(REPO_ROOT)/scripts/docker-build-integration.sh $(MODULE_ROOT)Dockerfile $(INTEGRATION_IMAGE) $(REPO_ROOT)

.PHONY: integration-test
integration-test: docker-build-integration
	$(DOCKER) run --rm$(INTEGRATION_ENV_FLAG) \
		-e ENABLE_RADIUS_EAP_TLS_INTEGRATION \
		$(INTEGRATION_IMAGE)

.PHONY: clean
clean:
	$(GO) clean -cache -testcache
	rm -f coverage.out coverage.html
	rm -f *.log *.prof
	@echo "Cleaned build artifacts and test cache"
