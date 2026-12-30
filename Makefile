.PHONY: all clean test test-asan test-e2e crypto pir ai vm tacticald

all: crypto pir ai vm tacticald

crypto:
	$(MAKE) -C core-crypto

pir:
	$(MAKE) -C core-pir-search

ai:
	$(MAKE) -C core-ternary-ai

vm:
	$(MAKE) -C core-vm-fabric/engine-io
	$(MAKE) -C core-vm-fabric/qemu-bridge

tacticald: crypto pir ai vm
	cd tacticald && RUSTFLAGS="-D warnings" cargo build --release

test:
	$(MAKE) -C core-crypto test
	$(MAKE) -C core-pir-search test
	$(MAKE) -C core-ternary-ai test
	$(MAKE) -C core-vm-fabric/engine-io test
	$(MAKE) -C core-vm-fabric/qemu-bridge
	cd tacticald && RUSTFLAGS="-D warnings" cargo test --release
	./tacticald/target/release/tacticald self-test

test-asan:
	$(MAKE) -C core-crypto test-asan
	$(MAKE) -C core-pir-search test-asan
	$(MAKE) -C core-ternary-ai test-asan
	$(MAKE) -C core-vm-fabric/engine-io test-asan

test-e2e: all
	bash deploy/verify_tactical_e2e.sh

clean:
	$(MAKE) -C core-crypto clean
	$(MAKE) -C core-pir-search clean
	$(MAKE) -C core-ternary-ai clean
	$(MAKE) -C core-vm-fabric/engine-io clean
	$(MAKE) -C core-vm-fabric/qemu-bridge clean
	cd tacticald && cargo clean
