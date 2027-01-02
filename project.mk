UNCOVERED := src/linux/

.PHONY: lab lab-static lab-host mutants

lab:
	tests/lab/lab.sh

lab-static:
	tests/lab/lab.sh static

# changes the firewall of the machine it runs on: only for a machine that is thrown away
lab-host:
	sudo SCOPEWALL_THROWAWAY=yes tests/host/run.sh $(BIN)

mutants:
	tests/lab/mutants.py
